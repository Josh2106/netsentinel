"""Feature pipelines, model training, threshold tuning and model persistence.

Two models are trained per feature set:

* a **supervised** RandomForest over the 5 NSL-KDD categories
  (normal / dos / probe / r2l / u2r); ``P(attack) = 1 - P(normal)``;
* an **unsupervised** IsolationForest fitted on *normal* training traffic only
  (novelty detection), whose score is reported alongside.

Thresholds are tuned on a stratified validation split carved out of
KDDTrain+, never on KDDTest+, so the reported test numbers are not optimistic.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import f1_score, roc_curve
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

from netsentinel.ml.nslkdd import CATEGORY_ORDER, FEATURE_SETS

log = logging.getLogger(__name__)

BUNDLE_VERSION = 1


def build_preprocessor(categorical: tuple[str, ...], numeric: tuple[str, ...]) -> ColumnTransformer:
    """One-hot the categorical columns; log1p + standardise the (non-negative) numerics."""
    num = Pipeline(
        [
            ("log1p", FunctionTransformer(np.log1p, feature_names_out="one-to-one")),
            ("scale", StandardScaler()),
        ]
    )
    cat = OneHotEncoder(handle_unknown="infrequent_if_exist", min_frequency=10, sparse_output=False)
    return ColumnTransformer([("cat", cat, list(categorical)), ("num", num, list(numeric))])


def build_classifier(
    categorical: tuple[str, ...], numeric: tuple[str, ...], n_estimators: int = 200, seed: int = 42
) -> Pipeline:
    clf = RandomForestClassifier(
        n_estimators=n_estimators,
        min_samples_leaf=1,
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=seed,
    )
    return Pipeline([("features", build_preprocessor(categorical, numeric)), ("model", clf)])


def build_isolation_forest(
    categorical: tuple[str, ...], numeric: tuple[str, ...], n_estimators: int = 200, seed: int = 42
) -> Pipeline:
    iso = IsolationForest(
        n_estimators=n_estimators, contamination="auto", n_jobs=-1, random_state=seed
    )
    return Pipeline([("features", build_preprocessor(categorical, numeric)), ("model", iso)])


def threshold_max_f1(y_true: np.ndarray, scores: np.ndarray) -> float:
    """Threshold on ``scores`` that maximises F1 (searched over score quantiles)."""
    candidates = np.unique(np.quantile(scores, np.linspace(0.0, 1.0, 401)))
    best_t, best_f1 = 0.5, -1.0
    for t in candidates:
        f1 = f1_score(y_true, scores >= t, zero_division=0)
        if f1 > best_f1:
            best_t, best_f1 = float(t), float(f1)
    return best_t


def threshold_for_fpr(y_true: np.ndarray, scores: np.ndarray, max_fpr: float) -> float:
    """Lowest threshold whose false-positive rate on ``y_true`` is <= ``max_fpr``."""
    fpr, _, thr = roc_curve(y_true, scores)
    ok = np.where(fpr <= max_fpr)[0]
    t = float(thr[ok[-1]])
    return min(t, 1.0) if math.isfinite(t) else 1.0


@dataclass
class ModelBundle:
    feature_set: str
    categorical: tuple[str, ...]
    numeric: tuple[str, ...]
    classifier: Pipeline
    iforest: Pipeline
    classes: tuple[str, ...]
    thresholds: dict[str, float]
    iforest_thresholds: dict[str, float]
    iforest_center: float
    iforest_scale: float
    train_labels: tuple[str, ...]
    operating_point: str = "max_f1"
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def features(self) -> list[str]:
        return [*self.categorical, *self.numeric]

    @property
    def threshold(self) -> float:
        return self.thresholds[self.operating_point]

    def _frame(self, X: pd.DataFrame | list[dict[str, Any]]) -> pd.DataFrame:
        df = X if isinstance(X, pd.DataFrame) else pd.DataFrame(X)
        return df[self.features]

    def predict_proba(self, X: pd.DataFrame | list[dict[str, Any]]) -> np.ndarray:
        """Per-category probabilities in ``self.classes`` order."""
        return np.asarray(self.classifier.predict_proba(self._frame(X)))

    def attack_probability(self, X: pd.DataFrame | list[dict[str, Any]]) -> np.ndarray:
        proba = self.predict_proba(X)
        normal_idx = self.classes.index("normal")
        return np.asarray(1.0 - proba[:, normal_idx])

    def iforest_raw(self, X: pd.DataFrame | list[dict[str, Any]]) -> np.ndarray:
        # score_samples is higher for *normal* points; negate so higher = more anomalous.
        return np.asarray(-self.iforest.score_samples(self._frame(X)))

    def iforest_score(self, X: pd.DataFrame | list[dict[str, Any]]) -> np.ndarray:
        """IsolationForest anomaly score squashed to (0, 1); 0.5 == the max-F1 threshold."""
        z = (self.iforest_raw(X) - self.iforest_center) / self.iforest_scale
        return np.asarray(1.0 / (1.0 + np.exp(-np.clip(z, -50, 50))))

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"version": BUNDLE_VERSION, "bundle": self}, path, compress=3)
        return path

    @staticmethod
    def load(path: str | Path) -> ModelBundle:
        """Load a bundle. joblib uses pickle: only load model files you trust."""
        payload = joblib.load(path)
        if not isinstance(payload, dict) or payload.get("version") != BUNDLE_VERSION:
            raise ValueError(f"{path} is not a netsentinel model bundle (v{BUNDLE_VERSION})")
        bundle = payload["bundle"]
        if not isinstance(bundle, ModelBundle):
            raise ValueError(f"{path} does not contain a ModelBundle")
        return bundle


def train(
    train_df: pd.DataFrame,
    feature_set: str = "flow",
    n_estimators: int = 200,
    val_size: float = 0.2,
    seed: int = 42,
) -> ModelBundle:
    """Train classifier + isolation forest and tune thresholds on a validation split."""
    if feature_set not in FEATURE_SETS:
        raise ValueError(f"unknown feature set {feature_set!r}; choose from {list(FEATURE_SETS)}")
    categorical, numeric = FEATURE_SETS[feature_set]
    features = [*categorical, *numeric]

    fit_df, val_df = train_test_split(
        train_df, test_size=val_size, random_state=seed, stratify=train_df["category"]
    )
    y_val = val_df["is_attack"].to_numpy()

    log.info("training RandomForest on %d rows (%s features)", len(fit_df), feature_set)
    clf = build_classifier(categorical, numeric, n_estimators=n_estimators, seed=seed)
    clf.fit(fit_df[features], fit_df["category"])
    classes = tuple(str(c) for c in clf.classes_)
    if "normal" not in classes:
        raise ValueError("training data contains no normal traffic")
    p_val = 1.0 - clf.predict_proba(val_df[features])[:, classes.index("normal")]

    log.info("training IsolationForest on normal traffic only")
    normal_fit = fit_df[fit_df["category"] == "normal"]
    iso = build_isolation_forest(categorical, numeric, n_estimators=n_estimators, seed=seed)
    iso.fit(normal_fit[features])
    raw_val = -iso.score_samples(val_df[features])

    if_t = threshold_max_f1(y_val, raw_val)
    scale = float(np.std(raw_val)) or 1.0
    bundle = ModelBundle(
        feature_set=feature_set,
        categorical=tuple(categorical),
        numeric=tuple(numeric),
        classifier=clf,
        iforest=iso,
        classes=classes,
        thresholds={
            "default": 0.5,
            "max_f1": threshold_max_f1(y_val, p_val),
            "fpr_1pct": threshold_for_fpr(y_val, p_val, 0.01),
        },
        iforest_thresholds={},
        iforest_center=if_t,
        iforest_scale=scale,
        train_labels=tuple(sorted(set(fit_df["label"]))),
        meta={
            "train_rows": len(fit_df),
            "val_rows": len(val_df),
            "n_estimators": n_estimators,
            "seed": seed,
            "sklearn_version": sklearn.__version__,
            "category_order": CATEGORY_ORDER,
        },
    )
    # Express IF thresholds in the squashed score space, so 0.5 == max-F1 by construction.
    s_val = bundle.iforest_score(val_df)
    bundle.iforest_thresholds = {
        "max_f1": 0.5,
        "fpr_1pct": threshold_for_fpr(y_val, s_val, 0.01),
    }
    return bundle
