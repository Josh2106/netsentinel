"""Runtime anomaly scoring of assembled flows with a trained model bundle."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from netsentinel.flows import Flow
from netsentinel.kdd_features import KDDFeatureExtractor
from netsentinel.ml.model import ModelBundle


@dataclass(frozen=True, slots=True)
class FlowScore:
    flow: Flow
    features: dict[str, float | str]
    attack_probability: float
    category: str
    category_probability: float
    iforest_score: float


class AnomalyScorer:
    """Turns finished flows into KDD-style feature rows and scores them in batches.

    Feature extraction is stateful (time/host windows) and must happen in
    flow-completion order, so it is split from the (batched, vectorised)
    model call: call :meth:`featurize` as each flow finishes, then
    :meth:`score` on a batch of the results.
    """

    def __init__(self, bundle: ModelBundle, threshold: float | None = None) -> None:
        if bundle.feature_set != "flow":
            raise ValueError(
                f"runtime scoring needs a 'flow' feature-set model, got {bundle.feature_set!r}; "
                "the 'full' model uses payload-derived features a pcap cannot provide"
            )
        self.bundle = bundle
        # Runtime batches are small: joblib's thread pool costs more than it saves.
        for pipeline in (bundle.classifier, bundle.iforest):
            pipeline.named_steps["model"].set_params(n_jobs=1)
        self.threshold = bundle.threshold if threshold is None else threshold
        self.extractor = KDDFeatureExtractor()

    @classmethod
    def from_path(cls, path: str | Path, threshold: float | None = None) -> AnomalyScorer:
        return cls(ModelBundle.load(path), threshold)

    def featurize(self, flow: Flow) -> dict[str, float | str]:
        return self.extractor.transform(flow)

    def score(self, batch: Sequence[tuple[Flow, dict[str, float | str]]]) -> list[FlowScore]:
        if not batch:
            return []
        rows = [feat for _, feat in batch]
        proba = self.bundle.predict_proba(rows)
        normal = self.bundle.classes.index("normal")
        p_attack = 1.0 - proba[:, normal]
        # Most likely *attack* category, for labelling the alert.
        attack_cols = [i for i in range(len(self.bundle.classes)) if i != normal]
        best = np.asarray(attack_cols)[proba[:, attack_cols].argmax(axis=1)]
        iso = self.bundle.iforest_score(rows)
        return [
            FlowScore(
                flow=flow,
                features=feat,
                attack_probability=float(p_attack[i]),
                category=self.bundle.classes[int(best[i])],
                category_probability=float(proba[i, int(best[i])]),
                iforest_score=float(iso[i]),
            )
            for i, (flow, feat) in enumerate(batch)
        ]
