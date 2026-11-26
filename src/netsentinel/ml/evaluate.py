"""Held-out evaluation and report rendering."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)

from netsentinel.ml.model import ModelBundle
from netsentinel.ml.nslkdd import CATEGORY_ORDER


def binary_metrics(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> dict[str, Any]:
    pred = (scores >= threshold).astype(int)
    p, r, f, _ = precision_recall_fscore_support(y_true, pred, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    return {
        "threshold": float(threshold),
        "precision": float(p),
        "recall": float(r),
        "f1": float(f),
        "accuracy": float(accuracy_score(y_true, pred)),
        "fpr": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def evaluate(bundle: ModelBundle, test_df: pd.DataFrame) -> dict[str, Any]:
    y = test_df["is_attack"].to_numpy()
    p_attack = bundle.attack_probability(test_df)
    if_score = bundle.iforest_score(test_df)

    proba = bundle.predict_proba(test_df)
    pred_cat = np.asarray(bundle.classes)[proba.argmax(axis=1)]
    labels = [c for c in CATEGORY_ORDER if c in set(bundle.classes) | set(test_df["category"])]
    report = classification_report(
        test_df["category"], pred_cat, labels=labels, output_dict=True, zero_division=0
    )
    cm = confusion_matrix(test_df["category"], pred_cat, labels=labels)

    seen = set(bundle.train_labels)
    detected = p_attack >= bundle.threshold
    per_attack: dict[str, dict[str, Any]] = {}
    for label, idx in test_df.groupby("label").groups.items():
        if label == "normal":
            continue
        mask = test_df.index.get_indexer(idx)
        per_attack[str(label)] = {
            "n": len(mask),
            "detection_rate": float(detected[mask].mean()),
            "seen_in_train": str(label) in seen,
        }
    attack_mask = y == 1
    novel_mask = attack_mask & ~test_df["label"].isin(seen).to_numpy()
    known_mask = attack_mask & ~novel_mask

    def rate(mask: np.ndarray) -> float:
        return float(detected[mask].mean()) if mask.any() else float("nan")

    return {
        "feature_set": bundle.feature_set,
        "n_features": len(bundle.features),
        "test_rows": len(test_df),
        "test_attack_fraction": float(y.mean()),
        "classifier": {
            "roc_auc": float(roc_auc_score(y, p_attack)),
            "pr_auc": float(average_precision_score(y, p_attack)),
            "operating_point": bundle.operating_point,
            "thresholds": {
                name: binary_metrics(y, p_attack, t) for name, t in bundle.thresholds.items()
            },
            "per_class": {k: v for k, v in report.items() if k in labels},
            "macro_f1": float(report["macro avg"]["f1-score"]),
            "confusion_labels": labels,
            "confusion": cm.tolist(),
            "detection_known_attacks": rate(known_mask),
            "detection_novel_attacks": rate(novel_mask),
            "novel_attack_rows": int(novel_mask.sum()),
            "per_attack": per_attack,
        },
        "iforest": {
            "roc_auc": float(roc_auc_score(y, if_score)),
            "pr_auc": float(average_precision_score(y, if_score)),
            "thresholds": {
                name: binary_metrics(y, if_score, t)
                for name, t in bundle.iforest_thresholds.items()
            },
        },
        "train_meta": bundle.meta,
    }


def _pct(x: float) -> str:
    return "n/a" if x != x else f"{100 * x:.1f}%"  # noqa: PLR0124 - NaN check


def render_markdown(results: list[dict[str, Any]]) -> str:
    """Render one or more evaluation results as GitHub-flavoured Markdown tables."""
    lines: list[str] = []
    lines.append(
        "| Feature set | Model | Threshold (tuned on val) | Precision | Recall | F1 "
        "| FPR | ROC-AUC | PR-AUC |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for r in results:
        c = r["classifier"]
        for name, m in c["thresholds"].items():
            lines.append(
                f"| {r['feature_set']} ({r['n_features']}) | RandomForest | {name} = "
                f"{m['threshold']:.3f} | {m['precision']:.3f} | {m['recall']:.3f} | "
                f"{m['f1']:.3f} | {m['fpr']:.3f} | {c['roc_auc']:.3f} | {c['pr_auc']:.3f} |"
            )
        i = r["iforest"]
        for name, m in i["thresholds"].items():
            lines.append(
                f"| {r['feature_set']} ({r['n_features']}) | IsolationForest | {name} = "
                f"{m['threshold']:.3f} | {m['precision']:.3f} | {m['recall']:.3f} | "
                f"{m['f1']:.3f} | {m['fpr']:.3f} | {i['roc_auc']:.3f} | {i['pr_auc']:.3f} |"
            )
    for r in results:
        c = r["classifier"]
        lines.append("")
        lines.append(
            f"**Per-category (RandomForest, `{r['feature_set']}` features, argmax)** "
            f"- macro F1 {c['macro_f1']:.3f}"
        )
        lines.append("")
        lines.append("| Category | Precision | Recall | F1 | Support |")
        lines.append("|---|---|---|---|---|")
        for label, m in c["per_class"].items():
            lines.append(
                f"| {label} | {m['precision']:.3f} | {m['recall']:.3f} | "
                f"{m['f1-score']:.3f} | {int(m['support'])} |"
            )
        lines.append("")
        lines.append(
            f"Confusion matrix (rows = true, cols = predicted; order "
            f"{', '.join(c['confusion_labels'])}):"
        )
        lines.append("")
        lines.append("```")
        for label, row in zip(c["confusion_labels"], c["confusion"], strict=True):
            lines.append(f"{label:>7} " + " ".join(f"{v:>6}" for v in row))
        lines.append("```")
        lines.append("")
        lines.append(
            f"Detection rate at the `{c['operating_point']}` threshold: attack types "
            f"seen in training {_pct(c['detection_known_attacks'])}, attack types "
            f"*not* seen in training {_pct(c['detection_novel_attacks'])} "
            f"({c['novel_attack_rows']} rows)."
        )
    return "\n".join(lines) + "\n"
