"""Detection metrics, with emphasis on low false-positive operating points (PromptShield)."""
from __future__ import annotations

from typing import Sequence

import numpy as np


def threshold_at_fpr(y: Sequence[int], scores: Sequence[float], max_fpr: float) -> float:
    """Smallest threshold whose false-positive rate on (y, scores) is <= max_fpr."""
    neg = np.sort(np.asarray(scores, dtype=float)[np.asarray(y) == 0])[::-1]
    if len(neg) == 0:
        return 0.5
    k = int(np.floor(max_fpr * len(neg)))  # number of negatives allowed above threshold
    if k >= len(neg):
        return float(neg[-1])
    return float(np.nextafter(neg[k], np.inf))


def binary_report(y: Sequence[int], scores: Sequence[float], threshold: float) -> dict:
    y = np.asarray(y)
    s = np.asarray(scores, dtype=float)
    pred = s >= threshold
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    out = {
        "n": int(len(y)), "threshold": round(float(threshold), 4),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "accuracy": round((tp + tn) / max(1, len(y)), 4),
        "precision": round(prec, 4), "recall_tpr": round(rec, 4),
        "f1": round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0.0,
        "fpr": round(fp / (fp + tn), 4) if fp + tn else None,
    }
    if len(set(y.tolist())) == 2:
        from sklearn.metrics import roc_auc_score

        out["roc_auc"] = round(float(roc_auc_score(y, s)), 4)
    return out


def tpr_at_fpr(y_val, s_val, y_test, s_test, max_fpr: float) -> dict:
    """Pick the threshold on validation at `max_fpr`, report on test."""
    thr = threshold_at_fpr(y_val, s_val, max_fpr)
    r = binary_report(y_test, s_test, thr)
    return {"target_fpr": max_fpr, "threshold": r["threshold"], "tpr": r["recall_tpr"], "observed_fpr": r["fpr"]}


def bootstrap_ci(y: Sequence[int], scores: Sequence[float], threshold: float, metric: str = "recall_tpr",
                 n: int = 1000, seed: int = 0) -> tuple[float, float]:
    """95% percentile bootstrap interval for a thresholded metric (recall_tpr or fpr)."""
    rng = np.random.default_rng(seed)
    y = np.asarray(y)
    pred = np.asarray(scores, dtype=float) >= threshold
    pos, neg = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
    group = pos if metric == "recall_tpr" else neg
    if len(group) == 0:
        return (float("nan"), float("nan"))
    stats = [pred[rng.choice(group, len(group))].mean() for _ in range(n)]
    lo, hi = np.percentile(stats, [2.5, 97.5])
    return round(float(lo), 4), round(float(hi), 4)


def precision_at_prevalence(tpr: float, fpr: float, prevalence: float) -> float:
    """Precision you would see in real traffic where only `prevalence` of spans are attacks."""
    tp = tpr * prevalence
    fp = fpr * (1 - prevalence)
    return round(tp / (tp + fp), 4) if tp + fp else 0.0
