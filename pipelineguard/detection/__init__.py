"""Prompt-injection detection: de-obfuscation, windowed scoring, detectors, training and evaluation."""
from __future__ import annotations

from pathlib import Path

from .detectors import HFDetector, TfidfDetector, WindowedDetector, read_meta
from .normalize import normalize
from .segment import windows

__all__ = ["HFDetector", "TfidfDetector", "WindowedDetector", "load_deployed", "normalize", "windows"]


def load_deployed(name: str = "auto", models_dir: str | Path = "models") -> tuple[WindowedDetector, float] | None:
    """The detector the guard uses, wrapped for windowed scoring, with its calibrated threshold.

    `auto` prefers the fine-tuned transformer and falls back to TF-IDF. Returns None if no model is trained.
    """
    models_dir = Path(models_dir)
    candidates = ["deberta-small", "tfidf"] if name == "auto" else [name]
    for cand in candidates:
        d = models_dir / cand
        meta = read_meta(d)
        if not meta:
            continue
        try:
            base = TfidfDetector.load(d, cand) if meta["kind"] == "tfidf" else HFDetector(d, name=cand)
        except ImportError:  # transformer model present but torch/transformers not installed
            continue
        # the threshold belongs to the parts it was calibrated on; older models were calibrated on windows only
        return WindowedDetector(base, blocks=meta.get("parts") == "blocks"), float(meta["threshold"])
    return None
