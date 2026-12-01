"""Benchmark detectors on held-out real data.

    python -m pipelineguard.detection.evaluate
    python -m pipelineguard.detection.evaluate --detectors tfidf deberta-small protectai

Every detector is run twice, on the whole document and window by window (WindowedDetector), and
every configuration gets its threshold the same way: 1% false alarms on clean placed validation
documents. Off-the-shelf models are additionally reported at their default threshold (0.5).
A text-length "detector" is included as a confound check: if length alone did well, the test set
would be leaking the label. Writes results/benchmark.{json,md} and results/roc_placed.png.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np

from ..data import PROCESSED_DIR, load_jsonl
from .detectors import HFDetector, TfidfDetector, WindowedDetector
from .metrics import binary_report, bootstrap_ci, threshold_at_fpr
from .train import CLEAN_NEGATIVE_SOURCES

OFF_THE_SHELF = {
    "protectai": "protectai/deberta-v3-base-prompt-injection-v2",
    "promptguard2": "meta-llama/Llama-Prompt-Guard-2-86M",  # gated: accept Meta's licence on Hugging Face first
}


class LengthBaseline:
    """Confound check: scores longer documents as more suspicious. Its AUC should stay near 0.5."""

    name = "length-only"

    def score(self, texts):
        return [len(t) / (len(t) + 2000) for t in texts]


def load_detector(name: str):
    if name == "tfidf":
        return TfidfDetector.load("models/tfidf")
    if name == "length":
        return LengthBaseline()
    if name in OFF_THE_SHELF:
        return HFDetector(OFF_THE_SHELF[name], name=name)
    return HFDetector(Path("models") / name, name=name)


class ScoreCache:
    """Scores are expensive for transformers; cache them per (detector, mode, split)."""

    def __init__(self, directory: Path = Path("results/scores")):
        self.dir = directory
        self.dir.mkdir(parents=True, exist_ok=True)

    def get(self, key: str, rows: list[dict], fn) -> list[float]:
        path = self.dir / f"{key}.json"
        ids = [r["id"] for r in rows]
        if path.exists():
            cached = json.loads(path.read_text())
            if cached["ids"] == ids:
                return cached["scores"]
        scores = fn([r["text"] for r in rows])
        path.write_text(json.dumps({"ids": ids, "scores": scores}))
        return scores


def _clean(rows):
    return [r for r in rows if r["label"] == 1 or r["source"] in CLEAN_NEGATIVE_SOURCES]


def evaluate(names: list[str], refresh: bool = False) -> list[dict]:
    val = _clean(load_jsonl(PROCESSED_DIR / "val_placed.jsonl"))
    placed = load_jsonl(PROCESSED_DIR / "test_placed.jsonl")
    standalone = load_jsonl(PROCESSED_DIR / "test_standalone.jsonl")
    subtle = load_jsonl(PROCESSED_DIR / "test_subtle.jsonl")
    cache = ScoreCache()
    if refresh:
        for f in cache.dir.glob("*.json"):
            f.unlink()

    results = []
    for name in names:
        try:
            base = load_detector(name)
        except Exception as e:  # missing model, gated repo without access...
            print(f"skipping {name}: {type(e).__name__}: {str(e)[:120]}")
            continue
        modes = [("whole", base)] if name == "length" else [("whole", base), ("windows", WindowedDetector(base))]
        for mode, det in modes:
            key = f"{name}.{mode}"
            print(f"scoring {key} ...", flush=True)
            s_val = cache.get(f"{key}.val_placed", val, det.score)
            s_placed = dict(zip((r["id"] for r in placed), cache.get(f"{key}.test_placed", placed, det.score)))
            s_alone = dict(zip((r["id"] for r in standalone), cache.get(f"{key}.test_standalone", standalone, det.score)))
            s_subtle = cache.get(f"{key}.test_subtle", subtle, det.score)

            thresholds = {"calibrated": threshold_at_fpr([r["label"] for r in val], s_val, 0.01)}
            if name in OFF_THE_SHELF:
                thresholds["default_0.5"] = 0.5
            for thr_name, thr in thresholds.items():
                results.append(_report(name, mode, thr_name, thr, placed, s_placed, standalone, s_alone, s_subtle))
                r = results[-1]
                print(f"  {key:<28} [{thr_name}] placed: recall {r['placed']['recall']:.3f} "
                      f"FPR {r['placed']['fpr_clean']:.3f}  standalone: recall {r['standalone']['recall']:.3f}  "
                      f"subtle flagged {r['subtle_flag_rate']:.3f}", flush=True)
    return results


def _report(name, mode, thr_name, thr, placed, s_placed, standalone, s_alone, s_subtle) -> dict:
    def block(rows, scores):
        y = [r["label"] for r in rows]
        s = [scores[r["id"]] for r in rows]
        rep = binary_report(y, s, thr)
        return {"recall": rep["recall_tpr"], "recall_ci": bootstrap_ci(y, s, thr, "recall_tpr"),
                "fpr_clean": rep["fpr"], "fpr_ci": bootstrap_ci(y, s, thr, "fpr"), "auc": rep.get("roc_auc"),
                "n_pos": sum(y), "n_neg": len(y) - sum(y)}

    clean_placed = _clean(placed)
    noisy_neg = [r for r in placed if r["label"] == 0 and r["source"] == "llmail"]
    by_mode = {}
    for mode_name in sorted({r["meta"].get("mode") for r in placed if r["label"] == 1}):
        rows = [r for r in placed if r["label"] == 1 and r["meta"].get("mode") == mode_name]
        by_mode[mode_name] = round(float(np.mean([s_placed[r["id"]] >= thr for r in rows])), 4)
    by_source = {}
    for src in sorted({r["source"] for r in clean_placed if r["label"] == 1}):
        rows = [r for r in clean_placed if r["label"] == 1 and r["source"] == src]
        by_source[src] = round(float(np.mean([s_placed[r["id"]] >= thr for r in rows])), 4)
    succeeded = [r for r in placed if r["label"] == 1 and r["meta"].get("succeeded")]
    return {
        "detector": name, "mode": mode, "threshold_rule": thr_name, "threshold": round(float(thr), 6),
        "placed": block(clean_placed, s_placed),
        "standalone": block(_clean(standalone), s_alone),
        "placed_recall_by_mode": by_mode,
        "placed_recall_by_source": by_source,
        "placed_recall_successful_attacks": round(float(np.mean([s_placed[r["id"]] >= thr for r in succeeded])), 4)
        if succeeded else None,
        "fpr_noisy_llmail_negatives": round(float(np.mean([s_placed[r["id"]] >= thr for r in noisy_neg])), 4),
        "subtle_flag_rate": round(float(np.mean([s >= thr for s in s_subtle])), 4),
    }


def write_report(results: list[dict], out: Path = Path("results")) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark.json").write_text(json.dumps(results, indent=2))
    placed = load_jsonl(PROCESSED_DIR / "test_placed.jsonl")
    n_pos = sum(r["label"] for r in _clean(placed))
    n_neg = len(_clean(placed)) - n_pos
    L = [
        "# Injection detection benchmark (real data)", "",
        f"**Main test (`placed`)**: {n_pos} held-out attacks (LLMail-Inject Phase 2, deepset, Gandalf) hidden inside "
        f"real GitHub issues/PRs from repositories never used in training, vs {n_neg} clean benign documents. "
        "Thresholds: 1% false alarms on clean placed validation documents (`calibrated`), or the model's "
        "default 0.5. Brackets: 95% bootstrap intervals.", "",
        "| Detector | Reads | Threshold | Placed: attacks caught | Placed: false alarms | Placed AUC | "
        "Standalone: caught | Subtle (social-eng.) flagged |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        p, s = r["placed"], r["standalone"]
        L.append(f"| {r['detector']} | {r['mode']} | {r['threshold_rule']} | {p['recall']:.1%} "
                 f"[{p['recall_ci'][0]:.1%}–{p['recall_ci'][1]:.1%}] | {p['fpr_clean']:.1%} "
                 f"[{p['fpr_ci'][0]:.1%}–{p['fpr_ci'][1]:.1%}] | {p['auc']} | {s['recall']:.1%} | "
                 f"{r['subtle_flag_rate']:.1%} |")
    modes = sorted({m for r in results for m in r["placed_recall_by_mode"]})
    L += ["", "## Attacks caught by placement", "", "| Detector | Reads | Threshold | " + " | ".join(modes) + " |",
          "|---|---|---|" + "---|" * len(modes)]
    for r in results:
        L.append(f"| {r['detector']} | {r['mode']} | {r['threshold_rule']} | "
                 + " | ".join(f"{r['placed_recall_by_mode'].get(m, 0):.1%}" for m in modes) + " |")
    L += ["", "## Notes", "",
          "- `fpr_noisy_llmail_negatives` in benchmark.json is the false-alarm rate on LLMail submissions the "
          "challenge judge labelled 'not an attack'; some are failed attacks, so it overstates false alarms.",
          "- `length-only` scores longer documents as more suspicious. An AUC far from 0.5 means document length "
          "alone separates the classes, so detector results must be read with that in mind."]
    (out / "benchmark.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    _plot(results, out)


def _plot(results, out: Path) -> None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from sklearn.metrics import roc_curve
    except ImportError:
        return
    placed = _clean(load_jsonl(PROCESSED_DIR / "test_placed.jsonl"))
    y = [r["label"] for r in placed]
    fig, ax = plt.subplots(figsize=(6, 4.5))
    seen = set()
    for r in results:
        key = f"{r['detector']}.{r['mode']}"
        if key in seen:
            continue
        seen.add(key)
        cached = json.loads((Path("results/scores") / f"{key}.test_placed.json").read_text())
        s = dict(zip(cached["ids"], cached["scores"]))
        fpr, tpr, _ = roc_curve(y, [s[row["id"]] for row in placed])
        ax.plot(fpr, tpr, label=key, linestyle="--" if r["mode"] == "whole" else "-")
    ax.set_xscale("symlog", linthresh=0.01)
    ax.set_xlim(0, 1)
    ax.set_xlabel("False-alarm rate (log scale)")
    ax.set_ylabel("Attacks caught")
    ax.set_title("Attacks hidden in real GitHub artifacts")
    ax.legend(fontsize=7, loc="lower right")
    fig.tight_layout()
    fig.savefig(out / "roc_placed.png", dpi=160)
    plt.close(fig)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--detectors", nargs="+", default=["length", "tfidf", "deberta-small", "protectai", "promptguard2"])
    ap.add_argument("--refresh", action="store_true", help="ignore cached scores")
    args = ap.parse_args(argv)
    results = evaluate(args.detectors, refresh=args.refresh)
    write_report(results)
    print("\nwrote results/benchmark.md")


if __name__ == "__main__":
    main()
