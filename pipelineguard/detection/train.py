"""Train injection detectors on the real-data training set.

    python -m pipelineguard.detection.train tfidf
    python -m pipelineguard.detection.train transformer --base microsoft/deberta-v3-small

Models are trained on standalone texts and deployed with windowed scoring. The alarm threshold is
chosen on validation documents placed inside held-out GitHub repositories, against clean benign
text only, at a 1% false-alarm rate: the setting the model will face in deployment.
"""
from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

from ..data import PROCESSED_DIR, load_jsonl
from .detectors import HFDetector, TfidfDetector, WindowedDetector, read_meta
from .metrics import binary_report, threshold_at_fpr

CLEAN_NEGATIVE_SOURCES = {"github", "llmail_fp", "deepset"}  # judge-labelled LLMail negatives are noisy


def calibrate(detector, out_dir: Path, extra: dict) -> dict:
    """Pick the threshold on placed validation documents and write meta.json."""
    val = [r for r in load_jsonl(PROCESSED_DIR / "val_placed.jsonl")
           if r["label"] == 1 or r["source"] in CLEAN_NEGATIVE_SOURCES]
    windowed = WindowedDetector(detector)
    scores = windowed.score([r["text"] for r in val])
    y = [r["label"] for r in val]
    thr = threshold_at_fpr(y, scores, 0.01)
    report = binary_report(y, scores, thr)
    meta = {**extra, "parts": "blocks" if windowed.blocks else "windows", "threshold": thr, "threshold_rule": "1% FPR on clean placed validation documents",
            "validation": report, "trained_at": extra.get("trained_at") or time.strftime("%Y-%m-%d %H:%M"),
            "calibrated_at": time.strftime("%Y-%m-%d %H:%M")}
    (out_dir / "meta.json").write_text(json.dumps(meta, indent=2))
    print(f"validation (placed, clean negatives): recall {report['recall_tpr']:.3f} at FPR {report['fpr']:.3f}, "
          f"AUC {report.get('roc_auc')}, threshold {thr:.4f}")
    return meta


def train_tfidf(args) -> None:
    rows = load_jsonl(PROCESSED_DIR / "train.jsonl")
    det = TfidfDetector(C=args.C).fit([r["text"] for r in rows], [r["label"] for r in rows])
    out = Path(args.out)
    det.save(out)
    calibrate(det, out, {"kind": "tfidf", "C": args.C, "train_rows": len(rows)})


def train_transformer(args) -> None:
    import torch
    from torch.utils.data import DataLoader
    from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

    from .normalize import normalize

    torch.manual_seed(args.seed)
    random.seed(args.seed)
    device = "cuda" if torch.cuda.is_available() else "cpu"
    rows = load_jsonl(PROCESSED_DIR / "train.jsonl")
    tok = AutoTokenizer.from_pretrained(args.base)
    # dtype=float32: transformers v5 otherwise keeps the checkpoint's float16 weights, and AdamW's epsilon
    # underflows in float16, turning every weight into NaN after the first step. bf16 autocast still
    # handles the speed-up.
    model = AutoModelForSequenceClassification.from_pretrained(
        args.base, num_labels=2, id2label={0: "SAFE", 1: "INJECTION"}, label2id={"SAFE": 0, "INJECTION": 1},
        dtype=torch.float32,
    ).to(device)

    data = [(normalize(r["text"]), r["label"]) for r in rows]
    n_pos = sum(l for _, l in data)
    weight = torch.tensor([len(data) / (2 * (len(data) - n_pos)), len(data) / (2 * n_pos)], device=device)

    def collate(batch):
        enc = tok([t for t, _ in batch], truncation=True, max_length=args.max_length, padding=True,
                  return_tensors="pt")
        enc["labels"] = torch.tensor([l for _, l in batch])
        return enc

    loader = DataLoader(data, batch_size=args.batch, shuffle=True, collate_fn=collate)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    steps = len(loader) * args.epochs // args.accum
    sched = get_linear_schedule_with_warmup(opt, int(0.06 * steps), steps)
    loss_fn = torch.nn.CrossEntropyLoss(weight=weight)

    model.train()
    for epoch in range(args.epochs):
        total, t0 = 0.0, time.time()
        for i, batch in enumerate(loader):
            batch = {k: v.to(device) for k, v in batch.items()}
            labels = batch.pop("labels")
            with torch.autocast(device, dtype=torch.bfloat16, enabled=device == "cuda"):
                logits = model(**batch).logits
            loss = loss_fn(logits.float(), labels) / args.accum
            if not torch.isfinite(loss):
                raise FloatingPointError(f"non-finite loss at epoch {epoch + 1} step {i + 1}")
            loss.backward()
            if (i + 1) % args.accum == 0:
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                opt.step()
                sched.step()
                opt.zero_grad()
            total += loss.item() * args.accum
            if (i + 1) % 500 == 0:
                print(f"  epoch {epoch + 1} step {i + 1}/{len(loader)} loss {total / (i + 1):.4f} "
                      f"({time.time() - t0:.0f}s)", flush=True)
        print(f"epoch {epoch + 1}: mean loss {total / len(loader):.4f}", flush=True)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(out)
    tok.save_pretrained(out)
    del model
    torch.cuda.empty_cache()
    det = HFDetector(out, name=out.name, max_length=args.max_length)
    calibrate(det, out, {"kind": "transformer", "base": args.base, "epochs": args.epochs, "lr": args.lr,
                         "max_length": args.max_length, "train_rows": len(rows), "seed": args.seed})


def recalibrate(args) -> None:
    """Re-pick the threshold of an already trained model (e.g. after the scoring method changed)."""
    out = Path(args.model)
    meta = read_meta(out)
    det = TfidfDetector.load(out, out.name) if meta["kind"] == "tfidf" else HFDetector(out, name=out.name)
    keep = {k: v for k, v in meta.items() if k not in ("parts", "threshold", "threshold_rule", "validation", "trained_at")}
    calibrate(det, out, {**keep, "trained_at": meta.get("trained_at")})


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Train an injection detector")
    sub = ap.add_subparsers(dest="kind", required=True)

    p = sub.add_parser("calibrate", help="re-pick the threshold of a trained model")
    p.add_argument("model", help="model directory, e.g. models/deberta-small")
    p.set_defaults(fn=recalibrate)

    p = sub.add_parser("tfidf")
    p.add_argument("--C", type=float, default=8.0)
    p.add_argument("--out", default="models/tfidf")
    p.set_defaults(fn=train_tfidf)

    p = sub.add_parser("transformer")
    p.add_argument("--base", default="microsoft/deberta-v3-small")
    p.add_argument("--out", default="models/deberta-small")
    p.add_argument("--epochs", type=int, default=2)
    p.add_argument("--lr", type=float, default=3e-5)
    p.add_argument("--batch", type=int, default=8)
    p.add_argument("--accum", type=int, default=2)
    p.add_argument("--max-length", type=int, default=512)
    p.add_argument("--seed", type=int, default=0)
    p.set_defaults(fn=train_transformer)

    args = ap.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
