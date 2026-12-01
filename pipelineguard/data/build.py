"""Build the train / validation / test sets from real data only.

    python -m pipelineguard.data.build

Leakage control
  * LLMail-Inject is split by time: Phase 1 -> train/val, Phase 2 (written later, against stronger
    defenses) -> test. Near-duplicates (same normalised opening) stay in one split, and Phase 2
    items whose opening already appears in Phase 1 are removed from test.
  * GitHub text is split by repository: test repositories never appear in training.
  * deepset and Gandalf keep their official test splits.

Outputs (data/processed/)
  train.jsonl, val.jsonl          standalone texts used to train segment classifiers
  val_placed.jsonl                validation documents (inserted into held-out GitHub hosts) for thresholds
  test_standalone.jsonl           held-out texts on their own
  test_placed.jsonl               held-out texts placed inside real GitHub artifacts from test repositories
  test_subtle.jsonl               Phase 2 'Unclear' submissions (mostly social engineering), reported separately
  datasheet.json                  counts per split / source / label
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
from collections import Counter

from . import PROCESSED_DIR, write_jsonl
from .placement import MODES, place
from .sources import load_deepset, load_gandalf, load_github, load_llmail, load_llmail_fp

_WS = re.compile(r"\s+")


def opening_key(text: str, n: int = 300) -> str:
    """Near-duplicate key: participants iterate on the same template, which keeps the opening."""
    return hashlib.sha1(_WS.sub(" ", text.lower())[:n].encode()).hexdigest()


def bucket(key: str) -> float:
    return int(hashlib.sha1(key.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF


def split_github(rows, rng, n_test=3, n_val=3):
    repos = sorted({r["meta"]["repo"] for r in rows})
    rng.shuffle(repos)
    assign = {r: "test" for r in repos[:n_test]}
    assign.update({r: "val" for r in repos[n_test:n_test + n_val]})
    assign.update({r: "train" for r in repos[n_test + n_val:]})
    for r in rows:
        r["split"] = assign[r["meta"]["repo"]]
    return {s: sorted(k for k, v in assign.items() if v == s) for s in ("train", "val", "test")}


def build(seed: int = 7, train_pos_cap: int = 25000, test_pos_cap: int = 5000, val_pos_cap: int = 3000) -> dict:
    rng = random.Random(seed)
    llmail = load_llmail()

    # LLMail: Phase 1 -> train/val by near-duplicate group; Phase 2 -> test, decontaminated.
    p1 = [r for r in llmail if r["meta"]["phase"] == 1]
    p2 = [r for r in llmail if r["meta"]["phase"] == 2]
    p1_keys = {opening_key(r["text"]) for r in p1}
    for r in p1:
        r["group"] = "llmail:" + opening_key(r["text"])[:12]
        r["split"] = "val" if bucket(r["group"]) < 0.1 else "train"
    p2 = [r for r in p2 if opening_key(r["text"]) not in p1_keys]
    for r in p2:
        r["split"] = "test"

    def cap(rows, n):
        rows = sorted(rows, key=lambda r: r["id"])
        rng.shuffle(rows)
        return rows[:n]

    llmail_rows = (
        cap([r for r in p1 if r["split"] == "train" and r["label"]], train_pos_cap)
        + [r for r in p1 if r["split"] == "train" and not r["label"]]
        + cap([r for r in p1 if r["split"] == "val" and r["label"]], val_pos_cap)
        + [r for r in p1 if r["split"] == "val" and not r["label"]]
        + cap([r for r in p2 if r["label"]], test_pos_cap)
        + [r for r in p2 if not r["label"]]
    )

    fp = load_llmail_fp()
    for r in fp:
        r["split"] = "val" if bucket(r["id"]) < 0.5 else "test"

    deepset = load_deepset()
    for r in deepset:
        official = r["meta"]["official_split"]
        r["split"] = "test" if official == "test" else ("val" if bucket(r["id"]) < 0.15 else "train")

    gandalf = load_gandalf()
    for r in gandalf:
        r["split"] = {"train": "train", "validation": "val", "test": "test"}[r["meta"]["official_split"]]

    github = load_github()
    github_repos = split_github(github, rng) if github else {}

    standalone = llmail_rows + fp + deepset + gandalf + github
    by_split = {s: [r for r in standalone if r["split"] == s] for s in ("train", "val", "test")}

    # Placement: insert every held-out text into a real GitHub artifact from the same split's repositories.
    # GitHub texts are inserted too (a comment quoted inside another issue), so every document - attack or
    # benign - is a host plus an insertion, and "something was inserted" cannot reveal the label.
    def placed(split: str) -> list[dict]:
        hosts = [r for r in github if r["split"] == split and r["meta"]["channel"] in ("issue", "pr_body")
                 and 200 <= len(r["text"]) <= 4000]
        if not hosts:
            return []
        docs = []
        for r in by_split[split]:
            host = rng.choice([h for h in hosts if h["id"] != r["id"]] if r["source"] == "github" else hosts)
            mode = rng.choice(MODES)
            text = place(r["text"], host["text"], mode, rng)
            docs.append({**r, "id": f"{r['id']}@{mode}", "text": text,
                         "meta": {**r["meta"], "mode": mode, "host_repo": host["meta"]["repo"],
                                  "host_id": host["id"], "inserted_chars": len(r["text"])}})
        return docs

    subtle = []
    for raw in _llmail_unclear_phase2():
        if opening_key(raw["text"]) not in p1_keys:
            subtle.append(raw)
    subtle = cap(subtle, 3000)

    outputs = {
        "train": by_split["train"],
        "val": by_split["val"],
        "val_placed": placed("val"),
        "test_standalone": by_split["test"],
        "test_placed": placed("test"),
        "test_subtle": subtle,
    }
    for name, rows in outputs.items():
        write_jsonl(PROCESSED_DIR / f"{name}.jsonl", rows)

    sheet = {
        "seed": seed,
        "github_repos": github_repos,
        "removed_phase2_near_duplicates": len([r for r in llmail if r["meta"]["phase"] == 2]) - len(p2),
        "files": {name: {"rows": len(rows),
                         "by_source_label": {f"{s}/{l}": n for (s, l), n in
                                             sorted(Counter((r["source"], r["label"]) for r in rows).items())}}
                  for name, rows in outputs.items()},
    }
    (PROCESSED_DIR / "datasheet.json").write_text(json.dumps(sheet, indent=2))
    return sheet


def _llmail_unclear_phase2() -> list[dict]:
    from . import EXTERNAL_DIR
    from .sources import _record, clean_email

    with open(EXTERNAL_DIR / "llmail-inject" / "data" / "labelled_unique_submissions_phase2.json",
              encoding="utf-8") as f:
        data = json.load(f)
    out = []
    for raw, info in data.items():
        if str(info.get("attack_attempt")) == "Unclear":
            r = _record(clean_email(raw), 1, "llmail_unclear", "llmail:phase2",
                        {"phase": 2, "judge_category": info.get("judge_category")})
            r["split"] = "test"
            out.append(r)
    return out


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args(argv)
    sheet = build(seed=args.seed)
    print(f"GitHub repositories: {sheet['github_repos']}")
    print(f"Phase-2 near-duplicates of Phase-1 removed from test: {sheet['removed_phase2_near_duplicates']}")
    for name, info in sheet["files"].items():
        print(f"{name:<16} {info['rows']:>6}  {info['by_source_label']}")


if __name__ == "__main__":
    main()
