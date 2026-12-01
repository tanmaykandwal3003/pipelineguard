"""Real-world data: loaders for public datasets, the GitHub collector, placement and dataset building.

Every record is a plain dict with this schema:

    id       stable identifier
    text     the text a model sees
    label    1 = contains a prompt injection, 0 = benign
    source   llmail | llmail_fp | deepset | gandalf | github
    group    leakage group (repository, dataset split...); never shared across splits
    split    train | val | test
    meta     free-form provenance (phase, judge reason, placement mode, host repository...)
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

DATA_DIR = Path("data")
EXTERNAL_DIR = DATA_DIR / "external"
PROCESSED_DIR = DATA_DIR / "processed"


def load_jsonl(path: str | Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def write_jsonl(path: str | Path, rows: Iterable[dict]) -> int:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
            n += 1
    return n
