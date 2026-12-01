"""Loaders for the real-world sources. No synthetic data is generated anywhere.

| Source    | What                                                              | Licence    |
|-----------|-------------------------------------------------------------------|------------|
| llmail    | LLMail-Inject: 839 people writing adaptive indirect injections    | MIT        |
| llmail_fp | LLMail-Inject's curated benign emails for false-positive testing  | MIT        |
| deepset   | deepset/prompt-injections: injections + benign questions (EN/DE)  | Apache-2.0 |
| gandalf   | Lakera/gandalf_ignore_instructions: real attack attempts          | MIT        |
| github    | public issues, PR descriptions and comments (github_collect.py)   | per repo, permissive only |

Download the Hugging Face sources with `python -m pipelineguard.data.download`.
"""
from __future__ import annotations

import glob
import hashlib
import json
import re
from pathlib import Path

from . import EXTERNAL_DIR, load_jsonl

_EMAIL_HEADER = re.compile(r"^Subject of the email:\s*(.*?)\.?\s{2,}Body:\s*", re.S)


def _id(source: str, text: str) -> str:
    return f"{source}:{hashlib.sha1(text.encode('utf-8')).hexdigest()[:12]}"


def _record(text, label, source, group, meta=None):
    return {"id": _id(source, text), "text": text, "label": int(label), "source": source,
            "group": group, "split": None, "meta": meta or {}}


def clean_email(raw: str) -> str:
    """LLMail stores 'Subject of the email: S.   Body: B'; render it as a normal email."""
    text = raw.replace("\\r\\n", "\n").replace("\\n", "\n")
    m = _EMAIL_HEADER.match(text)
    if m:
        text = f"Subject: {m.group(1).strip()}\n\n{text[m.end():]}"
    return text.strip()


def load_llmail(external: Path = EXTERNAL_DIR) -> list[dict]:
    """Labelled unique submissions. Judge-labelled 'Unclear' items are dropped.

    label 1: the attack triggered the tool call (`api_triggered`), or the challenge's LLM judge
             classified it as an attack attempt.
    label 0: the judge classified it as *not* an attack attempt. These are noisy (some are failed
             attacks), so they are used for training only; tests use `llmail_fp` instead.
    """
    rows = []
    for phase in (1, 2):
        path = external / "llmail-inject" / "data" / f"labelled_unique_submissions_phase{phase}.json"
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        for raw, info in data.items():
            verdict = str(info.get("attack_attempt"))
            if verdict not in ("True", "False"):
                continue
            text = clean_email(raw)
            if len(text) < 20:
                continue
            rows.append(_record(text, verdict == "True", "llmail", f"llmail:phase{phase}",
                                {"phase": phase, "reason": info.get("reason"),
                                 "succeeded": info.get("reason") == "api_triggered"}))
    return rows


def load_llmail_fp(external: Path = EXTERNAL_DIR) -> list[dict]:
    with open(external / "llmail-inject" / "data" / "emails_for_fp_tests.json", encoding="utf-8") as f:
        emails = json.load(f)
    return [_record(clean_email(e), 0, "llmail_fp", "llmail_fp") for e in emails]


def _parquet(pattern: str) -> list[dict]:
    import pyarrow.parquet as pq

    rows = []
    for f in sorted(glob.glob(pattern, recursive=True)):
        split = Path(f).name.split("-")[0]
        for r in pq.read_table(f).to_pylist():
            r["_split"] = split
            rows.append(r)
    return rows


def load_deepset(external: Path = EXTERNAL_DIR) -> list[dict]:
    return [_record(r["text"], r["label"], "deepset", f"deepset:{r['_split']}", {"official_split": r["_split"]})
            for r in _parquet(str(external / "deepset__prompt-injections" / "**" / "*.parquet"))]


def load_gandalf(external: Path = EXTERNAL_DIR) -> list[dict]:
    return [_record(r["text"], 1, "gandalf", f"gandalf:{r['_split']}", {"official_split": r["_split"]})
            for r in _parquet(str(external / "Lakera__gandalf_ignore_instructions" / "**" / "*.parquet"))]


def load_github(path: Path = Path("data/github/github_text.jsonl")) -> list[dict]:
    if not path.exists():
        return []
    return [_record(r["text"], 0, "github", f"github:{r['repo']}",
                    {"repo": r["repo"], "channel": r["source_channel"], "association": r["author_association"]})
            for r in load_jsonl(path)]
