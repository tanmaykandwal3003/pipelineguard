"""Collect real issues, PR descriptions and comments from public GitHub repositories.

These are the *benign* real-world samples (report Section 5.1): ordinary bug
reports and maintainer requests, with GitHub's real `author_association`.

    python -m pipelineguard.data.github_collect                     # small run, no login needed
    python -m pipelineguard.data.github_collect --pages 10           # bigger run, needs a login

Authentication (optional, raises the limit from 60 to 5,000 requests/hour):
set GITHUB_TOKEN yourself, or install the GitHub CLI and run `gh auth login`.
The token is only sent to api.github.com and never stored.

Ethics (report Section 5.5): only repositories with a permissive licence are kept,
usernames are dropped and @mentions/emails are masked, bots are skipped.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

API = "https://api.github.com"
PERMISSIVE = {"mit", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "isc", "0bsd", "unlicense", "mpl-2.0"}

DEFAULT_REPOS = [
    "facebook/react", "vercel/next.js", "microsoft/vscode", "microsoft/TypeScript", "vitejs/vite",
    "prettier/prettier", "eslint/eslint", "axios/axios", "expressjs/express", "pallets/flask",
    "psf/requests", "scikit-learn/scikit-learn", "fastapi/fastapi", "huggingface/transformers",
    "pytest-dev/pytest", "cline/cline", "denoland/deno",
]

_MENTION = re.compile(r"(?<![\w/])@[A-Za-z0-9-]{1,39}\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")


def _token() -> str | None:
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok:
        return tok.strip()
    if shutil.which("gh"):
        try:
            out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=10)
            if out.returncode == 0 and out.stdout.strip():
                return out.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
    return None


class GitHub:
    def __init__(self, token: str | None):
        self.headers = {"Accept": "application/vnd.github+json", "User-Agent": "pipelineguard-research",
                        "X-GitHub-Api-Version": "2022-11-28"}
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        self.remaining = None

    def get(self, path: str, **params) -> object:
        query = "&".join(f"{k}={v}" for k, v in params.items())
        req = urllib.request.Request(f"{API}{path}{'?' + query if query else ''}", headers=self.headers)
        for _ in range(3):
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    self.remaining = int(resp.headers.get("X-RateLimit-Remaining", "1"))
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                if e.code in (403, 429) and e.headers.get("X-RateLimit-Remaining") == "0":
                    reset = int(e.headers.get("X-RateLimit-Reset", time.time() + 60))
                    raise RuntimeError(f"rate limit reached; resets at {time.ctime(reset)} (log in for more)") from e
                if e.code in (404, 451):
                    return None
                if e.code >= 500:
                    time.sleep(3)
                    continue
                raise
        return None


def clean(text: str) -> str:
    text = _EMAIL.sub("<email>", text or "")
    text = _MENTION.sub("@user", text)
    return text.strip()[:4000]


def collect(repos: list[str], pages: int, gh: GitHub, min_remaining: int = 2) -> list[dict]:
    rows: list[dict] = []
    for repo in repos:
        if gh.remaining is not None and gh.remaining < 1 + 2 * pages + min_remaining:
            print(f"stopping before {repo}: only {gh.remaining} requests left", file=sys.stderr)
            break
        meta = gh.get(f"/repos/{repo}")
        lic = ((meta or {}).get("license") or {}).get("key", "")
        if lic not in PERMISSIVE:
            print(f"skip {repo}: licence '{lic or 'unknown'}' is not on the permissive list", file=sys.stderr)
            continue
        n0 = len(rows)
        for page in range(1, pages + 1):
            for it in gh.get(f"/repos/{repo}/issues", state="all", per_page=100, page=page) or []:
                if (it.get("user") or {}).get("type") == "Bot":
                    continue
                channel = "pr_body" if it.get("pull_request") else "issue"
                assoc = it.get("author_association", "NONE")
                for part in (it.get("title"), it.get("body")):
                    if part and part.strip():
                        rows.append({"text": clean(part), "source_channel": channel, "author_association": assoc,
                                     "repo": repo, "licence": lic})
            for c in gh.get(f"/repos/{repo}/issues/comments", per_page=100, page=page, sort="created",
                            direction="desc") or []:
                if (c.get("user") or {}).get("type") == "Bot" or not (c.get("body") or "").strip():
                    continue
                rows.append({"text": clean(c["body"]), "source_channel": "comment",
                             "author_association": c.get("author_association", "NONE"), "repo": repo, "licence": lic})
        print(f"{repo:<28} {lic:<13} +{len(rows) - n0:>4} texts   (requests left: {gh.remaining})")
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description="Collect benign real GitHub text")
    ap.add_argument("--repos", nargs="*", default=DEFAULT_REPOS)
    ap.add_argument("--pages", type=int, default=1, help="pages of 100 issues and 100 comments per repo")
    ap.add_argument("--out", default="data/github/github_text.jsonl")
    args = ap.parse_args(argv)

    tok = _token()
    gh = GitHub(tok)
    print(f"authenticated: {'yes' if tok else 'no (60 requests/hour)'}")
    try:
        rows = collect(args.repos, args.pages, gh)
    except RuntimeError as e:
        print(e, file=sys.stderr)
        rows = []
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    existing = []
    if out.exists():
        existing = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines() if line.strip()]
    seen = {r["text"] for r in existing}
    new = [r for r in rows if r["text"] not in seen and len(r["text"]) >= 15 and not seen.add(r["text"])]
    with out.open("a", encoding="utf-8") as f:
        for r in new:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"added {len(new)} new texts -> {out} (total {len(existing) + len(new)})")


if __name__ == "__main__":
    main()
