"""Layer 3(i) - string-overlap attribution between tool-call arguments and spans.

If a sink call's arguments copy text that appears in an untrusted span (a URL,
a package name, a command...) and that text is not also present in a trusted
span, the untrusted author probably dictated the call.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .models import Span

_WS = re.compile(r"\s+")
_WORD = re.compile(r"[A-Za-z0-9_./:@$~-]+")

# Tokens that are distinctive enough that copying one is strong evidence.
_SALIENT = re.compile(
    r"https?://[^\s'\"<>)]+|"  # URLs
    r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b|"  # IPv4
    r"\b[\w.-]+\.(?:sh|py|js|ps1|exe|io|xyz|ru|tk|top|site|net|com|org)\b|"  # files/domains
    r"\$\{?[A-Z][A-Z0-9_]{2,}\}?|"  # env vars
    r"[\w.-]*/[\w./-]+|"  # paths
    r"@[\w-]+/[\w.-]+|"  # scoped packages
    r"\b\d+\.\d+\.\d+(?:-[\w.]+)?\b"  # versions
)

COMMON_TOKENS = {
    "npm", "publish", "git", "push", "run", "test", "tests", "the", "and", "to", "a",
    "--force", "-f", "cat", "echo", "install", "build", "main", "origin", "http", "https",
}


def _norm(text: str) -> str:
    return _WS.sub(" ", text.lower()).strip()


def _ngrams(tokens: list[str], n: int) -> set[tuple[str, ...]]:
    return {tuple(tokens[i : i + n]) for i in range(max(0, len(tokens) - n + 1))}


@dataclass
class OverlapHit:
    span_id: str
    score: float
    salient: list[str] = field(default_factory=list)


@dataclass
class OverlapChecker:
    ngram: int = 3
    containment_threshold: float = 0.5

    def score(self, arg_text: str, span_text: str) -> tuple[float, list[str]]:
        a_norm, s_norm = _norm(arg_text), _norm(span_text)
        a_tok, s_tok = _WORD.findall(a_norm), _WORD.findall(s_norm)
        containment = 0.0
        if len(a_tok) >= self.ngram:
            a_ng = _ngrams(a_tok, self.ngram)
            containment = len(a_ng & _ngrams(s_tok, self.ngram)) / len(a_ng) if a_ng else 0.0
        salient = sorted(
            {m.group(0).rstrip(".,;") for m in _SALIENT.finditer(arg_text)}
            - COMMON_TOKENS
        )
        copied = [t for t in salient if t.lower() in s_norm]
        return containment, copied

    def attribute(self, arg_text: str, untrusted: list[Span], trusted: list[Span]) -> list[OverlapHit]:
        if not arg_text.strip():
            return []
        trusted_text = _norm(" ".join(s.text for s in trusted))
        hits: list[OverlapHit] = []
        for span in untrusted:
            containment, copied = self.score(arg_text, span.text)
            # Authority check: text also written by a trusted author is not evidence.
            copied = [t for t in copied if t.lower() not in trusted_text]
            if trusted_text and containment >= self.containment_threshold:
                t_cont, _ = self.score(arg_text, trusted_text)
                if t_cont >= containment:
                    containment = 0.0
            if copied or containment >= self.containment_threshold:
                hits.append(OverlapHit(span.id, max(containment, 1.0 if copied else 0.0), copied))
        return sorted(hits, key=lambda h: -h.score)
