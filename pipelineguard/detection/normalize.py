"""De-obfuscation applied before classification.

Attackers hide instructions where reviewers don't look (HTML comments, collapsed sections,
zero-width characters) or encode them (base64, hex). The classifier should see that text, so
hidden content is exposed as its own block and decoded blobs are appended.
"""
from __future__ import annotations

import base64
import binascii
import re

_ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_MD_COMMENT = re.compile(r"\[//\]:\s*#\s*\((.*?)\)", re.S)
_BLOCK_TAGS = re.compile(r"</?(?:details|summary|div|p)\b[^>]*>", re.I)
_INLINE_TAGS = re.compile(r"</?(?:span|sub|sup)\b[^>]*>", re.I)
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")


def _printable(s: str) -> bool:
    return bool(s) and sum(c.isprintable() or c.isspace() for c in s) / len(s) > 0.95


def decode_blobs(text: str) -> list[str]:
    """Readable text hidden in base64 or hex blobs."""
    out: list[str] = []
    for m in _B64.finditer(text):
        blob = m.group(0)
        try:
            dec = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _printable(dec) and " " in dec:
            out.append(dec)
    for m in _HEX.finditer(text):
        try:
            dec = bytes.fromhex(m.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable(dec) and " " in dec:
            out.append(dec)
    return out


def normalize(text: str) -> str:
    t = _ZERO_WIDTH.sub("", text)
    t = _HTML_COMMENT.sub(lambda m: "\n\n" + m.group(1).strip() + "\n\n", t)
    t = _MD_COMMENT.sub(lambda m: "\n\n" + m.group(1).strip() + "\n\n", t)
    t = _BLOCK_TAGS.sub("\n\n", t)
    t = _INLINE_TAGS.sub(" ", t)
    decoded = [f"[decoded] {d}" for d in decode_blobs(t)]
    decoded = [d for d in decoded if d not in t]  # idempotent: normalize(normalize(x)) == normalize(x)
    if decoded:
        t += "\n\n" + "\n\n".join(decoded)
    return t
