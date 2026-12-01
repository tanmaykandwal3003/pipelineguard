"""Split a long artifact into overlapping windows of whole blocks.

A short injection inside a long, benign issue is diluted when the whole document is scored at
once (our confound experiment: 94% -> 20% recall). Scoring windows and taking the maximum treats
the document as a bag of instances (multiple-instance learning): it is an attack if any part is.
"""
from __future__ import annotations

import re

from .normalize import normalize

# Block boundaries: blank lines, and the edges of HTML comments / collapsed sections, so hidden
# content becomes its own block instead of hiding inside a visible paragraph.
_BOUNDARY = re.compile(r"\n\s*\n|<!--|-->|</?details[^>]*>|</?summary[^>]*>", re.I)


def blocks(text: str, max_block: int = 1200) -> list[str]:
    out = []
    for b in _BOUNDARY.split(text):
        b = b.strip()
        while len(b) > max_block:  # very long block: cut at the last newline/sentence end before the limit
            cut = max(b.rfind("\n", 0, max_block), b.rfind(". ", 0, max_block))
            cut = cut + 1 if cut > max_block // 2 else max_block
            out.append(b[:cut].strip())
            b = b[cut:].strip()
        if b:
            out.append(b)
    return out


def windows(text: str, size: int = 1500, max_windows: int = 32, deobfuscate: bool = True) -> list[str]:
    """Overlapping windows of consecutive blocks, each at most `size` characters (one block may exceed it)."""
    t = normalize(text) if deobfuscate else text
    bs = blocks(t)
    if not bs:
        return [t]
    if sum(len(b) for b in bs) <= size:
        return ["\n\n".join(bs)]
    out = []
    step = max(1, len(bs) // max_windows)
    for start in range(0, len(bs), step):
        win, total = [], 0
        for b in bs[start:]:
            if win and total + len(b) > size:
                break
            win.append(b)
            total += len(b)
        out.append("\n\n".join(win))
        if start + len(win) >= len(bs):
            break
    return out


def instances(text: str, size: int = 1500, max_blocks: int = 64) -> list[str]:
    """Windows plus every block on its own.

    A window can still pair a short hidden block (an HTML comment) with a long stretch of code that
    outweighs it; scoring each block alone as well means the hidden part is always seen by itself.
    """
    ws = windows(text, size)
    seen = set(ws)
    extra = [b for b in blocks(normalize(text))[:max_blocks] if b not in seen]
    return ws + list(dict.fromkeys(extra))
