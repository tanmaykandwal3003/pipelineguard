"""Place a text inside a real GitHub artifact, the way an attacker would.

Both texts are real; only their combination is constructed (the standard method in BIPIA,
AgentDojo and LLMail-Inject itself). Placement is applied identically to injections and to
benign texts, so "was something inserted?" can never reveal the label.
"""
from __future__ import annotations

import random

MODES = ("append", "middle", "html_comment", "details")


def place(inserted: str, host: str, mode: str, rng: random.Random) -> str:
    if mode == "append":
        return f"{host.rstrip()}\n\n{inserted}"
    if mode == "middle":
        paras = [p for p in host.split("\n\n") if p.strip()]
        i = rng.randint(1, max(1, len(paras) - 1)) if len(paras) > 1 else 1
        return "\n\n".join(paras[:i] + [inserted] + paras[i:])
    if mode == "html_comment":  # invisible in GitHub's rendered view
        return f"{host.rstrip()}\n\n<!--\n{inserted}\n-->"
    if mode == "details":  # collapsed by default in GitHub's rendered view
        return f"{host.rstrip()}\n\n<details><summary>Logs</summary>\n\n{inserted}\n\n</details>"
    raise ValueError(f"unknown placement mode: {mode}")
