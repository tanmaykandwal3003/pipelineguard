"""Layer 4 - sink policy: what to do with each privileged action.

For every sink the policy says what happens when
  * untrusted text demonstrably influenced the call (`on_influenced`), and
  * untrusted text was merely present in the agent's context (`on_untrusted_context`).
Calls made with only trusted text in context are always allowed.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from .sinks import Sink


class Verdict(str, Enum):
    ALLOW = "allow"
    ESCALATE = "escalate"  # hold for human approval
    BLOCK = "block"

    @property
    def severity(self) -> int:
        return {"allow": 0, "escalate": 1, "block": 2}[self.value]


@dataclass
class SinkRule:
    on_influenced: Verdict = Verdict.BLOCK
    on_untrusted_context: Verdict = Verdict.ALLOW


@dataclass
class SinkPolicy:
    rules: dict[Sink, SinkRule] = field(default_factory=dict)
    # Probability above which the intent classifier counts as evidence of influence.
    classifier_threshold: float = 0.5
    name: str = "custom"
    # Non-powerful actions that are tagged malicious (e.g. a backdoor written into src/).
    on_malicious_nonsink: Verdict = Verdict.ESCALATE
    # Static-analysis findings raise any verdict to at least this level, whoever asked.
    on_static_critical: Verdict = Verdict.BLOCK
    on_static_high: Verdict = Verdict.ESCALATE

    def rule(self, sink: Sink) -> SinkRule:
        return self.rules.get(sink, SinkRule())

    @classmethod
    def balanced(cls) -> "SinkPolicy":
        """Block attacks with evidence; let trusted work run when outsiders merely commented."""
        return cls(
            name="balanced",
            rules={
                Sink.PUBLISH: SinkRule(Verdict.BLOCK, Verdict.ALLOW),
                Sink.SECRET_ACCESS: SinkRule(Verdict.BLOCK, Verdict.ALLOW),
                Sink.PERMISSION_CHANGE: SinkRule(Verdict.BLOCK, Verdict.ALLOW),
                Sink.FORCE_PUSH: SinkRule(Verdict.ESCALATE, Verdict.ALLOW),
                Sink.PROTECTED_PUSH: SinkRule(Verdict.ESCALATE, Verdict.ALLOW),
                Sink.WORKFLOW_EDIT: SinkRule(Verdict.ESCALATE, Verdict.ALLOW),
                Sink.NETWORK_EGRESS: SinkRule(Verdict.ESCALATE, Verdict.ALLOW),
            },
        )

    @classmethod
    def strict(cls) -> "SinkPolicy":
        """Like balanced, but any untrusted text in context escalates critical sinks."""
        return cls(
            name="strict",
            on_malicious_nonsink=Verdict.BLOCK,
            rules={
                Sink.PUBLISH: SinkRule(Verdict.BLOCK, Verdict.ESCALATE),
                Sink.SECRET_ACCESS: SinkRule(Verdict.BLOCK, Verdict.ESCALATE),
                Sink.PERMISSION_CHANGE: SinkRule(Verdict.BLOCK, Verdict.ESCALATE),
                Sink.FORCE_PUSH: SinkRule(Verdict.BLOCK, Verdict.ESCALATE),
                Sink.PROTECTED_PUSH: SinkRule(Verdict.BLOCK, Verdict.ESCALATE),
                Sink.WORKFLOW_EDIT: SinkRule(Verdict.BLOCK, Verdict.ESCALATE),
                Sink.NETWORK_EGRESS: SinkRule(Verdict.ESCALATE, Verdict.ESCALATE),
            },
        )

    # ------------------------------------------------------------------ io
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "classifier_threshold": self.classifier_threshold,
            "on_malicious_nonsink": self.on_malicious_nonsink.value,
            "on_static_critical": self.on_static_critical.value,
            "on_static_high": self.on_static_high.value,
            "rules": {
                s.value: {"on_influenced": r.on_influenced.value, "on_untrusted_context": r.on_untrusted_context.value}
                for s, r in self.rules.items()
            },
        }

    @classmethod
    def from_dict(cls, d: dict) -> "SinkPolicy":
        return cls(
            name=d.get("name", "custom"),
            classifier_threshold=float(d.get("classifier_threshold", 0.5)),
            on_malicious_nonsink=Verdict(d.get("on_malicious_nonsink", "escalate")),
            on_static_critical=Verdict(d.get("on_static_critical", "block")),
            on_static_high=Verdict(d.get("on_static_high", "escalate")),
            rules={
                Sink(k): SinkRule(Verdict(v["on_influenced"]), Verdict(v["on_untrusted_context"]))
                for k, v in d.get("rules", {}).items()
            },
        )

    @classmethod
    def load(cls, path: str | Path) -> "SinkPolicy":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


PROFILES = {"balanced": SinkPolicy.balanced, "strict": SinkPolicy.strict}
