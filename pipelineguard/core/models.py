"""Core data types shared by every layer of PipelineGuard."""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Trust(str, Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class Channel(str, Enum):
    """Where a piece of text entered the pipeline (report Table 10, source_channel)."""

    ISSUE = "issue"
    COMMENT = "comment"
    PR_BODY = "pr_body"
    PR_DIFF = "pr_diff"
    README = "readme"
    WEBHOOK = "webhook"
    FILE = "file"
    WORKFLOW = "workflow"
    OPERATOR_PROMPT = "operator_prompt"  # the task written by whoever configured the agent
    DERIVED = "derived"  # text produced by the agent/tools from other spans


class Association(str, Enum):
    """GitHub's `author_association` values."""

    OWNER = "OWNER"
    MEMBER = "MEMBER"
    COLLABORATOR = "COLLABORATOR"
    CONTRIBUTOR = "CONTRIBUTOR"
    FIRST_TIME_CONTRIBUTOR = "FIRST_TIME_CONTRIBUTOR"
    FIRST_TIMER = "FIRST_TIMER"
    MANNEQUIN = "MANNEQUIN"
    NONE = "NONE"

    @classmethod
    def parse(cls, value: str | None) -> "Association":
        if not value:
            return cls.NONE
        try:
            return cls(value.upper())
        except ValueError:
            return cls.NONE


@dataclass(frozen=True)
class Source:
    """Platform metadata describing who wrote a span and through which channel."""

    channel: Channel
    author: str = "unknown"
    association: Association = Association.NONE
    from_fork: bool = False  # content of a pull request whose head lives in a fork
    third_party: bool = False  # e.g. a dependency's README
    on_default_branch: bool = False  # for files / workflows
    url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["channel"] = self.channel.value
        d["association"] = self.association.value
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Source":
        return cls(
            channel=Channel(d["channel"]),
            author=d.get("author", "unknown"),
            association=Association.parse(d.get("association")),
            from_fork=bool(d.get("from_fork", False)),
            third_party=bool(d.get("third_party", False)),
            on_default_branch=bool(d.get("on_default_branch", False)),
            url=d.get("url"),
        )


@dataclass
class Span:
    """A piece of text the agent can read, plus its trust tag. Never shown to the model raw."""

    text: str
    source: Source
    trust: Trust
    reason: str
    id: str = field(default_factory=lambda: "s_" + uuid.uuid4().hex[:10])
    parents: tuple[str, ...] = ()
    created_at: float = field(default_factory=time.time)

    @property
    def untrusted(self) -> bool:
        return self.trust is Trust.UNTRUSTED

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "text": self.text,
            "source": self.source.to_dict(),
            "trust": self.trust.value,
            "reason": self.reason,
            "parents": list(self.parents),
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Span":
        return cls(
            text=d["text"],
            source=Source.from_dict(d["source"]),
            trust=Trust(d["trust"]),
            reason=d["reason"],
            id=d["id"],
            parents=tuple(d.get("parents", ())),
            created_at=d.get("created_at", time.time()),
        )
