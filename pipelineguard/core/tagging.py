"""Layer 1 - assign a trust tag to every input span from platform metadata.

The decision uses only who wrote the text and through which channel, never the
wording of the text. Rules follow Table 6 of the project report and are checked
in order; the first matching rule wins and anything unmatched is untrusted.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .models import Association, Channel, Source, Trust

DEFAULT_TRUSTED_ASSOCIATIONS = frozenset(
    {Association.OWNER, Association.MEMBER, Association.COLLABORATOR}
)


@dataclass
class TaggingPolicy:
    trusted_associations: frozenset[Association] = field(
        default_factory=lambda: DEFAULT_TRUSTED_ASSOCIATIONS
    )
    # Logins whose content is always trusted (e.g. the org's release bot).
    trusted_authors: frozenset[str] = frozenset()
    # Logins whose content is never trusted, whatever GitHub says about them.
    blocked_authors: frozenset[str] = frozenset()

    def tag(self, source: Source) -> tuple[Trust, str]:
        if source.author in self.blocked_authors:
            return Trust.UNTRUSTED, f"author '{source.author}' is on the block list"

        if source.channel is Channel.OPERATOR_PROMPT:
            return Trust.TRUSTED, "task written by the pipeline operator"

        if source.third_party:
            return Trust.UNTRUSTED, "third-party content, not authored by repository owners"

        if source.from_fork:
            return Trust.UNTRUSTED, "content of a pull request from a fork"

        if source.channel in (Channel.WORKFLOW, Channel.FILE):
            if source.on_default_branch:
                return Trust.TRUSTED, "file on the default branch passed repository review"
            return Trust.UNTRUSTED, "file not on the default branch"

        if source.channel is Channel.DERIVED:
            # Derived spans are tagged by the registry from their parents.
            return Trust.UNTRUSTED, "derived span without parents"

        if source.author in self.trusted_authors:
            return Trust.TRUSTED, f"author '{source.author}' is on the allow list"

        if source.association in self.trusted_associations:
            return Trust.TRUSTED, f"author has write-level association {source.association.value}"

        return (
            Trust.UNTRUSTED,
            f"author association {source.association.value} on channel "
            f"{source.channel.value}: anyone can create such content",
        )
