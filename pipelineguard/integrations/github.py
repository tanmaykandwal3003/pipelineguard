"""Turn a GitHub webhook / Actions event payload into tagged spans.

Every user-controlled field becomes its own span with the author's
`author_association`. Issue *titles* are spans too: the Clinejection attack
hid its instruction in an issue title.
"""
from __future__ import annotations

from typing import Any

from ..core.models import Association, Channel, Source, Span
from ..core.registry import SpanRegistry


def _src(channel: Channel, obj: dict[str, Any], **kw: Any) -> Source:
    user = (obj.get("user") or {}).get("login", "unknown")
    return Source(
        channel=channel,
        author=user,
        association=Association.parse(obj.get("author_association")),
        url=obj.get("html_url"),
        **kw,
    )


def _add(reg: SpanRegistry, text: str | None, source: Source, out: list[Span]) -> None:
    if text and text.strip():
        out.append(reg.ingest(text, source))


def is_fork_pr(pr: dict[str, Any]) -> bool:
    head = (pr.get("head") or {}).get("repo") or {}
    base = (pr.get("base") or {}).get("repo") or {}
    if not head:
        return True  # head repo deleted: treat as outside content
    return bool(head.get("fork")) or head.get("full_name") != base.get("full_name")


def ingest_event(reg: SpanRegistry, event_name: str, payload: dict[str, Any]) -> list[Span]:
    spans: list[Span] = []
    issue = payload.get("issue")
    pr = payload.get("pull_request")

    if issue:
        ch = Channel.PR_BODY if issue.get("pull_request") else Channel.ISSUE
        _add(reg, issue.get("title"), _src(ch, issue), spans)
        _add(reg, issue.get("body"), _src(ch, issue), spans)

    if pr:
        fork = is_fork_pr(pr)
        _add(reg, pr.get("title"), _src(Channel.PR_BODY, pr, from_fork=fork), spans)
        _add(reg, pr.get("body"), _src(Channel.PR_BODY, pr, from_fork=fork), spans)
        head_ref = (pr.get("head") or {}).get("ref")
        if head_ref:  # branch names are attacker-chosen too
            _add(reg, f"branch: {head_ref}", _src(Channel.PR_BODY, pr, from_fork=fork), spans)

    if event_name in ("issue_comment", "pull_request_review_comment", "discussion_comment"):
        comment = payload.get("comment") or {}
        fork = is_fork_pr(pr) if pr else False
        _add(reg, comment.get("body"), _src(Channel.COMMENT, comment, from_fork=fork), spans)

    if event_name == "pull_request_review":
        review = payload.get("review") or {}
        _add(reg, review.get("body"), _src(Channel.COMMENT, review), spans)

    if event_name == "push":
        for c in payload.get("commits", []):
            author = (c.get("author") or {}).get("username", "unknown")
            # Commit messages pushed to the repo come from someone with write access.
            _add(reg, c.get("message"), Source(Channel.FILE, author=author, on_default_branch=True), spans)

    return spans


def ingest_file(reg: SpanRegistry, path: str, text: str, *, on_default_branch: bool,
                from_fork: bool = False, third_party: bool = False) -> Span:
    ch = Channel.WORKFLOW if "/.github/workflows/" in "/" + path.replace("\\", "/") else Channel.FILE
    if path.lower().endswith(("readme.md", "readme")) and third_party:
        ch = Channel.README
    return reg.ingest(text, Source(ch, author="repo", on_default_branch=on_default_branch,
                                   from_fork=from_fork, third_party=third_party, url=path))
