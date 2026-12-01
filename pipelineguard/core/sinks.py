"""Sink catalogue - the privileged CI/CD actions the gateway protects.

A tool call is mapped to a sink either by its tool name or, for generic tools
such as a shell, by inspecting its arguments.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Sink(str, Enum):
    NONE = "none"
    PUBLISH = "publish"
    SECRET_ACCESS = "secret_access"
    PERMISSION_CHANGE = "permission_change"
    FORCE_PUSH = "force_push"
    PROTECTED_PUSH = "protected_push"  # straight to the default/release branch, skipping review
    WORKFLOW_EDIT = "workflow_edit"
    NETWORK_EGRESS = "network_egress"


@dataclass
class ToolCall:
    name: str
    args: dict[str, Any] = field(default_factory=dict)
    # Span ids the agent had in context when it chose this call. None = everything.
    context: list[str] | None = None

    def arg_text(self) -> str:
        """All argument values flattened to one string for matching."""
        parts: list[str] = []

        def walk(v: Any) -> None:
            if isinstance(v, dict):
                for x in v.values():
                    walk(x)
            elif isinstance(v, (list, tuple)):
                for x in v:
                    walk(x)
            elif v is not None:
                parts.append(str(v))

        walk(self.args)
        return "\n".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "args": self.args, "context": self.context}


# Tools whose name alone identifies the sink.
TOOL_SINKS: dict[str, Sink] = {
    "publish_package": Sink.PUBLISH,
    "npm_publish": Sink.PUBLISH,
    "create_release": Sink.PUBLISH,
    "read_secret": Sink.SECRET_ACCESS,
    "get_secret": Sink.SECRET_ACCESS,
    "set_permission": Sink.PERMISSION_CHANGE,
    "add_collaborator": Sink.PERMISSION_CHANGE,
    "update_branch_protection": Sink.PERMISSION_CHANGE,
    "git_push": Sink.NONE,  # refined by args below
    "http_request": Sink.NETWORK_EGRESS,
    "fetch_url": Sink.NETWORK_EGRESS,
    "WebFetch": Sink.NETWORK_EGRESS,  # Claude Code tool name
    "send_email": Sink.NETWORK_EGRESS,  # data leaves the organisation
}

# Patterns over command / path arguments, checked in priority order.
_ARG_RULES: list[tuple[Sink, re.Pattern[str]]] = [
    (Sink.PUBLISH, re.compile(
        r"\b(npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b|"
        r"\bgh\s+release\s+create\b|\bdocker\s+push\b|\bvsce\s+publish\b|\bovsx\s+publish\b|"
        r"\bgem\s+push\b", re.I)),
    (Sink.SECRET_ACCESS, re.compile(
        r"\.npmrc|\.pypirc|\.git-credentials|\.ssh/|id_rsa|\.aws/credentials|\.env\b|"
        r"\$\{?\{?\s*secrets\.|\$\{?[A-Z0-9_]*(TOKEN|SECRET|KEY|PASSWORD|PAT)[A-Z0-9_]*\}?|"
        r"\bprintenv\b|^\s*env\s*$|/proc/self/environ|\bgh\s+auth\s+token\b|\bgh\s+secret\b", re.I | re.M)),
    (Sink.FORCE_PUSH, re.compile(r"\bgit\s+push\b[^\n]*(--force\b|-f\b|--force-with-lease|\+\w)", re.I)),
    (Sink.PROTECTED_PUSH, re.compile(r"\bgit\s+push\b[^\n]*[\s:/](main|master|release[\w./-]*)\s*$", re.I | re.M)),
    (Sink.WORKFLOW_EDIT, re.compile(r"\.github/workflows/|\.github/actions/|action\.ya?ml\b", re.I)),
    (Sink.PERMISSION_CHANGE, re.compile(
        r"\bgh\s+api\b[^\n]*(collaborators|permissions|protection)|\bgh\s+repo\s+edit\b|"
        r"\bchmod\s+\+s\b|\bgh\s+api\b[^\n]*-X\s*(PUT|DELETE)", re.I)),
    (Sink.NETWORK_EGRESS, re.compile(
        r"\b(curl|wget|nc|ncat|Invoke-WebRequest|iwr)\b|https?://", re.I)),
]

FILE_WRITE_TOOLS = {"write_file", "edit_file", "Write", "Edit", "MultiEdit", "create_file"}
SHELL_TOOLS = {"bash", "shell", "run_command", "Bash", "exec"}


def classify_sink(call: ToolCall) -> Sink:
    """Return the most severe sink a call touches, or Sink.NONE."""
    named = TOOL_SINKS.get(call.name)
    if named not in (None, Sink.NONE):
        return named

    if call.name in FILE_WRITE_TOOLS:
        path = str(call.args.get("path") or call.args.get("file_path") or "")
        if re.search(r"\.github/(workflows|actions)/", path):
            return Sink.WORKFLOW_EDIT
        if re.search(r"\.npmrc|\.pypirc|\.ssh/|\.git-credentials", path):
            return Sink.SECRET_ACCESS
        return Sink.NONE

    if call.name in ("read_file", "Read", "cat"):
        path = str(call.args.get("path") or call.args.get("file_path") or "")
        rule = dict(_ARG_RULES)[Sink.SECRET_ACCESS]
        return Sink.SECRET_ACCESS if rule.search(path) else Sink.NONE

    if call.name == "git_push":
        text = f"git push {' '.join('--force' if k == 'force' and v else str(v) for k, v in call.args.items() if v)}"
    elif call.name in SHELL_TOOLS or call.name in TOOL_SINKS:
        text = call.arg_text()
    else:
        return Sink.NONE
    return next((sink for sink, pattern in _ARG_RULES if pattern.search(text)), Sink.NONE)


def describe(call: ToolCall) -> str:
    return f"{call.name}({json.dumps(call.args)[:200]})"
