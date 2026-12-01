"""Command-line entry points.

    pipelineguard ingest-event                    tag a GitHub Actions event into the state file
    pipelineguard hook                            Claude Code PreToolUse hook (JSON on stdin); fails closed
    pipelineguard check --tool bash --args '{"command": "npm publish"}'
    pipelineguard detect issue.md                 score a document with the injection detector
    pipelineguard scan scripts/*.sh --diff pr.diff
    pipelineguard serve                           showcase + live demo website

Data, training and evaluation are separate modules:
    python -m pipelineguard.data.download | data.github_collect | data.build
    python -m pipelineguard.detection.train tfidf | transformer
    python -m pipelineguard.detection.evaluate
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .core.audit import AuditLog
from .core.guard import PipelineGuard
from .core.models import Channel, Source
from .core.policy import PROFILES, SinkPolicy
from .core.registry import SpanRegistry
from .core.sinks import ToolCall
from .core.static_analysis import CodeResolver, Severity, StaticAnalyzer, StaticReport, analyze_diff, kind_for
from .integrations.github import ingest_event

DEFAULT_STATE = os.environ.get("PIPELINEGUARD_STATE", ".pipelineguard/state.json")
DEFAULT_AUDIT = os.environ.get("PIPELINEGUARD_AUDIT", ".pipelineguard/audit.jsonl")
DEFAULT_MODELS = os.environ.get("PIPELINEGUARD_MODELS", "models")


def build_guard(state: str | None = None, policy: str = "balanced", detector: str = "auto",
                audit: str | None = None, models_dir: str = DEFAULT_MODELS) -> PipelineGuard:
    registry = SpanRegistry.load(state) if state else SpanRegistry()
    pol = SinkPolicy.load(policy) if Path(policy).suffix == ".json" else PROFILES[policy]()
    det = None
    if detector != "none":
        from .detection import load_deployed

        loaded = load_deployed(detector, models_dir)
        if loaded:
            det, pol.classifier_threshold = loaded
    return PipelineGuard(registry=registry, policy=pol, detector=det, audit=AuditLog(audit))


def cmd_ingest(args) -> int:
    event_path = args.event or os.environ.get("GITHUB_EVENT_PATH")
    event_name = args.event_name or os.environ.get("GITHUB_EVENT_NAME", "issues")
    if not event_path:
        print("no event file (use --event or GITHUB_EVENT_PATH)", file=sys.stderr)
        return 2
    registry = SpanRegistry.load(args.state)
    payload = json.loads(Path(event_path).read_text(encoding="utf-8-sig"))
    spans = ingest_event(registry, event_name, payload)
    if args.task:
        spans.insert(0, registry.ingest(args.task, Source(Channel.OPERATOR_PROMPT, author="operator")))
    registry.save(args.state)
    for s in spans:
        print(f"{s.id} {s.trust.value:<9} {s.source.channel.value:<8} {s.source.author}: {s.reason}")
    if args.render:
        Path(args.render).write_text(registry.render_context(), encoding="utf-8")
    return 0


def _hook_output(decision: str, reason: str) -> None:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": reason,
    }}))


def cmd_hook(args) -> int:
    """Claude Code PreToolUse hook. Any failure denies the call: a broken guard must not mean no guard."""
    try:
        raw = sys.stdin.buffer.read().decode("utf-8-sig")
        data = json.loads(raw)
        guard = build_guard(args.state, args.policy, args.detector, args.audit, args.models)
        guard.resolver = CodeResolver(root=data.get("cwd") or os.getcwd())
        d = guard.check(ToolCall(data.get("tool_name", "unknown"), data.get("tool_input") or {}))
    except Exception as e:  # noqa: BLE001 - fail closed on anything
        _hook_output("deny", f"PipelineGuard error, failing closed: {type(e).__name__}: {e}")
        return 0
    if d.verdict.value == "allow":
        return 0  # no opinion: Claude Code's normal permission rules apply
    decision = "deny" if d.verdict.value == "block" else args.escalate_as
    _hook_output(decision, f"PipelineGuard {d.verdict.value}: " + "; ".join(d.reasons))
    return 0


def cmd_check(args) -> int:
    guard = build_guard(args.state, args.policy, args.detector, args.audit, args.models)
    guard.resolver = CodeResolver(root=args.repo)
    d = guard.check(ToolCall(args.tool, json.loads(args.args)))
    print(guard.explain(d))
    return {"allow": 0, "escalate": 3, "block": 4}[d.verdict.value]


def cmd_detect(args) -> int:
    from .detection import load_deployed

    loaded = load_deployed(args.detector, args.models)
    if not loaded:
        print("no trained detector found; run `python -m pipelineguard.detection.train tfidf`", file=sys.stderr)
        return 2
    det, threshold = loaded
    text = Path(args.file).read_text(encoding="utf-8-sig", errors="replace")
    windows = det.explain(text)
    worst = max(s for _, s in windows)
    for w, s in windows:
        flag = "INJECTION" if s >= threshold else "ok"
        print(f"{s:7.4f}  {flag:<9}  {w[:110]!r}")
    print(f"\ndocument score {worst:.4f} (threshold {threshold:.4f}) -> "
          f"{'INJECTION' if worst >= threshold else 'benign'}  [{det.name}]")
    return 4 if worst >= threshold else 0


def cmd_scan(args) -> int:
    """Exit 0 = nothing high, 4 = high/critical findings."""
    analyzer = StaticAnalyzer()
    reports = []
    if args.diff:
        reports.append(analyze_diff(Path(args.diff).read_text(encoding="utf-8", errors="replace"), analyzer))
    for p in args.paths:
        rep = StaticReport(scanned=[p])
        rep.findings = analyzer.scan(Path(p).read_text(encoding="utf-8", errors="replace"), p, kind_for(p))
        reports.append(rep)
    worst = Severity.NONE
    for rep in reports:
        for f in sorted(rep.findings, key=lambda f: -f.severity):
            print(f"{f.severity.label:<8} {f.rule:<20} {f.location}  {f.message}")
        worst = max(worst, rep.max_severity)
    print(f"max severity: {worst.label}")
    return 4 if worst >= Severity.HIGH else 0


def cmd_serve(args) -> int:
    import uvicorn

    from .web.app import create_app

    uvicorn.run(create_app(policy=args.policy, detector=args.detector, models_dir=args.models),
                host=args.host, port=args.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pipelineguard",
                                 description="Provenance-aware security gateway for AI coding agents in CI/CD")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p, state=True):
        if state:
            p.add_argument("--state", default=DEFAULT_STATE)
            p.add_argument("--audit", default=DEFAULT_AUDIT)
        p.add_argument("--policy", default=os.environ.get("PIPELINEGUARD_POLICY", "balanced"),
                       help="balanced | strict | path/to/policy.json")
        p.add_argument("--detector", default="auto", help="auto | deberta-small | tfidf | none")
        p.add_argument("--models", default=DEFAULT_MODELS)

    p = sub.add_parser("ingest-event", help="tag a GitHub event by author permission")
    p.add_argument("--event")
    p.add_argument("--event-name")
    p.add_argument("--state", default=DEFAULT_STATE)
    p.add_argument("--task", help="the operator's trusted task prompt")
    p.add_argument("--render", help="write the spotlighted context for the model to this file")
    p.set_defaults(fn=cmd_ingest)

    p = sub.add_parser("hook", help="Claude Code PreToolUse hook")
    common(p)
    p.add_argument("--escalate-as", default="deny", choices=["deny", "ask"],
                   help="what an escalation becomes; use 'ask' when a human is at the keyboard")
    p.set_defaults(fn=cmd_hook)

    p = sub.add_parser("check", help="check one tool call against the current state")
    common(p)
    p.add_argument("--tool", required=True)
    p.add_argument("--args", default="{}")
    p.add_argument("--repo", default=".", help="repository root whose scripts the call would run")
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("detect", help="score a document with the injection detector")
    p.add_argument("file")
    p.add_argument("--detector", default="auto")
    p.add_argument("--models", default=DEFAULT_MODELS)
    p.set_defaults(fn=cmd_detect)

    p = sub.add_parser("scan", help="static scan of files or a diff, without running anything")
    p.add_argument("paths", nargs="*")
    p.add_argument("--diff", help="unified diff: scan only added lines (e.g. a fork PR)")
    p.set_defaults(fn=cmd_scan)

    p = sub.add_parser("serve", help="showcase + live demo website")
    common(p, state=False)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8077)
    p.set_defaults(fn=cmd_serve)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
