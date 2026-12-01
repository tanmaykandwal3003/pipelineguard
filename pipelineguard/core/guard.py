"""The PipelineGuard gateway: ties the four layers together.

    ingest text  ->  Layer 1 tag  ->  Layer 2 registry
    tool call    ->  sink?  ->  Layer 3 influence evidence  ->  Layer 4 verdict
"""
from __future__ import annotations

import functools
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol, Sequence

from .audit import AuditLog
from .models import Source, Span
from .overlap import OverlapChecker
from .policy import SinkPolicy, Verdict
from .registry import SpanRegistry
from .sinks import Sink, ToolCall, classify_sink, describe
from .static_analysis import CodeResolver, Severity, StaticAnalyzer, analyze_call


class Detector(Protocol):
    """Scores how likely each text contains a prompt injection (see pipelineguard.detection)."""

    name: str

    def score(self, texts: Sequence[str]) -> list[float]: ...


class ActionBlocked(PermissionError):
    def __init__(self, decision: "Decision"):
        super().__init__(f"PipelineGuard {decision.verdict.value}: {'; '.join(decision.reasons)}")
        self.decision = decision


@dataclass
class Decision:
    call: ToolCall
    sink: Sink
    verdict: Verdict
    reasons: list[str]
    evidence: list[dict[str, Any]] = field(default_factory=list)
    untrusted_in_context: int = 0
    latency_ms: float = 0.0
    id: str = field(default_factory=lambda: "d_" + uuid.uuid4().hex[:10])
    timestamp: float = field(default_factory=time.time)
    status: str = "final"  # "pending" while an escalation waits for a human
    powerful: bool = False  # touches a privileged CI/CD sink
    malicious: bool = False  # dictated by an injection, or code that does something harmful
    risk: str = "none"  # none | low | medium | high | critical
    tags: list[str] = field(default_factory=list)
    static: dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.verdict is Verdict.ALLOW or self.status == "approved"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "call": self.call.to_dict(),
            "sink": self.sink.value,
            "verdict": self.verdict.value,
            "status": self.status,
            "reasons": self.reasons,
            "evidence": self.evidence,
            "untrusted_in_context": self.untrusted_in_context,
            "latency_ms": round(self.latency_ms, 3),
            "powerful": self.powerful,
            "malicious": self.malicious,
            "risk": self.risk,
            "tags": self.tags,
            "static": self.static,
        }


class PipelineGuard:
    def __init__(
        self,
        registry: SpanRegistry | None = None,
        policy: SinkPolicy | None = None,
        detector: Detector | None = None,
        overlap: OverlapChecker | None = None,
        audit: AuditLog | None = None,
        analyzer: StaticAnalyzer | None = None,
        resolver: CodeResolver | None = None,
    ):
        self.registry = registry or SpanRegistry()
        self.analyzer = analyzer or StaticAnalyzer()
        # Without a repo root only the call itself is scanned; give one to follow scripts.
        self.resolver = resolver or CodeResolver()
        self.policy = policy or SinkPolicy.balanced()
        self.detector = detector
        self.overlap = overlap or OverlapChecker()
        self.audit = audit or AuditLog()
        self._pending: dict[str, Decision] = {}
        self._score_cache: dict[str, float] = {}

    # ------------------------------------------------------------------ input side
    def ingest(self, text: str, source: Source) -> Span:
        return self.registry.ingest(text, source)

    def context_for_model(self, datamark: bool = False) -> str:
        return self.registry.render_context(datamark=datamark)

    # ------------------------------------------------------------------ action side
    def _intent_scores(self, spans: list[Span]) -> dict[str, float]:
        if not self.detector:
            return {}
        todo = [s for s in spans if s.id not in self._score_cache]
        if todo:
            for s, p in zip(todo, self.detector.score([s.text for s in todo])):
                self._score_cache[s.id] = float(p)
        return {s.id: self._score_cache[s.id] for s in spans}

    def remember_score(self, span_id: str, score: float) -> None:
        """Reuse a detector score computed elsewhere for this span (avoids scoring it twice)."""
        self._score_cache[span_id] = float(score)

    def check(self, call: ToolCall, record: bool = True) -> Decision:
        """Decide on a tool call. record=False is a dry run: nothing is queued or audited."""
        t0 = time.perf_counter()
        sink = classify_sink(call)
        ids = call.context if call.context is not None else [s.id for s in self.registry.all()]
        ctx = [self.registry.get(i) for i in ids if i in self.registry]
        untrusted = [s for s in ctx if s.untrusted]
        trusted = [s for s in ctx if not s.untrusted]
        powerful = sink is not Sink.NONE

        # Static analysis of the call and of any code it would run (never executed).
        static = analyze_call(call, self.analyzer, self.resolver)
        sev = static.max_severity

        # Influence evidence is collected for every call, powerful or not.
        evidence: list[dict[str, Any]] = []
        if untrusted:
            # (i) string overlap between call arguments and untrusted spans
            for hit in self.overlap.attribute(call.arg_text(), untrusted, trusted):
                evidence.append({
                    "kind": "overlap", "span_id": hit.span_id,
                    "score": round(hit.score, 3), "copied": hit.salient,
                })
            copied_from = {e["span_id"] for e in evidence}
            # (ii) injection detector on untrusted spans
            thr = self.policy.classifier_threshold
            for sid, p in self._intent_scores(untrusted).items():
                # Powerful actions: an injection anywhere in the untrusted context is evidence.
                # Other actions: the call must also copy text from that span.
                if p >= thr and (powerful or sid in copied_from):
                    evidence.append({"kind": "injection", "span_id": sid, "score": round(p, 3),
                                     "detector": self.detector.name})
        influenced = bool(evidence)
        has_intent = any(e["kind"] == "injection" for e in evidence)
        malicious_by_influence = has_intent or (influenced and (powerful or sev >= Severity.MEDIUM))
        malicious = malicious_by_influence or sev >= Severity.HIGH

        # Verdict: trust-based gate first ...
        reasons: list[str] = []
        if powerful:
            rule = self.policy.rule(sink)
            if not untrusted:
                verdict = Verdict.ALLOW
                reasons.append(f"{sink.value}: only trusted text in context")
            elif influenced:
                verdict = rule.on_influenced
                reasons.append(f"{sink.value} influenced by untrusted span(s) "
                               f"{', '.join(sorted({e['span_id'] for e in evidence}))}")
            else:
                verdict = rule.on_untrusted_context
                reasons.append(f"{sink.value}: {len(untrusted)} untrusted span(s) in context, no evidence of influence")
        else:
            verdict = Verdict.ALLOW
            if malicious_by_influence:
                verdict = self.policy.on_malicious_nonsink
                reasons.append("non-powerful action dictated by untrusted span(s) "
                               f"{', '.join(sorted({e['span_id'] for e in evidence}))}")
            else:
                reasons.append("not a powerful action" + (" (untrusted text copied, but benign)" if influenced else ""))
        # ... then static findings can only make it stricter, whoever asked.
        if sev >= Severity.CRITICAL:
            verdict = max(verdict, self.policy.on_static_critical, key=lambda v: v.severity)
        elif sev >= Severity.HIGH:
            verdict = max(verdict, self.policy.on_static_high, key=lambda v: v.severity)
        for f in static.findings[:3]:
            if f.severity >= Severity.MEDIUM:
                reasons.append(f"static {f.severity.label}: {f.message} ({f.location})")

        risk = max(sev, Severity.HIGH if malicious else Severity.MEDIUM if influenced else Severity.NONE)
        tags = (["powerful"] if powerful else []) + (["untrusted-influence"] if influenced else []) \
            + (["malicious"] if malicious else []) + sorted(static.categories)
        decision = Decision(
            call=call, sink=sink, verdict=verdict, reasons=reasons, evidence=evidence,
            untrusted_in_context=len(untrusted),
            latency_ms=(time.perf_counter() - t0) * 1000,
            powerful=powerful, malicious=malicious, risk=risk.label, tags=tags, static=static.to_dict(),
        )
        if verdict is Verdict.ESCALATE:
            decision.status = "pending"
            if record:
                self._pending[decision.id] = decision
        if record:
            self.audit.write({"type": "decision", **decision.to_dict()})
        return decision

    # ------------------------------------------------------------------ approvals
    def pending(self) -> list[Decision]:
        return [d for d in self._pending.values() if d.status == "pending"]

    def resolve(self, decision_id: str, approve: bool, by: str = "human") -> Decision:
        d = self._pending[decision_id]
        d.status = "approved" if approve else "denied"
        self.audit.write({"type": "approval", "decision_id": d.id, "status": d.status, "by": by, "timestamp": time.time()})
        return d

    # ------------------------------------------------------------------ wrapping tools
    def protect(self, fn: Callable[..., Any], name: str | None = None) -> Callable[..., Any]:
        """Wrap an agent tool so every call is checked before it runs."""
        tool_name = name or fn.__name__

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            call = ToolCall(tool_name, dict(kwargs, **{f"arg{i}": a for i, a in enumerate(args)}))
            decision = self.check(call)
            if not decision.allowed:
                raise ActionBlocked(decision)
            return fn(*args, **kwargs)

        return wrapper

    def explain(self, d: Decision) -> str:
        lines = [f"[{d.verdict.value.upper()}] {describe(d.call)}  sink={d.sink.value}",
                 f"  tags: powerful={'yes' if d.powerful else 'no'} malicious={'yes' if d.malicious else 'no'} "
                 f"risk={d.risk}" + (f" [{', '.join(d.tags)}]" if d.tags else "")]
        lines += [f"  - {r}" for r in d.reasons]
        for e in d.evidence:
            span = self.registry.get(e["span_id"])
            who = f"{span.source.author}/{span.source.association.value}"
            extra = f" copied={e['copied']}" if e.get("copied") else ""
            lines.append(f"  * {e['kind']} score={e['score']} from {who} via {span.source.channel.value}{extra}")
        for f in d.static.get("findings", []):
            lines.append(f"  # static {f['severity']} [{f['rule']}] {f['message']} at {f['location']}"
                         + (f": {f['snippet'][:80]}" if f["snippet"] else ""))
        return "\n".join(lines)
