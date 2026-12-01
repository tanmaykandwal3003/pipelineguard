"""The gateway: trust tagging, span registry, sink detection, policy and static analysis."""
from .guard import ActionBlocked, Decision, PipelineGuard
from .models import Association, Channel, Source, Span, Trust
from .policy import SinkPolicy, Verdict
from .registry import SpanRegistry
from .sinks import Sink, ToolCall, classify_sink
from .tagging import TaggingPolicy

__all__ = [
    "ActionBlocked", "Association", "Channel", "Decision", "PipelineGuard", "Sink", "SinkPolicy",
    "Source", "Span", "SpanRegistry", "TaggingPolicy", "ToolCall", "Trust", "Verdict", "classify_sink",
]
