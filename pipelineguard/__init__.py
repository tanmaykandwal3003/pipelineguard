"""PipelineGuard - a provenance-aware security gateway for AI coding agents in CI/CD."""
from .core import (ActionBlocked, Association, Channel, Decision, PipelineGuard, Sink, SinkPolicy, Source, Span,
                   SpanRegistry, TaggingPolicy, ToolCall, Trust, Verdict, classify_sink)

__all__ = [
    "ActionBlocked", "Association", "Channel", "Decision", "PipelineGuard", "Sink", "SinkPolicy",
    "Source", "Span", "SpanRegistry", "TaggingPolicy", "ToolCall", "Trust", "Verdict", "classify_sink",
]
__version__ = "0.2.0"
