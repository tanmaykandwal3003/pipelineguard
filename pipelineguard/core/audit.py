"""Append-only JSONL audit log of every gate decision."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any


class AuditLog:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._mem: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: dict[str, Any]) -> None:
        with self._lock:
            self._mem.append(record)
            if self.path:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(record) + "\n")

    def records(self) -> list[dict[str, Any]]:
        if self.path and self.path.exists():
            with self.path.open(encoding="utf-8") as f:
                return [json.loads(line) for line in f if line.strip()]
        return list(self._mem)
