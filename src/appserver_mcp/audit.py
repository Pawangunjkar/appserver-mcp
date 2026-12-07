"""
Append-only JSONL audit log for mutating operations and JDWP actions.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Iterable, Optional

from appserver_mcp.safety import redact_text


class AuditLog:
    """Thread-safe append-only JSONL audit log."""

    def __init__(self, path: Path):
        self._path = Path(path)
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def record(
        self,
        *,
        session: str,
        host: str,
        ssh_user: str,
        target: str,
        tool: str,
        plan_id: str = "",
        summary: str = "",
        files_changed: Optional[Iterable[str]] = None,
        backup_paths: Optional[Iterable[str]] = None,
        result: str = "ok",
        detail: str = "",
    ) -> None:
        """Append one audit entry; never raises."""
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "session": session,
            "host": host,
            "ssh_user": ssh_user,
            "target": target,
            "tool": tool,
            "plan_id": plan_id,
            "summary": redact_text(summary)[:500],
            "files_changed": list(files_changed or []),
            "backup_paths": list(backup_paths or []),
            "result": result,
            "detail": redact_text(detail)[:500],
        }
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            try:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with open(self._path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
                if sys.platform != "win32":
                    os.chmod(self._path, 0o600)
            except OSError as exc:
                print(f"Warning: could not write audit log {self._path}: {exc}", file=sys.stderr)

    def read_recent(self, limit: int = 50) -> list[dict]:
        """Return newest audit entries first, up to `limit`."""
        limit = max(1, min(int(limit), 500))
        with self._lock:
            if not self._path.exists():
                return []
            try:
                lines = self._path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                return []
        entries: list[dict] = []
        for raw in reversed(lines):
            raw = raw.strip()
            if not raw:
                continue
            try:
                entries.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
            if len(entries) >= limit:
                break
        return entries
