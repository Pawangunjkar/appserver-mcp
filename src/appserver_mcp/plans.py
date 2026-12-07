"""
Two-step preview -> confirm plan store for mutating operations.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)

Every mutating tool creates an in-memory Plan with a 15-minute TTL and file
SHA-256 preconditions, returning a preview + plan_id before any host change occurs.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Optional


PLAN_TTL_SECONDS = 15 * 60


@dataclass
class Plan:
    """Stored execution plan awaiting confirmation."""

    plan_id: str
    tool: str
    session_name: str
    target_alias: str
    summary: str
    preview_text: str
    file_hashes: dict[str, str] = field(default_factory=dict)
    payload: dict[str, Any] = field(default_factory=dict)
    created_monotonic: float = field(default_factory=time.monotonic)
    created_utc: str = ""
    used: bool = False

    def age_seconds(self) -> int:
        return int(max(0.0, time.monotonic() - self.created_monotonic))

    def is_expired(self) -> bool:
        return (time.monotonic() - self.created_monotonic) > PLAN_TTL_SECONDS


class PlanStore:
    """In-memory store for two-step confirmation plans."""

    def __init__(self, ttl_seconds: int = PLAN_TTL_SECONDS):
        self._ttl = ttl_seconds
        self._plans: dict[str, Plan] = {}
        self._lock = threading.Lock()

    def _prune_locked(self) -> None:
        expired = [pid for pid, p in self._plans.items() if (time.monotonic() - p.created_monotonic) > self._ttl]
        for pid in expired:
            if self._plans[pid].used:
                self._plans.pop(pid, None)

    def create(
        self,
        tool: str,
        session_name: str,
        target_alias: str,
        summary: str,
        preview_text: str,
        file_hashes: Optional[dict[str, str]] = None,
        payload: Optional[dict[str, Any]] = None,
    ) -> Plan:
        """Create and store a new pending plan."""
        with self._lock:
            self._prune_locked()
            plan_id = secrets.token_urlsafe(6)[:8]
            while plan_id in self._plans:
                plan_id = secrets.token_urlsafe(6)[:8]
            utc_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            plan = Plan(
                plan_id=plan_id,
                tool=tool,
                session_name=session_name,
                target_alias=target_alias,
                summary=summary,
                preview_text=preview_text,
                file_hashes=dict(file_hashes or {}),
                payload=dict(payload or {}),
                created_utc=utc_now,
            )
            self._plans[plan_id] = plan
            return plan

    def validate(
        self,
        plan_id: str,
        tool: str,
        session_name: str,
        target_alias: str,
        current_hashes: Optional[dict[str, str]] = None,
    ) -> tuple[Plan | None, str | None]:
        """
        Validate a plan before execution.

        Does NOT mark the plan as used until mark_used() is called (or we mark used
        atomically on acquire). Returns (plan, error_message).
        """
        pid = (plan_id or "").strip()
        with self._lock:
            plan = self._plans.get(pid)
            if plan is None:
                return None, f"❌ Unknown plan_id '{pid}'. Run {tool} without plan_id to generate a new preview."
            if plan.used:
                return None, f"❌ Plan '{pid}' has already been applied. Run {tool} without plan_id to create a new plan."
            if (time.monotonic() - plan.created_monotonic) > self._ttl:
                return None, f"❌ Plan '{pid}' expired (older than {self._ttl // 60} minutes). Run {tool} again to create a fresh preview."
            if plan.tool != tool:
                return None, f"❌ Plan '{pid}' belongs to '{plan.tool}', not '{tool}'."
            if plan.session_name != session_name:
                return None, f"❌ Plan '{pid}' belongs to session '{plan.session_name}', not '{session_name}'."
            if plan.target_alias != target_alias:
                return None, f"❌ Plan '{pid}' belongs to target '{plan.target_alias}', not '{target_alias}'."

            if current_hashes is not None:
                for path, expected_hash in plan.file_hashes.items():
                    actual_hash = current_hashes.get(path)
                    if actual_hash != expected_hash:
                        return (
                            None,
                            f"❌ Remote file {path} changed since preview (expected {expected_hash}, got {actual_hash}). "
                            f"Run {tool} without plan_id to generate a fresh preview.",
                        )

            plan.used = True
            return plan, None

    def list_pending(self) -> list[Plan]:
        """Return all unused, non-expired pending plans."""
        with self._lock:
            now = time.monotonic()
            return [
                p
                for p in self._plans.values()
                if not p.used and (now - p.created_monotonic) <= self._ttl
            ]

    def format_preview(self, plan: Plan) -> str:
        """Append the standard confirmation footer to a preview."""
        return (
            f"{plan.preview_text.rstrip()}\n\n"
            f"plan_id: `{plan.plan_id}`\n"
            f"To apply, call {plan.tool} again with plan_id='{plan.plan_id}' and confirm=true after the user approves."
        )
