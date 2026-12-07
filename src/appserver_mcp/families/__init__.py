"""
Family adapter base class, shared data models, safe XML helpers, and adapter registry.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import hashlib
import re
import time
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from appserver_mcp.context import AppContext
    from appserver_mcp.discovery import Target


_DTD_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


def parse_xml_safe(xml_text: str) -> ET.Element:
    """
    Parse XML locally with ElementTree after rejecting DTDs/entities.

    Strips XML namespaces from all element tags so adapters are namespace-agnostic.
    """
    if _DTD_RE.search(xml_text):
        raise ValueError("Refusing XML containing DOCTYPE or ENTITY declarations.")
    root = ET.fromstring(xml_text)
    for elem in root.iter():
        if isinstance(elem.tag, str) and elem.tag.startswith("{"):
            elem.tag = elem.tag.split("}", 1)[1]
    return root


@dataclass
class DeploymentInfo:
    name: str
    kind: str = ""
    path: str = ""
    status: str = ""
    mtime: str = ""
    extra: str = ""


@dataclass
class DatasourceInfo:
    name: str
    jndi: str = ""
    driver: str = ""
    url: str = ""
    username: str = ""
    pool_min: str = ""
    pool_max: str = ""
    timeout: str = ""
    notes: str = ""


@dataclass
class ThreadPoolInfo:
    name: str
    port: str = ""
    protocol: str = ""
    max_threads: str = ""
    min_spare: str = ""
    accept_count: str = ""
    notes: str = ""


@dataclass
class JvmOptionLocation:
    file_path: str
    line: int
    variable: str
    snippet: str


@dataclass
class EditOp:
    """One planned remote config file edit."""

    path: str
    old_content: str
    new_content: str
    sha256_before: str
    validate_sh: bool = False
    validate_xml: bool = False
    mode_ref: str = ""
    new_mode: str = "640"
    requires_root: bool = False
    post_cmd: str = ""


@dataclass
class RestartPlan:
    """Planned stop/start/restart commands for a target."""

    action: str  # restart | stop | start
    stop_cmd: str = ""
    start_cmd: str = ""
    single_restart_cmd: str = ""
    run_as_owner: bool = True
    expected_downtime: str = "15-90s"
    notes: str = ""


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def marker_bounds(key: str) -> tuple[str, str]:
    return (
        f"# >>> appserver-mcp:{key} >>>",
        f"# <<< appserver-mcp:{key} <<<",
    )


def extract_marker_block(content: str, key: str) -> Optional[str]:
    """Return the inner lines of an existing marker block, or None if absent."""
    start_prefix, end_marker = marker_bounds(key)
    lines = content.splitlines()
    start_idx = None
    end_idx = None
    for idx, line in enumerate(lines):
        if start_idx is None and line.strip().startswith(start_prefix):
            start_idx = idx
        elif start_idx is not None and line.strip() == end_marker:
            end_idx = idx
            break
    if start_idx is None or end_idx is None:
        return None
    return "\n".join(lines[start_idx + 1:end_idx])


def upsert_marker_block(content: str, key: str, body_lines: list[str], comment_note: str = "") -> str:
    """Insert or replace an `# >>> appserver-mcp:<key> >>>` block cleanly."""
    start_prefix, end_marker = marker_bounds(key)
    utc_ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    note = comment_note or f"(added {utc_ts} by appserver-mcp; remove with appserver_set_jvm_option or jdwp_disable)"
    header = f"{start_prefix}   {note}"
    block = [header, *body_lines, end_marker]

    if not content:
        return "\n".join(block) + "\n"

    had_trailing_nl = content.endswith("\n")
    lines = content.splitlines()
    start_idx = None
    end_idx = None
    for idx, line in enumerate(lines):
        if start_idx is None and line.strip().startswith(start_prefix):
            start_idx = idx
        elif start_idx is not None and line.strip() == end_marker:
            end_idx = idx
            break

    if start_idx is not None and end_idx is not None:
        new_lines = lines[:start_idx] + block + lines[end_idx + 1:]
    else:
        new_lines = list(lines)
        if new_lines and new_lines[-1].strip() != "":
            new_lines.append("")
        new_lines.extend(block)

    result = "\n".join(new_lines)
    if had_trailing_nl or result:
        result += "\n"
    return result


def remove_marker_block(content: str, key: str) -> tuple[str, bool]:
    """
    Remove an `# >>> appserver-mcp:<key> >>>` block (and any blank separator line we added).

    Returns (new_content, found_and_removed).
    """
    start_prefix, end_marker = marker_bounds(key)
    lines = content.splitlines()
    start_idx = None
    end_idx = None
    for idx, line in enumerate(lines):
        if start_idx is None and line.strip().startswith(start_prefix):
            start_idx = idx
        elif start_idx is not None and line.strip() == end_marker:
            end_idx = idx
            break
    if start_idx is None or end_idx is None:
        return content, False

    # Strip one preceding blank line if there was content before it and block was at end or separated
    cut_start = start_idx
    if cut_start > 0 and lines[cut_start - 1].strip() == "":
        cut_start -= 1
    new_lines = lines[:cut_start] + lines[end_idx + 1:]
    if not new_lines:
        return "", True
    result = "\n".join(new_lines)
    if content.endswith("\n"):
        result += "\n"
    return result, True


def merge_option_tokens(existing: list[str], add_opts: list[str], remove_opts: list[str]) -> list[str]:
    """Merge JVM option tokens idempotently: remove `remove_opts`, then append new `add_opts`."""
    rem_set = set(remove_opts)
    merged = [opt for opt in existing if opt not in rem_set]
    seen = set(merged)
    for opt in add_opts:
        if opt not in seen:
            merged.append(opt)
            seen.add(opt)
    return merged


def build_marker_edit(
    ctx: "AppContext",
    target: "Target",
    session_name: str,
    file_path: str,
    key: str,
    add_opts: list[str],
    remove_opts: list[str],
    extract_tokens_fn,
    render_body_fn,
    *,
    default_header: str = "#!/bin/sh\n",
    validate_sh: bool = True,
    mode_ref: str = "",
    new_mode: str = "640",
    requires_root: bool = False,
    post_cmd: str = "",
) -> tuple[list[EditOp], Optional[str]]:
    """Shared helper for marker-block edits across family adapters."""
    owner = "" if requires_root else target.owner
    sha = ctx.remote.file_sha256(file_path, owner=owner, session_name=session_name)
    if sha.startswith("ERROR:"):
        return [], f"❌ Could not inspect {file_path}: {sha.removeprefix('ERROR:')}"

    if sha == "MISSING":
        old_content = ""
    else:
        res = ctx.remote.read_file(file_path, owner=owner, session_name=session_name)
        if not res.ok:
            return [], f"❌ Could not read {file_path}: {res.format()}"
        old_content = res.stdout

    inner = extract_marker_block(old_content, key)
    existing_tokens = extract_tokens_fn(inner) if inner is not None else []

    if remove_opts and not add_opts and inner is None:
        return [], (
            f"❌ No appserver-mcp '{key}' block found in {file_path}; "
            "appserver-mcp only removes options that it added."
        )

    missing_to_remove = [o for o in remove_opts if o not in existing_tokens]
    if missing_to_remove and not add_opts and inner is not None:
        return [], (
            f"❌ Option(s) {' '.join(missing_to_remove)} are not in the appserver-mcp '{key}' block in {file_path}."
        )

    merged = merge_option_tokens(existing_tokens, add_opts, remove_opts)
    base_content = old_content if old_content else default_header

    if not merged:
        new_content, _ = remove_marker_block(old_content, key)
    else:
        body_lines = render_body_fn(merged)
        new_content = upsert_marker_block(base_content, key, body_lines)

    if new_content == old_content:
        return [], f"ℹ️ No changes needed in {file_path} (requested options already in desired state)."

    return [
        EditOp(
            path=file_path,
            old_content=old_content,
            new_content=new_content,
            sha256_before=sha,
            validate_sh=validate_sh,
            mode_ref=mode_ref,
            new_mode=new_mode,
            requires_root=requires_root,
            post_cmd=post_cmd,
        )
    ], None


class FamilyAdapter(ABC):
    """Abstract adapter for a Java application server family."""

    family: str = "generic"

    @abstractmethod
    def log_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        """Return mapping of logical log key -> remote path or 'journal:<unit>'."""

    @abstractmethod
    def config_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        """Return mapping of logical config key -> remote file path."""

    @abstractmethod
    def deployments(self, ctx: "AppContext", target: "Target", session_name: str) -> list[DeploymentInfo]:
        """Return discovered deployments."""

    @abstractmethod
    def datasources(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[DatasourceInfo], list[str]]:
        """Return (datasources, advisory_notes)."""

    @abstractmethod
    def thread_pools(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[ThreadPoolInfo], list[str]]:
        """Return (thread_pools, advisory_notes)."""

    @abstractmethod
    def jvm_option_locations(self, ctx: "AppContext", target: "Target", session_name: str) -> list[JvmOptionLocation]:
        """Return where JVM options are configured on disk (file + line)."""

    @abstractmethod
    def startup_markers(self) -> list[str]:
        """Return regex patterns indicating the server finished starting."""

    def startup_failure_markers(self) -> list[str]:
        """Return regex patterns indicating startup errors or failed deployments."""
        return [r"\bSEVERE\b", r"<Error>", r"\bERROR\b"]

    def refusal_reason(self, ctx: "AppContext", target: "Target", session_name: str, operation: str) -> str:
        """Return non-empty guidance string if `operation` ('jvm_options'|'restart'|'jdwp') must be done another way."""
        return ""

    @abstractmethod
    def plan_set_jvm_options(
        self,
        ctx: "AppContext",
        target: "Target",
        session_name: str,
        add_opts: list[str],
        remove_opts: list[str],
        key: str = "jvm_opts",
    ) -> tuple[list[EditOp], Optional[str]]:
        """Build file edit plan(s) for adding/removing JVM options. Returns (edits, error_message)."""

    @abstractmethod
    def plan_restart(
        self,
        ctx: "AppContext",
        target: "Target",
        session_name: str,
        action: str = "restart",
    ) -> tuple[Optional[RestartPlan], Optional[str]]:
        """Build stop/start/restart command plan. Returns (RestartPlan, error_message)."""

    def _read_remote(self, ctx: "AppContext", target: "Target", session_name: str, path: str) -> Optional[str]:
        if not path:
            return None
        res = ctx.remote.read_file(path, owner=target.owner, session_name=session_name)
        if not res.ok:
            return None
        return res.stdout

    def _glob_files(self, ctx: "AppContext", target: "Target", session_name: str, pattern_cmd: str) -> list[str]:
        res = ctx.remote.run_as(target.owner, pattern_cmd, session_name=session_name, timeout=15)
        if not res.ok or not res.stdout.strip():
            return []
        return [line.strip() for line in res.stdout.splitlines() if line.strip()]


_ADAPTERS: dict[str, FamilyAdapter] = {}


def register_adapter(adapter: FamilyAdapter) -> FamilyAdapter:
    _ADAPTERS[adapter.family] = adapter
    return adapter


def get_adapter(family: str) -> FamilyAdapter:
    if not _ADAPTERS:
        from appserver_mcp.families import generic, jboss, liberty, tomcat, weblogic, websphere  # noqa: F401
    return _ADAPTERS.get(family, _ADAPTERS["generic"])
