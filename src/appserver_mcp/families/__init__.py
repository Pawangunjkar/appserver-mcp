"""
Family adapter base class, shared data models, safe XML helpers, and adapter registry.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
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
