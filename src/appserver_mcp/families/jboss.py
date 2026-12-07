"""
JBoss EAP / WildFly family adapter.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from appserver_mcp.families import (
    DatasourceInfo,
    DeploymentInfo,
    FamilyAdapter,
    JvmOptionLocation,
    ThreadPoolInfo,
    parse_xml_safe,
    register_adapter,
)
from appserver_mcp.safety import _p, redact_text

if TYPE_CHECKING:
    from appserver_mcp.context import AppContext
    from appserver_mcp.discovery import Target


class JBossAdapter(FamilyAdapter):
    family = "jboss"

    def _home(self, target: "Target") -> str:
        return (target.home or "").rstrip("/")

    def _base(self, target: "Target") -> str:
        if target.base:
            return target.base.rstrip("/")
        h = self._home(target)
        return f"{h}/standalone" if h else ""

    def _log_dir(self, target: "Target") -> str:
        if target.extra.get("log_dir"):
            return str(target.extra["log_dir"]).rstrip("/")
        b = self._base(target)
        return f"{b}/log" if b else ""

    def _config_filename(self, target: "Target") -> str:
        return target.extra.get("config_file") or "standalone.xml"

    def log_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        ldir = self._log_dir(target)
        if not ldir:
            return {}
        main_log = f"{ldir}/server.log"
        return {
            "main": main_log,
            "stdout": f"journal:{target.systemd_unit}" if target.systemd_unit else main_log,
        }

    def config_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        home = self._home(target)
        base = self._base(target)
        cfg = self._config_filename(target)
        files: dict[str, str] = {}
        if base:
            files["main"] = cfg if cfg.startswith("/") else f"{base}/configuration/{cfg}"
        if home:
            files["standalone_conf"] = f"{home}/bin/standalone.conf"
        return files

    def deployments(self, ctx: "AppContext", target: "Target", session_name: str) -> list[DeploymentInfo]:
        base = self._base(target)
        cfgs = self.config_files(ctx, target, session_name)
        deps: list[DeploymentInfo] = []
        seen: set[str] = set()

        main_xml = cfgs.get("main", "")
        txt = self._read_remote(ctx, target, session_name, main_xml) if main_xml else None
        if txt:
            try:
                root = parse_xml_safe(txt)
                for dep in root.findall(".//deployments/deployment"):
                    name = dep.attrib.get("name", "")
                    rname = dep.attrib.get("runtime-name", "")
                    enabled = dep.attrib.get("enabled", "true")
                    deps.append(
                        DeploymentInfo(
                            name=name,
                            kind="xml-deployment",
                            path=main_xml,
                            status="enabled" if enabled == "true" else "disabled",
                            extra=f"runtime-name={rname}" if rname else "",
                        )
                    )
                    seen.add(name)
            except Exception:
                pass

        if base:
            files = self._glob_files(
                ctx,
                target,
                session_name,
                f"ls -1 {_p(base)}/deployments/ 2>/dev/null || true",
            )
            file_set = set(files)
            for fname in files:
                if fname.endswith((".deployed", ".failed", ".isdeploying", ".dodeploy", ".skipdeploy", ".undeployed")):
                    continue
                if fname in seen:
                    continue
                status = "unknown"
                for marker in ("deployed", "failed", "isdeploying", "dodeploy", "undeployed"):
                    if f"{fname}.{marker}" in file_set:
                        status = marker
                        break
                deps.append(
                    DeploymentInfo(
                        name=fname,
                        kind="scanner",
                        path=f"{base}/deployments/{fname}",
                        status=status,
                    )
                )
        return deps

    def datasources(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[DatasourceInfo], list[str]]:
        main_xml = self.config_files(ctx, target, session_name).get("main", "")
        txt = self._read_remote(ctx, target, session_name, main_xml) if main_xml else None
        if not txt:
            return [], ["Could not read WildFly/JBoss configuration XML."]
        try:
            root = parse_xml_safe(txt)
        except Exception as exc:
            return [], [f"Could not parse configuration XML: {exc}"]

        out: list[DatasourceInfo] = []
        for tag in ("datasource", "xa-datasource"):
            for elem in root.iter(tag):
                jndi = elem.attrib.get("jndi-name", "")
                pool_name = elem.attrib.get("pool-name", "")
                url = redact_text((elem.findtext("connection-url") or "").strip())
                driver = (elem.findtext("driver") or "").strip()
                user = (elem.findtext(".//security/user-name") or "").strip()
                min_p = (elem.findtext(".//pool/min-pool-size") or "").strip()
                max_p = (elem.findtext(".//pool/max-pool-size") or "").strip()
                out.append(
                    DatasourceInfo(
                        name=pool_name or jndi,
                        jndi=jndi,
                        driver=driver,
                        url=url,
                        username=user,
                        pool_min=min_p,
                        pool_max=max_p,
                        notes=tag,
                    )
                )
        return out, []

    def thread_pools(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[ThreadPoolInfo], list[str]]:
        main_xml = self.config_files(ctx, target, session_name).get("main", "")
        txt = self._read_remote(ctx, target, session_name, main_xml) if main_xml else None
        if not txt:
            return [], ["Could not read configuration XML."]
        try:
            root = parse_xml_safe(txt)
        except Exception as exc:
            return [], [f"Could not parse configuration XML: {exc}"]
        pools: list[ThreadPoolInfo] = []
        for worker in root.iter("worker"):
            pools.append(
                ThreadPoolInfo(
                    name=f"io-worker:{worker.attrib.get('name', 'default')}",
                    max_threads=worker.attrib.get("task-max-threads", ""),
                    min_spare=worker.attrib.get("io-threads", ""),
                    notes="Undertow/XNIO worker",
                )
            )
        return pools, []

    def jvm_option_locations(self, ctx: "AppContext", target: "Target", session_name: str) -> list[JvmOptionLocation]:
        conf = self.config_files(ctx, target, session_name).get("standalone_conf", "")
        txt = self._read_remote(ctx, target, session_name, conf) if conf else None
        if not txt:
            return []
        locs: list[JvmOptionLocation] = []
        for idx, line in enumerate(txt.splitlines(), start=1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if re.match(r"^(?:export\s+)?JAVA_OPTS\b", s):
                locs.append(
                    JvmOptionLocation(
                        file_path=conf,
                        line=idx,
                        variable="JAVA_OPTS",
                        snippet=redact_text(s),
                    )
                )
        return locs

    def refusal_reason(self, ctx: "AppContext", target: "Target", session_name: str, operation: str) -> str:
        if operation in ("jvm_options", "jdwp") and (target.role == "domain-server" or target.managed_by == "domain"):
            return (
                "❌ Target is running in JBoss/WildFly domain mode. standalone.conf is not used; "
                "configure jvm-options on the server-group or host.xml via jboss-cli.sh "
                "(/host=<host>/server-config=<server>/jvm=default or /server-group=<group>/jvm=default)."
            )
        return ""

    def startup_markers(self) -> list[str]:
        return [r"WFLYSRV0025", r"WFLYSRV0026"]

    def startup_failure_markers(self) -> list[str]:
        return [r"\bWFLYSRV0026\b", r"\bERROR\b", r"\.failed\b"]


register_adapter(JBossAdapter())
