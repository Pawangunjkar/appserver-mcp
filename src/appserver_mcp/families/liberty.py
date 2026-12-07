"""
IBM WebSphere Liberty / Open Liberty family adapter.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from appserver_mcp.families import (
    DatasourceInfo,
    DeploymentInfo,
    EditOp,
    FamilyAdapter,
    JvmOptionLocation,
    RestartPlan,
    ThreadPoolInfo,
    build_marker_edit,
    parse_xml_safe,
    register_adapter,
)
from appserver_mcp.safety import _p, _q, redact_text

if TYPE_CHECKING:
    from appserver_mcp.context import AppContext
    from appserver_mcp.discovery import Target


class LibertyAdapter(FamilyAdapter):
    family = "liberty"

    def _wlp(self, target: "Target") -> str:
        return (target.home or "").rstrip("/")

    def _server_dir(self, target: "Target") -> str:
        if target.base:
            return target.base.rstrip("/")
        wlp = self._wlp(target)
        srv = target.server_name or "defaultServer"
        return f"{wlp}/usr/servers/{srv}" if wlp else ""

    def _log_dir(self, ctx: "AppContext", target: "Target", session_name: str) -> str:
        sdir = self._server_dir(target)
        env_txt = self._read_remote(ctx, target, session_name, f"{sdir}/server.env") if sdir else None
        if env_txt:
            for line in env_txt.splitlines():
                s = line.strip()
                if s.startswith("LOG_DIR="):
                    val = s.split("=", 1)[1].strip().strip("'\"")
                    if val:
                        return val.rstrip("/")
        return f"{sdir}/logs" if sdir else ""

    def log_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        ldir = self._log_dir(ctx, target, session_name)
        if not ldir:
            return {}
        return {
            "main": f"{ldir}/messages.log",
            "stdout": f"{ldir}/console.log",
            "trace": f"{ldir}/trace.log",
            "ffdc": f"{ldir}/ffdc",
        }

    def config_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        wlp = self._wlp(target)
        sdir = self._server_dir(target)
        if not sdir:
            return {}
        files = {
            "main": f"{sdir}/server.xml",
            "jvm_options": f"{sdir}/jvm.options",
            "server_env": f"{sdir}/server.env",
            "bootstrap": f"{sdir}/bootstrap.properties",
        }
        if wlp:
            files["shared_jvm_options"] = f"{wlp}/usr/shared/jvm.options"
        return files

    def deployments(self, ctx: "AppContext", target: "Target", session_name: str) -> list[DeploymentInfo]:
        sdir = self._server_dir(target)
        if not sdir:
            return []
        deps: list[DeploymentInfo] = []
        txt = self._read_remote(ctx, target, session_name, f"{sdir}/server.xml")
        if txt:
            try:
                root = parse_xml_safe(txt)
                for tag in ("application", "webApplication", "enterpriseApplication"):
                    for elem in root.iter(tag):
                        deps.append(
                            DeploymentInfo(
                                name=elem.attrib.get("name") or elem.attrib.get("id") or elem.attrib.get("location", ""),
                                kind=tag,
                                path=elem.attrib.get("location", ""),
                                extra=f"context-root={elem.attrib.get('context-root', '')}" if elem.attrib.get("context-root") else "",
                            )
                        )
            except Exception:
                pass
        dropins = self._glob_files(
            ctx,
            target,
            session_name,
            f"ls -1 {_p(sdir)}/dropins/* 2>/dev/null || true",
        )
        for p in dropins:
            deps.append(DeploymentInfo(name=p.rsplit("/", 1)[-1], kind="dropin", path=p))
        return deps

    def datasources(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[DatasourceInfo], list[str]]:
        sdir = self._server_dir(target)
        notes = ["Note: <include> files inside Liberty server.xml are not followed."]
        if not sdir:
            return [], notes
        txt = self._read_remote(ctx, target, session_name, f"{sdir}/server.xml")
        if not txt:
            return [], notes + ["Could not read server.xml."]
        try:
            root = parse_xml_safe(txt)
        except Exception as exc:
            return [], notes + [f"Could not parse server.xml: {exc}"]

        ds_list: list[DatasourceInfo] = []
        for elem in root.iter("dataSource"):
            jndi = elem.attrib.get("jndiName", "")
            name = elem.attrib.get("id", "") or jndi
            url = ""
            user = ""
            for child in elem:
                if child.tag.startswith("properties"):
                    url = child.attrib.get("URL") or child.attrib.get("url") or ""
                    if not url and child.attrib.get("serverName"):
                        url = f"{child.attrib.get('serverName')}:{child.attrib.get('portNumber', '')}/{child.attrib.get('databaseName', '')}"
                    user = child.attrib.get("user", "")
            cm = elem.find("connectionManager")
            max_pool = cm.attrib.get("maxPoolSize", "") if cm is not None else ""
            min_pool = cm.attrib.get("minPoolSize", "") if cm is not None else ""
            ds_list.append(
                DatasourceInfo(
                    name=name,
                    jndi=jndi,
                    url=redact_text(url),
                    username=user,
                    pool_min=min_pool,
                    pool_max=max_pool,
                )
            )
        return ds_list, notes

    def thread_pools(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[ThreadPoolInfo], list[str]]:
        sdir = self._server_dir(target)
        txt = self._read_remote(ctx, target, session_name, f"{sdir}/server.xml") if sdir else None
        if not txt:
            return [], ["Could not read server.xml."]
        try:
            root = parse_xml_safe(txt)
        except Exception as exc:
            return [], [f"Could not parse server.xml: {exc}"]
        pools: list[ThreadPoolInfo] = []
        for ex in root.iter("executor"):
            pools.append(
                ThreadPoolInfo(
                    name=ex.attrib.get("id", "Default Executor"),
                    min_spare=ex.attrib.get("coreThreads", ""),
                    max_threads=ex.attrib.get("maxThreads", ""),
                )
            )
        if not pools:
            return [], ["Liberty uses an auto-tuned default executor (no explicit <executor> in server.xml)."]
        return pools, []

    def jvm_option_locations(self, ctx: "AppContext", target: "Target", session_name: str) -> list[JvmOptionLocation]:
        cfgs = self.config_files(ctx, target, session_name)
        locs: list[JvmOptionLocation] = []
        for key in ("jvm_options", "shared_jvm_options"):
            path = cfgs.get(key, "")
            if not path:
                continue
            txt = self._read_remote(ctx, target, session_name, path)
            if not txt:
                continue
            for idx, line in enumerate(txt.splitlines(), start=1):
                s = line.strip()
                if s and not s.startswith("#"):
                    locs.append(
                        JvmOptionLocation(
                            file_path=path,
                            line=idx,
                            variable="jvm.options",
                            snippet=redact_text(s),
                        )
                    )
        return locs

    def startup_markers(self) -> list[str]:
        return [r"CWWKF0011I"]

    def startup_failure_markers(self) -> list[str]:
        return [r"\bCWWKZ0002E\b", r" E ", r"\bException\b"]

    def plan_set_jvm_options(
        self,
        ctx: "AppContext",
        target: "Target",
        session_name: str,
        add_opts: list[str],
        remove_opts: list[str],
        key: str = "jvm_opts",
    ) -> tuple[list[EditOp], Optional[str]]:
        sdir = self._server_dir(target)
        if not sdir:
            return [], "❌ Liberty server directory is unknown."
        jvm_opts_file = f"{sdir}/jvm.options"

        def _extract(inner: str) -> list[str]:
            return [line.strip() for line in inner.splitlines() if line.strip() and not line.strip().startswith("#")]

        def _render(opts: list[str]) -> list[str]:
            return list(opts)

        return build_marker_edit(
            ctx, target, session_name, jvm_opts_file, key, add_opts, remove_opts,
            _extract, _render,
            default_header="",
            validate_sh=False,
            new_mode="640",
        )

    def plan_restart(
        self,
        ctx: "AppContext",
        target: "Target",
        session_name: str,
        action: str = "restart",
    ) -> tuple[Optional[RestartPlan], Optional[str]]:
        wlp = self._wlp(target)
        srv = target.server_name or "defaultServer"
        if not wlp:
            return None, "❌ Liberty install directory (wlp) is unknown."
        srv_bin = _p(f"{wlp}/bin/server")
        return (
            RestartPlan(
                action=action,
                stop_cmd=f"{srv_bin} stop {_q(srv)}",
                start_cmd=f"{srv_bin} start {_q(srv)}",
                run_as_owner=True,
                expected_downtime="10-45s",
                notes="Uses Liberty `<wlp>/bin/server stop|start`.",
            ),
            None,
        )


register_adapter(LibertyAdapter())
