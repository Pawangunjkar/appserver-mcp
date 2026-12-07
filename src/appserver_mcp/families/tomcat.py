"""
Apache Tomcat family adapter.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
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
from appserver_mcp.safety import _p, redact_text

if TYPE_CHECKING:
    from appserver_mcp.context import AppContext
    from appserver_mcp.discovery import Target


class TomcatAdapter(FamilyAdapter):
    family = "tomcat"

    def _base(self, target: "Target") -> str:
        return (target.base or target.home or "").rstrip("/")

    def log_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        base = self._base(target)
        if not base:
            return {}
        logs_dir = f"{base}/logs"
        probe = (
            f"d={_p(logs_dir)}; "
            "[ -f \"$d/catalina.out\" ] && echo \"main=$d/catalina.out\" || "
            "{ f=$(ls -t \"$d\"/catalina.*.log 2>/dev/null | head -n 1); [ -n \"$f\" ] && echo \"main=$f\"; }; "
            "f=$(ls -t \"$d\"/localhost.*.log 2>/dev/null | head -n 1); [ -n \"$f\" ] && echo \"app=$f\"; "
            "f=$(ls -t \"$d\"/localhost_access_log* 2>/dev/null | head -n 1); [ -n \"$f\" ] && echo \"access=$f\""
        )
        res = ctx.remote.run_as(target.owner, probe, session_name=session_name, timeout=15)
        logs: dict[str, str] = {}
        if res.ok:
            for row in res.stdout.splitlines():
                if "=" in row:
                    k, v = row.split("=", 1)
                    if v.strip():
                        logs[k.strip()] = v.strip()
        if "main" not in logs:
            logs["main"] = f"{logs_dir}/catalina.out"
        if target.systemd_unit and logs.get("main") == f"{logs_dir}/catalina.out":
            # Check if catalina.out actually exists; if not, stdout is journal
            chk = ctx.remote.run_as(target.owner, f"test -f {_p(logs['main'])}", session_name=session_name, timeout=10)
            if chk.ok:
                logs["stdout"] = logs["main"]
            else:
                logs["stdout"] = f"journal:{target.systemd_unit}"
                logs["main"] = f"journal:{target.systemd_unit}"
        else:
            logs["stdout"] = logs["main"]
        return logs

    def config_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        base = self._base(target)
        if not base:
            return {}
        files = {
            "main": f"{base}/conf/server.xml",
            "context": f"{base}/conf/context.xml",
            "setenv": f"{base}/bin/setenv.sh",
        }
        extra = self._glob_files(
            ctx,
            target,
            session_name,
            f"ls -1 {_p(base)}/conf/Catalina/localhost/*.xml 2>/dev/null || true",
        )
        for p in extra:
            name = p.rsplit("/", 1)[-1].removesuffix(".xml")
            files[f"context:{name}"] = p
        return files

    def deployments(self, ctx: "AppContext", target: "Target", session_name: str) -> list[DeploymentInfo]:
        base = self._base(target)
        if not base:
            return []
        out: list[DeploymentInfo] = []
        res = ctx.remote.run_as(
            target.owner,
            f"stat -c '%F|%y|%n' {_p(base)}/webapps/* 2>/dev/null || true",
            session_name=session_name,
            timeout=15,
        )
        if res.ok:
            for row in res.stdout.splitlines():
                parts = row.split("|", 2)
                if len(parts) != 3:
                    continue
                ftype, mtime, path = parts
                name = path.rsplit("/", 1)[-1]
                kind = "war" if name.endswith(".war") else ("dir" if "directory" in ftype else ftype)
                out.append(DeploymentInfo(name=name, kind=kind, path=path, mtime=mtime[:19]))
        ctx_files = self._glob_files(
            ctx,
            target,
            session_name,
            f"ls -1 {_p(base)}/conf/Catalina/localhost/*.xml 2>/dev/null || true",
        )
        for p in ctx_files:
            name = p.rsplit("/", 1)[-1].removesuffix(".xml")
            out.append(DeploymentInfo(name=name, kind="context-xml", path=p))
        return out

    def _extract_resources(self, xml_text: str, source: str) -> list[DatasourceInfo]:
        found: list[DatasourceInfo] = []
        try:
            root = parse_xml_safe(xml_text)
        except Exception:
            return found
        for elem in root.iter("Resource"):
            rtype = elem.attrib.get("type", "")
            if "DataSource" not in rtype:
                continue
            found.append(
                DatasourceInfo(
                    name=elem.attrib.get("name", ""),
                    jndi=elem.attrib.get("name", ""),
                    driver=elem.attrib.get("driverClassName", ""),
                    url=redact_text(elem.attrib.get("url", "")),
                    username=elem.attrib.get("username", ""),
                    pool_min=elem.attrib.get("minIdle", elem.attrib.get("initialSize", "")),
                    pool_max=elem.attrib.get("maxTotal", elem.attrib.get("maxActive", "")),
                    timeout=elem.attrib.get("maxWaitMillis", elem.attrib.get("maxWait", "")),
                    notes=f"source={source}",
                )
            )
        return found

    def datasources(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[DatasourceInfo], list[str]]:
        base = self._base(target)
        if not base:
            return [], ["CATALINA_BASE is unknown."]
        cfgs = self.config_files(ctx, target, session_name)
        candidates = [cfgs["main"], cfgs["context"]] + [
            v for k, v in cfgs.items() if k.startswith("context:")
        ]
        app_ctxs = self._glob_files(
            ctx,
            target,
            session_name,
            f"ls -1 {_p(base)}/webapps/*/META-INF/context.xml 2>/dev/null || true",
        )
        candidates.extend(app_ctxs)
        all_ds: list[DatasourceInfo] = []
        for path in candidates:
            txt = self._read_remote(ctx, target, session_name, path)
            if txt:
                all_ds.extend(self._extract_resources(txt, path))
        return all_ds, []

    def thread_pools(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[ThreadPoolInfo], list[str]]:
        base = self._base(target)
        if not base:
            return [], ["CATALINA_BASE is unknown."]
        txt = self._read_remote(ctx, target, session_name, f"{base}/conf/server.xml")
        if not txt:
            return [], ["Could not read conf/server.xml."]
        pools: list[ThreadPoolInfo] = []
        try:
            root = parse_xml_safe(txt)
        except Exception as exc:
            return [], [f"Could not parse conf/server.xml: {exc}"]
        for ex in root.iter("Executor"):
            pools.append(
                ThreadPoolInfo(
                    name=ex.attrib.get("name", "Executor"),
                    max_threads=ex.attrib.get("maxThreads", "200"),
                    min_spare=ex.attrib.get("minSpareThreads", "25"),
                    notes="Shared <Executor>",
                )
            )
        for conn in root.iter("Connector"):
            pools.append(
                ThreadPoolInfo(
                    name=conn.attrib.get("executor") or f"Connector-{conn.attrib.get('port', '?')}",
                    port=conn.attrib.get("port", ""),
                    protocol=conn.attrib.get("protocol", ""),
                    max_threads=conn.attrib.get("maxThreads", "200"),
                    min_spare=conn.attrib.get("minSpareThreads", "10"),
                    accept_count=conn.attrib.get("acceptCount", "100"),
                    notes=f"connectionTimeout={conn.attrib.get('connectionTimeout', '')}",
                )
            )
        return pools, []

    def jvm_option_locations(self, ctx: "AppContext", target: "Target", session_name: str) -> list[JvmOptionLocation]:
        base = self._base(target)
        if not base:
            return []
        setenv = f"{base}/bin/setenv.sh"
        txt = self._read_remote(ctx, target, session_name, setenv)
        if not txt:
            return []
        locs: list[JvmOptionLocation] = []
        for idx, line in enumerate(txt.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = re.match(r"^(?:export\s+)?(CATALINA_OPTS|JAVA_OPTS|JAVA_TOOL_OPTIONS)\s*=", stripped)
            if m:
                locs.append(
                    JvmOptionLocation(
                        file_path=setenv,
                        line=idx,
                        variable=m.group(1),
                        snippet=redact_text(stripped),
                    )
                )
        return locs

    def startup_markers(self) -> list[str]:
        return [
            r"Server startup in",
            r"org\.apache\.catalina\.startup\.Catalina\.start Server startup",
        ]

    def plan_set_jvm_options(
        self,
        ctx: "AppContext",
        target: "Target",
        session_name: str,
        add_opts: list[str],
        remove_opts: list[str],
        key: str = "jvm_opts",
    ) -> tuple[list[EditOp], Optional[str]]:
        base = self._base(target)
        if not base:
            return [], "❌ CATALINA_BASE is unknown for this Tomcat target."
        setenv = f"{base}/bin/setenv.sh"
        home = (target.home or base).rstrip("/")

        def _extract(inner: str) -> list[str]:
            m = re.search(r'CATALINA_OPTS="\$\{CATALINA_OPTS:-\}\s*([^"]*)"', inner)
            return m.group(1).split() if m else []

        def _render(opts: list[str]) -> list[str]:
            return [f'CATALINA_OPTS="${{CATALINA_OPTS:-}} {" ".join(opts)}"']

        return build_marker_edit(
            ctx, target, session_name, setenv, key, add_opts, remove_opts,
            _extract, _render,
            default_header="#!/bin/sh\n",
            validate_sh=True,
            mode_ref=f"{home}/bin/catalina.sh",
            new_mode="750",
        )

    def plan_restart(
        self,
        ctx: "AppContext",
        target: "Target",
        session_name: str,
        action: str = "restart",
    ) -> tuple[Optional[RestartPlan], Optional[str]]:
        if target.systemd_unit:
            u = _p(target.systemd_unit)
            return (
                RestartPlan(
                    action=action,
                    stop_cmd=f"systemctl stop {u}",
                    start_cmd=f"systemctl start {u}",
                    single_restart_cmd=f"systemctl restart {u}",
                    run_as_owner=False,
                    notes=f"Managed by systemd ({target.systemd_unit}).",
                ),
                None,
            )
        base = self._base(target)
        home = (target.home or base).rstrip("/")
        if not base or not home:
            return None, "❌ CATALINA_BASE / CATALINA_HOME unknown for this Tomcat target."
        stop_cmd = f"CATALINA_BASE={_p(base)} {_p(home + '/bin/shutdown.sh')}"
        start_cmd = f"CATALINA_BASE={_p(base)} {_p(home + '/bin/startup.sh')}"
        return (
            RestartPlan(
                action=action,
                stop_cmd=stop_cmd,
                start_cmd=start_cmd,
                run_as_owner=True,
                notes="Runs shutdown.sh, waits for PID exit, then runs startup.sh.",
            ),
            None,
        )


register_adapter(TomcatAdapter())
