"""
Oracle WebLogic family adapter.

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
from appserver_mcp.safety import _p, _q, redact_text

if TYPE_CHECKING:
    from appserver_mcp.context import AppContext
    from appserver_mcp.discovery import Target


class WebLogicAdapter(FamilyAdapter):
    family = "weblogic"

    def _domain(self, target: "Target") -> str:
        return (target.base or target.domain_or_profile or target.home or "").rstrip("/")

    def log_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        dom = self._domain(target)
        name = target.server_name or "AdminServer"
        if not dom:
            return {}
        srv_logs = f"{dom}/servers/{name}/logs"
        out_path = f"{srv_logs}/{name}.out"
        chk = ctx.remote.run_as(
            target.owner,
            f"if [ -f {_p(out_path)} ]; then echo {_q(out_path)}; elif [ -f {_p(dom + '/nohup.out')} ]; then echo {_q(dom + '/nohup.out')}; else echo {_q(out_path)}; fi",
            session_name=session_name,
            timeout=10,
        )
        stdout_path = chk.stdout.strip().splitlines()[-1] if chk.ok and chk.stdout.strip() else out_path
        return {
            "main": f"{srv_logs}/{name}.log",
            "stdout": stdout_path,
            "access": f"{srv_logs}/access.log",
        }

    def config_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        dom = self._domain(target)
        if not dom:
            return {}
        files = {
            "main": f"{dom}/config/config.xml",
            "setDomainEnv": f"{dom}/bin/setDomainEnv.sh",
            "setUserOverrides": f"{dom}/bin/setUserOverrides.sh",
        }
        jdbc_files = self._glob_files(
            ctx,
            target,
            session_name,
            f"ls -1 {_p(dom)}/config/jdbc/*.xml 2>/dev/null || true",
        )
        for p in jdbc_files:
            key = p.rsplit("/", 1)[-1].removesuffix(".xml")
            files[f"jdbc:{key}"] = p
        return files

    def _read_config_xml(self, ctx: "AppContext", target: "Target", session_name: str):
        dom = self._domain(target)
        if not dom:
            return None
        txt = self._read_remote(ctx, target, session_name, f"{dom}/config/config.xml")
        if not txt:
            return None
        try:
            return parse_xml_safe(txt)
        except Exception:
            return None

    def deployments(self, ctx: "AppContext", target: "Target", session_name: str) -> list[DeploymentInfo]:
        root = self._read_config_xml(ctx, target, session_name)
        if root is None:
            return []
        deps: list[DeploymentInfo] = []
        for elem in root.iter("app-deployment"):
            name = (elem.findtext("name") or "").strip()
            tgt = (elem.findtext("target") or "").strip()
            mtype = (elem.findtext("module-type") or "").strip()
            spath = (elem.findtext("source-path") or "").strip()
            smode = (elem.findtext("staging-mode") or "").strip()
            deps.append(
                DeploymentInfo(
                    name=name,
                    kind=mtype or "app",
                    path=spath,
                    extra=f"target={tgt}, staging={smode}" if tgt or smode else "",
                )
            )
        return deps

    def datasources(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[DatasourceInfo], list[str]]:
        dom = self._domain(target)
        root = self._read_config_xml(ctx, target, session_name)
        if root is None:
            return [], ["Could not read domain config.xml."]
        ds_list: list[DatasourceInfo] = []
        for res_elem in root.iter("jdbc-system-resource"):
            res_name = (res_elem.findtext("name") or "").strip()
            res_target = (res_elem.findtext("target") or "").strip()
            desc_rel = (res_elem.findtext("descriptor-file-name") or "").strip()
            if not desc_rel:
                continue
            desc_path = desc_rel if desc_rel.startswith("/") else f"{dom}/config/{desc_rel}"
            xml_txt = self._read_remote(ctx, target, session_name, desc_path)
            if not xml_txt:
                continue
            try:
                droot = parse_xml_safe(xml_txt)
            except Exception:
                continue
            jndis = [e.text.strip() for e in droot.findall(".//jdbc-data-source-params/jndi-name") if e.text]
            url = redact_text((droot.findtext(".//jdbc-driver-params/url") or "").strip())
            driver = (droot.findtext(".//jdbc-driver-params/driver-name") or "").strip()
            user = ""
            for prop in droot.findall(".//jdbc-driver-params/properties/property"):
                if (prop.findtext("name") or "").strip() == "user":
                    user = (prop.findtext("value") or "").strip()
            init_cap = (droot.findtext(".//jdbc-connection-pool-params/initial-capacity") or "").strip()
            min_cap = (droot.findtext(".//jdbc-connection-pool-params/min-capacity") or "").strip()
            max_cap = (droot.findtext(".//jdbc-connection-pool-params/max-capacity") or "").strip()
            ds_list.append(
                DatasourceInfo(
                    name=res_name,
                    jndi=", ".join(jndis),
                    driver=driver,
                    url=url,
                    username=user,
                    pool_min=min_cap or init_cap,
                    pool_max=max_cap,
                    notes=f"target={res_target}" if res_target else "",
                )
            )
        return ds_list, []

    def thread_pools(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[ThreadPoolInfo], list[str]]:
        root = self._read_config_xml(ctx, target, session_name)
        if root is None:
            return [], ["Could not read domain config.xml."]
        pools: list[ThreadPoolInfo] = []
        st = root.find(".//self-tuning")
        if st is not None:
            for wm in st.findall(".//work-manager"):
                name = (wm.findtext("name") or "work-manager").strip()
                min_t = (wm.findtext(".//min-threads-constraint") or "").strip()
                max_t = (wm.findtext(".//max-threads-constraint") or "").strip()
                pools.append(ThreadPoolInfo(name=name, min_spare=min_t, max_threads=max_t, notes="WorkManager"))
            for mt in st.findall(".//max-threads-constraint"):
                pools.append(
                    ThreadPoolInfo(
                        name=(mt.findtext("name") or "max-threads-constraint").strip(),
                        max_threads=(mt.findtext("count") or "").strip(),
                        notes="max-threads-constraint",
                    )
                )
        if not pools:
            return [], ["WebLogic uses the self-tuning thread pool (no explicit work-manager overrides in config.xml)."]
        return pools, []

    def jvm_option_locations(self, ctx: "AppContext", target: "Target", session_name: str) -> list[JvmOptionLocation]:
        dom = self._domain(target)
        if not dom:
            return []
        locs: list[JvmOptionLocation] = []
        for fname in (f"{dom}/bin/setUserOverrides.sh", f"{dom}/bin/setDomainEnv.sh"):
            txt = self._read_remote(ctx, target, session_name, fname)
            if not txt:
                continue
            for idx, line in enumerate(txt.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                m = re.match(r"^(?:export\s+)?(JAVA_OPTIONS|USER_MEM_ARGS|MEM_ARGS|JAVA_TOOL_OPTIONS)\s*=", stripped)
                if m:
                    locs.append(
                        JvmOptionLocation(
                            file_path=fname,
                            line=idx,
                            variable=m.group(1),
                            snippet=redact_text(stripped),
                        )
                    )
        return locs

    def _server_start_args_in_config(self, root, server_name: str) -> Optional[str]:
        if root is None:
            return None
        for srv in root.findall("./server"):
            if (srv.findtext("name") or "").strip() == server_name:
                ss = srv.find("server-start")
                if ss is not None:
                    args = (ss.findtext("arguments") or "").strip()
                    if args:
                        return args
        return None

    def refusal_reason(self, ctx: "AppContext", target: "Target", session_name: str, operation: str) -> str:
        dom = self._domain(target)
        name = target.server_name or "AdminServer"
        if target.role == "nodemanager":
            return "❌ Target is a WebLogic Node Manager helper process, not a managed server."
        if operation in ("jvm_options", "jdwp"):
            root = self._read_config_xml(ctx, target, session_name)
            args = self._server_start_args_in_config(root, name)
            if args and target.managed_by == "nodemanager":
                return (
                    f"❌ Server '{name}' is managed by Node Manager and has <server-start><arguments> in config.xml; "
                    "script edits are ignored when start scripts are disabled. Update JVM arguments via Admin Console or WLST:\n"
                    "  connect('<admin_user>', '<admin_pass>', 't3://<admin_host>:<admin_port>')\n"
                    "  edit(); startEdit()\n"
                    f"  cd('/Servers/{name}/ServerStart/{name}')\n"
                    "  cmo.setArguments('<new arguments>')\n"
                    "  save(); activate()"
                )
            sde = self._read_remote(ctx, target, session_name, f"{dom}/bin/setDomainEnv.sh") or ""
            if sde and "setUserOverrides.sh" not in sde:
                return (
                    f"❌ {dom}/bin/setDomainEnv.sh does not source setUserOverrides.sh (older WebLogic domain). "
                    "Add setUserOverrides.sh sourcing to setDomainEnv.sh or update JVM options manually."
                )
        if operation == "restart":
            if target.managed_by == "nodemanager":
                return (
                    f"❌ Server '{name}' is managed by Node Manager. Start/stop it from the WebLogic Admin Console "
                    f"or via WLST (nmKill('{name}') / nmStart('{name}'))."
                )
            boot = f"{dom}/servers/{name}/security/boot.properties"
            chk = ctx.remote.run_as(target.owner, f"test -f {_p(boot)}", session_name=session_name, timeout=10)
            if not chk.ok:
                return (
                    f"❌ {boot} does not exist. This server never stores or prompts for WebLogic admin credentials; "
                    "create boot.properties or restart manually."
                )
        return ""

    def startup_markers(self) -> list[str]:
        return [
            r"BEA-000360",
            r"BEA-000365.*RUNNING",
        ]

    def startup_failure_markers(self) -> list[str]:
        return [r"<Error>", r"\bBEA-000362\b", r"\bfailed\b", r"\bException\b"]

    def plan_set_jvm_options(
        self,
        ctx: "AppContext",
        target: "Target",
        session_name: str,
        add_opts: list[str],
        remove_opts: list[str],
        key: str = "jvm_opts",
    ) -> tuple[list[EditOp], Optional[str]]:
        refusal = self.refusal_reason(ctx, target, session_name, "jvm_options")
        if refusal:
            return [], refusal
        dom = self._domain(target)
        if not dom:
            return [], "❌ WebLogic domain directory is unknown."
        srv_name = target.server_name or "AdminServer"
        overrides = f"{dom}/bin/setUserOverrides.sh"
        scoped_key = f"{key}-{srv_name}"

        def _extract(inner: str) -> list[str]:
            m = re.search(r'JAVA_OPTIONS="\$\{JAVA_OPTIONS(?::-\})?\}\s*([^"]*)"', inner)
            return m.group(1).split() if m else []

        def _render(opts: list[str]) -> list[str]:
            return [
                f'if [ "${{SERVER_NAME}}" = "{srv_name}" ]; then',
                f'  JAVA_OPTIONS="${{JAVA_OPTIONS}} {" ".join(opts)}"',
                "fi",
            ]

        return build_marker_edit(
            ctx, target, session_name, overrides, scoped_key, add_opts, remove_opts,
            _extract, _render,
            default_header="#!/bin/sh\n",
            validate_sh=True,
            mode_ref=f"{dom}/bin/setDomainEnv.sh",
            new_mode="750",
        )

    def _admin_info_from_config(self, root) -> tuple[str, str]:
        if root is None:
            return "AdminServer", "t3://localhost:7001"
        admin_name = (root.findtext("admin-server-name") or "AdminServer").strip()
        for srv in root.findall("./server"):
            if (srv.findtext("name") or "").strip() == admin_name:
                addr = (srv.findtext("listen-address") or "localhost").strip() or "localhost"
                port = (srv.findtext("listen-port") or "7001").strip() or "7001"
                ssl_elem = srv.find("ssl")
                ssl_on = ssl_elem is not None and (ssl_elem.findtext("enabled") or "").strip().lower() == "true"
                if ssl_on:
                    ssl_port = (ssl_elem.findtext("listen-port") or "7002").strip() or "7002"
                    return admin_name, f"t3s://{addr}:{ssl_port}"
                return admin_name, f"t3://{addr}:{port}"
        return admin_name, "t3://localhost:7001"

    def plan_restart(
        self,
        ctx: "AppContext",
        target: "Target",
        session_name: str,
        action: str = "restart",
    ) -> tuple[Optional[RestartPlan], Optional[str]]:
        refusal = self.refusal_reason(ctx, target, session_name, "restart")
        if refusal:
            return None, refusal
        dom = self._domain(target)
        srv_name = target.server_name or "AdminServer"
        out_log = f"{dom}/servers/{srv_name}/logs/{srv_name}.out"
        root = self._read_config_xml(ctx, target, session_name)
        admin_name, admin_url = self._admin_info_from_config(root)

        if srv_name == admin_name:
            stop_cmd = f"{_p(dom + '/bin/stopWebLogic.sh')}"
            start_cmd = f"nohup {_p(dom + '/bin/startWebLogic.sh')} > {_p(out_log)} 2>&1 < /dev/null &"
        else:
            stop_cmd = f"{_p(dom + '/bin/stopManagedWebLogic.sh')} {_q(srv_name)} {_q(admin_url)}"
            start_cmd = f"nohup {_p(dom + '/bin/startManagedWebLogic.sh')} {_q(srv_name)} {_q(admin_url)} > {_p(out_log)} 2>&1 < /dev/null &"

        return (
            RestartPlan(
                action=action,
                stop_cmd=stop_cmd,
                start_cmd=start_cmd,
                run_as_owner=True,
                expected_downtime="30-120s",
                notes=f"Uses boot.properties ({'AdminServer' if srv_name == admin_name else f'Managed server via {admin_url}'}).",
            ),
            None,
        )


register_adapter(WebLogicAdapter())
