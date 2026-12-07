"""
Generic JVM / Spring Boot family adapter.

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
    extract_marker_block,
    merge_option_tokens,
    register_adapter,
    remove_marker_block,
    upsert_marker_block,
)
from appserver_mcp.safety import _p, redact_text

if TYPE_CHECKING:
    from appserver_mcp.context import AppContext
    from appserver_mcp.discovery import Target


class GenericAdapter(FamilyAdapter):
    family = "generic"

    def _sysprop(self, target: "Target", key: str) -> str:
        prefix = f"-D{key}="
        for tok in target.argv:
            if tok.startswith(prefix):
                return tok[len(prefix):]
        return ""

    def log_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        logs: dict[str, str] = {}
        file_name = self._sysprop(target, "logging.file.name")
        file_path = self._sysprop(target, "logging.file.path")
        log_dir = self._sysprop(target, "log.dir") or self._sysprop(target, "log.path")
        if file_name:
            logs["main"] = file_name
        elif file_path:
            logs["main"] = f"{file_path.rstrip('/')}/spring.log"
        elif log_dir:
            logs["main"] = f"{log_dir.rstrip('/')}/app.log"
        elif target.systemd_unit:
            logs["main"] = f"journal:{target.systemd_unit}"
        elif target.pid > 0:
            res = ctx.remote.run_as(
                target.owner,
                f"ls -l /proc/{int(target.pid)}/fd 2>/dev/null | awk '/-> .*\\.log$/ {{print $NF}}' | head -n 5",
                session_name=session_name,
                timeout=10,
            )
            if res.ok and res.stdout.strip():
                found = [line.strip() for line in res.stdout.splitlines() if line.strip()]
                logs["main"] = found[0]
                for idx, extra in enumerate(found[1:], start=2):
                    logs[f"log_{idx}"] = extra

        if target.systemd_unit:
            logs["stdout"] = f"journal:{target.systemd_unit}"
        elif "main" in logs:
            logs["stdout"] = logs["main"]
        return logs

    def config_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        files: dict[str, str] = {}
        if target.systemd_unit:
            dropin = f"/etc/systemd/system/{target.systemd_unit}.d/appserver-mcp.conf"
            chk = ctx.remote.run(
                f"systemctl show -p FragmentPath --value {_p(target.systemd_unit)} 2>/dev/null || true",
                session_name=session_name,
                timeout=10,
            )
            frag = chk.stdout.strip() if chk.ok else ""
            if frag:
                files["main"] = frag
            files["dropin"] = dropin
        return files

    def deployments(self, ctx: "AppContext", target: "Target", session_name: str) -> list[DeploymentInfo]:
        jar = target.extra.get("jar_path", "")
        main_cls = target.extra.get("main_class", "")
        if jar:
            return [DeploymentInfo(name=jar.rsplit("/", 1)[-1], kind="jar", path=jar)]
        if main_cls:
            return [DeploymentInfo(name=main_cls, kind="main-class", path=target.home)]
        return []

    def datasources(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[DatasourceInfo], list[str]]:
        url = self._sysprop(target, "spring.datasource.url")
        user = self._sysprop(target, "spring.datasource.username")
        max_pool = self._sysprop(target, "spring.datasource.hikari.maximum-pool-size")
        driver = self._sysprop(target, "spring.datasource.driver-class-name")
        if not url and not user:
            return [], ["Only Spring datasource settings passed via JVM system properties/env are visible without unpacking the jar."]
        return [
            DatasourceInfo(
                name="spring.datasource",
                jndi="",
                driver=driver,
                url=redact_text(url),
                username=user,
                pool_max=max_pool,
            )
        ], []

    def thread_pools(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[ThreadPoolInfo], list[str]]:
        max_t = self._sysprop(target, "server.tomcat.threads.max") or self._sysprop(target, "server.jetty.threads.max")
        min_t = self._sysprop(target, "server.tomcat.threads.min-spare") or self._sysprop(target, "server.jetty.threads.min")
        if max_t or min_t:
            return [ThreadPoolInfo(name="embedded-http", max_threads=max_t, min_spare=min_t)], []
        return [], ["Embedded web server uses framework defaults (no thread pool overrides in JVM system properties)."]

    def jvm_option_locations(self, ctx: "AppContext", target: "Target", session_name: str) -> list[JvmOptionLocation]:
        if not target.systemd_unit:
            return []
        dropin = f"/etc/systemd/system/{target.systemd_unit}.d/appserver-mcp.conf"
        txt = self._read_remote(ctx, target, session_name, dropin)
        locs: list[JvmOptionLocation] = []
        if txt:
            for idx, line in enumerate(txt.splitlines(), start=1):
                if "JAVA_TOOL_OPTIONS" in line or "Environment=" in line:
                    locs.append(
                        JvmOptionLocation(
                            file_path=dropin,
                            line=idx,
                            variable="JAVA_TOOL_OPTIONS",
                            snippet=redact_text(line.strip()),
                        )
                    )
        return locs

    def refusal_reason(self, ctx: "AppContext", target: "Target", session_name: str, operation: str) -> str:
        if operation in ("jvm_options", "restart", "jdwp") and not target.systemd_unit:
            return (
                "❌ This standalone JVM is not managed by systemd; appserver-mcp cannot safely edit its launch script "
                "or restart it. Manage it via its supervisor/script or register it under systemd."
            )
        return ""

    def startup_markers(self) -> list[str]:
        return [r"Started .* in [0-9.]+ seconds"]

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

        unit = target.systemd_unit
        dropin = f"/etc/systemd/system/{unit}.d/appserver-mcp.conf"
        sha = ctx.remote.file_sha256(dropin, owner="", session_name=session_name)
        if sha.startswith("ERROR:"):
            return [], f"❌ Could not inspect {dropin}: {sha.removeprefix('ERROR:')}"
        if sha == "MISSING":
            old_content = ""
        else:
            rres = ctx.remote.read_file(dropin, owner="", session_name=session_name)
            if not rres.ok:
                return [], f"❌ Could not read {dropin}: {rres.format()}"
            old_content = rres.stdout

        # Check existing JAVA_TOOL_OPTIONS on the systemd unit so we merge instead of overwriting
        env_res = ctx.remote.run(
            f"systemctl show -p Environment --value {_p(unit)} 2>/dev/null || systemctl show -p Environment {_p(unit)} 2>/dev/null || true",
            session_name=session_name,
            timeout=10,
        )
        unit_jto: list[str] = []
        if env_res.ok and env_res.stdout:
            m_env = re.search(r"JAVA_TOOL_OPTIONS=([^\n]+)", env_res.stdout)
            if m_env:
                raw_jto = m_env.group(1).strip().strip('"').strip("'")
                # Remove any trailing systemd env vars if Environment= has space-separated KEY=VAL
                for part in raw_jto.split():
                    if "=" in part and not part.startswith("-"):
                        break
                    unit_jto.append(part)

        inner = extract_marker_block(old_content, key)
        managed_tokens: list[str] = []
        if inner:
            m_in = re.search(r'JAVA_TOOL_OPTIONS=([^"\n]+)', inner)
            if m_in:
                managed_tokens = m_in.group(1).split()

        base_tokens = managed_tokens if managed_tokens else unit_jto
        merged = merge_option_tokens(base_tokens, add_opts, remove_opts)

        if not merged:
            new_content, _ = remove_marker_block(old_content, key)
        else:
            body = [f'Environment="JAVA_TOOL_OPTIONS={" ".join(merged)}"']
            base_text = old_content if old_content else "[Service]\n"
            if "[Service]" not in base_text:
                base_text = "[Service]\n" + base_text
            new_content = upsert_marker_block(base_text, key, body)

        if new_content == old_content:
            return [], f"ℹ️ No changes needed in {dropin}."

        return [
            EditOp(
                path=dropin,
                old_content=old_content,
                new_content=new_content,
                sha256_before=sha,
                validate_sh=False,
                new_mode="644",
                requires_root=True,
                post_cmd="systemctl daemon-reload",
            )
        ], None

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
        u = _p(target.systemd_unit)
        return (
            RestartPlan(
                action=action,
                stop_cmd=f"systemctl stop {u}",
                start_cmd=f"systemctl start {u}",
                single_restart_cmd=f"systemctl restart {u}",
                run_as_owner=False,
                expected_downtime="10-45s",
                notes=f"Managed by systemd ({target.systemd_unit}).",
            ),
            None,
        )


register_adapter(GenericAdapter())
