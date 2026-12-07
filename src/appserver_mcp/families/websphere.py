"""
IBM WebSphere traditional (tWAS) family adapter.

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
    merge_option_tokens,
    parse_xml_safe,
    register_adapter,
    sha256_text,
)
from appserver_mcp.safety import _p, _q, redact_text

if TYPE_CHECKING:
    from appserver_mcp.context import AppContext
    from appserver_mcp.discovery import Target


class WebSphereAdapter(FamilyAdapter):
    family = "websphere"

    def _profile(self, target: "Target") -> str:
        return (target.base or target.domain_or_profile or target.home or "").rstrip("/")

    def _cell_node(self, target: "Target") -> tuple[str, str]:
        return target.extra.get("cell", ""), target.extra.get("node", "")

    def log_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        prof = self._profile(target)
        srv = target.server_name or "server1"
        if not prof:
            return {}
        return {
            "main": f"{prof}/logs/{srv}/SystemOut.log",
            "err": f"{prof}/logs/{srv}/SystemErr.log",
            "stdout": f"{prof}/logs/{srv}/native_stdout.log",
            "stderr": f"{prof}/logs/{srv}/native_stderr.log",
            "ffdc": f"{prof}/logs/ffdc",
        }

    def config_files(self, ctx: "AppContext", target: "Target", session_name: str) -> dict[str, str]:
        prof = self._profile(target)
        srv = target.server_name or "server1"
        cell, node = self._cell_node(target)
        if not prof or not cell or not node:
            return {}
        base = f"{prof}/config/cells/{cell}"
        return {
            "main": f"{base}/nodes/{node}/servers/{srv}/server.xml",
            "resources_server": f"{base}/nodes/{node}/servers/{srv}/resources.xml",
            "resources_node": f"{base}/nodes/{node}/resources.xml",
            "resources_cell": f"{base}/resources.xml",
        }

    def deployments(self, ctx: "AppContext", target: "Target", session_name: str) -> list[DeploymentInfo]:
        prof = self._profile(target)
        cell, _ = self._cell_node(target)
        if not prof or not cell:
            return []
        paths = self._glob_files(
            ctx,
            target,
            session_name,
            f"ls -1d {_p(prof)}/config/cells/{_p(cell)}/applications/*.ear 2>/dev/null || true",
        )
        return [
            DeploymentInfo(name=p.rsplit("/", 1)[-1], kind="ear", path=p)
            for p in paths
        ]

    def _parse_resources_xml(self, xml_text: str, scope: str) -> list[DatasourceInfo]:
        out: list[DatasourceInfo] = []
        try:
            root = parse_xml_safe(xml_text)
        except Exception:
            return out
        # In WAS resources.xml, DataSources appear either as <factories xmi:type="resources.jdbc:DataSource" ...> or <DataSource ...>
        for elem in root.iter():
            tag = elem.tag
            xmi_type = ""
            for k, v in elem.attrib.items():
                if k.endswith("type") and "DataSource" in v:
                    xmi_type = v
                    break
            if tag != "DataSource" and not xmi_type:
                continue
            props: dict[str, str] = {}
            for ps in elem.iter("resourceProperties"):
                pname = ps.attrib.get("name", "")
                pval = ps.attrib.get("value", "")
                if pname:
                    props[pname] = pval
            pool = elem.find(".//connectionPool")
            max_c = pool.attrib.get("maxConnections", "") if pool is not None else ""
            min_c = pool.attrib.get("minConnections", "") if pool is not None else ""
            url = props.get("URL") or props.get("url") or ""
            if not url and props.get("serverName"):
                url = f"{props.get('serverName')}:{props.get('portNumber', '')}/{props.get('databaseName', '')}"
            alias = elem.attrib.get("authDataAlias", "")
            notes = f"scope={scope}" + (f", authDataAlias={alias}" if alias else "")
            out.append(
                DatasourceInfo(
                    name=elem.attrib.get("name", ""),
                    jndi=elem.attrib.get("jndiName", ""),
                    driver=elem.attrib.get("providerType", ""),
                    url=redact_text(url),
                    username="",
                    pool_min=min_c,
                    pool_max=max_c,
                    notes=notes,
                )
            )
        return out

    def datasources(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[DatasourceInfo], list[str]]:
        cfgs = self.config_files(ctx, target, session_name)
        all_ds: list[DatasourceInfo] = []
        for scope in ("resources_server", "resources_node", "resources_cell"):
            path = cfgs.get(scope, "")
            if not path:
                continue
            txt = self._read_remote(ctx, target, session_name, path)
            if txt:
                all_ds.extend(self._parse_resources_xml(txt, scope.removeprefix("resources_")))
        return all_ds, ["J2C authDataAlias values are shown by alias name only and are never resolved."]

    def thread_pools(self, ctx: "AppContext", target: "Target", session_name: str) -> tuple[list[ThreadPoolInfo], list[str]]:
        cfgs = self.config_files(ctx, target, session_name)
        srv_xml = cfgs.get("main", "")
        txt = self._read_remote(ctx, target, session_name, srv_xml) if srv_xml else None
        if not txt:
            return [], ["Could not read WebSphere server.xml."]
        try:
            root = parse_xml_safe(txt)
        except Exception as exc:
            return [], [f"Could not parse server.xml: {exc}"]
        pools: list[ThreadPoolInfo] = []
        for tp in root.iter("threadPools"):
            pools.append(
                ThreadPoolInfo(
                    name=tp.attrib.get("name", "threadPool"),
                    min_spare=tp.attrib.get("minimumSize", ""),
                    max_threads=tp.attrib.get("maximumSize", ""),
                    notes=f"inactivityTimeout={tp.attrib.get('inactivityTimeout', '')}",
                )
            )
        return pools, []

    def jvm_option_locations(self, ctx: "AppContext", target: "Target", session_name: str) -> list[JvmOptionLocation]:
        cfgs = self.config_files(ctx, target, session_name)
        srv_xml = cfgs.get("main", "")
        txt = self._read_remote(ctx, target, session_name, srv_xml) if srv_xml else None
        if not txt:
            return []
        locs: list[JvmOptionLocation] = []
        for idx, line in enumerate(txt.splitlines(), start=1):
            if "genericJvmArguments" in line or "jvmEntries" in line:
                locs.append(
                    JvmOptionLocation(
                        file_path=srv_xml,
                        line=idx,
                        variable="genericJvmArguments",
                        snippet=redact_text(line.strip()),
                    )
                )
        return locs

    def is_federated_node(self, ctx: "AppContext", target: "Target", session_name: str) -> bool:
        prof = self._profile(target)
        cell, node = self._cell_node(target)
        if not prof or not cell or not node:
            return False
        cmd = (
            f"if [ -d {_p(prof)}/config/cells/{_p(cell)}/nodes/{_p(node)}/servers/nodeagent ] || "
            f"ls -d {_p(prof)}/config/cells/{_p(cell)}/nodes/*/servers/dmgr >/dev/null 2>&1; then "
            "echo FEDERATED; else echo STANDALONE; fi"
        )
        res = ctx.remote.run_as(target.owner, cmd, session_name=session_name, timeout=10)
        return "FEDERATED" in res.stdout

    def refusal_reason(self, ctx: "AppContext", target: "Target", session_name: str, operation: str) -> str:
        if target.role in ("nodeagent", "dmgr"):
            return f"❌ Target is a WebSphere {target.role} control process, not an application server."
        if operation in ("jvm_options", "jdwp") and self.is_federated_node(ctx, target, session_name):
            cell, node = self._cell_node(target)
            srv = target.server_name or "server1"
            return (
                f"❌ WebSphere server '{srv}' is on a federated node ({cell}/{node}); the Deployment Manager "
                "overwrites local server.xml changes during node sync.\n"
                "Apply the change through wsadmin instead:\n"
                f"  jvm = AdminConfig.getid('/Cell:{cell}/Node:{node}/Server:{srv}/JavaProcessDef:/JavaVirtualMachine:/')\n"
                "  cur = AdminConfig.showAttribute(jvm, 'genericJvmArguments')\n"
                "  AdminConfig.modify(jvm, [['genericJvmArguments', (cur + ' <new_options>').strip()]])\n"
                "  AdminConfig.save()\n"
                f"  AdminNodeManagement.syncNode('{node}')"
            )
        return ""

    def startup_markers(self) -> list[str]:
        return [r"WSVR0001I"]

    def startup_failure_markers(self) -> list[str]:
        return [r"\bWSVR0002E\b", r" E ", r"\bException\b", r"\bSRVE0242I\b.*Error"]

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
        srv_xml = self.config_files(ctx, target, session_name).get("main", "")
        if not srv_xml:
            return [], "❌ WebSphere server.xml path is unknown."

        sha = ctx.remote.file_sha256(srv_xml, owner=target.owner, session_name=session_name)
        if sha.startswith("ERROR:") or sha == "MISSING":
            return [], f"❌ Could not access {srv_xml}: {sha}"
        res = ctx.remote.read_file(srv_xml, owner=target.owner, session_name=session_name)
        if not res.ok:
            return [], f"❌ Could not read {srv_xml}: {res.format()}"
        old_xml = res.stdout

        m_attr = re.search(r'(<jvmEntries\b[^>]*\bgenericJvmArguments=")([^"]*)(")', old_xml)
        if m_attr:
            current_tokens = m_attr.group(2).split()
            merged = merge_option_tokens(current_tokens, add_opts, remove_opts)
            new_xml = old_xml[: m_attr.start(2)] + " ".join(merged) + old_xml[m_attr.end(2):]
        else:
            m_tag = re.search(r"(<jvmEntries\b)([^>]*?)(/?>)", old_xml)
            if not m_tag:
                return [], f"❌ Could not find <jvmEntries> element in {srv_xml}."
            merged = merge_option_tokens([], add_opts, remove_opts)
            if not merged:
                return [], f"ℹ️ No changes needed in {srv_xml}."
            attr = f' genericJvmArguments="{" ".join(merged)}"'
            new_xml = old_xml[: m_tag.end(2)] + attr + old_xml[m_tag.end(2):]

        if new_xml == old_xml:
            return [], f"ℹ️ No changes needed in {srv_xml} (requested options already in desired state)."

        try:
            parse_xml_safe(new_xml)
        except Exception as exc:
            return [], f"❌ Resulting server.xml failed XML validation: {exc}"

        return [
            EditOp(
                path=srv_xml,
                old_content=old_xml,
                new_content=new_xml,
                sha256_before=sha,
                validate_xml=True,
                new_mode="640",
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
        prof = self._profile(target)
        srv = target.server_name or "server1"
        if not prof:
            return None, "❌ WebSphere profile directory is unknown."
        return (
            RestartPlan(
                action=action,
                stop_cmd=f"{_p(prof + '/bin/stopServer.sh')} {_q(srv)}",
                start_cmd=f"{_p(prof + '/bin/startServer.sh')} {_q(srv)}",
                run_as_owner=True,
                expected_downtime="30-120s",
                notes="Uses stopServer.sh / startServer.sh (requires soap.client.props if admin security is enabled).",
            ),
            None,
        )


register_adapter(WebSphereAdapter())
