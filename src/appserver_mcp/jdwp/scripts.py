"""
Enable/disable JDWP configuration edits per application server family.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from appserver_mcp.discovery import Target
from appserver_mcp.families import EditOp, extract_marker_block, get_adapter, parse_xml_safe

if TYPE_CHECKING:
    from appserver_mcp.context import AppContext


JDWP_MARKER_KEY = "jdwp"


def jdwp_flag(port: int) -> str:
    """Return the safe loopback-only JDWP JVM argument."""
    return f"-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:{int(port)}"


def _tokens_store_path(ctx: "AppContext") -> Path:
    return ctx.settings.cache_dir / "jdwp_tokens.json"


def _token_store_key(host: str, target: Target) -> str:
    return f"{host}:{target.family}:{target.home}:{target.server_name}"


def record_websphere_jdwp_token(ctx: "AppContext", host: str, target: Target, token: str) -> None:
    path = _tokens_store_path(ctx)
    try:
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except (OSError, json.JSONDecodeError):
        data = {}
    data[_token_store_key(host, target)] = token
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def pop_websphere_jdwp_token(ctx: "AppContext", host: str, target: Target, remove_entry: bool = False) -> Optional[str]:
    path = _tokens_store_path(ctx)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    key = _token_store_key(host, target)
    tok = data.get(key)
    if remove_entry and key in data:
        data.pop(key, None)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return tok


def find_existing_jdwp_in_configs(ctx: "AppContext", target: Target, session_name: str) -> list[str]:
    """Scan the target's known config files for any pre-existing JDWP flag."""
    adapter = get_adapter(target.family)
    cfgs = adapter.config_files(ctx, target, session_name)
    hits: list[str] = []
    for key, path in cfgs.items():
        if key.startswith(("jdbc:", "resources_")):
            continue
        res = ctx.remote.read_file(path, owner=target.owner, session_name=session_name)
        if res.ok and re.search(r"-agentlib:jdwp=|-Xrunjdwp:", res.stdout):
            hits.append(path)
    return hits


def choose_free_port(ctx: "AppContext", target: Target, session_name: str, requested_port: int = 0) -> tuple[int, Optional[str]]:
    """
    Pick an unused JDWP port.

    If `requested_port == 0`, pick the first port in 5005-5099 that is neither listened on
    nor present in startup scripts across discovered targets.
    """
    res = ctx.remote.run(
        "ss -ltnH 2>/dev/null || netstat -ltn 2>/dev/null || true",
        session_name=session_name,
        timeout=10,
    )
    used_ports: set[int] = set()
    for m in re.finditer(r":(\d+)\s", res.stdout):
        used_ports.add(int(m.group(1)))

    # Also check startup files of discovered targets for address=...:<port>
    for tgt in ctx.targets.discover(session_name=session_name, refresh=False):
        if tgt.jdwp and tgt.jdwp.port:
            used_ports.add(tgt.jdwp.port)
        ad = get_adapter(tgt.family)
        for loc in ad.jvm_option_locations(ctx, tgt, session_name):
            for pm in re.finditer(r"address=(?:[^:\s]+:)?(\d+)", loc.snippet):
                used_ports.add(int(pm.group(1)))

    if requested_port > 0:
        if not 1024 <= requested_port <= 65535:
            return 0, f"❌ Port {requested_port} must be between 1024 and 65535."
        if requested_port in used_ports:
            return 0, f"❌ Port {requested_port} is already in use on this host."
        return requested_port, None

    for cand in range(5005, 5100):
        if cand not in used_ports:
            return cand, None
    return 0, "❌ No free port found in 5005-5099; specify `port` explicitly."


def plan_jdwp_enable(
    ctx: "AppContext",
    target: Target,
    session_name: str,
    port: int,
) -> tuple[list[EditOp], Optional[str]]:
    """Build an EditOp plan to enable loopback-only JDWP for `target`."""
    if target.jdwp is not None:
        return [], (
            f"❌ JDWP is already active on {target.alias} ({target.jdwp.status_label()}, "
            f"source={target.jdwp.source}). Disable or remove it first."
        )
    for k, v in target.tool_options_env.items():
        if "jdwp" in v.lower():
            return [], f"❌ JDWP is already present in environment variable {k} on {target.alias}."

    existing_files = find_existing_jdwp_in_configs(ctx, target, session_name)
    if existing_files:
        return [], (
            f"❌ JDWP configuration already exists in {', '.join(existing_files)}. "
            "Refusing to add a duplicate JDWP flag."
        )

    adapter = get_adapter(target.family)
    refusal = adapter.refusal_reason(ctx, target, session_name, "jdwp")
    if refusal:
        return [], refusal

    flag = jdwp_flag(port)
    return adapter.plan_set_jvm_options(ctx, target, session_name, [flag], [], key=JDWP_MARKER_KEY)


def plan_jdwp_disable(
    ctx: "AppContext",
    target: Target,
    session_name: str,
) -> tuple[list[EditOp], Optional[str]]:
    """
    Build an EditOp plan to remove JDWP configuration added by appserver-mcp.

    Refuses to modify JDWP flags that were configured manually outside our marker block
    (or outside recorded WebSphere tokens).
    """
    adapter = get_adapter(target.family)
    refusal = adapter.refusal_reason(ctx, target, session_name, "jdwp")
    if refusal:
        return [], refusal

    if target.family == "websphere":
        host, _ = ctx.session_meta(session_name)
        tok = pop_websphere_jdwp_token(ctx, host, target, remove_entry=False)
        if not tok:
            where = ", ".join(find_existing_jdwp_in_configs(ctx, target, session_name)) or (
                target.jdwp.source if target.jdwp else "unknown"
            )
            return [], (
                f"❌ JDWP on {target.alias} was not added by appserver-mcp (found in: {where}). "
                "Refusing to edit external configuration."
            )
        return adapter.plan_set_jvm_options(ctx, target, session_name, [], [tok], key=JDWP_MARKER_KEY)

    # For marker-based families, find the managed file and verify the marker block exists
    cfgs = adapter.config_files(ctx, target, session_name)
    candidate_paths: list[str] = []
    for k in ("setenv", "setUserOverrides", "jvm_options", "standalone_conf", "dropin"):
        if k in cfgs:
            candidate_paths.append(cfgs[k])

    key = f"{JDWP_MARKER_KEY}-{target.server_name}" if target.family == "weblogic" else JDWP_MARKER_KEY
    owner = "" if target.family == "generic" else target.owner

    for path in candidate_paths:
        res = ctx.remote.read_file(path, owner=owner, session_name=session_name)
        if not res.ok:
            continue
        inner = extract_marker_block(res.stdout, key)
        used_key = JDWP_MARKER_KEY
        if inner is None and target.family == "generic":
            inner = extract_marker_block(res.stdout, "jvm_opts")
            used_key = "jvm_opts"
        if inner is not None:
            # Extract exact JDWP token inside our marker block and pass as remove_opts
            m_tok = re.search(r"(-agentlib:jdwp=[^\s\"']+|-Xrunjdwp:[^\s\"']+)", inner)
            if m_tok:
                return adapter.plan_set_jvm_options(
                    ctx, target, session_name, [], [m_tok.group(1)], key=used_key
                )

    where_list = find_existing_jdwp_in_configs(ctx, target, session_name)
    if target.jdwp:
        where_list.append(f"running JVM ({target.jdwp.source}: {target.jdwp.raw})")
    where_str = ", ".join(dict.fromkeys(where_list)) or "no JDWP configuration found"
    return [], (
        f"❌ No appserver-mcp JDWP marker block found for {target.alias} "
        f"(detected JDWP: {where_str}). Refusing to edit external configuration."
    )
