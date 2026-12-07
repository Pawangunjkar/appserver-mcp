"""
JVM process discovery, family identification, JDWP detection, and TargetRegistry.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from appserver_mcp.safety import _ALIAS_RE, _valid, redact_pairs, redact_text, validate_path

if TYPE_CHECKING:
    from appserver_mcp.context import AppContext


DISCOVERY_CACHE_TTL_SECONDS = 60.0
HELPER_ROLES = frozenset({"nodemanager", "nodeagent", "dmgr"})
VALID_FAMILIES = ("tomcat", "weblogic", "websphere", "liberty", "jboss", "generic")

# Single remote script sent via `bash -s` (read-only).
# Uses Unit Separator (\037) for NUL-delimited /proc/<pid>/cmdline so spaces in argv are preserved.
DISCOVERY_SCRIPT = r"""#!/bin/sh
echo "@@PORTS_START"
if command -v ss >/dev/null 2>&1; then
  ss -ltnpH 2>/dev/null || ss -ltnp 2>/dev/null
elif command -v netstat >/dev/null 2>&1; then
  netstat -ltnp 2>/dev/null
fi
echo "@@PORTS_END"

echo "@@CGROUP_MEM"
if [ -r /sys/fs/cgroup/memory.max ]; then
  echo "v2:$(cat /sys/fs/cgroup/memory.max 2>/dev/null)"
elif [ -r /sys/fs/cgroup/memory/memory.limit_in_bytes ]; then
  echo "v1:$(cat /sys/fs/cgroup/memory/memory.limit_in_bytes 2>/dev/null)"
fi

ps -eww -o pid=,ppid=,user=,etimes=,args= | while IFS= read -r line; do
  set -- $line
  pid=$1; ppid=$2; user=$3; etimes=$4
  [ -z "$pid" ] && continue
  case "$pid" in *[!0-9]*) continue ;; esac
  shift 4 2>/dev/null || continue
  args="$*"
  exe=$(readlink "/proc/$pid/exe" 2>/dev/null || true)
  is_java=0
  if [ -n "$exe" ]; then
    base=${exe##*/}
    case "$base" in
      java|java.*) is_java=1 ;;
    esac
  else
    first_arg=$(printf '%s' "$args" | awk '{print $1}')
    base=${first_arg##*/}
    case "$base" in
      java|java.*) is_java=1 ;;
    esac
  fi
  [ "$is_java" -eq 1 ] || continue
  case "$args" in
    *"appserver-mcp"*|*"AppServerDebug"*|*"@@PID"*) continue ;;
  esac

  echo "@@PID $pid"
  echo "PPID=$ppid"
  echo "USER=$user"
  echo "ETIMES=$etimes"
  echo "EXE=$exe"
  cwd=$(readlink "/proc/$pid/cwd" 2>/dev/null || true)
  echo "CWD=$cwd"
  if [ -r "/proc/$pid/cmdline" ]; then
    cmdline=$(tr '\0' '\037' < "/proc/$pid/cmdline" 2>/dev/null || true)
    echo "CMDLINE=$cmdline"
  else
    echo "ARGS=$args"
  fi
  if [ -r "/proc/$pid/environ" ]; then
    env_vals=$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | grep -E '^(JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS|_JAVA_OPTIONS)=' || true)
    if [ -n "$env_vals" ]; then
      printf '%s\n' "$env_vals" | while IFS= read -r ev; do
        echo "ENV=$ev"
      done
    fi
  fi
  rss=$(awk '/^VmRSS:/ {print $2 " " $3}' "/proc/$pid/status" 2>/dev/null || true)
  echo "RSS=$rss"
  unit=$(grep -oE 'system\.slice/[^/]+\.service' "/proc/$pid/cgroup" 2>/dev/null | head -n 1 | cut -d/ -f2 || true)
  echo "UNIT=$unit"
  if [ -n "$unit" ] && command -v systemctl >/dev/null 2>&1; then
    pt=$(systemctl show -p PrivateTmp --value "$unit" 2>/dev/null || systemctl show -p PrivateTmp "$unit" 2>/dev/null | cut -d= -f2 || true)
    echo "PRIVATE_TMP=$pt"
  fi
done
"""


@dataclass
class JDWPInfo:
    """Detected JDWP agent configuration on a JVM."""

    address: str
    port: int
    bind: str  # "loopback" or "all" or "custom"
    suspend: bool
    source: str  # "argv" or env var name
    raw: str = ""
    confirmed_listening: bool = False

    def status_label(self) -> str:
        if self.bind == "all":
            return f"⚠️ NETWORK:{self.port}"
        return f"{self.bind}:{self.port}"


@dataclass
class Target:
    """Discovered or manually registered Java application server JVM."""

    alias: str
    family: str
    role: str
    pid: int
    ppid: int
    owner: str
    uptime_s: int
    java_home: str
    java_version: str
    jvm_vendor: str  # "hotspot" | "openj9" | "unknown"
    server_name: str
    home: str
    base: str
    domain_or_profile: str
    systemd_unit: str
    private_tmp: bool
    listen_ports: list[int] = field(default_factory=list)
    xmx: str = ""
    xmx_bytes: Optional[int] = None
    rss: str = ""
    rss_bytes: Optional[int] = None
    container_limit: str = ""
    container_limit_bytes: Optional[int] = None
    argv: list[str] = field(default_factory=list)
    tool_options_env: dict[str, str] = field(default_factory=dict)
    jdwp: Optional[JDWPInfo] = None
    jmx_port: Optional[int] = None
    managed_by: str = "script"
    manual: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def is_running(self) -> bool:
        return self.pid > 0

    @property
    def is_helper(self) -> bool:
        return self.role in HELPER_ROLES


def parse_size_bytes(spec: str) -> Optional[int]:
    """Parse a JVM memory size like '2g', '512m', '1048576k', '1024' into bytes."""
    if not spec:
        return None
    m = re.fullmatch(r"\s*(\d+)\s*([kKmMgGtT]?)[bB]?\s*", spec)
    if not m:
        return None
    num = int(m.group(1))
    unit = m.group(2).lower()
    mult = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3, "t": 1024**4}[unit]
    return num * mult


def format_bytes(num_bytes: Optional[int]) -> str:
    if num_bytes is None:
        return ""
    if num_bytes >= 1024**3:
        return f"{num_bytes / (1024 ** 3):.2f} GiB"
    if num_bytes >= 1024**2:
        return f"{num_bytes / (1024 ** 2):.0f} MiB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.0f} KiB"
    return f"{num_bytes} B"


def parse_java_major(version_str: str) -> int:
    """Extract major Java version from strings like '1.8.0_392', '11.0.21', '17.0.9', '25.0.1'."""
    if not version_str:
        return 11
    m = re.search(r"(\d+)(?:\.(\d+))?", version_str)
    if not m:
        return 11
    first = int(m.group(1))
    if first == 1 and m.group(2):
        return int(m.group(2))
    return first


def parse_jdwp_from_tokens(
    tokens: list[str],
    env_map: dict[str, str],
    java_major: int,
    listen_ports: list[int],
) -> Optional[JDWPInfo]:
    """Detect -agentlib:jdwp or -Xrunjdwp in argv or tool-option environment variables."""
    candidates: list[tuple[str, str]] = []
    for tok in tokens:
        if tok.startswith("-agentlib:jdwp=") or tok.startswith("-Xrunjdwp:"):
            candidates.append(("argv", tok))
    for env_key in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"):
        val = env_map.get(env_key, "")
        if not val:
            continue
        for tok in val.split():
            if tok.startswith("-agentlib:jdwp=") or tok.startswith("-Xrunjdwp:"):
                candidates.append((env_key, tok))

    if not candidates:
        return None

    source, raw = candidates[0]
    params_part = raw.split("=", 1)[1] if "=" in raw else raw.split(":", 1)[1]
    kv: dict[str, str] = {}
    for item in params_part.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            kv[k.strip().lower()] = v.strip()

    addr = kv.get("address", "")
    suspend = kv.get("suspend", "n").lower() in ("y", "yes", "true", "1")
    host_part = ""
    port = 0
    if addr:
        if ":" in addr:
            # Handle [::1]:5005 or *:5005 or 127.0.0.1:5005
            host_part, port_str = addr.rsplit(":", 1)
            if port_str.isdigit():
                port = int(port_str)
        elif addr.isdigit():
            port = int(addr)

    host_clean = host_part.strip().lower()
    if host_clean in ("127.0.0.1", "localhost", "[::1]", "::1"):
        bind = "loopback"
    elif host_clean in ("*", "0.0.0.0", "[::]", "::"):
        bind = "all"
    elif host_clean == "":
        # Java 8 binds all interfaces for bare port; Java 9+ binds loopback for bare port
        bind = "all" if java_major <= 8 else "loopback"
    else:
        bind = "custom"

    return JDWPInfo(
        address=addr,
        port=port,
        bind=bind,
        suspend=suspend,
        source=source,
        raw=raw,
        confirmed_listening=(port > 0 and port in listen_ports),
    )


def _extract_sysprop(tokens: list[str], key: str) -> str:
    prefix = f"-D{key}="
    for tok in tokens:
        if tok.startswith(prefix):
            return tok[len(prefix):]
    return ""


def _infer_java_home(exe_path: str) -> str:
    if not exe_path:
        return ""
    # /usr/lib/jvm/java-17/bin/java -> /usr/lib/jvm/java-17
    parts = exe_path.rstrip("/").split("/")
    if len(parts) >= 3 and parts[-2] == "bin":
        return "/".join(parts[:-2]) or "/"
    return ""


def _detect_family_and_meta(tokens: list[str], cwd: str) -> dict[str, str]:
    """Identify family, role, server_name, home, base, domain_or_profile, managed_by."""
    joined = " ".join(tokens)

    # 1. WebLogic
    if "weblogic.Server" in tokens or "weblogic.NodeManager" in tokens or _extract_sysprop(tokens, "weblogic.Name"):
        is_nm = "weblogic.NodeManager" in tokens
        role = "nodemanager" if is_nm else "server"
        server_name = "nodemanager" if is_nm else (_extract_sysprop(tokens, "weblogic.Name") or "AdminServer")
        domain_home = cwd or _extract_sysprop(tokens, "domain.home") or _extract_sysprop(tokens, "weblogic.domainDir")
        wl_home = _extract_sysprop(tokens, "weblogic.home")
        if not wl_home:
            for tok in tokens:
                m = re.search(r"(/[^:\s]+/wlserver)(?:/server/lib)?", tok)
                if m:
                    wl_home = m.group(1)
                    break
        managed_by = "script"
        if not is_nm and (_extract_sysprop(tokens, "weblogic.nodemanager.ServiceEnabled") or _extract_sysprop(tokens, "weblogic.RootDirectory")):
            managed_by = "nodemanager"
        return {
            "family": "weblogic",
            "role": role,
            "server_name": server_name,
            "home": domain_home or wl_home,
            "base": domain_home,
            "domain_or_profile": domain_home,
            "managed_by": managed_by,
        }

    # 2. WebSphere traditional
    if (
        "com.ibm.wsspi.bootstrap.WSPreLauncher" in tokens
        or "com.ibm.ws.bootstrap.WSLauncher" in tokens
        or _extract_sysprop(tokens, "was.install.root")
    ):
        server_name = tokens[-1] if tokens else "server1"
        role = server_name if server_name in ("nodeagent", "dmgr") else "server"
        profile_root = _extract_sysprop(tokens, "user.install.root") or _extract_sysprop(tokens, "server.root")
        was_home = _extract_sysprop(tokens, "was.install.root") or profile_root
        cell = tokens[-3] if len(tokens) >= 4 else ""
        node = tokens[-2] if len(tokens) >= 3 else ""
        return {
            "family": "websphere",
            "role": role,
            "server_name": server_name,
            "home": was_home,
            "base": profile_root,
            "domain_or_profile": profile_root,
            "cell": cell,
            "node": node,
            "managed_by": "dmgr" if role in ("nodeagent", "dmgr") else "script",
        }

    # 3. WebSphere Liberty / Open Liberty
    ws_jar = next((t for t in tokens if "ws-server.jar" in t or "ws-javaagent.jar" in t), "")
    if ws_jar and ("wlp/" in ws_jar or "/wlp" in joined or _extract_sysprop(tokens, "wlp.install.dir")):
        server_name = "defaultServer"
        for idx, tok in enumerate(tokens):
            if "ws-server.jar" in tok and idx + 1 < len(tokens):
                cand = tokens[idx + 1]
                if not cand.startswith("-"):
                    server_name = cand
                break
        wlp_dir = _extract_sysprop(tokens, "wlp.install.dir")
        if not wlp_dir:
            jar_clean = ws_jar.removeprefix("-javaagent:")
            m = re.search(r"(/[^:\s]*/wlp)(?:/|$)", jar_clean)
            if not m:
                m = re.search(r"^(.*?/wlp)(?:/|$)", jar_clean)
            wlp_dir = m.group(1) if m else ""
        user_dir = _extract_sysprop(tokens, "wlp.user.dir") or (f"{wlp_dir}/usr" if wlp_dir else "")
        server_dir = f"{user_dir}/servers/{server_name}" if user_dir else ""
        return {
            "family": "liberty",
            "role": "server",
            "server_name": server_name,
            "home": wlp_dir,
            "base": server_dir,
            "domain_or_profile": server_dir,
            "managed_by": "script",
        }

    # 4. JBoss EAP / WildFly
    if (
        "org.jboss.modules.Main" in tokens
        or any("jboss-modules.jar" in t for t in tokens)
        or _extract_sysprop(tokens, "jboss.home.dir")
    ):
        is_domain = any(t.startswith("-D[Server:") or t == "-D[Host Controller]" or t == "-D[Process Controller]" for t in tokens)
        role = "domain-server" if is_domain else "server"
        server_name = _extract_sysprop(tokens, "jboss.server.name") or ""
        if not server_name:
            for t in tokens:
                m = re.match(r"^-D\[Server:([^\]]+)\]$", t)
                if m:
                    server_name = m.group(1)
                    break
        server_name = server_name or "standalone"
        home = _extract_sysprop(tokens, "jboss.home.dir")
        base = _extract_sysprop(tokens, "jboss.server.base.dir") or (f"{home}/standalone" if home else "")
        log_dir = _extract_sysprop(tokens, "jboss.server.log.dir") or (f"{base}/log" if base else "")
        cfg = _extract_sysprop(tokens, "jboss.server.default.config") or "standalone.xml"
        for idx, tok in enumerate(tokens):
            if tok in ("-c", "--server-config") and idx + 1 < len(tokens):
                cfg = tokens[idx + 1]
            elif tok.startswith("--server-config="):
                cfg = tok.split("=", 1)[1]
            elif tok.startswith("-c="):
                cfg = tok.split("=", 1)[1]
        return {
            "family": "jboss",
            "role": role,
            "server_name": server_name,
            "home": home,
            "base": base,
            "domain_or_profile": base,
            "log_dir": log_dir,
            "config_file": cfg,
            "managed_by": "domain" if is_domain else "script",
        }

    # 5. Apache Tomcat
    if "org.apache.catalina.startup.Bootstrap" in tokens or _extract_sysprop(tokens, "catalina.base"):
        base = _extract_sysprop(tokens, "catalina.base")
        home = _extract_sysprop(tokens, "catalina.home") or base
        base = base or home
        sname = Path(base.rstrip("/")).name if base and base.rstrip("/") else "catalina"
        return {
            "family": "tomcat",
            "role": "server",
            "server_name": sname or "catalina",
            "home": home,
            "base": base,
            "domain_or_profile": base,
            "managed_by": "script",
        }

    # 6. Generic JVM / Spring Boot
    jar_path = ""
    main_class = ""
    for idx, tok in enumerate(tokens[1:], start=1):
        if tok == "-jar" and idx + 1 < len(tokens):
            jar_path = tokens[idx + 1]
            break
    if jar_path:
        sname = re.sub(r"\.jar$", "", jar_path.rsplit("/", 1)[-1])
    else:
        for tok in tokens[1:]:
            if not tok.startswith("-") and not tok.endswith(".jar") and "." in tok:
                main_class = tok
                break
        sname = (main_class.rsplit(".", 1)[-1] if main_class else "") or (cwd.rsplit("/", 1)[-1] if cwd else "jvm")
    return {
        "family": "generic",
        "role": "server",
        "server_name": sname,
        "home": cwd,
        "base": cwd,
        "domain_or_profile": cwd,
        "jar_path": jar_path,
        "main_class": main_class,
        "managed_by": "script",
    }


def _parse_ports_by_pid(ports_block: str) -> dict[int, list[int]]:
    """Parse `ss -ltnpH` or `netstat -ltnp` output into {pid: sorted unique ports}."""
    ports: dict[int, set[int]] = {}
    for line in ports_block.splitlines():
        if not line.strip():
            continue
        # Local address column: look for <addr>:<port> before pid=(...) or <pid>/java
        # ss line: LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("java",pid=1234,fd=45))
        # netstat line: tcp6 0 0 :::8080 :::* LISTEN 1234/java
        port_match = re.search(r"(?:^|\s)(?:\*|[0-9.]+|\[[^\]]+\]|:::[0-9a-fA-F:]*):(\d+)\s", line)
        if not port_match:
            port_match = re.search(r":(\d+)\s+", line)
        if not port_match:
            continue
        port = int(port_match.group(1))
        pids = [int(m) for m in re.findall(r"pid=(\d+)", line)]
        if not pids:
            m_netstat = re.search(r"\b(\d+)/java\b", line)
            if m_netstat:
                pids = [int(m_netstat.group(1))]
        for pid in pids:
            ports.setdefault(pid, set()).add(port)
    return {pid: sorted(ps) for pid, ps in ports.items()}


def _parse_cgroup_limit(raw_limit: str) -> tuple[str, Optional[int]]:
    text = (raw_limit or "").strip()
    if not text:
        return "", None
    _, _, val = text.partition(":")
    val = val.strip()
    if not val or val == "max":
        return "", None
    if val.isdigit():
        num = int(val)
        # cgroup v1 sets ~9e18 when unlimited
        if num >= (1 << 60):
            return "", None
        return format_bytes(num), num
    return "", None


def _sanitize_alias(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9._-]+", "-", (raw or "").lower()).strip("-._")
    return cleaned or "jvm"


class TargetRegistry:
    """Discovers, resolves, caches, and persists Java app server targets."""

    def __init__(self, ctx: "AppContext"):
        self.ctx = ctx
        self._cache: dict[str, tuple[float, list[Target]]] = {}
        self._java_version_cache: dict[str, tuple[str, str]] = {}  # java_home -> (version, vendor)
        self._stable_aliases: dict[str, str] = {}  # (session, home+server_name) -> alias
        self._targets_file = ctx.settings.cache_dir / "targets.json"

    def cached_count(self, session_name: str) -> int:
        entry = self._cache.get(session_name)
        return len(entry[1]) if entry else 0

    def clear_session(self, session_name: str) -> None:
        self._cache.pop(session_name, None)

    def invalidate(self, session_name: str) -> None:
        self._cache.pop(session_name, None)

    def _get_java_version_info(self, java_home: str, exe_path: str, session_name: str) -> tuple[str, str]:
        cache_key = java_home or exe_path
        if not cache_key:
            return "", "unknown"
        if cache_key in self._java_version_cache:
            return self._java_version_cache[cache_key]

        java_bin = exe_path or (f"{java_home.rstrip('/')}/bin/java" if java_home else "java")
        from appserver_mcp.safety import _p

        res = self.ctx.remote.run(f"{_p(java_bin)} -version 2>&1", session_name=session_name, timeout=10)
        out = (res.stdout + "\n" + res.stderr).strip()
        ver = ""
        m = re.search(r'version\s+"([^"]+)"', out)
        if m:
            ver = m.group(1)
        lower = out.lower()
        if "openj9" in lower or "ibm j9" in lower or "ibm semeru" in lower or "j9vm" in lower:
            vendor = "openj9"
        elif out:
            vendor = "hotspot"
        else:
            vendor = "unknown"
        self._java_version_cache[cache_key] = (ver, vendor)
        return ver, vendor

    def _load_manual_targets(self, host: str) -> list[Target]:
        if not host or not self._targets_file.exists():
            return []
        try:
            data = json.loads(self._targets_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        rows = data.get(host, [])
        targets: list[Target] = []
        for r in rows:
            targets.append(
                Target(
                    alias=r["alias"],
                    family=r["family"],
                    role=r.get("role", "server"),
                    pid=0,
                    ppid=0,
                    owner=r.get("owner", ""),
                    uptime_s=0,
                    java_home="",
                    java_version="",
                    jvm_vendor="unknown",
                    server_name=r.get("server_name", r["alias"]),
                    home=r["home"],
                    base=r.get("base", r["home"]),
                    domain_or_profile=r.get("base", r["home"]),
                    systemd_unit="",
                    private_tmp=False,
                    manual=True,
                )
            )
        return targets

    def register_manual(
        self,
        alias: str,
        family: str,
        home: str,
        server_name: str = "",
        base: str = "",
        session_name: str = "default",
    ) -> str:
        """Validate and persist a manual target for a stopped or undiscoverable server."""
        clean_alias = _valid(alias, _ALIAS_RE, "alias")
        fam = (family or "").strip().lower()
        if fam not in VALID_FAMILIES:
            return f"❌ Unsupported family {family!r}. Must be one of: {', '.join(VALID_FAMILIES)}"
        clean_home = validate_path(home, "home")
        clean_base = validate_path(base, "base", require_non_empty=False) if base.strip() else clean_home

        key_files = {
            "tomcat": [f"{clean_home.rstrip('/')}/bin/catalina.sh"],
            "weblogic": [f"{clean_home.rstrip('/')}/config/config.xml"],
            "websphere": [f"{clean_home.rstrip('/')}/bin/startServer.sh", f"{clean_base.rstrip('/')}/bin/startServer.sh"],
            "liberty": [f"{clean_home.rstrip('/')}/bin/server"],
            "jboss": [f"{clean_home.rstrip('/')}/bin/standalone.sh", f"{clean_home.rstrip('/')}/bin/domain.sh"],
            "generic": [clean_home],
        }
        from appserver_mcp.safety import _p

        checks = " || ".join(f"[ -e {_p(p)} ]" for p in key_files[fam])
        res = self.ctx.remote.run(f"if {checks}; then echo OK; else echo MISSING; fi", session_name=session_name, timeout=15)
        if res.error:
            return res.error
        if "OK" not in res.stdout:
            expected = " or ".join(key_files[fam])
            return f"❌ Validation failed: expected {expected} to exist on the remote host."

        host, _ = self.ctx.session_meta(session_name)
        if not host:
            return f"❌ No active host for session '{session_name}'."

        try:
            data = json.loads(self._targets_file.read_text(encoding="utf-8")) if self._targets_file.exists() else {}
        except (OSError, json.JSONDecodeError):
            data = {}
        host_list = [r for r in data.get(host, []) if r.get("alias") != clean_alias]
        host_list.append(
            {
                "alias": clean_alias,
                "family": fam,
                "home": clean_home,
                "base": clean_base,
                "server_name": server_name or clean_alias,
            }
        )
        data[host] = host_list
        self._targets_file.parent.mkdir(parents=True, exist_ok=True)
        self._targets_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
        self.invalidate(session_name)
        return f"✅ Registered target '{clean_alias}' ({fam}, home={clean_home}) for host {host}."

    def discover(self, session_name: str = "default", refresh: bool = False) -> list[Target]:
        """Discover JVMs on `session_name`, caching results for 60s."""
        now = time.monotonic()
        if not refresh and session_name in self._cache:
            ts, cached = self._cache[session_name]
            if (now - ts) < DISCOVERY_CACHE_TTL_SECONDS:
                return list(cached)

        res = self.ctx.remote.run("bash -s", session_name=session_name, timeout=30, stdin_data=DISCOVERY_SCRIPT)
        if res.error:
            raise RuntimeError(res.error)
        if not res.ok and "@@PID" not in res.stdout and "@@PORTS_START" not in res.stdout:
            raise RuntimeError(res.format())

        targets = self.parse_discovery_output(res.stdout, session_name=session_name)
        host, _ = self.ctx.session_meta(session_name)
        running_keys = {(t.family, t.home, t.server_name) for t in targets}
        for mt in self._load_manual_targets(host):
            if mt.alias not in {t.alias for t in targets} and (mt.family, mt.home, mt.server_name) not in running_keys:
                targets.append(mt)

        self._cache[session_name] = (now, list(targets))
        return targets

    def parse_discovery_output(self, raw_output: str, session_name: str = "default") -> list[Target]:
        """Parse raw discovery script stdout into Target objects with stable aliases."""
        ports_block = ""
        cgroup_limit_raw = ""
        m_ports = re.search(r"@@PORTS_START\n(.*?)\n@@PORTS_END", raw_output, re.DOTALL)
        if m_ports:
            ports_block = m_ports.group(1)
        m_cg = re.search(r"@@CGROUP_MEM\n([^\n]*)", raw_output)
        if m_cg:
            cgroup_limit_raw = m_cg.group(1)

        ports_by_pid = _parse_ports_by_pid(ports_block)
        limit_str, limit_bytes = _parse_cgroup_limit(cgroup_limit_raw)

        pid_sections = re.split(r"(?m)^@@PID\s+(\d+)\s*$", raw_output)
        targets: list[Target] = []
        used_aliases: set[str] = set()

        # pid_sections[0] is preamble; then pairs (pid_str, body)
        for idx in range(1, len(pid_sections), 2):
            pid = int(pid_sections[idx])
            body = pid_sections[idx + 1]
            fields: dict[str, str] = {}
            env_vars: dict[str, str] = {}
            for row in body.splitlines():
                if "=" not in row:
                    continue
                k, v = row.split("=", 1)
                if k == "ENV" and "=" in v:
                    ek, ev = v.split("=", 1)
                    env_vars[ek.strip()] = ev.strip()
                else:
                    fields[k.strip()] = v.strip()

            ppid = int(fields["PPID"]) if fields.get("PPID", "").isdigit() else 0
            owner = fields.get("USER", "")
            uptime_s = int(fields["ETIMES"]) if fields.get("ETIMES", "").isdigit() else 0
            exe = fields.get("EXE", "")
            cwd = fields.get("CWD", "")
            if "CMDLINE" in fields and fields["CMDLINE"]:
                tokens = [t for t in fields["CMDLINE"].split("\x1f") if t != ""]
            else:
                tokens = fields.get("ARGS", "").split()

            meta = _detect_family_and_meta(tokens, cwd)
            family = meta["family"]
            role = meta["role"]
            server_name = meta["server_name"]
            home = meta["home"]
            base = meta["base"]
            domain_or_profile = meta["domain_or_profile"]

            java_home = _infer_java_home(exe)
            java_ver, jvm_vendor = self._get_java_version_info(java_home, exe, session_name)
            java_major = parse_java_major(java_ver)

            # Redact argv and env vars before storing on Target
            redacted_argv = [redact_text(t) for t in tokens]
            redacted_env = {k: redact_pairs(k, v) for k, v in env_vars.items()}

            listen_ports = ports_by_pid.get(pid, [])
            jdwp = parse_jdwp_from_tokens(tokens, env_vars, java_major, listen_ports)

            jmx_port: Optional[int] = None
            jmx_raw = _extract_sysprop(tokens, "com.sun.management.jmxremote.port")
            if jmx_raw.isdigit():
                jmx_port = int(jmx_raw)

            xmx = ""
            xmx_bytes: Optional[int] = None
            for tok in tokens:
                if tok.startswith("-Xmx") and len(tok) > 4:
                    xmx = tok[4:]
                    xmx_bytes = parse_size_bytes(xmx)

            rss_raw = fields.get("RSS", "")
            rss_bytes: Optional[int] = None
            rss_str = ""
            m_rss = re.match(r"(\d+)\s*kB", rss_raw, re.IGNORECASE)
            if m_rss:
                rss_bytes = int(m_rss.group(1)) * 1024
                rss_str = format_bytes(rss_bytes)

            unit = fields.get("UNIT", "")
            private_tmp = fields.get("PRIVATE_TMP", "").lower() in ("yes", "true", "1")
            managed_by = "systemd" if unit and meta["managed_by"] == "script" else meta["managed_by"]

            # Stable alias per (home + server_name)
            stable_key = f"{session_name}:{family}:{home}:{server_name}"
            if stable_key in self._stable_aliases and self._stable_aliases[stable_key] not in used_aliases:
                alias = self._stable_aliases[stable_key]
            else:
                base_alias = _sanitize_alias(f"{family}-{server_name}")
                alias = base_alias
                suffix = 2
                while alias in used_aliases:
                    alias = f"{base_alias}-{suffix}"
                    suffix += 1
                self._stable_aliases[stable_key] = alias
            used_aliases.add(alias)

            extra = {k: v for k, v in meta.items() if k not in {"family", "role", "server_name", "home", "base", "domain_or_profile", "managed_by"}}

            targets.append(
                Target(
                    alias=alias,
                    family=family,
                    role=role,
                    pid=pid,
                    ppid=ppid,
                    owner=owner,
                    uptime_s=uptime_s,
                    java_home=java_home,
                    java_version=java_ver,
                    jvm_vendor=jvm_vendor,
                    server_name=server_name,
                    home=home,
                    base=base,
                    domain_or_profile=domain_or_profile,
                    systemd_unit=unit,
                    private_tmp=private_tmp,
                    listen_ports=listen_ports,
                    xmx=xmx,
                    xmx_bytes=xmx_bytes,
                    rss=rss_str,
                    rss_bytes=rss_bytes,
                    container_limit=limit_str,
                    container_limit_bytes=limit_bytes,
                    argv=redacted_argv,
                    tool_options_env=redacted_env,
                    jdwp=jdwp,
                    jmx_port=jmx_port,
                    managed_by=managed_by,
                    extra=extra,
                )
            )
        return targets

    def resolve(self, target: str = "", session_name: str = "default") -> tuple[Optional[Target], Optional[str]]:
        """Resolve an alias, PID, or empty string (allowed only when 1 non-helper JVM exists)."""
        try:
            targets = self.discover(session_name=session_name, refresh=False)
        except Exception as exc:
            msg = str(exc)
            return None, msg if msg.startswith("❌") else f"❌ {msg}"

        if not targets:
            return None, (
                f"❌ No JVMs discovered on session '{session_name}'. "
                "Use appserver_register_target to register a stopped server."
            )

        spec = (target or "").strip()
        if not spec:
            non_helpers = [t for t in targets if not t.is_helper]
            if len(non_helpers) == 1:
                return non_helpers[0], None
            aliases = ", ".join(f"{t.alias} (PID {t.pid}, {t.role})" for t in targets)
            return None, (
                f"❌ Multiple or zero non-helper JVMs on '{session_name}'; specify target. "
                f"Available targets: {aliases}"
            )

        if spec.isdigit():
            pid_val = int(spec)
            for t in targets:
                if t.pid == pid_val:
                    return t, None
            # PID might have restarted since cache: refresh once
            targets = self.discover(session_name=session_name, refresh=True)
            for t in targets:
                if t.pid == pid_val:
                    return t, None
            aliases = ", ".join(f"{t.alias} ({t.pid})" for t in targets)
            return None, f"❌ No JVM with PID {pid_val} on '{session_name}'. Available: {aliases}"

        for t in targets:
            if t.alias == spec:
                return t, None
        aliases = ", ".join(f"{t.alias} ({t.pid})" for t in targets)
        return None, f"❌ Unknown target '{spec}' on '{session_name}'. Available targets: {aliases}"

    def to_dict(self, target: Target) -> dict[str, Any]:
        return asdict(target)
