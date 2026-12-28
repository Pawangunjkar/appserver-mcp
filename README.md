# ☕ App Server MCP Server (`appserver-mcp`)

> A Python **Model Context Protocol (MCP)** server that gives AI coding agents everything a senior Java support engineer does on remote Linux hosts reachable only over SSH — discovery, smart log & exception analysis, thread dumps, heap/GC/JFR diagnostics, safe two-step config/restart operations, and loopback-only **JDWP snapshot debugging** over an SSH tunnel.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![MCP Protocol](https://img.shields.io/badge/protocol-MCP-green.svg)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Need help with a Spring Boot application?** I do upgrades and small fixes at a fixed price: [see what I offer](https://payhip.com/pgdevtools/spring-boot-upgrades).

---

## 🏗 Architecture

```mermaid
flowchart LR
    Client["AI Client\n(Claude Code / Cursor / Antigravity / Copilot)"] -->|stdio / HTTP| MCP["appserver-mcp\n(49 tools + 8 prompts)"]
    MCP -->|SSH exec & SFTP| Host["Remote Linux Host"]
    Host --> JVM1["Tomcat / WebLogic / WebSphere\nLiberty / WildFly / Spring Boot JVMs"]
    MCP -.->|Opt-in JDI Helper\nAppServerDebug.java| Tunnel["SSHTunnel\n127.0.0.1:0 -> 127.0.0.1:jdwp_port"]
    Tunnel -.->|direct-tcpip| JVM1
```

---

## ☕ Supported Servers

| Family | Discovery Markers | JVM Options Location | Restart Mechanism |
|---|---|---|---|
| **Apache Tomcat** | `Bootstrap`, `-Dcatalina.base=` | `bin/setenv.sh` (`CATALINA_OPTS`, never `JAVA_OPTS`) | `systemctl` or `shutdown.sh` + `startup.sh` |
| **Oracle WebLogic** | `weblogic.Server`, `weblogic.NodeManager` | `bin/setUserOverrides.sh` (scoped by `SERVER_NAME`) | `stopWebLogic.sh` / `stopManagedWebLogic.sh` (requires `boot.properties`; Node Manager refused with WLST snippet) |
| **IBM WebSphere (tWAS)** | `WSPreLauncher`, `WSLauncher`, `-Dwas.install.root=` | `server.xml` `genericJvmArguments` (standalone only; federated refused with wsadmin snippet) | `stopServer.sh` / `startServer.sh` |
| **WebSphere / Open Liberty** | `ws-server.jar` / `ws-javaagent.jar` under `wlp/` | `<server>/jvm.options` | `<wlp>/bin/server stop\|start` |
| **JBoss EAP / WildFly** | `org.jboss.modules.Main`, `-Djboss.home.dir=` | `bin/standalone.conf` (`JAVA_OPTS`; domain mode refused) | `systemctl` or `jboss-cli.sh --connect` |
| **Spring Boot / Generic JVM** | `-jar *.jar`, `spring.boot.loader`, other JVMs | systemd drop-in (`/etc/systemd/system/<unit>.d/appserver-mcp.conf`) | `systemctl` (non-systemd refused) |

---

## 🛡️ Safety Model

1. **Two-step Plans (`preview -> confirm`):** Every mutating tool (`appserver_set_jvm_option`, `appserver_restart`, `jvm_heap_dump`, `jvm_jfr_start`, `jdwp_enable`, `jdwp_disable`) returns a unified diff / command preview and an 8-character `plan_id` (15-minute TTL, remote SHA-256 file check). Nothing changes until you call it again with `plan_id` and `confirm=true` after user approval.
2. **Read-Only Mode:** `APPSERVER_READ_ONLY=true` disables every mutating tool, even during preview.
3. **Protected Sessions:** `APPSERVER_PROTECTED_SESSIONS` (default `prod*,live*`) blocks JDWP tools unconditionally and requires `allow_protected=true` for restarts, JVM option edits, heap dumps, full-GC histograms, and JFR recordings.
4. **Secret Redaction:** Passwords, tokens, `Authorization` headers, JDBC credentials, WebLogic `{AES}` / WebSphere `{xor}` hashes, and Luhn-valid 13–19 digit card numbers are masked (`***` / `****1234`) across logs, configs, system properties, JVM args, and JDWP snapshots (in Java and again in Python). Whole-word `pan` matching avoids false positives like `company` or `expand`.
5. **Audit Log:** Every applied plan and JDWP action appends a JSON line to `<cache>/audit.jsonl` (never recording secrets or variable values).
6. **JDWP Safety Rules:**
   - JDWP has **no authentication** — anyone who can reach a JDWP port can execute arbitrary code as the JVM owner.
   - Off by default (`APPSERVER_ENABLE_DEBUG=false`), always refused on protected sessions, always binds `127.0.0.1:<port>` with `suspend=n`, and attaches only through an SSH `direct-tcpip` tunnel.
   - Default breakpoint mode is **snapshot** (capture stack/locals and resume immediately). Classic suspend-and-step requires `APPSERVER_ALLOW_SUSPEND=true` and is guarded by an auto-resume watchdog (`APPSERVER_SUSPEND_TIMEOUT_SECONDS`, default 60s).
   - The JDI helper **never invokes methods** in the target JVM, never redefines classes, and never writes variable values.
   - Requires a **local JDK 11+** (with `jdk.jdi`) to run the JDI helper; the remote target JVM can be **Java 8 or newer** (JDWP is backward compatible).

---

## 📥 Installation & Client Configuration

### Quick Run (`uvx` / `pip`)

This package is not on PyPI. Install it straight from GitHub:

```bash
uvx --from git+https://github.com/Pawangunjkar/appserver-mcp appserver-mcp
# or
pip install git+https://github.com/Pawangunjkar/appserver-mcp
```

**Windows says "An Application Control policy has blocked this file"?** Smart App Control blocks the small `.exe` that
`uvx` creates. Start the server through Python instead:

```bash
uvx --from git+https://github.com/Pawangunjkar/appserver-mcp python -m appserver_mcp
```

In a JSON config, use `"args": ["--from", "git+https://github.com/Pawangunjkar/appserver-mcp", "python", "-m", "appserver_mcp"]`.

### Claude Code

```bash
claude mcp add appserver -e APPSERVER_READ_ONLY=false -- uvx --from git+https://github.com/Pawangunjkar/appserver-mcp appserver-mcp
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "appserver": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Pawangunjkar/appserver-mcp", "appserver-mcp"],
      "env": {
        "SSH_HOST": "uat-app01.internal",
        "SSH_USERNAME": "appuser",
        "SSH_KEY_PATH": "/home/user/.ssh/id_ed25519",
        "APPSERVER_PROTECTED_SESSIONS": "prod*,live*"
      }
    }
  }
}
```

### Antigravity

Add to Antigravity MCP settings:

```json
{
  "mcpServers": {
    "appserver": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Pawangunjkar/appserver-mcp", "appserver-mcp"],
      "env": {
        "APPSERVER_USE_SUDO": "true",
        "APPSERVER_APP_PACKAGES": "com.acme"
      }
    }
  }
}
```

### VS Code / GitHub Copilot (`.vscode/mcp.json`)

```json
{
  "servers": {
    "appserver": {
      "type": "stdio",
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Pawangunjkar/appserver-mcp", "appserver-mcp"]
    }
  }
}
```

### Claude Desktop

Add to `%APPDATA%\Claude\claude_desktop_config.json` (Windows) or `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS):

```json
{
  "mcpServers": {
    "appserver": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Pawangunjkar/appserver-mcp", "appserver-mcp"]
    }
  }
}
```

---

## 🔐 Environment Variables

| Variable | Default | Meaning |
|---|---|---|
| `SSH_HOST`, `SSH_PORT`, `SSH_USERNAME`, `SSH_PASSWORD`, `SSH_KEY_PATH` | unset | Auto-connect session `default` on startup |
| `SSH_HOST_KEY_POLICY`, `SSH_KNOWN_HOSTS` | `accept-new` | Host key policy (`accept-new`, `strict`, `insecure`) |
| `APPSERVER_CACHE_DIR` | `~/.appserver-mcp` | Cache dir (falls back to `SSH_MCP_CACHE_DIR`) |
| `APPSERVER_READ_ONLY` | `false` | Refuse all mutating tools |
| `APPSERVER_PROTECTED_SESSIONS` | `prod*,live*` | Glob list of protected session names |
| `APPSERVER_ENABLE_DEBUG` | `false` | Enable `jdwp_*` tools |
| `APPSERVER_ALLOW_SUSPEND` | `false` | Allow suspend-mode breakpoints and stepping |
| `APPSERVER_SUSPEND_TIMEOUT_SECONDS` | `60` | Watchdog auto-resume timeout (max 600s) |
| `APPSERVER_USE_SUDO` | `false` | Run owner-only commands with `sudo -n -u <owner>` |
| `APPSERVER_APP_PACKAGES` | unset | Comma-separated app package prefixes |
| `APPSERVER_AUDIT_LOG` | `<cache>/audit.jsonl` | Audit log path |
| `APPSERVER_JAVA_HOME` | unset | Local JDK 11+ (with `jdk.jdi`) for JDWP helper |
| `APPSERVER_SOURCE_ROOTS` | unset | Local Java source folders for ±3-line snippets |
| `MCP_TRANSPORT`, `HOST`, `PORT` | `stdio`, `127.0.0.1`, `8080` | Transport settings |
| `APPSERVER_HTTP_TOKEN` | unset | Required Bearer token if `HOST` is non-loopback |

---

## 📖 Complete Tool Reference (49 Tools + 8 Prompts)

### Category 1: Sessions & Environment (4 tools)
| Tool | Changes things? | Description |
|---|---|---|
| `appserver_connect` | Connects SSH | Connect to a remote Linux host and discover running JVMs |
| `appserver_disconnect` | Closes SSH/JDWP | Disconnect a session and detach any JDWP tunnels |
| `appserver_list_sessions` | No | List active SSH sessions, cached target counts, and debug sessions |
| `appserver_check_environment` | No | Inspect local JDK/settings and remote OS tools + `jcmd` attach readiness |

### Category 2: Discovery (3 tools)
| Tool | Changes things? | Description |
|---|---|---|
| `appserver_discover` | No | Discover all running JVMs on the host and identify server families |
| `appserver_describe` | No | Show full target metadata, log/config paths, memory headroom, and JDWP state |
| `appserver_register_target` | Local cache | Manually register a stopped server target after validating its home |

### Category 3: Logs (5 tools)
| Tool | Changes things? | Description |
|---|---|---|
| `appserver_list_logs` | No | List log keys, paths, sizes, mtimes, and rotated siblings |
| `appserver_tail_log` | No | Read the last N lines of a log or systemd journal (redacted) |
| `appserver_search_log` | No | Search within a bounded tail window with optional `since_minutes` filter |
| `appserver_exception_summary` | No | Group, fingerprint, and classify stack traces with next steps |
| `appserver_health_signals` | No | Scan logs and GC pauses for stuck threads, OOM, pool exhaustion, deadlocks |

### Category 4: Config & Deployments (4 tools)
| Tool | Changes things? | Description |
|---|---|---|
| `appserver_jvm_options` | No | Group effective JVM options, map file locations, and flag misconfigurations |
| `appserver_list_deployments` | No | List deployed WARs, EARs, contexts, or jars |
| `appserver_datasources` | No | List datasources (passwords masked) and recent pool-exhaustion signals |
| `appserver_read_config` | No | Read a config file by key (redacted, capped at 2000 lines) |

### Category 5: JVM Diagnostics (11 tools)
| Tool | Changes things? | Description |
|---|---|---|
| `jvm_thread_dump` | No (or `kill -3` fallback) | Analyze HotSpot/OpenJ9 thread dump (deadlocks, contention, pool saturation) |
| `jvm_hot_threads` | No | Measure per-thread CPU via `/proc/<pid>/task/*/stat` joined with thread dump |
| `jvm_heap_summary` | No | Summarize heap usage, collector, RSS, and container limit |
| `jvm_gc_stats` | No | Sample `jstat -gcutil` / `GC.heap_info` and summarize GC log pauses |
| `jvm_class_histogram` | Optional full GC | Show top heap classes (`-all` by default; `full_gc=True` gated on prod) |
| `jvm_system_properties` | No | Read live `VM.system_properties` (redacted, filterable) |
| `jvm_flags` | No | Show non-default `VM.flags -all` |
| `jvm_native_memory` | No | Show HotSpot `VM.native_memory summary` |
| `jvm_heap_dump` | **Plan + Confirm** | Gated remote heap dump (`GC.heap_dump`) with disk-space and pause checks |
| `jvm_jfr_start` | **Plan + Confirm** | Start a bounded remote JFR recording (max 1800s) |
| `jvm_jfr_stop` | Stops JFR | Stop JFR recording and summarize remotely via `jfr view` / `jfr print` |

### Category 6: Operations (5 tools)
| Tool | Changes things? | Description |
|---|---|---|
| `appserver_set_jvm_option` | **Plan + Confirm** | Idempotently add/remove JVM options inside marker blocks |
| `appserver_restart` | **Plan + Confirm** | Restart, stop, or start a server with health verification and force guard |
| `appserver_wait_healthy` | No | Poll for PID, listen ports, and startup marker in main log |
| `appserver_list_plans` | No | List pending unexpired two-step plans |
| `appserver_audit_log` | No | Read newest entries from the JSONL audit log |

### Category 7: JDWP Remote Debugging (15 tools, opt-in)
| Tool | Changes things? | Description |
|---|---|---|
| `jdwp_status` | No | Inspect JDWP agent state, bind interface, and attached client connections |
| `jdwp_enable` | **Plan + Confirm** | Add loopback-only JDWP (`127.0.0.1:<port>`, `suspend=n`) to startup config |
| `jdwp_disable` | **Plan + Confirm** | Remove only the JDWP configuration added by `appserver-mcp` |
| `jdwp_attach` | Opens tunnel | Attach `AppServerDebug` JDI helper over SSH `direct-tcpip` tunnel |
| `jdwp_detach` | Closes tunnel | Clear requests, resume held threads, dispose VM, and close tunnel |
| `jdwp_set_breakpoint` | Arms BP | Set a snapshot (or gated suspend) breakpoint at `Class:line` |
| `jdwp_catch_exception` | Arms catch | Capture snapshot hits when an exception is thrown in `package_filter` |
| `jdwp_wait_for_hits` | No | Collect captured snapshots (redacted, optional local source snippet) |
| `jdwp_list_breakpoints` | No | List active/pending breakpoints and hit counts |
| `jdwp_clear_breakpoint` | Clears BP | Clear one or all breakpoints |
| `jdwp_find_classes` | No | Search loaded classes and classloader counts |
| `jdwp_threads` | No | List target JVM threads and suspended-by-us status |
| `jdwp_step` | Steps thread | Step over/into/out on a suspended thread (`APPSERVER_ALLOW_SUSPEND=true`) |
| `jdwp_inspect` | No | Inspect local or `this.field` path on a suspended thread (no method calls) |
| `jdwp_resume` | Resumes thread | Resume the thread suspended by this debug session |

### Category 8: Triage (2 tools)
| Tool | Changes things? | Description |
|---|---|---|
| `jdwp_plan_from_stacktrace` | No | Parse a pasted stack trace (follows `Caused by:` to the root cause), rank snapshot-breakpoint locations in your code, name the exception to catch and the matching playbook; with `debug_session` it also checks which classes are loaded |
| `appserver_incident_report` | Local file only (`save=true`) | Markdown report: target, exception chain, captured snapshots, audited actions, your root cause and fix, and a cleanup check (debug session still attached, JDWP still enabled) |

### MCP Prompts
- `triage_slow_or_hung_server(target, session_name)`
- `triage_exception(target, exception_text, session_name)`
- `safe_remote_debug(target, location, session_name)`
- `debug_from_stacktrace(stack_trace, target, session_name)`: plan, evidence, snapshot capture, diagnosis, cleanup, incident report
- Playbooks (`target`, `session_name`, optional `stack_trace`):
  - `debug_null_pointer`: find the null variable from the root-cause frame
  - `debug_deadlock`: lock cycles and contention from thread dumps
  - `debug_kafka_deserialization`: topic/partition/offset and payload type of the failing record
  - `debug_spring_transaction`: rollback-only causes and the `@Transactional` boundary

---

## 💡 Worked Examples

1. **"Why is checkout slow?"**
   - `appserver_connect` -> `appserver_health_signals(target="tomcat-checkout")` -> sees `pool_exhaustion` and `stuck_tomcat` -> `jvm_thread_dump(target="tomcat-checkout")` shows 18 threads `BLOCKED` on `HikariPool.getConnection` -> `appserver_datasources` confirms `maxTotal=10`.
2. **"What is this NullPointerException?"**
   - `appserver_exception_summary(target="weblogic-managed1", since_minutes=60)` groups 42 identical NPEs at `com.acme.checkout.CartService.total(CartService.java:52)` and classifies it as an application bug.
3. **"Snapshot-debug a line on UAT"**
   - Set `APPSERVER_ENABLE_DEBUG=true` -> `jdwp_enable(target="tomcat-checkout", restart_now=True)` -> approve `plan_id` -> `jdwp_attach` -> `jdwp_set_breakpoint(debug_session=..., location="com.acme.checkout.CartService:52", mode="snapshot")` -> `jdwp_wait_for_hits` -> `jdwp_detach` -> `jdwp_disable`.

---

## 🛠️ Troubleshooting

- **Attach fails (`Permission denied` / `Unable to open socket file`):** `jcmd` must run as the JVM's OS user. Connect as that user or set `APPSERVER_USE_SUDO=true` with a passwordless sudoers rule for the JVM user (or specifically for `jcmd`).
- **`PrivateTmp=yes` on systemd units:** HotSpot puts `.java_pid<N>` in the unit's private `/tmp`. Connect as `root` (so `appserver-mcp` uses `nsenter -t <pid> -m`), or use `jvm_thread_dump(method="signal")` (`kill -3`).
- **`AllowTcpForwarding no` on SSH server:** `jdwp_attach` cannot open a `direct-tcpip` channel; ask the SSH admin to enable `AllowTcpForwarding yes` (or `AllowTcpForwarding local`) for the user.
- **OpenJ9 / IBM J9 limits:** `jvm_class_histogram`, `jvm_native_memory`, and `jvm_jfr_*` are HotSpot-only; `jvm_thread_dump` and `jvm_heap_summary` work via OpenJ9 javacores (`kill -3` / `Dump.java`).
- **WebLogic Node Manager:** When `server-start/arguments` are managed by Node Manager in `config.xml`, `appserver_set_jvm_option` / `jdwp_enable` refuse script edits and provide the exact WLST snippet.
- **WebSphere Federated Nodes:** Local `server.xml` edits would be overwritten by the Deployment Manager on node sync, so `appserver-mcp` refuses and provides the exact `wsadmin` Jython commands.
