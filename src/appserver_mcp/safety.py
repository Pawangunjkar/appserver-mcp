"""
Safety helpers, input validation, protected-session checks, and secret redaction.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)

Every value that reaches a remote shell goes through _q, _p, or _valid.
All text output and JDWP snapshots pass through redact_text / redact_pairs.
"""

from __future__ import annotations

import fnmatch
import functools
import inspect
import re
import shlex
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from appserver_mcp.context import Settings


# ============================================================
# Shell quoting & input validation (adapted from linux-ssh-mcp)
# ============================================================

_HOST_RE = re.compile(r"^[A-Za-z0-9_.:\[\]%-]{1,253}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@:+=~-]{0,254}$")
_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$")
_SIGNAL_RE = re.compile(r"^(SIG)?[A-Z][A-Z0-9+-]{0,15}$|^\d{1,2}$")
_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,254}$")
_JVM_OPT_RE = re.compile(r"^-(X|XX:|D|agentlib:|javaagent:|verbose)[^\s;&|`$<>\"']*$", re.ASCII)
_CLASS_LOC_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$.]*:\d+$")
_CLASS_NAME_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$.*]*$")
_PATH_SAFE_RE = re.compile(r"^[^\x00\r\n]+$")


def _q(value: Any) -> str:
    """Shell-quote any value so the remote shell treats it as one literal word."""
    return shlex.quote(str(value))


def _p(path: str) -> str:
    """Shell-quote a path; a leading '-' gets './' so it can never be read as an option."""
    value = str(path)
    if value.startswith("-"):
        value = "./" + value
    return shlex.quote(value)


def _valid(value: str, pattern: re.Pattern[str], what: str) -> str:
    """Validate that `value` matches `pattern` and does not start with '-'."""
    text = (value or "").strip()
    if not pattern.fullmatch(text) or text.startswith("-"):
        raise ValueError(f"❌ Invalid {what}: {value!r}")
    return text


def validate_path(path: str, what: str = "path", require_non_empty: bool = True) -> str:
    """Validate a filesystem path has no NUL/newline or leading '-'."""
    text = (path or "").strip()
    if require_non_empty and not text:
        raise ValueError(f"❌ Invalid {what}: must not be empty.")
    if text and (not _PATH_SAFE_RE.fullmatch(text) or text.startswith("-")):
        raise ValueError(f"❌ Invalid {what}: {path!r}")
    return text


def validate_jvm_option(option: str) -> str:
    """Validate a single JVM option token against the strict allowlist regex."""
    text = (option or "").strip()
    if not _JVM_OPT_RE.fullmatch(text):
        raise ValueError(
            f"❌ Invalid JVM option {option!r}. Must start with -X, -XX:, -D, -agentlib:, -javaagent:, or -verbose "
            "and contain no whitespace or shell metacharacters."
        )
    return text


def _clamp(value: Any, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = low
    return max(low, min(number, high))


def _guarded(func):
    """Turn validation ValueErrors into a normal tool message instead of an exception."""
    if inspect.iscoroutinefunction(func):
        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs):
            try:
                return await func(*args, **kwargs)
            except ValueError as exc:
                message = str(exc)
                return message if message.startswith("❌") else f"❌ {message}"

        return async_wrapper

    @functools.wraps(func)
    def sync_wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except ValueError as exc:
            message = str(exc)
            return message if message.startswith("❌") else f"❌ {message}"

    return sync_wrapper


def _done(result, success: str) -> str:
    """Return `success` when the command exited 0, otherwise the full formatted failure."""
    return success if result.ok else result.format()


# ============================================================
# Read-only & protected-session policy checks
# ============================================================

def is_protected_session(settings: "Settings", session_name: str) -> bool:
    """Return True if `session_name` matches any glob in APPSERVER_PROTECTED_SESSIONS."""
    name = (session_name or "").strip().lower()
    for pattern in settings.protected_sessions:
        if fnmatch.fnmatch(name, pattern.lower()):
            return True
    return False


def check_read_only(settings: "Settings", tool_name: str) -> str | None:
    """Return an error string if read-only mode blocks `tool_name`, else None."""
    if settings.read_only:
        return f"❌ Read-only mode (APPSERVER_READ_ONLY=true): {tool_name} is disabled."
    return None


def check_protected(
    settings: "Settings",
    session_name: str,
    tool_name: str,
    allow_protected: bool = False,
    is_jdwp: bool = False,
) -> str | None:
    """Return an error string if protected-session rules block `tool_name`, else None."""
    if not is_protected_session(settings, session_name):
        return None
    if is_jdwp:
        return (
            f"❌ Protected session '{session_name}' (matched APPSERVER_PROTECTED_SESSIONS="
            f"{','.join(settings.protected_sessions)}): JDWP tools are always disabled on protected sessions."
        )
    if not allow_protected:
        return (
            f"❌ Protected session '{session_name}' (matched APPSERVER_PROTECTED_SESSIONS="
            f"{','.join(settings.protected_sessions)}): {tool_name} requires allow_protected=true."
        )
    return None


# ============================================================
# Secret redaction (single source of truth)
# ============================================================

# Secret names: matched case-insensitively.
# Note: 'pan' is only matched as a whole word or segment (not inside 'company' or 'expand').
_SECRET_NAME_CORE = (
    r"passwords?|passwds?|pwds?|secrets?|tokens?|credentials?|"
    r"api[-_]?keys?|private[-_]?keys?|authorization|cookies?|"
    r"jsessionid|session[-_]?id|cvv"
)
_SECRET_NAME_RE = re.compile(
    rf"(?:{_SECRET_NAME_CORE})|(?<![A-Za-z0-9])pan(?![A-Za-z0-9])",
    re.IGNORECASE,
)

# -D<name>=<value> (name contains a secret keyword)
_D_PROP_RE = re.compile(
    rf"(-D)([A-Za-z0-9_.-]*(?:{_SECRET_NAME_CORE}|(?<![A-Za-z0-9])pan(?![A-Za-z0-9]))[A-Za-z0-9_.-]*)=([^\s'\";]+|\"[^\"]*\"|'[^']*')",
    re.IGNORECASE,
)

# key=value or key: value (non-JSON plain text / properties / query params)
_KV_RE = re.compile(
    rf"(\b[A-Za-z0-9_.-]*(?:{_SECRET_NAME_CORE}|(?<![A-Za-z0-9])pan(?![A-Za-z0-9]))[A-Za-z0-9_.-]*)"
    rf"(\s*=\s*)([^\s;&\"'<>]+|\"[^\"]*\"|'[^']*')",
    re.IGNORECASE,
)

# JSON-like "key": "value" or 'key': 'value'
_JSON_KV_RE = re.compile(
    rf"([\"'][A-Za-z0-9_.-]*(?:{_SECRET_NAME_CORE}|(?<![A-Za-z0-9])pan(?![A-Za-z0-9]))[A-Za-z0-9_.-]*[\"']\s*:\s*)"
    rf"([\"'])([^\"']*)\2",
    re.IGNORECASE,
)

# Authorization: Bearer xxx / Basic xxx
_AUTH_HEADER_RE = re.compile(
    r"(Authorization\s*:\s*(?:Bearer|Basic)\s+)([^\s,;\"']+)",
    re.IGNORECASE,
)

# JDBC URLs: user:pass@host (not matching scheme:// alone when there is no user:pass)
_JDBC_USERPASS_RE = re.compile(
    r"(jdbc:[a-zA-Z0-9:+-]+://[^/@:\s]+:)([^@/\s]+)(@)",
    re.IGNORECASE,
)
_JDBC_SLASHPASS_RE = re.compile(
    r"(jdbc:oracle:thin:[A-Za-z0-9_.$#-]+/)([^@/\s]+)(@)",
    re.IGNORECASE,
)
_GENERIC_URL_USERPASS_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://[A-Za-z0-9_.~%-]+:)([^@/\s]+)(@)",
)

# WebLogic {AES}... / {AES256}... and WebSphere {xor}...
_ENC_PREFIX_RE = re.compile(
    r"(\{(?:AES(?:256)?|xor)\})([A-Za-z0-9+/=_-]+)",
    re.IGNORECASE,
)

# 13-19 digit candidate numbers for Luhn check
_LUHN_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{13,19})(?!\d)")


def is_secret_name(name: str) -> bool:
    """Return True if a property/variable name looks like a secret."""
    if not name:
        return False
    return bool(_SECRET_NAME_RE.search(name))


def _luhn_valid(digits: str) -> bool:
    """Return True if `digits` passes the Luhn check."""
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def redact_pairs(name: str, value: Any) -> str:
    """Redact `value` if `name` is a secret name, otherwise redact embedded secrets in `value`."""
    text = "" if value is None else str(value)
    if is_secret_name(name):
        return "***"
    return redact_text(text)


def redact_text(text: str) -> str:
    """Redact secrets, credentials, encrypted tokens, and Luhn-valid card numbers from text."""
    if not text:
        return text

    out = _AUTH_HEADER_RE.sub(r"\1***", text)
    out = _ENC_PREFIX_RE.sub(r"\1***", out)
    out = _JDBC_USERPASS_RE.sub(r"\1***\3", out)
    out = _JDBC_SLASHPASS_RE.sub(r"\1***\3", out)
    out = _GENERIC_URL_USERPASS_RE.sub(r"\1***\3", out)
    out = _D_PROP_RE.sub(r"\1\2=***", out)
    out = _JSON_KV_RE.sub(r"\1\2***\2", out)

    def _mask_kv(match: re.Match[str]) -> str:
        key, sep, val = match.group(1), match.group(2), match.group(3)
        # Preserve WebLogic/WebSphere encrypted prefix if present inside the value
        enc = _ENC_PREFIX_RE.match(val)
        if enc:
            return f"{key}{sep}{enc.group(1)}***"
        if val.startswith('"') and val.endswith('"'):
            return f'{key}{sep}"***"'
        if val.startswith("'") and val.endswith("'"):
            return f"{key}{sep}'***'"
        return f"{key}{sep}***"

    out = _KV_RE.sub(_mask_kv, out)

    def _mask_luhn(match: re.Match[str]) -> str:
        digits = match.group(1)
        if _luhn_valid(digits):
            return "****" + digits[-4:]
        return digits

    out = _LUHN_CANDIDATE_RE.sub(_mask_luhn, out)
    return out
