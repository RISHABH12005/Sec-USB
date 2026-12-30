"""Best-effort append-only security event log.

Events are redacted: passwords, file contents, and full filenames are never
recorded.  Only counts, sizes, outcomes and coarse reasons are logged, so the
log can help answer "what happened to this vault" without exposing user data.

The log lives next to other per-user application state (``%LOCALAPPDATA%`` on
Windows) and rotates once it exceeds a few megabytes.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

_lock = threading.Lock()
_enabled = True
_log_path: Path | None = None

_ALLOWED_FIELDS = {
    "outcome",
    "count",
    "size",
    "reason",
    "entry_count",
    "kdf_n",
    "kdf_r",
    "kdf_p",
    "vault_format",
    "read_only",
    "renamed",
    "skipped",
    "minutes",
}


def configure(
    *,
    enabled: bool = True,
    path: str | os.PathLike[str] | None = None,
) -> None:
    """Enable/disable auditing and optionally override the log path."""
    global _enabled, _log_path
    _enabled = enabled
    _log_path = Path(path) if path is not None else _default_path()


def _default_path() -> Path:
    windows = os.name == "nt"
    base = os.environ.get("LOCALAPPDATA" if windows else "XDG_STATE_HOME")
    if base and Path(base).is_absolute():
        root = Path(base)
    else:
        root = Path.home() / ("AppData/Local" if windows else ".local/state")
    return root / "SecureUSB" / "audit.log"


def log_event(event: str, **fields) -> None:
    """Write one redacted JSON-lines event, best effort (never raises)."""
    if not _enabled or _log_path is None:
        return

    safe = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": event,
    }
    for key, value in fields.items():
        if key not in _ALLOWED_FIELDS:
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            safe[key] = value

    line = json.dumps(safe, ensure_ascii=False)
    try:
        parent = _log_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        if _log_path.exists() and _log_path.stat().st_size > 2 * 1024 * 1024:
            backup = _log_path.with_name(_log_path.name + ".1")
            _log_path.replace(backup)
        with open(_log_path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        pass
