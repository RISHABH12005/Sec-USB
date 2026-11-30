"""Local, non-secret view state: favourites, recents and preferences.

This state lives outside the vault, in the user's local application data
folder.  It never stores passwords, file contents or decrypted data, and it
must remain optional: if the file is unreadable or corrupt the app simply
starts with empty state.  Keys are derived by hashing the vault path so the
state file does not reveal where vaults are stored.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

STATE_VERSION = 1
MAX_RECENT = 50
MAX_FAVORITES = 500


def default_state_path() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        root = Path(base) if base else Path.home() / "AppData" / "Local"
    else:
        base = os.environ.get("XDG_STATE_HOME")
        root = Path(base) if base else Path.home() / ".local" / "state"
    return root / "SecureVault" / "state.json"


_state_path = default_state_path()
_lock = threading.RLock()
_cache: dict[str, Any] | None = None


def configure(path: str | os.PathLike[str] | None = None) -> None:
    """Point the library at a specific state file (used by tests)."""
    global _state_path, _cache
    with _lock:
        _state_path = Path(path) if path is not None else default_state_path()
        _cache = None


def state_path() -> Path:
    return _state_path


def vault_key(vault_path: str | os.PathLike[str]) -> str:
    """Return a stable, non-reversible identifier for a vault file."""
    normalised = os.path.normcase(os.path.abspath(str(vault_path)))
    return hashlib.sha256(normalised.encode("utf-8")).hexdigest()[:32]


def _empty_state() -> dict[str, Any]:
    return {"version": STATE_VERSION, "vaults": {}, "settings": {}}


def _sanitise(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return _empty_state()
    vaults = raw.get("vaults")
    settings = raw.get("settings")
    clean = _empty_state()
    if isinstance(vaults, dict):
        for key, bucket in vaults.items():
            if not isinstance(key, str) or not isinstance(bucket, dict):
                continue
            favourites = [
                item
                for item in bucket.get("favorites", [])
                if isinstance(item, str) and item
            ]
            recent = [
                item
                for item in bucket.get("recent", [])
                if isinstance(item, dict)
                and isinstance(item.get("path"), str)
                and item["path"]
            ]
            clean["vaults"][key] = {
                "favorites": favourites[:MAX_FAVORITES],
                "recent": recent[:MAX_RECENT],
            }
    if isinstance(settings, dict):
        clean["settings"] = {
            key: value
            for key, value in settings.items()
            if isinstance(key, str)
            and isinstance(value, (str, int, float, bool))
        }
    return clean


def load() -> dict[str, Any]:
    global _cache
    with _lock:
        if _cache is not None:
            return _cache
        try:
            with open(_state_path, encoding="utf-8") as handle:
                _cache = _sanitise(json.load(handle))
        except (OSError, ValueError):
            _cache = _empty_state()
        return _cache


def save() -> None:
    with _lock:
        state = _cache if _cache is not None else _empty_state()
        _state_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(_state_path.parent, 0o700)
        except OSError:
            pass
        descriptor, temporary = tempfile.mkstemp(
            prefix="state-", suffix=".tmp", dir=_state_path.parent
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(state, handle, ensure_ascii=False, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, _state_path)
            try:
                os.chmod(_state_path, 0o600)
            except OSError:
                pass
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise


def _bucket(vault: str, create: bool) -> dict[str, Any]:
    state = load()
    key = vault_key(vault)
    bucket = state["vaults"].get(key)
    if bucket is None and create:
        bucket = {"favorites": [], "recent": []}
        state["vaults"][key] = bucket
    return bucket or {"favorites": [], "recent": []}


def get_favorites(vault: str) -> list[str]:
    with _lock:
        return list(_bucket(vault, create=False)["favorites"])


def is_favorite(vault: str, vault_path: str) -> bool:
    with _lock:
        return vault_path in _bucket(vault, create=False)["favorites"]


def toggle_favorite(vault: str, vault_path: str) -> bool:
    """Add or remove a favourite and return True when it is now a favourite."""
    with _lock:
        bucket = _bucket(vault, create=True)
        favourites = bucket["favorites"]
        if vault_path in favourites:
            favourites.remove(vault_path)
            favourite = False
        else:
            favourites.insert(0, vault_path)
            del favourites[MAX_FAVORITES:]
            favourite = True
        save()
        return favourite


def clear_favorites(vault: str) -> None:
    with _lock:
        bucket = _bucket(vault, create=True)
        bucket["favorites"] = []
        save()


def get_recent(vault: str) -> list[str]:
    with _lock:
        entries = _bucket(vault, create=False)["recent"]
        return [entry["path"] for entry in entries]


def record_recent(vault: str, vault_path: str) -> None:
    with _lock:
        bucket = _bucket(vault, create=True)
        entries = [
            entry for entry in bucket["recent"] if entry.get("path") != vault_path
        ]
        entries.insert(0, {"path": vault_path, "at": int(time.time())})
        bucket["recent"] = entries[:MAX_RECENT]
        save()


def clear_recent(vault: str) -> None:
    with _lock:
        bucket = _bucket(vault, create=True)
        bucket["recent"] = []
        save()


def forget_vault(vault: str) -> None:
    with _lock:
        state = load()
        state["vaults"].pop(vault_key(vault), None)
        save()


def get_setting(key: str, default: Any = None) -> Any:
    with _lock:
        return load()["settings"].get(key, default)


def set_setting(key: str, value: Any) -> None:
    if not isinstance(value, (str, int, float, bool)):
        raise TypeError("Only scalar settings can be stored.")
    with _lock:
        load()["settings"][key] = value
        save()
