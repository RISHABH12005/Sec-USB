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
from collections.abc import Iterable
from pathlib import Path
from typing import Any

STATE_VERSION = 2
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
_known_names: dict[str, dict[str, str]] = {}
_recents: dict[str, list[str]] = {}
_cache: dict[str, Any] | None = None


def configure(path: str | os.PathLike[str] | None = None) -> None:
    """Point the library at a specific state file (used by tests)."""
    global _state_path, _cache
    with _lock:
        _state_path = Path(path) if path is not None else default_state_path()
        _cache = None
        _recents.clear()
        _known_names.clear()


def state_path() -> Path:
    return _state_path


def vault_key(vault_path: str | os.PathLike[str]) -> str:
    """Return a stable, non-reversible identifier for a vault file."""
    normalised = os.path.normcase(os.path.abspath(str(vault_path)))
    return hashlib.sha256(normalised.encode("utf-8")).hexdigest()[:32]


def _empty_state() -> dict[str, Any]:
    return {"version": STATE_VERSION, "vaults": {}, "settings": {}}


def _favorite_id(key: str, name: str) -> str:
    """Scope an entry fingerprint to its vault. Predictable names remain guessable."""
    return hashlib.sha256(f"{key}\\0{name}".encode("utf-8", "surrogatepass")).hexdigest()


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
            values = bucket.get("favorite_ids")
            if isinstance(values, list):
                ids = [
                    item for item in values if isinstance(item, str) and len(item) == 64
                    and all(c in "0123456789abcdef" for c in item)
                ]
            else:
                legacy = bucket.get("favorites", [])
                if not isinstance(legacy, list):
                    continue
                ids = [
                    _favorite_id(key, name) for name in legacy if isinstance(name, str) and name
                ]
            clean["vaults"][key] = {"favorite_ids": ids[:MAX_FAVORITES]}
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


def migrate_legacy_state() -> bool:
    """After unlock, atomically replace recognized v1 preferences only."""
    global _cache
    with _lock:
        if not _state_path.is_file() or _state_path.is_symlink():
            return True
        try:
            with _state_path.open(encoding="utf-8") as handle:
                raw = json.load(handle)
            if not isinstance(raw, dict) or raw.get("version", 1) != 1:
                return True
            if not isinstance(raw.get("vaults"), dict):
                return True
            _cache = _sanitise(raw)
            save()
        except (OSError, ValueError):
            return False
        return True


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
        bucket = {"favorite_ids": []}
        state["vaults"][key] = bucket
    return bucket or {"favorite_ids": []}


def get_favorites(vault: str, candidates: Iterable[str] = ()) -> list[str]:
    with _lock:
        key = vault_key(vault)
        ids = _bucket(vault, create=False)["favorite_ids"]
        if not ids:
            return []
        names = dict(_known_names.get(key, {}))
        names.update((_favorite_id(key, name), name) for name in candidates)
        return [names[item] for item in ids if item in names]


def is_favorite(vault: str, vault_path: str) -> bool:
    with _lock:
        item = _favorite_id(vault_key(vault), vault_path)
        return item in _bucket(vault, create=False)["favorite_ids"]


def toggle_favorite(vault: str, vault_path: str) -> bool:
    """Add or remove a favourite and return True when it is now a favourite."""
    with _lock:
        key = vault_key(vault)
        item = _favorite_id(key, vault_path)
        ids = _bucket(vault, create=True)["favorite_ids"]
        names = _known_names.setdefault(key, {})
        if item in ids:
            ids.remove(item)
            names.pop(item, None)
            favorite = False
        else:
            ids.insert(0, item)
            names[item] = vault_path
            if len(ids) > MAX_FAVORITES:
                names.pop(ids.pop(), None)
            favorite = True
        save()
        return favorite


def clear_favorites(vault: str) -> None:
    with _lock:
        _bucket(vault, create=True)["favorite_ids"] = []
        _known_names.pop(vault_key(vault), None)
        save()


def end_session(vault: str) -> None:
    with _lock:
        _known_names.pop(vault_key(vault), None)
        clear_recent(vault)


def get_recent(vault: str) -> list[str]:
    with _lock:
        return list(_recents.get(vault_key(vault), []))


def record_recent(vault: str, vault_path: str) -> None:
    record_activity(vault, [vault_path])


def record_activity(vault: str, paths: list[str]) -> None:
    """Keep entry names in memory only, newest first."""
    with _lock:
        key = vault_key(vault)
        names = paths[-MAX_RECENT:][::-1] + _recents.get(key, [])
        _recents[key] = list(dict.fromkeys(names))[:MAX_RECENT]


def clear_recent(vault: str) -> None:
    with _lock:
        _recents.pop(vault_key(vault), None)


def forget_vault(vault: str) -> None:
    with _lock:
        state = load()
        end_session(vault)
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
