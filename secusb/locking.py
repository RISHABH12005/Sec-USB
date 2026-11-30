"""Cross-process locking for vault updates.

Two copies of the app (or one app and a script) must not read-modify-write the
same vault at the same time: the later writer would silently discard the
earlier writer's changes.  Each vault gets a lock file named after a hash of
its resolved path.  The lock is advisory, but every update path in this app
takes it, so cooperating processes cannot lose an update.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .errors import VaultBusyError

if os.name == "nt":  # pragma: no cover - platform split
    import msvcrt
else:  # pragma: no cover - platform split
    import fcntl

LOCK_DIRECTORY = "SecureUSB-locks"
_BUSY_MESSAGE = (
    "Another instance of SecureUSB is already changing this vault. "
    "Close it or try again."
)

_guard = threading.Lock()
_held: set[str] = set()


@contextmanager
def vault_lock(path: str | os.PathLike[str]) -> Iterator[None]:
    """Exclusively lock one vault for the duration of a read-modify-write."""
    key = _vault_key(path)
    _register(key)
    fd = -1
    try:
        lock_path = _lock_path(key)
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        _acquire(fd)
        try:
            yield
        finally:
            _release(fd)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        _unregister(key)


def _vault_key(path: str | os.PathLike[str]) -> str:
    try:
        resolved = Path(path).resolve()
    except OSError:
        resolved = Path(path).absolute()
    normalised = os.path.normcase(str(resolved))
    return hashlib.sha256(normalised.encode("utf-8")).hexdigest()[:32]


def _lock_path(key: str) -> Path:
    directory = Path(tempfile.gettempdir()) / LOCK_DIRECTORY
    directory.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    return directory / f"{key}.lock"


def _register(key: str) -> None:
    with _guard:
        if key in _held:
            raise VaultBusyError(_BUSY_MESSAGE)
        _held.add(key)


def _unregister(key: str) -> None:
    with _guard:
        _held.discard(key)


def _acquire(fd: int) -> None:
    if os.name == "nt":  # pragma: no cover - Windows only
        try:
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise VaultBusyError(_BUSY_MESSAGE) from exc
    else:  # pragma: no cover - POSIX only
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise VaultBusyError(_BUSY_MESSAGE) from exc


def _release(fd: int) -> None:
    try:
        if os.name == "nt":  # pragma: no cover - Windows only
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover - POSIX only
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
