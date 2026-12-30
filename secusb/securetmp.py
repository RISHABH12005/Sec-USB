"""Private scratch space for decrypted vault payloads.

Decrypted zips are sensitive: they contain the user's files in the clear.
They must never be written directly into a shared temporary directory, where
another local account could list or open them.  This module keeps them in a
per-process directory created with owner-only permissions and removes stale
directories left behind by crashed runs.

The files themselves are still short-lived: callers delete them as soon as the
operation finishes.  This module only narrows the exposure window and the set
of accounts that can reach the files while they exist.
"""

from __future__ import annotations

import os
import stat
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

SCRATCH_PREFIX = "SecureUSB-scratch-"
SCRATCH_MAX_AGE = 24 * 60 * 60
_PAYLOAD_PREFIXES = tuple(
    f"{app}-{kind}-"
    for app in ("secusb", "secureusb")
    for kind in ("empty", "payload", "new", "verify")
)

_directory: Path | None = None


def private_dir() -> Path:
    """Return this process's private scratch directory, creating it if needed."""
    global _directory
    if _directory is not None:
        try:
            if plain_directory(_directory):
                return _directory
        except OSError:
            pass
    path = Path(tempfile.mkdtemp(prefix=SCRATCH_PREFIX))
    _restrict(path, 0o700)
    _directory = path
    return path


def make_temp_file(prefix: str, suffix: str = "") -> tuple[int, str]:
    """Create an owner-only file inside the private scratch directory.

    Returns the open file descriptor and its path, mirroring
    :func:`tempfile.mkstemp`.  The caller owns the descriptor and the file.
    """
    fd, path = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=str(private_dir()))
    _restrict(Path(path), 0o600)
    return fd, path


def cleanup_stale_dirs(
    temp_root: str | os.PathLike[str] | None = None,
    *,
    older_than_seconds: float = SCRATCH_MAX_AGE,
) -> tuple[int, int]:
    """Best-effort removal of scratch directories from crashed runs.

    Only directories created by this app, older than the threshold, and
    containing only regular files are touched.  Symlinks are never followed.
    Returns ``(removed_files, failures)``.
    """
    return cleanup_directories(temp_root, SCRATCH_PREFIX, older_than_seconds, is_payload_file)


def is_payload_file(path: Path) -> bool:
    return path.suffix == ".zip" and path.name.startswith(_PAYLOAD_PREFIXES)


def _plain(info: os.stat_result) -> bool:
    return not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def plain_directory(path: Path) -> bool:
    """Inspect the entry itself. Windows junctions can report is_symlink() == False."""
    info = path.lstat()
    return stat.S_ISDIR(info.st_mode) and _plain(info)


def plain_file(path: Path) -> bool:
    info = path.lstat()
    return stat.S_ISREG(info.st_mode) and _plain(info)


def cleanup_directories(
    temp_root: str | os.PathLike[str] | None,
    prefix: str,
    older_than_seconds: float,
    matches: Callable[[Path], bool],
) -> tuple[int, int]:
    """Ignore unrelated entries even if their parent shares our temp prefix."""
    root = Path(temp_root) if temp_root is not None else Path(tempfile.gettempdir())
    cutoff = time.time() - older_than_seconds
    removed = failures = 0
    try:
        if not plain_directory(root):
            return (0, 0)
        candidates = list(root.glob(f"{prefix}*"))
    except OSError:
        return (0, 1)
    for directory in candidates:
        try:
            if not plain_directory(directory) or directory.lstat().st_mtime > cutoff:
                continue
            if directory == _directory:
                continue
            children = list(directory.iterdir())
            if not children and (
                prefix != SCRATCH_PREFIX or len(directory.name) != len(prefix) + 8
            ):
                continue
            for child in children:
                try:
                    if matches(child) and plain_file(child) and child.lstat().st_mtime <= cutoff:
                        child.unlink()
                        removed += 1
                except OSError:
                    failures += 1
            if not any(directory.iterdir()):
                directory.rmdir()
        except OSError:
            failures += 1
    return (removed, failures)


def _restrict(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass
