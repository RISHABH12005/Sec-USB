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
import tempfile
import time
from pathlib import Path

SCRATCH_PREFIX = "SecureUSB-scratch-"
SCRATCH_MAX_AGE = 24 * 60 * 60

_directory: Path | None = None


def private_dir() -> Path:
    """Return this process's private scratch directory, creating it if needed."""
    global _directory
    if _directory is not None:
        try:
            if _directory.is_dir() and not _directory.is_symlink():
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
    root = Path(temp_root) if temp_root is not None else Path(tempfile.gettempdir())
    now = time.time()
    removed = 0
    failures = 0
    try:
        candidates = list(root.glob(f"{SCRATCH_PREFIX}*"))
    except OSError:
        return (0, 1)

    for directory in candidates:
        try:
            if directory.is_symlink() or not directory.is_dir():
                continue
            if now - directory.stat().st_mtime < older_than_seconds:
                continue
            for child in directory.iterdir():
                try:
                    if child.is_symlink() or not child.is_file():
                        continue
                    if now - child.stat().st_mtime >= older_than_seconds:
                        child.unlink()
                        removed += 1
                except OSError:
                    failures += 1
            try:
                directory.rmdir()
            except OSError:
                failures += 1
        except OSError:
            failures += 1
    return (removed, failures)


def _restrict(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass
