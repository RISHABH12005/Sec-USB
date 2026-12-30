"""Stage a complete export on its destination volume before publishing files."""

from __future__ import annotations

import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .errors import FileOperationError, SecureUSBError
from .filenames import safe_vault_destination


def _identity(path: Path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise FileOperationError("An export target is not a regular file.")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


@dataclass
class _Output:
    staged: Path
    target: Path
    previous: Path
    original: tuple | None
    published: tuple | None = None

    def publish(self):
        if _identity(self.target) != self.original:
            raise FileOperationError("An export target changed. Choose a fresh folder and retry.")
        if self.original is not None:
            # Keep the original inode and permissions. Prefer hard links so
            # the destination remains present through the atomic replacement.
            try:
                os.link(self.target, self.previous)
            except OSError:
                # FAT and exFAT do not support hard links.
                os.replace(self.target, self.previous)
        if self.original is None or not self.target.exists():
            # Reserve without clobbering a file created by another process.
            with self.target.open("xb"):
                self.published = _identity(self.target)
        new = _identity(self.staged)
        try:
            os.replace(self.staged, self.target)
        finally:
            if not self.staged.exists():
                self.published = new

    def undo(self):
        if self.published is None and not self.previous.exists():
            return
        current = _identity(self.target)
        if current == self.original:
            return
        if current != self.published:
            raise FileOperationError("An export target changed during rollback.")
        if self.original is not None:
            if _identity(self.previous) != self.original:
                raise FileOperationError("The original export target is unavailable.")
            os.replace(self.previous, self.target)
        elif self.published is not None:
            self.target.unlink()


class ExportBatch:
    """Per-file atomic replacement with rollback for a handled batch failure."""

    def __init__(self, root: Path, vault: Path):
        self.root = root.resolve(strict=True)
        self.vault = vault
        self.stage = Path(tempfile.mkdtemp(prefix=".secusb-export-", dir=self.root))
        self.outputs: list[_Output] = []
        self.directories: dict[Path, None] = {}
        self.recovery_dirs: set[Path] = set()
        self.created: list[Path] = []
        self.saved: set[Path] = set()
        self.attempted: list[_Output] = []

    def __enter__(self):
        return self

    def directory(self, path: Path):
        parent = self.root
        for part in path.relative_to(self.root).parts:
            parent = parent / part
            self.directories[parent] = None

    def prepare(self, path: Path, overwrite: bool) -> Path:
        original = _identity(path)
        if original is not None:
            if not overwrite:
                raise FileExistsError(path)
            if path.samefile(self.vault):
                raise FileOperationError("Choose a destination outside the open vault file.")
        index = str(len(self.outputs))
        previous = self.stage / "previous" / path.relative_to(self.root)
        if original is not None:
            previous.parent.mkdir(parents=True, exist_ok=True)
            parent = previous.parent
            while parent != self.stage:
                self.recovery_dirs.add(parent)
                parent = parent.parent
        output = _Output(self.stage / index, path, previous, original)
        self.outputs.append(output)
        self.saved.add(path)
        self.directory(path.parent)
        return output.staged

    def _check(self, path: Path):
        name = path.relative_to(self.root).as_posix()
        if safe_vault_destination(self.root, name) != path:
            raise FileOperationError("An export location changed.")

    def publish(self):
        for path in self.directories:
            self._check(path)
            if not path.exists():
                path.mkdir()
                self.created.append(path)
            elif not path.is_dir():
                raise NotADirectoryError(path)
        for output in self.outputs:
            self._check(output.target)
            self.attempted.append(output)
            output.publish()

    def __exit__(self, exc_type, exc, tb):
        failed = False
        if exc_type is not None:
            for output in reversed(self.attempted):
                try:
                    self._check(output.target)
                    output.undo()
                except (OSError, SecureUSBError):
                    failed = True
            for directory in reversed(self.created):
                try:
                    self._check(directory)
                    directory.rmdir()  # Never remove someone else's files.
                except (OSError, SecureUSBError):
                    failed = True
        # Never recursively remove the stage or discard an unrestored original.
        for output in self.outputs:
            try:
                output.staged.unlink(missing_ok=True)
                if not failed:
                    output.previous.unlink(missing_ok=True)
            except OSError:
                failed = True
        if not failed:
            try:
                for directory in sorted(
                    self.recovery_dirs, key=lambda p: len(p.parts), reverse=True
                ):
                    directory.rmdir()
                self.stage.rmdir()
            except OSError:
                failed = True
        if failed:
            raise FileOperationError(
                f"Export cleanup was incomplete. Check the destination and preserve "
                f"{self.stage} for recovery. It may contain unencrypted files."
            ) from exc
