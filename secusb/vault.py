"""High-level vault operations.

A vault is one encrypted file that contains a zip archive of flat filenames.
Every change follows the same safe sequence:

1. decrypt to a private temporary zip and verify the vault did not change;
2. build and validate the new archive in a temporary file;
3. check free space for the atomic update and, for deletions, a backup;
4. before deleting, copy the current encrypted vault to a unique backup and
   verify it; adds and renames do not create automatic backups;
5. encrypt the new archive to a temporary file, fsync it, and atomically
   replace the vault.

If any step fails before the atomic replace, the original vault is untouched.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import stat
import struct
import tempfile
import threading
import time
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import crypto, securetmp
from .errors import (
    BackupError,
    DuplicateNameError,
    InsufficientSpaceError,
    InvalidFilenameError,
    PasswordPolicyError,
    ReadOnlyError,
    SecureUSBError,
    UnknownFileError,
    VaultChangedError,
    VaultFormatError,
    VaultLockedError,
    VaultTooLargeError,
)
from .filenames import (
    folder_entry_name,
    is_vault_under,
    normalize_vault_path,
    numbered_destination,
    safe_vault_destination,
    sanitize_filename,
    unique_vault_path,
    validate_vault_path_segments,
    vault_join,
    vault_name_key,
    vault_parent,
)
from .locking import vault_lock

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 1024
MIN_PASSWORD_BYTES = 1
MAX_PASSWORD_BYTES = MAX_PASSWORD_LENGTH * 4

CHUNK_SIZE = 1024 * 1024
BACKUP_PREFIX = ".backup-"
MAX_ENTRIES = 10_000

# Keep under the FAT32 single-file limit (4 GiB - 1 byte) with room for
# filesystem overhead.  Vaults on exFAT/NTFS can still be up to this limit.
MAX_VAULT_BYTES = 4 * 1024**3 - 64 * 1024**2
MAX_TOTAL_PLAINTEXT_BYTES = MAX_VAULT_BYTES
FREE_SPACE_MARGIN = 16 * 1024 * 1024

# Replaced in tests to simulate a failed atomic rename.
ATOMIC_REPLACE = os.replace

# Temporary plaintext artifacts that can survive a crash or power loss.
# They are removed on startup once they are old enough not to belong to a
# concurrent instance.
STALE_PAYLOAD_PREFIXES = (
    "secusb-payload-",
    "secusb-new-",
    "secusb-empty-",
    # Legacy prefixes remain eligible for cleanup after an upgrade.
    "secureusb-payload-",
    "secureusb-new-",
    "secureusb-empty-",
)
STALE_PAYLOAD_MAX_AGE = 24 * 60 * 60


@dataclass(frozen=True)
class VaultEntry:
    name: str
    size: int
    is_dir: bool = False


@dataclass
class AddResult:
    added: list[str] = field(default_factory=list)
    renamed: list[tuple[str, str]] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    total_bytes: int = 0
    backup: Path | None = None
    folders_added: int = 0


@dataclass
class ExtractResult:
    written: list[Path] = field(default_factory=list)
    renamed: list[tuple[str, str]] = field(default_factory=list)
    total_bytes: int = 0
    files: list[str] = field(default_factory=list)


@dataclass
class DeleteResult:
    removed: list[str] = field(default_factory=list)
    backup: Path | None = None


@dataclass(frozen=True)
class VerifyResult:
    """Outcome of authenticating and inspecting a vault or backup."""

    path: Path
    header: crypto.VaultHeader
    entries: tuple[VaultEntry, ...]

    @property
    def file_count(self) -> int:
        return sum(1 for entry in self.entries if not entry.is_dir)

    @property
    def dir_count(self) -> int:
        return sum(1 for entry in self.entries if entry.is_dir)

    @property
    def total_bytes(self) -> int:
        return sum(entry.size for entry in self.entries)


class VaultSession:
    """An unlocked vault.  Call :meth:`lock` when finished.

    The password is held as a mutable byte buffer so it can be overwritten on
    lock.  Python strings created by the GUI cannot be wiped reliably; the GUI
    therefore avoids retaining them beyond the unlock call.
    """

    def __init__(
        self,
        path: Path,
        password: bytearray,
        header: crypto.VaultHeader,
        entries: dict[str, VaultEntry],
        signature: tuple[int, int, bytes],
    ) -> None:
        self._path = path
        self._password: bytearray | None = password
        self._header: crypto.VaultHeader | None = header
        self._entries: dict[str, VaultEntry] = dict(entries)
        self._signature = signature
        self._lock = threading.RLock()
        self._params = crypto.ScryptParams(n=header.n, r=header.r, p=header.p)
        self._read_only = False

    # ------------------------------------------------------------------ state

    @property
    def path(self) -> Path:
        return self._path

    @property
    def unlocked(self) -> bool:
        return self._password is not None

    @property
    def read_only(self) -> bool:
        return self._read_only

    def set_read_only(self, read_only: bool) -> None:
        """Lock changes to the vault (or unlock them again)."""
        with self._lock:
            self._read_only = bool(read_only)

    @property
    def header(self) -> crypto.VaultHeader | None:
        return self._header

    @property
    def is_legacy(self) -> bool:
        return bool(self._header and self._header.is_legacy)

    @property
    def kdf_params(self) -> crypto.ScryptParams:
        return self._params

    def list_entries(self, *, include_dirs: bool = True) -> list[VaultEntry]:
        """Return entries, folders first when ``include_dirs`` is true."""
        with self._lock:
            self._ensure_unlocked()
            entries = [
                entry
                for entry in self._entries.values()
                if include_dirs or not entry.is_dir
            ]
            return sorted(
                entries, key=lambda entry: (entry.is_dir, vault_name_key(entry.name))
            )

    def list_files(self) -> list[VaultEntry]:
        """Return non-folder entries (backward-compatible name)."""
        return self.list_entries(include_dirs=False)

    def ensure_current(self) -> None:
        with self._lock:
            self._ensure_unlocked()
            self._verify_unchanged()

    def lock(self) -> None:
        with self._lock:
            if self._password is not None:
                _wipe(self._password)
            self._password = None
            self._entries.clear()
            self._signature = None
            self._header = None

    # ------------------------------------------------------------- lifecycle

    @classmethod
    def create(
        cls,
        path: str | os.PathLike[str],
        password: str,
        *,
        params: crypto.ScryptParams | None = None,
    ) -> VaultSession:
        """Create a new vault and return it unlocked.

        Raises:
            PasswordPolicyError: password shorter than 12 characters.
            FileExistsError: the destination already exists (never overwritten).
        """
        vault_path = Path(path)
        validate_new_password(password)
        with vault_lock(vault_path):
            return cls._create_locked(vault_path, password, params=params)

    @classmethod
    def _create_locked(
        cls,
        vault_path: Path,
        password: str,
        *,
        params: crypto.ScryptParams | None = None,
    ) -> VaultSession:
        if vault_path.exists():
            raise FileExistsError(
                f"A file already exists at {vault_path.name!r}; refusing to overwrite it."
            )
        if not vault_path.parent.is_dir():
            raise FileNotFoundError(
                f"The folder {str(vault_path.parent)!r} does not exist."
            )

        password_bytes = _password_to_bytes(password)
        zip_fd, zip_path = securetmp.make_temp_file(prefix="secusb-empty-", suffix=".zip")
        os.close(zip_fd)
        tmp_fd, tmp_path = tempfile.mkstemp(
            prefix=f".{vault_path.name}.tmp-", dir=str(vault_path.parent)
        )
        os.close(tmp_fd)
        reserved = False
        try:
            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED):
                pass
            chosen_params = params or crypto.DEFAULT_KDF
            with open(zip_path, "rb") as src, open(tmp_path, "wb") as dst:
                crypto.encrypt_stream(src, dst, password_bytes, params=chosen_params)
                dst.flush()
                os.fsync(dst.fileno())

            # Reserve the final name exclusively, then atomically replace the
            # empty reservation.  Another process cannot silently be overwritten.
            try:
                fd = os.open(vault_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError as exc:
                raise FileExistsError(
                    f"A file already exists at {vault_path.name!r}; refusing to overwrite it."
                ) from exc
            os.close(fd)
            reserved = True
            ATOMIC_REPLACE(tmp_path, str(vault_path))
            tmp_path = ""

            header = crypto.read_header(vault_path)
            signature = _signature(vault_path)
            # Ownership of password_bytes moves to the returned session.
            return cls(vault_path, password_bytes, header, {}, signature)
        except BaseException:
            _wipe(password_bytes)
            if reserved:
                try:
                    if vault_path.exists() and vault_path.stat().st_size == 0:
                        vault_path.unlink()
                except OSError:
                    pass
            raise
        finally:
            _remove_quietly(zip_path)
            if tmp_path:
                _remove_quietly(tmp_path)

    @classmethod
    def unlock(
        cls,
        path: str | os.PathLike[str],
        password: str | bytes | bytearray,
    ) -> VaultSession:
        vault_path = Path(path)
        if not vault_path.exists():
            raise FileNotFoundError(f"Vault file not found: {vault_path}")
        if not vault_path.is_file():
            raise VaultFormatError("The selected path is not a file.")
        try:
            size = vault_path.stat().st_size
        except OSError as exc:
            raise VaultFormatError("The vault file could not be read.") from exc
        if size == 0:
            raise VaultFormatError(
                "The vault file is empty or incomplete (was a write interrupted?)."
            )
        if size > MAX_VAULT_BYTES:
            raise VaultFormatError(
                "The vault is larger than the supported maximum size of this app."
            )

        password_bytes = _password_to_bytes(password)
        payload_fd = None
        payload_path = ""
        try:
            header = crypto.read_header(vault_path)
            signature = _signature(vault_path)
            payload_fd, payload_path = securetmp.make_temp_file(
                prefix="secusb-payload-", suffix=".zip"
            )
            os.close(payload_fd)
            payload_fd = None
            _restrict_file(payload_path)
            with open(vault_path, "rb") as src, open(payload_path, "wb") as dst:
                crypto.decrypt_stream(src, dst, password_bytes)
            if _signature(vault_path) != signature:
                raise VaultChangedError(
                    "The vault file changed while it was being unlocked. Try again."
                )
            entries = _read_entries(payload_path)
            return cls(vault_path, password_bytes, header, entries, signature)
        except BaseException:
            _wipe(password_bytes)
            raise
        finally:
            if payload_fd is not None:
                try:
                    os.close(payload_fd)
                except OSError:
                    pass
            if payload_path:
                _remove_quietly(payload_path)

    # ------------------------------------------------------------- operations

    def add_files(
        self,
        paths: Iterable[str | os.PathLike[str]],
        *,
        folder: str = "",
        allow_rename: bool = True,
    ) -> AddResult:
        with vault_lock(self._path), self._lock:
            self._ensure_unlocked()
            self._verify_unchanged()
            pairs: list[tuple[Path, str, int]] = []
            skipped: list[tuple[str, str]] = []
            vault_resolved = _try_resolve(self._path)
            for raw in paths:
                source = Path(raw)
                if _is_link(source):
                    skipped.append((str(source), "Link or inaccessible file."))
                    continue
                if vault_resolved is not None and _try_resolve(source) == vault_resolved:
                    skipped.append((str(source), "That is the vault file itself."))
                    continue
                if not source.is_file():
                    skipped.append((str(source), "Not a regular file."))
                    continue
                try:
                    size = source.stat().st_size
                except OSError as exc:
                    skipped.append((str(source), f"Could not read the file: {exc}"))
                    continue
                if size > MAX_VAULT_BYTES:
                    raise VaultTooLargeError(
                        f"{source.name!r} is larger than the supported vault size."
                    )
                pairs.append((source, source.name, size))
            return self._add_prepared(
                pairs, folder=folder, skipped=skipped, allow_rename=allow_rename
            )

    def add_tree(
        self, root: str | os.PathLike[str], *, folder: str = "", allow_rename: bool = True
    ) -> AddResult:
        """Import every file under ``root`` (symlinks skipped) into ``folder``."""
        with vault_lock(self._path), self._lock:
            self._ensure_unlocked()
            self._verify_unchanged()
            root_path = Path(root)
            if _is_link(root_path) or not root_path.is_dir():
                raise SecureUSBError(
                    "Select an existing folder that is not a link."
                )
            pairs: list[tuple[Path, str, int]] = []
            skipped: list[tuple[str, str]] = []
            vault_resolved = _try_resolve(self._path)
            directories: dict[str, int] = {}
            for dirpath, dirnames, filenames in os.walk(
                root_path, followlinks=False
            ):
                current = Path(dirpath)
                if current != root_path:
                    rel = validate_vault_path_segments(current.relative_to(root_path).as_posix())
                    directories[vault_join(folder, rel)] = int(current.stat().st_mtime)
                if len(directories) + len(pairs) > MAX_ENTRIES:
                    raise VaultTooLargeError("Too many entries in this folder.")
                dirnames[:] = [
                    name
                    for name in dirnames
                    if not _is_link(Path(dirpath) / name)
                ]
                for name in filenames:
                    source = Path(dirpath) / name
                    if _is_link(source) or not source.is_file():
                        continue
                    if vault_resolved is not None and _try_resolve(source) == vault_resolved:
                        skipped.append((str(source), "That is the vault file itself."))
                        continue
                    try:
                        size = source.stat().st_size
                    except OSError as exc:
                        skipped.append((str(source), f"Could not read the file: {exc}"))
                        continue
                    if size > MAX_VAULT_BYTES:
                        raise VaultTooLargeError(
                            f"{source.name!r} is larger than the supported vault size."
                        )
                    rel = source.relative_to(root_path).as_posix()
                    pairs.append((source, rel, size))
                    if len(directories) + len(pairs) > MAX_ENTRIES:
                        raise VaultTooLargeError("Too many entries in this folder.")
            if not pairs and not directories and not skipped:
                # An empty selection root has no children to represent it.
                leaf = validate_vault_path_segments(root_path.name)
                directories[vault_join(folder, leaf)] = int(root_path.stat().st_mtime)
            return self._add_prepared(
                pairs, folder=folder, preserve_subfolders=True, skipped=skipped,
                allow_rename=allow_rename, directories=directories,
            )

    def _add_prepared(
        self,
        pairs: list[tuple[Path, str, int]],
        *,
        folder: str,
        allow_rename: bool,
        directories: dict[str, int] | None = None,
        preserve_subfolders: bool = False,
        skipped: list[tuple[str, str]],
    ) -> AddResult:
        taken = {vault_name_key(name) for name in self._entries}
        prepared: list[tuple[Path, str, int]] = []
        renamed: list[tuple[str, str]] = []
        total_new = 0

        for source, arcname, size in pairs:
            if preserve_subfolders:
                cleaned = validate_vault_path_segments(arcname)
            else:
                cleaned = sanitize_filename(arcname)
            candidate = vault_join(folder, cleaned) if folder.strip() else cleaned
            if not allow_rename and vault_name_key(candidate) in taken:
                raise DuplicateNameError(candidate)
            final_name = unique_vault_path(candidate, taken)
            if final_name != candidate or cleaned != arcname:
                renamed.append((arcname, final_name))
            taken.add(vault_name_key(final_name))
            total_new += size
            prepared.append((source, final_name, size))

        directories = directories or {}
        if not prepared and not directories:
            return AddResult(skipped=skipped)

        if len(self._entries) + len(prepared) > MAX_ENTRIES:
            raise VaultTooLargeError(
                "The vault would contain more entries than this app supports."
            )

        existing_total = sum(
            entry.size for entry in self._entries.values() if not entry.is_dir
        )
        if existing_total + total_new > MAX_VAULT_BYTES:
            raise VaultTooLargeError(
                "The new files would make the vault larger than the supported "
                "limit (about 4 GiB, the FAT32 single-file limit)."
            )

        file_keys = {vault_name_key(n) for n, entry in self._entries.items() if not entry.is_dir}
        file_keys.update(vault_name_key(name) for _, name, _ in prepared)
        implied_dirs: dict[str, str] = {}
        parents = [vault_parent(name) for _, name, _ in prepared]
        for parent in [*directories, *parents]:
            while parent:
                key = vault_name_key(parent)
                if key in file_keys:
                    raise SecureUSBError(f"Cannot import folder {parent!r} over a file.")
                if key in implied_dirs and implied_dirs[key] != parent:
                    raise DuplicateNameError(f"Ambiguous folder names under {parent!r}.")
                if key not in taken:
                    implied_dirs[key] = parent
                parent = vault_parent(parent)
        if not prepared and not implied_dirs:
            return AddResult(skipped=skipped)
        if len(self._entries) + len(prepared) + len(implied_dirs) > MAX_ENTRIES:
            raise VaultTooLargeError("Too many files and folders for this vault.")

        def build(source_zip: zipfile.ZipFile, target_zip: zipfile.ZipFile) -> None:
            for name in list(self._entries):
                _copy_member(source_zip, target_zip, name)
            for directory in sorted(implied_dirs.values()):
                info = _zip_info(folder_entry_name(directory), 0, directories.get(directory))
                target_zip.writestr(info, b"")
            for source, final_name, size in prepared:
                if _is_link(source):
                    raise SecureUSBError("A source is unavailable or has become a link.")
                with open(source, "rb") as src:
                    before = os.fstat(src.fileno())
                    if not stat.S_ISREG(before.st_mode) or before.st_size != size:
                        raise SecureUSBError("A source file changed during import.")
                    info = _zip_info(final_name, size, int(before.st_mtime))
                    with target_zip.open(info, "w") as dst:
                        _stream_member(src, dst, size)
                    if os.fstat(src.fileno()).st_mtime_ns != before.st_mtime_ns:
                        raise SecureUSBError("A source file changed during import.")

        backup = self._commit(build)
        return AddResult(
            added=[name for _, name, _ in prepared],
            folders_added=len(implied_dirs),
            renamed=renamed,
            skipped=skipped,
            total_bytes=total_new,
            backup=backup,
        )

    def create_folder(self, path: str) -> str | None:
        """Create a folder, including any missing parents.

        Returns the normalised folder path, or ``None`` when it already exists.
        Raises :class:`SecureUSBError` when a file already uses that name.
        """
        with vault_lock(self._path), self._lock:
            self._ensure_unlocked()
            self._ensure_writable()
            self._verify_unchanged()
            final = normalize_vault_path(path)
            taken_keys = {vault_name_key(name) for name in self._entries}
            entry_by_key = {
                vault_name_key(name): entry for name, entry in self._entries.items()
            }
            if vault_name_key(final) in taken_keys:
                existing = entry_by_key[vault_name_key(final)]
                if existing.is_dir:
                    return None
                raise SecureUSBError(
                    f"Cannot create folder {final!r}; a file with that name exists."
                )
            directories: list[str] = []
            parent = vault_parent(final)
            while parent:
                if vault_name_key(parent) not in taken_keys:
                    directories.append(parent)
                    taken_keys.add(vault_name_key(parent))
                parent = vault_parent(parent)
            directories.append(final)
            if len(self._entries) + len(directories) > MAX_ENTRIES:
                raise VaultTooLargeError(
                    "The vault would contain more entries than this app supports."
                )

            def build(source_zip: zipfile.ZipFile, target_zip: zipfile.ZipFile) -> None:
                for name in list(self._entries):
                    _copy_member(source_zip, target_zip, name)
                for directory in sorted(directories):
                    target_zip.writestr(folder_entry_name(directory), b"")

            self._commit(build)
            return final

    def rename_file(
        self, current_name: str, new_name: str
    ) -> Path | None:
        """Rename ``current_name`` to ``new_name`` (a vault path, folders allowed).

        Renaming a folder renames every entry beneath it.  Returns ``None`` when
        the name did not change.
        """
        with vault_lock(self._path), self._lock:
            self._ensure_unlocked()
            self._verify_unchanged()
            actual = self._resolve(current_name)
            if not isinstance(new_name, str):
                raise InvalidFilenameError("The new name must be text.")
            new_name = new_name.strip()
            final = normalize_vault_path(new_name)
            entry_by_key = {
                vault_name_key(name): entry for name, entry in self._entries.items()
            }
            parent = vault_parent(final)
            if parent:
                existing = entry_by_key.get(vault_name_key(parent))
                if existing is not None and not existing.is_dir:
                    raise InvalidFilenameError(
                        f"Cannot place {final!r} inside {parent!r}; it is a file, "
                        "not a folder."
                    )
            base_actual = actual.rstrip("/")
            base_final = final.rstrip("/")
            if base_final == base_actual:
                return None
            is_dir = self._entries[actual].is_dir
            if is_dir and (final + "/").startswith(actual):
                raise InvalidFilenameError(
                    "Cannot move a folder inside one of its own subfolders."
                )
            # Collision with any entry that is not being renamed.
            if any(
                vault_name_key(name) == vault_name_key(final) and name != actual
                for name in self._entries
            ):
                raise DuplicateNameError(
                    f"A file or folder named {final!r} already exists in this vault."
                )

            # Move a whole subtree when ``actual`` is a folder.
            prefix = actual  # ends with "/" for folders
            new_prefix = final + "/" if is_dir else final
            mapping: dict[str, str] = {}
            for name in list(self._entries):
                if name == actual:
                    mapping[name] = new_prefix
                elif is_dir and name.startswith(prefix):
                    mapping[name] = new_prefix + name[len(prefix):]

            # Make sure nothing unmoved lands on a moved-to name.
            moved_keys = {vault_name_key(dest) for dest in mapping.values()}
            for name in self._entries:
                if name not in mapping and vault_name_key(name) in moved_keys:
                    raise DuplicateNameError(
                        f"A file or folder named {final!r} already exists in this vault."
                    )

            def build(source_zip: zipfile.ZipFile, target_zip: zipfile.ZipFile) -> None:
                for name in list(self._entries):
                    destination = mapping.get(name, name)
                    _copy_member(source_zip, target_zip, name, destination)

            return self._commit(build)

    def delete_files(self, names: Iterable[str]) -> DeleteResult:
        with vault_lock(self._path), self._lock:
            self._ensure_unlocked()
            self._verify_unchanged()
            names_list = list(names)
            if not names_list:
                raise UnknownFileError("No files were selected.")
            removed: list[str] = []
            removed_set: set[str] = set()
            for name in names_list:
                actual = self._resolve(name)
                if actual in removed_set:
                    continue
                if self._entries[actual].is_dir:
                    for other in self._entries:
                        if other != actual and is_vault_under(other, actual):
                            removed.append(other)
                            removed_set.add(other)
                removed.append(actual)
                removed_set.add(actual)

            def build(source_zip: zipfile.ZipFile, target_zip: zipfile.ZipFile) -> None:
                for name in list(self._entries):
                    if name not in removed_set:
                        _copy_member(source_zip, target_zip, name)

            backup = self._commit(build, backup_before_change=True)
            return DeleteResult(removed=removed, backup=backup)

    def extract(
        self,
        names: Iterable[str],
        destination: str | os.PathLike[str],
        *,
        overwrite: bool = False,
    ) -> ExtractResult:
        """Extract selected entries as plain files.

        Existing files are never replaced unless ``overwrite=True``; otherwise
        a numbered filename is chosen.  The caller must warn the user that
        extracted copies are no longer protected by the vault.
        """
        with self._lock:
            self._ensure_unlocked()
            self._verify_unchanged()
            selected = [self._resolve(name) for name in names]
            if not selected:
                raise UnknownFileError("No files were selected.")
            dest = Path(destination)
            if not dest.is_dir():
                raise SecureUSBError(
                    f"The destination folder {str(dest)!r} does not exist."
                )

            # Expand folder selections to their contents (folders themselves are
            # recreated on disk); files keep their full vault path.
            expanded: list[str] = []
            seen: set[str] = set()
            for name in selected:
                if name in seen:
                    continue
                seen.add(name)
                entry = self._entries[name]
                if entry.is_dir:
                    expanded.append(name)
                    for other in self._entries:
                        if (
                            other != name
                            and other not in seen
                            and is_vault_under(other, name)
                        ):
                            seen.add(other)
                            expanded.append(other)
                else:
                    expanded.append(name)

            result = ExtractResult()
            new_dirs: list[tuple[Path, zipfile.ZipInfo]] = []
            try:
                with self._read_payload() as payload, zipfile.ZipFile(payload, "r") as archive:
                    for name in expanded:
                        entry = self._entries[name]
                        if entry.is_dir:
                            target = safe_vault_destination(dest, name.rstrip("/"))
                            if not target.exists():
                                target.mkdir(parents=True, exist_ok=True)
                                new_dirs.append((target, archive.getinfo(name)))
                            result.written.append(target)
                            continue
                        target = safe_vault_destination(dest, name)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        final_target = target
                        if target.exists() and not overwrite:
                            final_target = numbered_destination(target)
                            result.renamed.append((name, final_target.name))
                        _extract_member(
                            archive, name, final_target, overwrite=overwrite
                        )
                        result.written.append(final_target)
                        result.files.append(name)
                        result.total_bytes += entry.size
                    for directory, info in reversed(new_dirs):
                        _restore_time(directory, info)
            except (
                zipfile.BadZipFile,
                zlib.error,
                RuntimeError,
                NotImplementedError,
            ) as exc:
                raise VaultFormatError(
                    "The vault payload is damaged; extraction was stopped."
                ) from exc
            return result

    def preview_extract_conflicts(
        self, names: Iterable[str], destination: str | os.PathLike[str]
    ) -> list[str]:
        with self._lock:
            self._ensure_unlocked()
            dest = Path(destination)
            conflicts: list[str] = []
            for name in names:
                actual = self._resolve(name)
                entry = self._entries[actual]
                target = safe_vault_destination(dest, actual.rstrip("/"))
                if target.exists():
                    conflicts.append(actual)
                elif entry.is_dir:
                    # A folder selection conflicts if anything inside would
                    # collide with an existing file.
                    for other in self._entries:
                        if other != actual and is_vault_under(other, actual):
                            other_target = safe_vault_destination(dest, other)
                            if other_target.exists():
                                conflicts.append(other)
            return conflicts

    def extract_to_file(
        self, name: str, destination: str | os.PathLike[str]
    ) -> Path:
        """Stream one entry to a caller-chosen path (used for temporary playback)."""
        with self._lock:
            self._ensure_unlocked()
            self._verify_unchanged()
            actual = self._resolve(name)
            if self._entries[actual].is_dir:
                raise UnknownFileError("Cannot stream a folder to a single file.")
            target = Path(destination)
            try:
                with self._read_payload() as payload, zipfile.ZipFile(payload, "r") as archive:
                    info = archive.getinfo(actual)
                    with archive.open(info, "r") as src, open(target, "wb") as dst:
                        _stream_member(src, dst, info.file_size)
                        dst.flush()
                        try:
                            os.fsync(dst.fileno())
                        except OSError:
                            pass
            except (
                zipfile.BadZipFile,
                zlib.error,
                RuntimeError,
                NotImplementedError,
            ) as exc:
                _remove_quietly(target)
                raise VaultFormatError(
                    "The vault payload is damaged; the file could not be read."
                ) from exc
            except BaseException:
                _remove_quietly(target)
                raise
            return target

    def backup_now(self) -> Path:
        """Create an extra encrypted backup without changing the vault."""
        with vault_lock(self._path), self._lock:
            self._ensure_unlocked()
            self._verify_unchanged()
            return self._create_backup()

    def verify(self) -> VerifyResult:
        """Fully authenticate and inspect the open vault.

        This re-reads the file from disk, verifies the AES-GCM tag and checks
        that the decrypted payload is a valid vault archive.  It is stricter
        than :meth:`ensure_current`, which only compares file metadata.
        """
        with vault_lock(self._path), self._lock:
            self._ensure_unlocked()
            self._verify_unchanged()
            assert self._password is not None
            result = verify_vault_file(self._path, self._password)
            self._verify_unchanged()
            return result

    # --------------------------------------------------------------- internals

    def _ensure_unlocked(self) -> None:
        if self._password is None:
            raise VaultLockedError("The vault is locked. Unlock it first.")

    def _verify_unchanged(self) -> None:
        if self._signature is None:
            raise VaultLockedError("The vault is locked. Unlock it first.")
        try:
            current = _signature(self._path)
        except OSError as exc:
            raise VaultChangedError(
                "The vault file is missing or can no longer be read. "
                "Lock and unlock it again."
            ) from exc
        if current != self._signature:
            raise VaultChangedError(
                "The vault file changed outside this application. "
                "For safety, lock and unlock it again before continuing."
            )

    def _ensure_writable(self) -> None:
        if self._read_only:
            raise ReadOnlyError(
                "The vault is open in read-only mode and cannot be changed."
            )

    def _resolve(self, name: str) -> str:
        if not isinstance(name, str):
            raise UnknownFileError("Invalid file selection.")
        cleaned = name.strip()
        if cleaned in self._entries:
            return cleaned
        lookup = {vault_name_key(existing): existing for existing in self._entries}
        actual = lookup.get(vault_name_key(cleaned))
        if actual is None:
            raise UnknownFileError(
                f"{name!r} is not in the unlocked vault (it may have been removed)."
            )
        return actual

    @contextmanager
    def _read_payload(self) -> Iterator[str]:
        with self._lock:
            self._ensure_unlocked()
            self._verify_unchanged()
            fd, payload_path = securetmp.make_temp_file(
                prefix="secusb-payload-", suffix=".zip"
            )
            os.close(fd)
            try:
                _restrict_file(payload_path)
                with open(self._path, "rb") as src, open(payload_path, "wb") as dst:
                    crypto.decrypt_stream(src, dst, self._password)
                self._verify_unchanged()
                yield payload_path
            finally:
                _remove_quietly(payload_path)

    def _commit(
        self,
        build: Callable[[zipfile.ZipFile, zipfile.ZipFile], None],
        *,
        backup_before_change: bool = False,
    ) -> Path | None:
        with self._lock:
            self._ensure_unlocked()
            self._ensure_writable()
            self._verify_unchanged()
            new_fd, new_zip_path = securetmp.make_temp_file(
                prefix="secusb-new-", suffix=".zip"
            )
            os.close(new_fd)
            try:
                with self._read_payload() as payload_path:
                    try:
                        with zipfile.ZipFile(payload_path, "r") as source_zip, zipfile.ZipFile(
                            new_zip_path,
                            "w",
                            compression=zipfile.ZIP_DEFLATED,
                            compresslevel=6,
                        ) as target_zip:
                            build(source_zip, target_zip)
                    except (
                zipfile.BadZipFile,
                zlib.error,
                RuntimeError,
                NotImplementedError,
            ) as exc:
                        raise VaultFormatError(
                            "The decrypted vault payload is damaged and cannot be rewritten."
                        ) from exc

                new_entries = _read_entries(new_zip_path)
                self._verify_unchanged()
                self._check_free_space(
                    os.path.getsize(new_zip_path), backup=backup_before_change
                )
                backup = self._create_backup() if backup_before_change else None
                new_header = self._encrypt_and_replace(new_zip_path)
                self._entries = new_entries
                self._signature = _signature(self._path)
                self._header = new_header
                return backup
            finally:
                _remove_quietly(new_zip_path)

    def _check_free_space(
        self, new_payload_size: int, *, backup: bool = False
    ) -> None:
        try:
            current_size = self._path.stat().st_size
        except OSError:
            current_size = 0
        # Atomic replacement needs space for the old vault and new temporary
        # encrypted vault. Deletion additionally needs a second old-vault copy.
        needed = new_payload_size + current_size * (2 if backup else 1) + FREE_SPACE_MARGIN
        free = shutil.disk_usage(self._path.parent).free
        if free < needed:
            detail = (
                "including the deletion backup and temporary files"
                if backup
                else "for the temporary update files"
            )
            raise InsufficientSpaceError(
                "Not enough free space for a safe update. "
                f"About {_fmt_bytes(needed)} is needed ({detail}) "
                f"but only {_fmt_bytes(free)} is available."
            )

    def _create_backup(self) -> Path:
        """Copy, verify, then atomically publish an encrypted vault backup."""
        try:
            source_size = self._path.stat().st_size
        except OSError as exc:
            raise BackupError("The current vault could not be read for backup.") from exc

        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        last_error: Exception | None = None
        for _attempt in range(10):
            candidate = self._path.with_name(
                f"{self._path.stem}.backup-{stamp}-{secrets.token_hex(3)}.smusb"
            )
            if candidate.exists():
                continue
            temp_candidate = self._path.with_name(
                f".secusb-backup-{secrets.token_hex(6)}.tmp"
            )
            try:
                digest = hashlib.sha256()
                with open(self._path, "rb") as src, open(temp_candidate, "xb") as dst:
                    while True:
                        chunk = src.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        digest.update(chunk)
                        dst.write(chunk)
                    dst.flush()
                    os.fsync(dst.fileno())

                if (
                    os.path.getsize(temp_candidate) != source_size
                    or _sha256_file(temp_candidate) != digest.digest()
                ):
                    raise BackupError(
                        "The encrypted backup failed verification and was removed. "
                        "No changes were made."
                    )
                os.replace(temp_candidate, candidate)
                temp_candidate = ""
                return candidate
            except FileExistsError as exc:
                last_error = exc
                continue
            except BackupError:
                raise
            except OSError as exc:
                raise BackupError(
                    f"An encrypted backup could not be created: {exc}"
                ) from exc
            finally:
                if temp_candidate:
                    _remove_quietly(temp_candidate)

        raise BackupError("A unique backup filename could not be created.") from last_error

    def _encrypt_and_replace(self, zip_path: str) -> crypto.VaultHeader:
        tmp_fd, tmp_path = tempfile.mkstemp(
            prefix=f".{self._path.name}.tmp-", dir=str(self._path.parent)
        )
        try:
            with os.fdopen(tmp_fd, "wb") as dst, open(zip_path, "rb") as src:
                header = crypto.encrypt_stream(
                    src, dst, self._password, params=self._params
                )
                dst.flush()
                os.fsync(dst.fileno())
            self._verify_unchanged()
            if os.path.getsize(tmp_path) > MAX_VAULT_BYTES:
                raise VaultTooLargeError("Encrypted output exceeds the vault limit.")
            ATOMIC_REPLACE(tmp_path, str(self._path))
            tmp_path = ""
            return header
        finally:
            if tmp_path:
                _remove_quietly(tmp_path)


# --------------------------------------------------------------------- verify


def verify_vault_file(
    path: str | os.PathLike[str],
    password: str | bytes | bytearray,
) -> VerifyResult:
    """Authenticate a vault or backup and validate its decrypted archive.

    Raises:
        FileNotFoundError: the file does not exist.
        VaultFormatError: the file is not a supported vault or is damaged.
        AuthenticationError: the password is wrong or the data was modified.
    """
    vault_path = Path(path)
    if not vault_path.exists():
        raise FileNotFoundError(f"Vault file not found: {vault_path}")
    if not vault_path.is_file():
        raise VaultFormatError("The selected path is not a file.")
    try:
        size = vault_path.stat().st_size
    except OSError as exc:
        raise VaultFormatError("The vault file could not be read.") from exc
    if size == 0:
        raise VaultFormatError("The vault file is empty or incomplete.")
    if size > MAX_VAULT_BYTES:
        raise VaultFormatError(
            "The vault is larger than the supported maximum size of this app."
        )

    header = crypto.read_header(vault_path)
    password_bytes = _password_to_bytes(password)
    fd, payload_path = securetmp.make_temp_file(
        prefix="secusb-verify-", suffix=".zip"
    )
    os.close(fd)
    try:
        with open(vault_path, "rb") as src, open(payload_path, "wb") as dst:
            crypto.decrypt_stream(src, dst, password_bytes)
        entries = _read_entries(payload_path)
        ordered = tuple(sorted(entries.values(), key=lambda entry: entry.name.casefold()))
        return VerifyResult(path=vault_path, header=header, entries=ordered)
    finally:
        _wipe(password_bytes)
        _remove_quietly(payload_path)


def restore_backup(
    backup_path: str | os.PathLike[str],
    destination: str | os.PathLike[str],
    password: str | bytes | bytearray,
    *,
    overwrite: bool = False,
) -> VerifyResult:
    """Verify a backup and restore it to ``destination``.

    The backup is fully authenticated before anything is written.  The copy
    is fsynced and atomically renamed, and the restored file is verified
    again.  ``overwrite`` must be explicit; the default refuses to replace an
    existing file.

    Raises:
        FileExistsError: the destination exists and ``overwrite`` is false.
        BackupError: the copy failed its integrity check.
        Plus the errors from :func:`verify_vault_file`.
    """
    source = Path(backup_path)
    dest = Path(destination)
    verify_vault_file(source, password)

    if _try_resolve(source) == _try_resolve(dest):
        raise BackupError("Choose a different destination for the restored vault.")
    if not dest.parent.is_dir():
        raise FileNotFoundError(f"The folder {str(dest.parent)!r} does not exist.")

    with vault_lock(dest):
        if dest.exists() and not overwrite:
            raise FileExistsError(
                f"A file already exists at {dest.name!r}; choose another name "
                "or allow overwriting."
            )
        fd, tmp_path = tempfile.mkstemp(
            prefix=f".{dest.name}.restore-", dir=str(dest.parent)
        )
        os.close(fd)
        reserved = False
        try:
            digest = hashlib.sha256()
            with open(source, "rb") as src, open(tmp_path, "wb") as dst:
                while True:
                    chunk = src.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    digest.update(chunk)
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())

            if _sha256_file(Path(tmp_path)) != digest.digest():
                raise BackupError(
                    "The restored copy failed verification and was removed."
                )

            if not overwrite:
                try:
                    reserved_fd = os.open(
                        dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
                    )
                except FileExistsError as exc:
                    raise FileExistsError(
                        f"A file already exists at {dest.name!r}; choose another "
                        "name or allow overwriting."
                    ) from exc
                os.close(reserved_fd)
                reserved = True

            ATOMIC_REPLACE(tmp_path, str(dest))
            tmp_path = ""
            reserved = False
        except BaseException:
            if reserved:
                try:
                    if dest.exists() and dest.stat().st_size == 0:
                        dest.unlink()
                except OSError:
                    pass
            raise
        finally:
            if tmp_path:
                _remove_quietly(tmp_path)

    return verify_vault_file(dest, password)


# --------------------------------------------------------------------- helpers


def validate_new_password(password: str) -> None:
    if not isinstance(password, str):
        raise PasswordPolicyError("The password must be text.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Use a password or passphrase of at least {MIN_PASSWORD_LENGTH} characters."
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"The password is too long (maximum {MAX_PASSWORD_LENGTH} characters)."
        )
    if not password.strip():
        raise PasswordPolicyError("The password cannot consist only of whitespace.")


def _password_to_bytes(password: str | bytes | bytearray) -> bytearray:
    if isinstance(password, bytearray):
        data = bytearray(password)
    elif isinstance(password, bytes):
        data = bytearray(password)
    elif isinstance(password, str):
        if len(password) > MAX_PASSWORD_LENGTH:
            raise PasswordPolicyError("The password is too long.")
        data = bytearray(password.encode("utf-8"))
    else:
        raise TypeError("password must be str or bytes-like")
    if len(data) < MIN_PASSWORD_BYTES:
        raise PasswordPolicyError("The password cannot be empty.")
    if len(data) > MAX_PASSWORD_BYTES:
        raise PasswordPolicyError("The password is too long.")
    return data


def _wipe(buffer: bytearray | None) -> None:
    if buffer is None:
        return
    for index in range(len(buffer)):
        buffer[index] = 0


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    return (info.external_attr >> 16) & 0o170000 == 0o120000


def _read_entries(zip_path: str) -> dict[str, VaultEntry]:
    entries: dict[str, VaultEntry] = {}
    seen: set[str] = set()
    total = 0
    try:
        with zipfile.ZipFile(zip_path, "r") as archive:
            for info in archive.infolist():
                if _is_symlink(info):
                    raise VaultFormatError(
                        "The vault contains a symbolic link and was not opened."
                    )
                is_dir = info.is_dir()
                raw = info.filename.rstrip("/") if is_dir else info.filename
                try:
                    cleaned = validate_vault_path_segments(raw)
                except InvalidFilenameError as exc:
                    raise VaultFormatError(
                        "The vault contains an unsafe path and was not opened."
                    ) from exc
                name = cleaned + "/" if is_dir else cleaned
                key = vault_name_key(name)
                if key in seen:
                    raise VaultFormatError(
                        "The vault contains duplicate paths and was not opened."
                    )
                if len(entries) >= MAX_ENTRIES:
                    raise VaultFormatError(
                        "The vault contains more entries than this app supports."
                    )
                if info.file_size < 0:
                    raise VaultFormatError("The vault contains an invalid file size.")
                size = 0 if is_dir else info.file_size
                total += size
                if total > MAX_TOTAL_PLAINTEXT_BYTES:
                    raise VaultFormatError(
                        "The vault payload is larger than this app supports."
                    )
                seen.add(key)
                entries[name] = VaultEntry(name=name, size=size, is_dir=is_dir)

        # A file and a folder cannot share any ancestor path (for example a file
        # named "docs" blocks "docs/x.txt" from existing on disk).
        by_key = {vault_name_key(name): entry for name, entry in entries.items()}
        for name in entries:
            parent = vault_parent(name)
            while parent:
                blocking = by_key.get(vault_name_key(parent))
                if blocking is not None and not blocking.is_dir:
                    raise VaultFormatError(
                        f"The vault path {parent!r} is both a file and a folder."
                    )
                parent = vault_parent(parent)
    except zipfile.BadZipFile as exc:
        raise VaultFormatError(
            "The decrypted data is not a valid vault archive; the vault may be damaged."
        ) from exc
    return entries


def cleanup_stale_payload_files(
    temp_root: str | os.PathLike[str] | None = None,
    *,
    older_than_seconds: int = STALE_PAYLOAD_MAX_AGE,
) -> tuple[int, int]:
    """Best-effort removal of old decrypted scratch zips.

    Returns ``(removed, failed)``.  Only regular files with a known prefix and
    an age above the threshold are touched, so a concurrent operation is not
    disturbed and unrelated temp files are left alone.
    """
    root = Path(temp_root) if temp_root is not None else Path(tempfile.gettempdir())
    now = time.time()
    removed = 0
    failed = 0
    try:
        entries = list(root.iterdir())
    except OSError:
        return (0, 1)
    for entry in entries:
        try:
            if entry.is_symlink() or not entry.is_file():
                continue
            if not entry.name.startswith(STALE_PAYLOAD_PREFIXES):
                continue
            if now - entry.stat().st_mtime < older_than_seconds:
                continue
            entry.unlink()
            removed += 1
        except OSError:
            failed += 1
    return (removed, failed)


def _stream_member(src, dst, expected: int) -> None:
    """Copy exactly ``expected`` bytes, refusing deceptive zip metadata."""
    remaining = expected
    while remaining:
        chunk = src.read(min(CHUNK_SIZE, remaining + 1))
        if not chunk:
            break
        if len(chunk) > remaining:
            raise VaultFormatError(
                "A file inside the vault is larger than its recorded size. "
                "The vault may be malicious or damaged."
            )
        dst.write(chunk)
        remaining -= len(chunk)
    if remaining:
        raise VaultFormatError(
            "A file inside the vault is shorter than its recorded size. "
            "The vault may be damaged."
        )
    if src.read(1):
        raise VaultFormatError(
            "A file inside the vault contains more data than its recorded size. "
            "The vault may be malicious or damaged."
        )


def _zip_info(name: str, size: int, mtime: int | None) -> zipfile.ZipInfo:
    # Supplying the size up front lets ZipFile reserve ZIP64 headers when needed.
    info = zipfile.ZipInfo(name)
    info.file_size = size
    info.compress_type = zipfile.ZIP_DEFLATED
    if mtime is not None and 0 <= mtime <= 0x7FFFFFFF:
        # Standard extended timestamp field, UTC seconds, modification time only.
        info.extra = struct.pack("<HHBI", 0x5455, 5, 1, mtime)
    return info


def _mtime(info: zipfile.ZipInfo) -> int | None:
    offset = 0
    while offset + 4 <= len(info.extra):
        tag, size = struct.unpack_from("<HH", info.extra, offset)
        offset += 4
        if offset + size > len(info.extra):
            break
        if tag == 0x5455 and size >= 5 and info.extra[offset] & 1:
            value = struct.unpack_from("<I", info.extra, offset + 1)[0]
            return value if value <= 0x7FFFFFFF else None
        offset += size
    return None


def _windows_mtime(path: Path, stamp: int) -> None:
    """Set only last-write time, opening the link itself if a path is swapped."""
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = wintypes.HANDLE
    dword = wintypes.DWORD
    pointer = ctypes.c_void_p
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, dword, dword, pointer, dword, dword, handle]
    create.restype = handle
    kernel.SetFileTime.argtypes = [handle, pointer, pointer, ctypes.POINTER(wintypes.FILETIME)]
    kernel.CloseHandle.argtypes = [handle]
    # FILE_WRITE_ATTRIBUTES, share all, OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT
    file = create(str(path), 0x100, 7, None, 3, 0x02000000 | 0x00200000, None)
    if file == handle(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        ticks = (stamp + 11644473600) * 10000000
        value = wintypes.FILETIME(ticks & 0xFFFFFFFF, ticks >> 32)
        if not kernel.SetFileTime(file, None, None, ctypes.byref(value)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel.CloseHandle(file)


def _restore_time(path: Path, info: zipfile.ZipInfo) -> None:
    stamp = _mtime(info)
    if stamp is None or _is_link(path):
        return
    try:
        if os.name == "nt":
            _windows_mtime(path, stamp)
        else:
            os.utime(path, ns=(path.lstat().st_atime_ns, stamp * 10**9), follow_symlinks=False)
    except (OSError, NotImplementedError, OverflowError):
        # Filesystems differ in timestamp range, resolution and link support.
        pass


def _copy_member(
    source_zip: zipfile.ZipFile,
    target_zip: zipfile.ZipFile,
    source_name: str,
    target_name: str | None = None,
) -> None:
    info = source_zip.getinfo(source_name)
    dest = target_name or source_name
    if info.is_dir() or dest.endswith("/"):
        target_zip.writestr(_zip_info(folder_entry_name(dest.rstrip("/")), 0, _mtime(info)), b"")
        return
    updated = _zip_info(dest, info.file_size, _mtime(info))
    with source_zip.open(info, "r") as src, target_zip.open(updated, "w") as dst:
        _stream_member(src, dst, info.file_size)


def _extract_member(
    archive: zipfile.ZipFile,
    name: str,
    target: Path,
    *,
    overwrite: bool,
) -> None:
    try:
        info = archive.getinfo(name)
    except KeyError as exc:
        raise UnknownFileError(f"{name!r} is not in the vault archive.") from exc

    if overwrite:
        fd, tmp_path = tempfile.mkstemp(
            prefix=".secusb-extract-", dir=str(target.parent)
        )
        try:
            with os.fdopen(fd, "wb") as dst, archive.open(info, "r") as src:
                _stream_member(src, dst, info.file_size)
                dst.flush()
                try:
                    os.fsync(dst.fileno())
                except OSError:
                    pass
            _restore_time(Path(tmp_path), info)
            os.replace(tmp_path, target)
            tmp_path = ""
        finally:
            if tmp_path:
                _remove_quietly(tmp_path)
    else:
        created = False
        try:
            with archive.open(info, "r") as src, open(target, "xb") as dst:
                created = True
                _stream_member(src, dst, info.file_size)
                dst.flush()
                try:
                    os.fsync(dst.fileno())
                except OSError:
                    pass
            _restore_time(target, info)
        except BaseException:
            if created:
                _remove_quietly(target)
            raise


def _signature(path: Path) -> tuple[int, int, bytes]:
    stat = path.stat()
    with open(path, "rb") as fp:
        head = fp.read(64)
    return (stat.st_size, stat.st_mtime_ns, hashlib.sha256(head).digest())


def _sha256_file(path: Path) -> bytes:
    digest = hashlib.sha256()
    with open(path, "rb") as fp:
        while True:
            chunk = fp.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.digest()


def _is_link(path: Path) -> bool:
    """Reject symlinks and Windows junctions, including on Python 3.10."""
    try:
        info = path.lstat()
    except OSError:
        return True
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _try_resolve(path: Path) -> Path | None:
    try:
        return path.resolve()
    except OSError:
        return None


def _restrict_file(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _remove_quietly(path: str | os.PathLike[str]) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _fmt_bytes(value: int) -> str:
    if value < 1024:
        return f"{value} B"
    if value < 1024**2:
        return f"{value / 1024:.1f} KB"
    if value < 1024**3:
        return f"{value / 1024**2:.1f} MB"
    return f"{value / 1024**3:.2f} GB"
