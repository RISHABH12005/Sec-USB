"""Filename and vault-path validation plus safe destination handling.

The vault stores a tree of files and folders using ``/`` as the separator.
Anything read from a vault is treated as hostile until every path segment
passes :func:`validate_filename`, and anything written to disk is confined to
the chosen destination directory.
"""

from __future__ import annotations

import os
import stat
import unicodedata
from pathlib import Path

from .errors import InvalidFilenameError

MAX_FILENAME_CHARS = 180
MAX_FILENAME_EXT_CHARS = 32
MAX_VAULT_PATH_CHARS = 1024
MAX_VAULT_DEPTH = 32

_INVALID_CHARS = set('<>:"/\\|?*')
_RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL"} | {
    f"{prefix}{number}" for prefix in ("COM", "LPT") for number in range(1, 10)
}
_BIDI_CONTROLS = {chr(cp) for cp in range(0x202A, 0x202F)} | {
    chr(cp) for cp in range(0x2066, 0x206A)
}

_SAFE_REPLACEMENT = "_"


def _is_control(ch: str) -> bool:
    return ord(ch) < 0x20 or ord(ch) == 0x7F


def _is_reserved(name: str) -> bool:
    stem = name.split(".", 1)[0].upper().rstrip(" ")
    return stem in _RESERVED_NAMES


def validate_filename(name: str) -> str:
    """Return ``name`` if it is a safe, flat Windows-compatible filename.

    Raises:
        InvalidFilenameError: with a user-facing reason.
    """
    if not isinstance(name, str):
        raise InvalidFilenameError("A filename must be text.")
    if not name:
        raise InvalidFilenameError("A filename cannot be empty.")
    if name in (".", ".."):
        raise InvalidFilenameError("A filename cannot be '.' or '..'.")
    if name != name.strip():
        raise InvalidFilenameError(
            f"Filename {name!r} starts or ends with whitespace."
        )
    if name != name.rstrip(" ."):
        raise InvalidFilenameError(
            f"Filename {name!r} cannot end with a space or a dot on Windows."
        )
    if len(name) > MAX_FILENAME_CHARS:
        raise InvalidFilenameError(
            f"Filename {name!r} is too long (maximum {MAX_FILENAME_CHARS} characters)."
        )
    if any(ch in _INVALID_CHARS for ch in name):
        raise InvalidFilenameError(
            f"Filename {name!r} contains a character Windows does not allow "
            f'(one of < > : " / \\ | ? *).'
        )
    if any(_is_control(ch) or ch in _BIDI_CONTROLS for ch in name):
        raise InvalidFilenameError(
            f"Filename {name!r} contains invisible or control characters."
        )
    if _is_reserved(name):
        raise InvalidFilenameError(
            f"Filename {name!r} is reserved by Windows and cannot be used."
        )
    return name


def _fit_length(stem: str, suffix: str) -> str:
    """Trim ``stem`` so ``stem + suffix`` fits the filename limit."""
    allowed = MAX_FILENAME_CHARS - len(suffix)
    if allowed < 1:
        # Very unusual: keep a short extension and at least one stem character.
        suffix = suffix[-(MAX_FILENAME_CHARS - 1):]
        allowed = 1
    return stem[:allowed].rstrip(" .") or "file"


def sanitize_filename(name: str) -> str:
    """Convert a host filename into a safe vault filename.

    Directory components are discarded (only the final name is kept), invalid
    characters become underscores, reserved Windows names are prefixed with an
    underscore, and the result is length-limited while preserving the extension.
    """
    text = str(name)
    base = text.replace("\\", "/").rsplit("/", 1)[-1]
    base = "".join(
        ch
        if not (ch in _INVALID_CHARS or _is_control(ch) or ch in _BIDI_CONTROLS)
        else _SAFE_REPLACEMENT
        for ch in base
    )
    base = base.strip(" .")
    if base in ("", ".", ".."):
        base = "file"

    stem, ext = os.path.splitext(base)
    if len(ext) > MAX_FILENAME_EXT_CHARS:
        stem, ext = base, ""
    stem = _fit_length(stem, ext)
    base = stem + ext
    if _is_reserved(base):
        base = "_" + base
        base = _fit_length(base, "")
    if base in ("", ".", ".."):
        base = "file"
    return validate_filename(base)


def name_key(name: str) -> str:
    """Return the comparison key used for duplicate detection.

    Windows compares filenames case-insensitively, and macOS normalises
    Unicode.  Comparing NFC-normalised, case-folded names catches entries
    that look different but collide on those filesystems.
    """
    return unicodedata.normalize("NFC", name).casefold()


def unique_filename(name: str, taken_keys: set[str]) -> str:
    """Return ``name`` or ``name (n)`` whose key is not in ``taken_keys``."""
    if name_key(name) not in taken_keys:
        return name
    stem, ext = os.path.splitext(name)
    counter = 1
    while counter <= 99999:
        suffix = f" ({counter})"
        candidate = _fit_length(stem, suffix + ext) + suffix + ext
        if name_key(candidate) not in taken_keys:
            return validate_filename(candidate)
        counter += 1
    raise InvalidFilenameError("Could not generate a unique filename.")


def numbered_destination(path: Path, reserved: set[Path] | None = None) -> Path:
    """Return a non-existing path near ``path`` using ``name (n).ext``."""
    stem, ext = path.stem, path.suffix
    counter = 1
    while counter <= 99999:
        suffix = f" ({counter})"
        candidate = path.with_name(_fit_length(stem, suffix + ext) + suffix + ext)
        if reserved and candidate in reserved:
            counter += 1
            continue
        if not candidate.exists() and not candidate.is_symlink():
            return candidate
        counter += 1
    raise InvalidFilenameError("Could not find a free filename in the destination.")


def _reject_destination_link(path: Path) -> None:
    """Never redirect writes through an existing symlink or reparse point."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise InvalidFilenameError("Could not safely inspect the destination path.") from exc
    if stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise InvalidFilenameError("Refusing to write through a symbolic link or reparse point.")


def safe_destination(directory: str | os.PathLike[str], name: str) -> Path:
    """Resolve ``name`` inside ``directory`` and refuse any escape."""
    validate_filename(name)
    directory_path = Path(directory).resolve()
    candidate = directory_path / name
    _reject_destination_link(candidate)
    target = candidate.resolve()
    if target.parent != directory_path:
        raise InvalidFilenameError(
            f"Refusing to write {name!r} outside the chosen destination folder."
        )
    try:
        common = os.path.commonpath((str(directory_path), str(target)))
    except ValueError as exc:
        raise InvalidFilenameError(
            f"Refusing to write {name!r} outside the chosen destination folder."
        ) from exc
    if os.path.normcase(common) != os.path.normcase(str(directory_path)):
        raise InvalidFilenameError(
            f"Refusing to write {name!r} outside the chosen destination folder."
        )
    return directory_path / name


def normalize_vault_path(path: str) -> str:
    """Validate and normalise a ``/``-separated path inside a vault.

    ``path`` may name a file or a folder.  Surrounding whitespace, leading and
    trailing slashes are removed; every remaining segment must pass
    :func:`validate_filename`.  The returned value never ends with ``/``.
    """
    if not isinstance(path, str):
        raise InvalidFilenameError("A vault path must be text.")
    text = path.strip()
    if not text:
        raise InvalidFilenameError("A vault path cannot be empty.")
    if "\\" in text:
        raise InvalidFilenameError(
            f"Vault path {path!r} must use '/' as the folder separator."
        )
    text = text.strip("/")
    if not text:
        raise InvalidFilenameError("A vault path cannot be empty.")
    segments = text.split("/")
    if len(segments) > MAX_VAULT_DEPTH:
        raise InvalidFilenameError(
            f"Vault path {path!r} is nested more than {MAX_VAULT_DEPTH} levels deep."
        )
    cleaned: list[str] = []
    for segment in segments:
        if not segment:
            raise InvalidFilenameError(
                f"Vault path {path!r} contains an empty folder name."
            )
        cleaned.append(validate_filename(segment))
    result = "/".join(cleaned)
    if len(result) > MAX_VAULT_PATH_CHARS:
        raise InvalidFilenameError(
            f"Vault path is longer than {MAX_VAULT_PATH_CHARS} characters."
        )
    return result


def vault_parent(path: str) -> str:
    """Return the folder part of a normalised vault path (``""`` at the root)."""
    normalised = normalize_vault_path(path)
    parent, _, _ = normalised.rpartition("/")
    return parent


def vault_basename(path: str) -> str:
    """Return the final segment of a normalised vault path."""
    return normalize_vault_path(path).rpartition("/")[2]


def vault_join(folder: str, name: str) -> str:
    """Join ``folder`` and ``name`` and return a normalised vault path."""
    base = normalize_vault_path(folder) if folder.strip() else ""
    leaf = normalize_vault_path(name)
    return f"{base}/{leaf}" if base else leaf


def vault_name_key(path: str) -> str:
    """Comparison key for a file or folder path, ignoring a trailing slash."""
    return name_key(path.rstrip("/"))


def is_vault_under(path: str, folder: str) -> bool:
    """Return True when ``path`` is ``folder`` or lives inside it."""
    candidate = vault_name_key(path)
    container = vault_name_key(folder)
    return candidate == container or candidate.startswith(container + "/")


def unique_vault_path(path: str, taken_keys: set[str]) -> str:
    """Return ``path`` or a sibling ``name (n).ext`` whose key is unused."""
    normalised = normalize_vault_path(path)
    if vault_name_key(normalised) not in taken_keys:
        return normalised
    parent = vault_parent(normalised)
    base = vault_basename(normalised)
    stem, ext = os.path.splitext(base)
    counter = 1
    while counter <= 99999:
        suffix = f" ({counter})"
        candidate_base = _fit_length(stem, suffix + ext) + suffix + ext
        candidate = f"{parent}/{candidate_base}" if parent else candidate_base
        if vault_name_key(candidate) not in taken_keys:
            return validate_vault_path_segments(candidate)
        counter += 1
    raise InvalidFilenameError("Could not generate a unique vault path.")


def validate_vault_path_segments(path: str) -> str:
    """Validate an already-clean ``/``-separated path without trimming."""
    segments = path.split("/")
    if len(segments) > MAX_VAULT_DEPTH:
        raise InvalidFilenameError("Vault path is nested too deeply.")
    cleaned = [validate_filename(segment) for segment in segments]
    result = "/".join(cleaned)
    if len(result) > MAX_VAULT_PATH_CHARS:
        raise InvalidFilenameError(
            f"Vault path is longer than {MAX_VAULT_PATH_CHARS} characters."
        )
    return result


def safe_vault_destination(
    directory: str | os.PathLike[str], vault_path: str
) -> Path:
    """Resolve a vault path inside ``directory`` and refuse any escape.

    Parent folders are not created here; callers do that after validation.
    Existing symbolic links and Windows reparse points below the selected root
    are rejected even when they point to another location within that root.
    """
    root = Path(directory).resolve()
    if not root.is_dir():
        raise InvalidFilenameError(f"Destination {str(root)!r} is not a folder.")
    target = root
    for segment in normalize_vault_path(vault_path).split("/"):
        target = target / segment
        _reject_destination_link(target)
    resolved = target.resolve()
    if resolved != root and not resolved.is_relative_to(root):
        raise InvalidFilenameError(
            f"Refusing to write {vault_path!r} outside the chosen destination folder."
        )
    return resolved


def folder_entry_name(path: str) -> str:
    """Return the zip member name (trailing slash) for a vault folder path."""
    return normalize_vault_path(path) + "/"
