"""Tests for vault-path validation and resolution."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from secusb.errors import InvalidFilenameError
from secusb.filenames import (
    folder_entry_name,
    is_vault_under,
    normalize_vault_path,
    safe_destination,
    safe_vault_destination,
    unique_vault_path,
    vault_basename,
    vault_join,
    vault_name_key,
    vault_parent,
)


def test_normalize_trims_whitespace_and_slashes() -> None:
    assert normalize_vault_path("  /a/b/  ") == "a/b"


def test_normalize_rejects_backslash_and_empty() -> None:
    with pytest.raises(InvalidFilenameError):
        normalize_vault_path("a\\b")
    with pytest.raises(InvalidFilenameError):
        normalize_vault_path("")
    with pytest.raises(InvalidFilenameError):
        normalize_vault_path("/")


def test_normalize_rejects_dot_segments_and_empty_segments() -> None:
    for bad in (".", "..", "a//b", "a/./b", "a/../b"):
        with pytest.raises(InvalidFilenameError):
            normalize_vault_path(bad)


def test_normalize_rejects_invalid_segment_names() -> None:
    with pytest.raises(InvalidFilenameError):
        normalize_vault_path("CON.txt")
    with pytest.raises(InvalidFilenameError):
        normalize_vault_path("bad?.mp3")


def test_normalize_rejects_too_deep_and_too_long() -> None:
    with pytest.raises(InvalidFilenameError):
        normalize_vault_path("/".join(["d"] * 33))
    with pytest.raises(InvalidFilenameError):
        normalize_vault_path("a" * 2000)


def test_vault_join_and_parts() -> None:
    assert vault_join("", "a.txt") == "a.txt"
    assert vault_join("docs", "a.txt") == "docs/a.txt"
    assert vault_join("docs/", "a.txt") == "docs/a.txt"
    assert vault_parent("docs/a.txt") == "docs"
    assert vault_parent("a.txt") == ""
    assert vault_basename("docs/a.txt") == "a.txt"


def test_name_key_is_case_and_folder_insensitive() -> None:
    assert vault_name_key("Folder/") == vault_name_key("folder")
    assert vault_name_key("Café") == vault_name_key("CAFÉ")


def test_unique_vault_path_avoids_taken_keys() -> None:
    taken = {vault_name_key("a.txt"), vault_name_key("docs/a.txt")}
    assert unique_vault_path("a.txt", taken) == "a (1).txt"
    assert unique_vault_path("docs/a.txt", taken) == "docs/a (1).txt"
    assert unique_vault_path("b.txt", taken) == "b.txt"


def test_is_vault_under() -> None:
    assert is_vault_under("docs/a.txt", "docs")
    assert is_vault_under("docs/", "docs")
    assert is_vault_under("docs", "docs")
    assert not is_vault_under("document.txt", "docs")
    assert not is_vault_under("docs", "docs/a.txt")


def test_folder_entry_name() -> None:
    assert folder_entry_name("docs") == "docs/"


def test_safe_vault_destination_creates_nested_contained_path(tmp_path: Path) -> None:
    target = safe_vault_destination(tmp_path, "docs/a.txt")
    assert target == tmp_path / "docs" / "a.txt"


def test_safe_vault_destination_rejects_escape(tmp_path: Path) -> None:
    for bad in ("../evil.txt", "a/../../evil.txt"):
        with pytest.raises(InvalidFilenameError):
            safe_vault_destination(tmp_path, bad)


def test_safe_vault_destination_rejects_symlink_escape(tmp_path: Path) -> None:
    if not hasattr(os, "symlink"):
        pytest.skip("no symlink support")
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        os.symlink(str(real), link, target_is_directory=True)
    except OSError:
        pytest.skip("cannot create symlinks")
    with pytest.raises(InvalidFilenameError):
        safe_vault_destination(tmp_path, "link/evil.txt")

def test_reparse_point_and_link_rejected_without_creation_privilege(tmp_path: Path) -> None:
    # Model lstat for the leaf and nested component, while allowing real normal paths.
    link = tmp_path / "redirect"
    original = Path.lstat
    for info in (
        SimpleNamespace(st_mode=stat.S_IFLNK, st_file_attributes=0),
        SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT),
    ):
        def fake_lstat(path, *args, info=info, **kwargs):
            if path == link:
                return info
            return original(path, *args, **kwargs)
        with patch.object(Path, "lstat", fake_lstat):
            with pytest.raises(InvalidFilenameError):
                safe_vault_destination(tmp_path, "redirect/data.txt")
            with pytest.raises(InvalidFilenameError):
                safe_destination(tmp_path, "redirect")
