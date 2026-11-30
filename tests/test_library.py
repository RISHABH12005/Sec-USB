"""Tests for local favourites/recents/settings state."""

from __future__ import annotations

from pathlib import Path

import pytest

from secusb import library


def test_favorites_toggle_and_persist(tmp_path: Path) -> None:
    library.configure(tmp_path / "state.json")
    vault = "C:/Vaults/music.smusb"
    assert library.get_favorites(vault) == []
    assert library.toggle_favorite(vault, "song.mp3") is True
    assert library.is_favorite(vault, "song.mp3") is True
    assert library.get_favorites(vault) == ["song.mp3"]
    assert library.toggle_favorite(vault, "song.mp3") is False
    assert library.get_favorites(vault) == []


def test_recents_are_ordered_and_capped(tmp_path: Path) -> None:
    library.configure(tmp_path / "state.json")
    vault = "C:/Vaults/music.smusb"
    for index in range(55):
        library.record_recent(vault, f"file{index}.mp3")
    recent = library.get_recent(vault)
    assert recent == [f"file{index}.mp3" for index in range(54, 4, -1)]
    assert len(recent) == 50
    # Recording again moves it to the front.
    library.record_recent(vault, "file50.mp3")
    assert library.get_recent(vault)[0] == "file50.mp3"


def test_state_survives_reload(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    library.configure(path)
    library.toggle_favorite("C:/Vaults/music.smusb", "song.mp3")
    library.set_setting("sort", "name")
    # Reload from disk.
    library._cache = None
    assert library.is_favorite("C:/Vaults/music.smusb", "song.mp3") is True
    assert library.get_setting("sort") == "name"
    assert library.get_setting("missing", "default") == "default"


def test_corrupt_state_starts_empty(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text("not json", encoding="utf-8")
    library.configure(path)
    assert library.get_favorites("C:/Vaults/music.smusb") == []


def test_forget_vault_removes_state(tmp_path: Path) -> None:
    library.configure(tmp_path / "state.json")
    library.toggle_favorite("C:/Vaults/music.smusb", "song.mp3")
    library.forget_vault("C:/Vaults/music.smusb")
    assert library.get_favorites("C:/Vaults/music.smusb") == []


def test_settings_are_scalar_only(tmp_path: Path) -> None:
    library.configure(tmp_path / "state.json")
    library.set_setting("theme", "dark")
    with pytest.raises(TypeError):
        library.set_setting("bad", [1, 2])


def test_settings_persist_across_restart(tmp_path: Path) -> None:
    """SettingsPage reads/writes through library; settings survive restart."""
    state_file = tmp_path / "state.json"
    library.configure(state_file)
    library.set_setting("theme", "Dark")
    library.set_setting("autolock", "30 minutes")
    library.set_setting("extract_dir", "Desktop")
    library.set_setting("import_behavior", "Ask on collision")
    library.set_setting("confirm_delete", False)

    # Simulate application restart: new library instance, same state file.
    library.configure(state_file)
    assert library.get_setting("theme", "Dark") == "Dark"
    assert library.get_setting("autolock", "15 minutes") == "30 minutes"
    assert library.get_setting("extract_dir", "Last used folder") == "Desktop"
    assert library.get_setting("import_behavior", "Rename on collision") == "Ask on collision"
    assert library.get_setting("confirm_delete", True) is False
