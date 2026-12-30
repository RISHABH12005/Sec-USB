"""Tests for file categorisation (presentation aid only)."""

from __future__ import annotations

from secusb.categories import categorize, category_choices, category_label, describe


def test_categorize_known_extensions() -> None:
    assert categorize("resume.pdf") == "document"
    assert categorize("budget.xlsx") == "spreadsheet"
    assert categorize("slides.pptx") == "presentation"
    assert categorize("photo.png") == "image"
    assert categorize("clip.mp4") == "video"
    assert categorize("song.mp3") == "audio"
    assert categorize("backup.zip") == "archive"
    assert categorize("script.py") == "code"
    assert categorize("data.db") == "database"
    assert categorize("program.exe") == "executable"
    assert categorize("config.json") == "config"


def test_categorize_unknown_extension_is_other() -> None:
    assert categorize("weird.xyz") == "other"
    assert categorize("README") == "other"


def test_category_label_and_choices() -> None:
    assert category_label("image") == "Images"
    assert category_label("nope") == "Other"
    keys = [key for _, key in category_choices()]
    assert keys[0] == "all"
    assert "document" in keys and "audio" in keys


def test_describe() -> None:
    assert describe("song.mp3") == "MP3 audio"
    assert describe("notes.txt") == "TXT document"
    assert describe("data.xyz") == "binary file"
    assert describe("README") == "file"


def test_ts_has_no_unambiguous_category_from_extension_alone() -> None:
    for name in ("src/index.ts", "Movies/stream.TS"):
        assert categorize(name) == "other"
        assert describe(name) == "TS file (TypeScript or MPEG transport stream)"
    assert categorize("component.tsx") == "code"
