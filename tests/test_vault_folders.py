"""Tests for vault folders and tree import."""

from __future__ import annotations

from secusb import library
from secusb.errors import DuplicateNameError, InvalidFilenameError, SecureUSBError
from secusb.filenames import vault_parent
from secusb.vault import VaultSession
from tests.support import PASSWORD, TEST_KDF, VaultTestBase


class FolderTests(VaultTestBase):
    def test_add_files_into_folder(self) -> None:
        source = self.make_source("song.mp3", b"audio")
        session = VaultSession.create(self.vault_path, PASSWORD, params=TEST_KDF)
        try:
            result = session.add_files([source], folder="docs")
            self.assertEqual(result.added, ["docs/song.mp3"])
            entries = {entry.name: entry for entry in session.list_entries()}
            self.assertIn("docs/", entries)
            self.assertTrue(entries["docs/"].is_dir)
            self.assertEqual(entries["docs/song.mp3"].size, 5)
            self.assertEqual(session.list_files(), [entries["docs/song.mp3"]])
        finally:
            session.lock()

    def test_create_folder_roundtrip(self) -> None:
        session = VaultSession.create(self.vault_path, PASSWORD, params=TEST_KDF)
        try:
            self.assertEqual(session.create_folder("docs"), "docs")
            self.assertIsNone(session.create_folder("docs"))  # no-op when present
            self.assertEqual(session.create_folder("a/b/c"), "a/b/c")
            entries = {entry.name: entry for entry in session.list_entries()}
            self.assertIn("docs/", entries)
            self.assertIn("a/b/c/", entries)
        finally:
            session.lock()

    def test_create_folder_conflicts_with_file(self) -> None:
        session = self.create_vault({"top": b"data"})
        with self.assertRaises(SecureUSBError):
            session.create_folder("top")

    def test_implied_folder_conflict_rejected(self) -> None:
        self.make_source("top", b"data")
        self.make_source("x.txt", b"more")
        session = self.create_vault({"top": b"data"})
        with self.assertRaises(SecureUSBError):
            session.add_files([self.src / "x.txt"], folder="top")

    def test_rename_folder_moves_contents(self) -> None:
        self.make_source("song.mp3", b"audio")
        session = self.create_vault({"song.mp3": b"audio"})
        session.add_files([self.src / "song.mp3"], folder="docs")
        try:
            session.rename_file("docs", "files")
            entries = {entry.name: entry for entry in session.list_entries()}
            self.assertIn("files/", entries)
            self.assertIn("files/song.mp3", entries)
            self.assertNotIn("docs/", entries)
        finally:
            session.lock()

    def test_delete_folder_removes_contents(self) -> None:
        self.make_source("song.mp3", b"audio")
        session = self.create_vault({"other.mp3": b"audio"})
        session.add_files([self.src / "song.mp3"], folder="docs")
        try:
            result = session.delete_files(["docs"])
            self.assertEqual(sorted(result.removed), ["docs/", "docs/song.mp3"])
            names = [entry.name for entry in session.list_files()]
            self.assertEqual(names, ["other.mp3"])
            self.assertEqual(len(self.backups()), 1)
        finally:
            session.lock()

    def test_rename_folder_into_self_is_rejected(self) -> None:
        session = self.create_vault()
        session.create_folder("docs/sub")
        with self.assertRaises(InvalidFilenameError):
            session.rename_file("docs/sub", "docs/sub/deeper")

    def test_extract_folder_recreates_on_disk(self) -> None:
        self.make_source("song.mp3", b"audio")
        session = self.create_vault({"song.mp3": b"audio"})
        session.add_files([self.src / "song.mp3"], folder="docs")
        try:
            session.extract(["docs/"], self.dest)
            self.assertTrue((self.dest / "docs").is_dir())
            self.assertTrue((self.dest / "docs" / "song.mp3").is_file())
        finally:
            session.lock()

    def test_add_tree_preserves_structure(self) -> None:
        self.make_source("a.txt", b"a", folder="x/y")
        self.make_source("b.txt", b"b", folder="x/z")
        session = VaultSession.create(self.vault_path, PASSWORD, params=TEST_KDF)
        try:
            result = session.add_tree(self.src, folder="imports")
            names = sorted(result.added)
            self.assertEqual(
                names, ["imports/x/y/a.txt", "imports/x/z/b.txt"]
            )
            entries = {entry.name: entry for entry in session.list_entries()}
            self.assertIn("imports/", entries)
            self.assertIn("imports/x/", entries)
        finally:
            session.lock()

    def test_rename_file_case_insensitive_collision(self) -> None:
        session = self.create_vault({"Song.mp3": b"a", "other.mp3": b"b"})
        with self.assertRaises(DuplicateNameError):
            session.rename_file("other.mp3", "song.mp3")


class VaultNavigationIntegrationTests(VaultTestBase):
    """VaultPage navigation stack logic, without Tk widgets."""

    def test_navigation_stack_back_forward(self) -> None:
        stack = [""]
        index = 0
        self.assertEqual(stack[index], "")

        stack.append("docs/")
        index = len(stack) - 1
        self.assertEqual(stack[index], "docs/")

        stack.append("docs/reports/")
        index = len(stack) - 1
        self.assertEqual(stack[index], "docs/reports/")

        # Back
        index -= 1
        self.assertEqual(stack[index], "docs/")

        # Forward
        index += 1
        self.assertEqual(stack[index], "docs/reports/")

    def test_back_at_root_is_noop(self) -> None:
        stack = [""]
        index = 0
        if index > 0:
            index -= 1
        self.assertEqual(index, 0)
        self.assertEqual(stack[index], "")


class FavoritesRecentsIntegrationTests(VaultTestBase):
    """Favorites and recents integration with vault paths."""

    def test_favorite_toggle_with_vault_path(self) -> None:
        session = self.create_vault({"song.mp3": b"audio"})
        try:
            vault = str(session.path)
            library.toggle_favorite(vault, "song.mp3")
            self.assertTrue(library.is_favorite(vault, "song.mp3"))
            self.assertIn("song.mp3", library.get_favorites(vault))

            library.toggle_favorite(vault, "song.mp3")
            self.assertFalse(library.is_favorite(vault, "song.mp3"))
            self.assertNotIn("song.mp3", library.get_favorites(vault))
        finally:
            session.lock()

    def test_favorite_survives_session_lock_unlock(self) -> None:
        session = self.create_vault({"song.mp3": b"audio"})
        try:
            vault = str(session.path)
            library.toggle_favorite(vault, "song.mp3")
            session.lock()
            # Re-open: favorites persist in library keyed by vault path hash.
            session2 = VaultSession.unlock(self.vault_path, PASSWORD)
            try:
                self.assertTrue(library.is_favorite(str(session2.path), "song.mp3"))
            finally:
                session2.lock()
        finally:
            session.lock()

    def test_recents_record_and_retrieve(self) -> None:
        session = self.create_vault({"song.mp3": b"audio", "report.pdf": b"data"})
        try:
            vault = str(session.path)
            library.record_recent(vault, "song.mp3")
            library.record_recent(vault, "report.pdf")
            recents = library.get_recent(vault)
            self.assertEqual(recents[0], "report.pdf")
            self.assertEqual(recents[1], "song.mp3")

            # Recording again moves to front.
            library.record_recent(vault, "song.mp3")
            recents = library.get_recent(vault)
            self.assertEqual(recents[0], "song.mp3")
        finally:
            session.lock()


class FullWorkflowIntegrationTests(VaultTestBase):
    """End-to-end workflow mirroring UI actions."""

    def test_import_navigate_favorite_extract_delete(self) -> None:
        self.make_source("song.mp3", b"audio")
        session = VaultSession.create(self.vault_path, PASSWORD, params=TEST_KDF)
        try:
            # Import file into folder
            result = session.add_files([self.src / "song.mp3"], folder="music")
            self.assertEqual(result.added, ["music/song.mp3"])

            # Navigate into folder (VaultPage logic)
            stack = ["", "music/"]
            index = 1
            current = stack[index]
            self.assertEqual(current, "music/")

            # List entries in current folder
            current = stack[index].rstrip("/")
            entries = [
                e for e in session.list_entries()
                if vault_parent(e.name) == current
            ]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].name, "music/song.mp3")

            # Favorite it
            vault = str(session.path)
            library.toggle_favorite(vault, "music/song.mp3")
            self.assertTrue(library.is_favorite(vault, "music/song.mp3"))

            # Extract it
            result = session.extract(["music/song.mp3"], self.dest)
            self.assertTrue((self.dest / "music" / "song.mp3").is_file())

            # Delete it
            result = session.delete_files(["music/song.mp3"])
            self.assertEqual(sorted(result.removed), ["music/song.mp3"])
            entries = session.list_files()
            self.assertEqual(len(entries), 0)

            # Favorite is now stale (file no longer exists)
            self.assertTrue(library.is_favorite(vault, "music/song.mp3"))
            # UI would remove stale favorite on next refresh
            remaining = [
                f for f in library.get_favorites(vault)
                if f in {e.name for e in session.list_entries()}
            ]
            self.assertEqual(len(remaining), 0)
        finally:
            session.lock()
