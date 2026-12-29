"""Portable vault exchange and simulated storage failure tests."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from secusb.errors import InsufficientSpaceError, VaultChangedError
from tests import interop
from tests.support import VaultTestBase


class StorageTests(VaultTestBase):
    def test_interop_fixture(self) -> None:
        interop.create(self.vault_path)
        interop.verify(self.vault_path)

    def test_missing_mount_blocks_update_without_recreating_vault(self) -> None:
        session = self.create_vault()
        self.addCleanup(session.lock)
        original = self.vault_path.read_bytes()
        offline = self.tmp / "offline"
        self.vault_path.rename(offline)
        with self.assertRaises(VaultChangedError):
            session.add_files([self.make_source("data", b"new")])
        self.assertFalse(self.vault_path.exists())
        self.assertEqual(offline.read_bytes(), original)

    def test_low_space_prevents_publication(self) -> None:
        session = self.create_vault()
        self.addCleanup(session.lock)
        original = self.vault_path.read_bytes()
        with patch("secusb.vault.shutil.disk_usage", return_value=SimpleNamespace(free=0)):
            with self.assertRaises(InsufficientSpaceError):
                session.add_files([self.make_source("binary", b"\x00")])
        self.assertEqual(self.vault_path.read_bytes(), original)
        self.assertFalse(session.list_entries())
