from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from secusb.errors import VaultBusyError
from secusb.locking import vault_lock


class VaultLockTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="secusb-lock-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_same_vault_cannot_be_locked_twice(self) -> None:
        vault = self.tmp / "music.smusb"
        with vault_lock(vault):
            with self.assertRaises(VaultBusyError):
                with vault_lock(vault):
                    pass

    def test_lock_is_released_after_an_exception(self) -> None:
        vault = self.tmp / "music.smusb"
        with self.assertRaises(RuntimeError):
            with vault_lock(vault):
                raise RuntimeError("boom")
        with vault_lock(vault):
            pass

    def test_different_vaults_do_not_conflict(self) -> None:
        first = self.tmp / "first.smusb"
        second = self.tmp / "second.smusb"
        with vault_lock(first), vault_lock(second):
            pass

    def test_equivalent_paths_share_one_lock(self) -> None:
        vault = self.tmp / "music.smusb"
        alias = self.tmp / "." / "music.smusb"
        with vault_lock(vault):
            with self.assertRaises(VaultBusyError):
                with vault_lock(alias):
                    pass
