from __future__ import annotations

import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from secusb import player, securetmp


class SecureTmpTests(unittest.TestCase):
    def test_private_dir_is_stable_and_private(self) -> None:
        first = securetmp.private_dir()
        second = securetmp.private_dir()
        self.assertEqual(first, second)
        self.assertTrue(first.is_dir())
        self.assertFalse(first.is_symlink())
        if os.name == "posix":
            self.assertEqual(first.stat().st_mode & 0o777, 0o700)

    def test_make_temp_file_uses_private_dir(self) -> None:
        fd, path = securetmp.make_temp_file("probe-", ".zip")
        try:
            probe = Path(path)
            self.assertEqual(probe.parent, securetmp.private_dir())
            self.assertTrue(probe.is_file())
            if os.name == "posix":
                self.assertEqual(probe.stat().st_mode & 0o777, 0o600)
        finally:
            os.close(fd)
            os.remove(path)

    def test_cleanup_removes_only_old_scratch_directories(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            old = root / "SecureUSB-scratch-old"
            old.mkdir()
            old_file = old / "secureusb-payload-x.zip"
            old_file.write_bytes(b"plaintext")
            old_time = time.time() - 2 * 24 * 60 * 60
            os.utime(old_file, (old_time, old_time))
            os.utime(old, (old_time, old_time))

            fresh = root / "SecureUSB-scratch-fresh"
            fresh.mkdir()
            fresh_file = fresh / "secureusb-payload-y.zip"
            fresh_file.write_bytes(b"in use")

            unrelated = root / "OtherApp"
            unrelated.mkdir()
            (unrelated / "keep.txt").write_bytes(b"untouched")

            removed, failures = securetmp.cleanup_stale_dirs(
                root, older_than_seconds=24 * 60 * 60
            )

            self.assertEqual((removed, failures), (1, 0))
            self.assertFalse(old.exists())
            self.assertTrue(fresh.exists())
            self.assertTrue(fresh_file.exists())
            self.assertTrue(unrelated.exists())
            self.assertTrue((unrelated / "keep.txt").exists())

    def test_stale_cleanup_ignores_unrelated_files_and_reparse_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for prefix, name, cleanup in (
                (player.TEMP_PREFIX, "track-1.mp3", player.cleanup_stale_temp_dirs),
                (securetmp.SCRATCH_PREFIX, "secusb-verify-1.zip", securetmp.cleanup_stale_dirs),
            ):
                folder = root / (prefix + "test")
                folder.mkdir()
                known = folder / name
                unrelated = folder / "keep.txt"
                for path in (known, unrelated):
                    path.write_bytes(b"test")
                    os.utime(path, (1_600_000_000, 1_600_000_000))
                os.utime(folder, (1_600_000_000, 1_600_000_000))
                original = Path.lstat

                def inspect(path, target=folder, lstat=original):
                    if path == target:
                        return SimpleNamespace(
                            st_mode=stat.S_IFDIR,
                            st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
                        )
                    return lstat(path)

                with patch.object(Path, "lstat", inspect):
                    self.assertEqual(cleanup(root), (0, 0))
                self.assertTrue(known.exists())
                self.assertEqual(cleanup(root), (1, 0))
                self.assertFalse(known.exists())
                self.assertEqual(unrelated.read_bytes(), b"test")
