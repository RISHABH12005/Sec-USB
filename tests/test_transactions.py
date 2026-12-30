"""Failure injection against disposable vaults and export directories only."""

import errno
import os
import random
from pathlib import Path
from unittest.mock import patch

from secusb import vault
from secusb.errors import AuthenticationError, SecureUSBError, VaultChangedError
from tests.support import PASSWORD, WRONG_PASSWORD, VaultTestBase


def tree(root):
    return {p.relative_to(root): p.read_bytes() if p.is_file() else None for p in root.rglob("*")}


class TransactionTests(VaultTestBase):
    def setUp(self):
        super().setUp()
        self.session = self.create_vault({"a.txt": b"new", "b.txt": b"other"})
        self.addCleanup(self.session.lock)
        self.session.create_folder("sub/empty")
        (self.dest / "a.txt").write_bytes(b"previous")
        (self.dest / "keep").write_bytes(b"unrelated")
        self.dest = self.dest.resolve()
        self.before = tree(self.dest)
        self.original = self.vault_path.read_bytes()

    def unchanged(self):
        self.assertEqual(tree(self.dest), self.before)
        self.assertEqual(self.vault_path.read_bytes(), self.original)

    def test_export_second_stream_fails(self):
        stream = vault._stream_member
        for error in (
            OSError(errno.ENOSPC, "full"),
            OSError(errno.EIO, "read"),
            KeyboardInterrupt(),
        ):

            def fault(src, dst, size, exc=error):
                if size == 5:
                    dst.write(src.read(2))
                    raise exc
                stream(src, dst, size)

            with patch.object(vault, "_stream_member", fault):
                with self.assertRaises(type(error)):
                    self.session.extract(["sub/", "a.txt", "b.txt"], self.dest, overwrite=True)
            self.unchanged()

    def test_export_fsync_failure(self):
        with patch("os.fsync", side_effect=OSError(errno.ENOSPC, "full")):
            with self.assertRaises(OSError):
                self.session.extract(["a.txt"], self.dest, overwrite=True)
        self.unchanged()

    def test_single_file_failure_keeps_previous_output(self):
        with patch.object(vault, "_stream_member", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                self.session.extract_to_file("b.txt", self.dest / "a.txt")
        self.unchanged()

    def test_publication_failure_restores_overwritten_and_removes_new(self):
        replace = os.replace
        last = self.dest / "last.txt"
        self.session.add_files([self.make_source("last.txt", b"last")])
        self.original = self.vault_path.read_bytes()

        def fail_last(src, dst):
            if Path(dst) == last:
                raise OSError(errno.EIO, "publication interrupted")
            replace(src, dst)

        with patch("os.replace", fail_last):
            with self.assertRaises(OSError):
                self.session.extract(
                    ["sub/", "a.txt", "b.txt", "last.txt"], self.dest, overwrite=True
                )
        self.unchanged()

    def test_import_stream_failure_and_encryption_interruption(self):
        source = self.make_source("new.bin", bytes(range(256)) * 16)
        initial = tree(self.src)
        original_stream = vault._stream_member

        def unreadable(src, dst, size):
            if size == 4096:
                dst.write(src.read(10))
                raise OSError(errno.EIO, "read error")
            original_stream(src, dst, size)

        def partial(src, dst, *_args, **_kwargs):
            dst.write(b"partial")
            raise KeyboardInterrupt

        with patch.object(vault, "_stream_member", unreadable), self.assertRaises(OSError):
            self.session.add_files([source])
        with patch.object(vault.crypto, "encrypt_stream", partial):
            with self.assertRaises(KeyboardInterrupt):
                self.session.add_files([source])
        self.unchanged()
        self.assertFalse(list(self.tmp.glob(".*.tmp-*")))
        self.assertEqual(tree(self.src), initial)
        self.assertEqual(self.backups(), [])

    def test_missing_entry_aborts_mixed_import(self):
        source = self.make_source("present", b"data")
        with self.assertRaises(SecureUSBError):
            self.session.add_files([source, self.src / "missing"])
        self.unchanged()

    def test_disconnect_before_export_publish_and_reconnect(self):
        offline = self.tmp / "offline"
        stream = vault._stream_member

        def disconnect(src, dst, size):
            stream(src, dst, size)
            self.vault_path.rename(offline)

        try:
            with patch.object(vault, "_stream_member", disconnect):
                with self.assertRaises(VaultChangedError):
                    self.session.extract(["a.txt"], self.dest, overwrite=True)
        finally:
            if offline.exists():
                offline.rename(self.vault_path)
        self.unchanged()
        self.session.lock()
        reopened = self.unlock()
        self.addCleanup(reopened.lock)
        reopened.extract(["b.txt"], self.dest)
        self.assertEqual((self.dest / "b.txt").read_bytes(), b"other")

    def test_rejected_inputs_leave_destination_intact(self):
        self.session.lock()
        with self.assertRaises(AuthenticationError):
            self.unlock(password=WRONG_PASSWORD)
        damaged = self.tmp / "damaged.smusb"
        for data in (self.original[:-16], self.original[:-1] + bytes([self.original[-1] ^ 1])):
            damaged.write_bytes(data)
            with self.assertRaises(AuthenticationError):
                self.unlock(damaged)
            self.unchanged()

    def test_failed_write_without_hard_links_restores_prior_output(self):
        replace = os.replace

        def fail_second(src, dst):
            if Path(dst) == self.dest / "b.txt":
                raise OSError(errno.ENOSPC, "full")
            replace(src, dst)

        with patch("os.link", side_effect=OSError("unsupported")), patch("os.replace", fail_second):
            with self.assertRaises(OSError):
                self.session.extract(["a.txt", "b.txt"], self.dest, overwrite=True)
        self.unchanged()

    def test_prior_output_preserved_for_recovery_if_rollback_fails(self):
        replace = os.replace

        def fail_second_and_undo(src, dst):
            if Path(dst) == self.dest / "b.txt" or Path(src).parent.name == "previous":
                raise OSError(errno.EIO, "storage offline")
            replace(src, dst)

        with patch("os.replace", fail_second_and_undo):
            with self.assertRaisesRegex(SecureUSBError, "recovery"):
                self.session.extract(["a.txt", "b.txt"], self.dest, overwrite=True)
        [stage] = self.dest.glob(".secusb-export-*")
        self.assertEqual((stage / "previous/a.txt").read_bytes(), b"previous")
        self.assertEqual((self.dest / "keep").read_bytes(), b"unrelated")
        self.assertEqual(self.vault_path.read_bytes(), self.original)

    def test_damage_to_encrypted_stage_aborts_before_publication(self):
        encrypt = vault.crypto.encrypt_stream

        def corrupt(src, dst, *args, **kwargs):
            header = encrypt(src, dst, *args, **kwargs)
            dst.truncate(dst.tell() - 4)
            return header

        with patch.object(vault.crypto, "encrypt_stream", corrupt):
            with self.assertRaises(AuthenticationError):
                self.session.add_files([self.make_source("extra.txt", b"new")])
        self.assertFalse(list(self.tmp.glob(".*.tmp-*")))
        self.unchanged()

    def test_export_cannot_replace_open_vault(self):
        self.session.add_files([self.make_source(self.vault_path.name, b"data")])
        before = self.vault_path.read_bytes()
        with self.assertRaises(SecureUSBError):
            self.session.extract([self.vault_path.name], self.tmp, overwrite=True)
        self.assertEqual(self.vault_path.read_bytes(), before)

    def test_numbered_outputs_do_not_collide_in_same_batch(self):
        self.session.add_files([self.make_source("a (1).txt", b"second")])
        self.session.extract(["a.txt", "a (1).txt"], self.dest)
        self.assertEqual((self.dest / "a.txt").read_bytes(), b"previous")
        self.assertEqual(len(list(self.dest.glob("*.txt"))), 3)

    def test_unreadable_subfolder_aborts_instead_of_silent_partial_import(self):
        with patch("os.scandir", side_effect=PermissionError("inaccessible")):
            with self.assertRaises(PermissionError):
                self.session.add_tree(self.src)
        self.unchanged()

    def test_disconnected_update_before_replace_preserves_ciphertext(self):
        offline = self.tmp / "offline"
        verify = vault._verify_staged_vault

        def disconnect(*args):
            result = verify(*args)
            self.vault_path.rename(offline)
            return result

        try:
            with patch.object(vault, "_verify_staged_vault", disconnect):
                with self.assertRaises(VaultChangedError):
                    self.session.add_files([self.make_source("fresh", b"contents")])
        finally:
            if offline.exists():
                offline.rename(self.vault_path)
        self.unchanged()
        self.assertFalse(list(self.tmp.glob(".*.tmp-*")))

    def test_staged_restore_must_verify_before_overwriting(self):
        backup = self.session.backup_now()
        target = self.dest / "a.txt"
        real = vault.verify_vault_file

        def reject_stage(path, password):
            if Path(path) != backup:
                raise AuthenticationError("unreadable stage")
            return real(path, password)

        with patch.object(vault, "verify_vault_file", reject_stage):
            with self.assertRaises(AuthenticationError):
                vault.restore_backup(backup, target, PASSWORD, overwrite=True)
        self.unchanged()
        self.assertEqual(backup.read_bytes(), self.original)

    def test_vault_rewrite_uses_new_random_header_values(self):
        before = self.session.header
        self.session.create_folder("second")
        after = self.session.header
        self.assertNotEqual(before.nonce, after.nonce)
        self.assertNotEqual(before.salt, after.salt)
        self.assertEqual((before.n, before.r, before.p), (after.n, after.r, after.p))
        self.assertEqual(self.backups(), [])

    def test_bounded_generated_project_roundtrip(self):
        generator = random.Random(7255)
        for index in range(48):
            folder = f"project/part-{index // 6}"
            data = generator.randbytes(generator.randrange(2049))
            self.make_source(f"sample-{index % 6}.bin", data, folder=folder)
        before = tree(self.src)
        self.session.add_tree(self.src)
        self.session.lock()
        reopened = self.unlock()
        self.addCleanup(reopened.lock)
        reopened.extract(["project/"], self.dest)
        self.assertEqual(tree(self.src), before)
        self.assertEqual(tree(self.dest / "project"), tree(self.src / "project"))
