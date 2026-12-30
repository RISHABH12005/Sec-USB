from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from secusb import audit


class AuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="secusb-audit-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.log = self.tmp / "audit.log"
        self._orig_enabled = audit._enabled
        self._orig_path = audit._log_path
        self.addCleanup(self._restore)
        audit.configure(enabled=True, path=self.log)

    def _restore(self) -> None:
        audit._enabled = self._orig_enabled
        audit._log_path = self._orig_path

    def _events(self) -> list[dict]:
        return [
            json.loads(line)
            for line in self.log.read_text(encoding="utf-8").splitlines()
        ]

    def test_missing_state_location_never_logs_in_working_directory(self):
        with patch.dict(os.environ), patch.object(Path, "home", return_value=self.tmp):
            for variable in ("LOCALAPPDATA", "XDG_STATE_HOME"):
                os.environ.pop(variable, None)
            self.assertTrue(audit._default_path().is_relative_to(self.tmp))
            os.environ.update(LOCALAPPDATA="relative", XDG_STATE_HOME="relative")
            self.assertTrue(audit._default_path().is_relative_to(self.tmp))

    def test_writes_allowed_fields(self) -> None:
        audit.log_event("vault_created", count=2, reason="ok", read_only=False)
        (event,) = self._events()
        self.assertEqual(event["event"], "vault_created")
        self.assertEqual(event["count"], 2)
        self.assertEqual(event["reason"], "ok")
        self.assertIs(event["read_only"], False)
        self.assertIn("ts", event)

    def test_redacts_unknown_fields(self) -> None:
        audit.log_event(
            "vault_opened",
            password="hunter2",
            filename="private-song.mp3",
            path="C:/secret",
            reason="ok",
        )
        (event,) = self._events()
        self.assertNotIn("password", event)
        self.assertNotIn("filename", event)
        self.assertNotIn("path", event)
        self.assertEqual(event["reason"], "ok")
        self.assertNotIn("hunter2", self.log.read_text(encoding="utf-8"))

    def test_drops_non_scalar_values(self) -> None:
        audit.log_event("event", count=[1, 2], reason={"a": 1}, size=10)
        (event,) = self._events()
        self.assertNotIn("count", event)
        self.assertNotIn("reason", event)
        self.assertEqual(event["size"], 10)

    def test_disabled_writes_nothing(self) -> None:
        audit.configure(enabled=False, path=self.log)
        audit.log_event("vault_locked")
        self.assertFalse(self.log.exists())

    def test_rotates_large_log(self) -> None:
        self.log.write_bytes(b"x" * (2 * 1024 * 1024 + 1))
        audit.log_event("vault_locked")
        self.assertTrue(self.log.with_name(self.log.name + ".1").exists())
        self.assertEqual(self._events()[0]["event"], "vault_locked")

    def test_bad_path_never_raises(self) -> None:
        blocker = self.tmp / "blocked"
        blocker.write_text("not a directory", encoding="utf-8")
        audit.configure(enabled=True, path=blocker / "audit.log")
        audit.log_event("vault_opened")


if __name__ == "__main__":
    unittest.main()
