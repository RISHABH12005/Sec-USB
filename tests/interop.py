"""Exchange disposable v2 fixtures between hosts with python -m tests.interop."""

from __future__ import annotations

import argparse
import hashlib
import platform
import tempfile
import unicodedata
from pathlib import Path

from secusb.vault import VaultSession
from tests.support import PASSWORD

BINARY = "tree/nested/binary.dat"
ZERO = "tree/zero"
UNICODE = "tree/caf\u00e9/\u8cc7\u6599.txt"
FILES = {
    BINARY: bytes(range(256)) * 4097,
    ZERO: b"",
    UNICODE: "SecureVault \u2603\n".encode(),
}
HASHES = {
    BINARY: "dd7e5c49d123e860c8bb7016bada722b5d0baa37ef8b19d5e270cf2a3000c31d",
    ZERO: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    UNICODE: "66395fe38fe2eb6d37fddfa44917d9270f1b940d63afd122f361fe2b37b36697",
}
FOLDERS = {"tree", "tree/nested", "tree/caf\u00e9", "tree/nested/empty"}


def create(path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="secusb-create-") as tmp:
        root = Path(tmp)
        for name in FOLDERS:
            (root / name).mkdir(parents=True, exist_ok=True)
        for name, data in FILES.items():
            (root / name).write_bytes(data)
        session = VaultSession.create(path, PASSWORD)
        try:
            session.add_tree(root)
        finally:
            session.lock()


def verify(path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="secusb-verify-") as tmp:
        root = Path(tmp)
        session = VaultSession.unlock(path, PASSWORD)
        try:
            entries = session.list_entries()
            names = {unicodedata.normalize("NFC", e.name.rstrip("/")) for e in entries}
            if names != FOLDERS | set(FILES) or len(entries) != len(names):
                raise ValueError("Unexpected fixture entries")
            if sum(e.size for e in entries) != sum(map(len, FILES.values())):
                raise ValueError("Unexpected size")
            session.extract(["tree/"], root)
        finally:
            session.lock()
        files = {}
        folders = set()
        for item in root.rglob("*"):
            name = unicodedata.normalize("NFC", item.relative_to(root).as_posix())
            if item.is_dir():
                folders.add(name)
            else:
                data = item.read_bytes()
                if data != FILES[name]:
                    raise ValueError(f"Content mismatch for {name!r}")
                files[name] = hashlib.sha256(data).hexdigest()
        if files != HASHES or folders != FOLDERS:
            raise ValueError("Unexpected hashes or directory structure")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["create", "verify"])
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    if args.action == "create":
        create(args.path)
    verify(args.path)
    print(platform.system(), platform.machine(), platform.python_version(), "fixture OK")
