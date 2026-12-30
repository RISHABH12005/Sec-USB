"""Build a source-based Debian package with dpkg-deb and no elevated privileges."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULES = (
    "__init__ __main__ audit categories crypto errors export filenames library locking "
    "passwords player securetmp ui vault"
).split()


def build() -> None:
    init = (ROOT / "secusb/__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__ = "(\d+\.\d+\.\d+)"$', init, re.MULTILINE)
    if not match:
        raise ValueError("Expected a three-part SecureVault version")
    version = match[1] + "-1"
    output = ROOT / "dist" / f"sec-usb_{version}_all.deb"
    output.parent.mkdir(exist_ok=True)
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "1704067200"))
    with tempfile.TemporaryDirectory(prefix="securevault-deb-", dir=output.parent) as tmp:
        stage = Path(tmp) / "package"

        def put(name: str, data: bytes, mode: int = 0o644) -> None:
            path = stage / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)

        def template(name: str) -> bytes:
            return (ROOT / "installer/debian" / name).read_bytes().replace(b"\r\n", b"\n")

        for module in MODULES:
            entry = f"secusb/{module}.py"
            put("usr/share/securevault/" + entry, (ROOT / entry).read_bytes())
        put("usr/share/securevault/secusb/sec-usb.png", (ROOT / "secusb/sec-usb.png").read_bytes())
        put("usr/share/pixmaps/sec-usb.png", (ROOT / "secusb/sec-usb.png").read_bytes())
        put("usr/share/securevault/secusb_usb.py", (ROOT / "secusb_usb.py").read_bytes())
        put("usr/share/doc/securevault/copyright", (ROOT / "LICENSE").read_bytes())
        put("usr/bin/securevault", template("securevault"), 0o755)
        put("usr/bin/sec-usb", template("securevault"), 0o755)
        put("usr/share/applications/securevault.desktop", template("securevault.desktop"))
        put("DEBIAN/control", template("control").replace(b"@VERSION@", version.encode()))
        for path in [stage, *stage.rglob("*")]:
            if path.is_dir():
                path.chmod(0o755)
            os.utime(path, (epoch, epoch))
        candidate = Path(tmp) / output.name
        subprocess.run(
            [
                "dpkg-deb",
                "--root-owner-group",
                "-Zxz",
                "-z6",
                "--threads-max=1",
                "--build",
                stage,
                candidate,
            ],
            check=True,
            env={**os.environ, "SOURCE_DATE_EPOCH": str(epoch), "LC_ALL": "C"},
        )
        candidate.chmod(0o644)
        candidate.replace(output)
    print(hashlib.sha256(output.read_bytes()).hexdigest(), output)


if __name__ == "__main__":
    build()
