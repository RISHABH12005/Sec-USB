"""Portable fixtures are data only. Never execute an imported program."""

from __future__ import annotations

import sqlite3
import struct
import wave
import zipfile
from pathlib import Path

from secusb.errors import AuthenticationError, VaultFormatError, VaultLockedError
from tests.support import WRONG_PASSWORD, VaultTestBase

SOURCES = {
    "demo.py": "print('demo')",
    "demo.js": "const demo = true;",
    "demo.ts": "const demo: boolean = true;",
    "demo.c": "int main(void) { return 0; }",
    "demo.cpp": "int main() { return 0; }",
    "Demo.java": "public class Demo {}",
    "Demo.kt": "fun main() = Unit",
    "demo.go": "package main\nfunc main() {}",
    "demo.rs": "fn main() {}",
    "demo.sh": "#!/bin/sh\nprintf 'demo'",
    "demo.ps1": "Write-Output 'demo'",
    "index.html": "<!doctype html><title>Demo</title><p>Demo</p>",
    "style.css": "p { color: teal; }",
    "demo.sql": "SELECT 1;",
    "demo.json": '{"demo":true}',
    "demo.yaml": "demo: true",
    "demo.toml": "demo = true",
    "demo.xml": "<demo/>",
    "image.svg": '<svg xmlns="http://www.w3.org/2000/svg"><circle r="5"/></svg>',
}


def blank_pdf() -> bytes:
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Resources << >> >>",
    ]
    pdf = b"%PDF-1.4\n"
    offsets = []
    for index, obj in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf += b"%d 0 obj\n" % index + obj + b"\nendobj\n"
    xref = len(pdf)
    pdf += b"xref\n0 4\n0000000000 65535 f \n"
    pdf += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    return pdf + b"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % xref


def silent_video() -> bytes:
    """One second of uncompressed 32x32 BGR frames in a RIFF AVI."""

    def chunk(tag, data):
        return tag + struct.pack("<I", len(data)) + data

    size = 32 * 32 * 3
    header = chunk(
        b"avih", struct.pack("<14I", 100000, size * 10, 0, 16, 10, 0, 1, size, 32, 32, 0, 0, 0, 0)
    )
    stream = chunk(
        b"strh",
        struct.pack(
            "<4s4sIHH8I4h",
            b"vids",
            b"DIB ",
            0,
            0,
            0,
            0,
            1,
            10,
            0,
            10,
            size,
            0xFFFFFFFF,
            0,
            0,
            0,
            32,
            32,
        ),
    )
    fmt = chunk(b"strf", struct.pack("<IiiHH6I", 40, 32, 32, 1, 24, 0, size, 0, 0, 0, 0))
    frames = b"".join(chunk(b"00db", bytes([i * 20, 80, 128]) * 1024) for i in range(10))
    index = b"".join(
        struct.pack("<4sIII", b"00db", 16, 4 + i * (8 + size), size) for i in range(10)
    )
    headers = chunk(b"LIST", b"hdrl" + header + chunk(b"LIST", b"strl" + stream + fmt))
    return chunk(
        b"RIFF", b"AVI " + headers + chunk(b"LIST", b"movi" + frames) + chunk(b"idx1", index)
    )


def snapshot(folder: Path):
    return {
        p.relative_to(folder): None if p.is_dir() else p.read_bytes() for p in folder.rglob("*")
    }


class FormatTests(VaultTestBase):
    def test_full_tree_and_authentication(self):
        for name, sample in SOURCES.items():
            self.make_source(name, (sample + "\n").encode(), folder="code")
        self.make_source("unknown.xyz123", bytes(range(256)), folder="data")
        self.make_source(".gitignore", b"build/\n", folder="project")
        self.make_source("index.ts", b"export const value = 1;", folder="project/src")
        self.make_source("index.ts", b"export const value = 2;", folder="project/tests")
        self.make_source("caf\u00e9.md", b"# Demo", folder="project/docs")
        self.make_source("LICENSE", b"example\r\n")
        self.make_source("blank.pdf", blank_pdf())
        self.make_source("silent.avi", silent_video())
        self.make_source("zero", b"")
        (self.src / "\u8cc7\u6599" / "empty").mkdir(parents=True)
        with wave.open(str(self.src / "tone.wav"), "wb") as audio:
            audio.setparams((1, 2, 8000, 8000, "NONE", "none"))
            audio.writeframes(bytes(16000))
        with zipfile.ZipFile(self.src / "table.zip", "w") as archive:
            archive.writestr("demo.csv", "a,b\n1,2\n")
        db = sqlite3.connect(self.src / "sample.sqlite")
        try:
            db.execute("CREATE TABLE demo (id INTEGER)")
            db.commit()
        finally:
            db.close()

        expected = snapshot(self.src)
        session = self.create_vault()
        self.addCleanup(session.lock)
        session.add_tree(self.src, folder="source")
        session.lock()
        with self.assertRaises(VaultLockedError):
            session.extract(["source/"], self.dest)
        original = self.vault_path.read_bytes()
        with self.assertRaises(AuthenticationError):
            self.unlock(password=WRONG_PASSWORD)
        altered = bytearray(original)
        altered[-40] ^= 1
        for case, data in (("modified", altered), ("truncated", original[:-8])):
            with self.subTest(case=case):
                copy = self.tmp / (case + ".smusb")
                copy.write_bytes(data)
                with self.assertRaises((AuthenticationError, VaultFormatError)):
                    self.unlock(copy)
                self.assertEqual(copy.read_bytes(), data)
        self.assertEqual(snapshot(self.dest), {})
        reopened = self.unlock()
        self.addCleanup(reopened.lock)
        reopened.set_read_only(True)
        reopened.extract(["source/"], self.dest)
        self.assertEqual(snapshot(self.dest / "source"), expected)
        self.assertEqual(snapshot(self.src), expected)
        self.assertEqual(self.vault_path.read_bytes(), original)
