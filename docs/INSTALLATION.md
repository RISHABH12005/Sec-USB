# Installing Sec-USB

Choose the [download for your system](../README.md#download).
Check its SHA-256 digest against the release notes before running it. On Windows
use `Get-FileHash .\Sec-USB-Setup.exe`, on Linux use `sha256sum`, and on macOS
use `shasum -a 256` with the downloaded filename. Stop if the digest differs.

## Release builds

The [desktop workflow](../.github/workflows/build-desktop.yml) runs on pull
requests, pushes to main, version tags matching `v*`, a weekly schedule and
manual dispatch. The four-platform test matrix and dependency audit must both
succeed before packaging. The Windows portable EXE and extracted Debian package
are internal checks. Each macOS job verifies its mounted read-only disk image.
The Linux job validates the AppImage metadata and runs it under Xvfb.

CI keeps packages and checksum manifests for 14 days. An explicit preview tag creates a
draft prerelease only after the four package digests pass verification. The draft contains
the Windows installer, Linux x86_64 AppImage and separate Intel and Apple
Silicon DMGs. Its notes include the four digests. Publishing is a separate
decision. [CodeQL](../.github/workflows/codeql.yml) runs independently.

Stable tags are blocked pending trusted publisher signing and notarization.
See the [release readiness checks](PRODUCTION.md) for the preview tag syntax,
Windows signature verification and outstanding hardware tests.

## Run from source on Windows

Install Python 3.10+ with Tcl/Tk, then open PowerShell in the repository directory:

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\python -m pip install -e .
.\.venv\Scripts\python secusb_usb.py
```

## Build both Windows executables

Install Inno Setup 6 and use a 64-bit Windows Python environment with Tcl/Tk.
From the repository directory, run:

```powershell
.\.venv\Scripts\python -m pip install -r installer/requirements-windows.txt
.\installer\build-windows.ps1 -Python .\.venv\Scripts\python.exe
```

The build writes the portable app to `dist/Sec-USB.exe` and the setup wizard
to `installer/output/Sec-USB-Setup.exe`. Setup defaults to the current user's
Programs folder. GitHub Actions checks portable launch, installation, installed
launch, and uninstall before staging the installer.

## Important device compatibility

- Windows, macOS, and Linux desktop builds are separate native artifacts.
- This Python/Tkinter application is **not an Android or iOS app**. Mobile support requires a separate native application and platform-specific secure-storage design.
- Car stereos, TVs, and other USB media players generally cannot read the encrypted `.smusb` vault. They need a normal audio file.
- The app cannot prevent someone from formatting the physical USB drive outside the app.
- Keep an independent backup of the original files and encrypted vault. Never format the drive as part of setup.

## Trust and security

The CI workflow runs the repository tests before packaging. A successful build is not a code-signing certificate or a security audit. Windows SmartScreen and macOS Gatekeeper may warn about unsigned binaries. Do not enter your vault password into any third-party installer or website.
