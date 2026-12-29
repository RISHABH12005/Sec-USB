# Installing SecureVault

SecureVault is currently a desktop application. Builds must be created separately for each operating system; a Windows executable does not run natively on Android, iOS, macOS, or Linux.

## Download a build

1. Open the repository's **Actions** tab.
2. Select **Test and package SecureVault** and choose **Run workflow**, or push a version tag such as `v1.2.0`.
3. Wait for all test-and-build jobs to finish successfully.
4. Open the completed workflow run and download the artifact for your operating system:
   - `SecureVault-Windows`
   - `SecureVault-macOS`
   - `SecureVault-Linux`

Artifacts from a manual workflow run are temporary (14 days). A tagged build publishes release assets when the workflow completes successfully.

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
.\.venv\Scripts\python -m pip install -r requirements-build.txt
.\installer\build-windows.ps1 -Python .\.venv\Scripts\python.exe
```

The build writes the portable app to `dist/SecureVault.exe` and the setup wizard
to `installer/output/SecureVault-Setup.exe`. Setup defaults to the current user's
Programs folder. GitHub Actions checks portable launch, installation, installed
launch, and uninstall before uploading the files.

## Important device compatibility

- Windows, macOS, and Linux desktop builds are separate native artifacts.
- This Python/Tkinter application is **not an Android or iOS app**. Mobile support requires a separate native application and platform-specific secure-storage design.
- Car stereos, TVs, and other USB media players generally cannot read the encrypted `.smusb` vault. They need a normal audio file.
- The app cannot prevent someone from formatting the physical USB drive outside the app.
- Keep an independent backup of the original files and encrypted vault. Never format the drive as part of setup.

## Trust and security

The CI workflow runs the repository tests before packaging. A successful build is not a code-signing certificate or a security audit. Windows SmartScreen and macOS Gatekeeper may warn about unsigned binaries. Do not enter your vault password into any third-party installer or website.
