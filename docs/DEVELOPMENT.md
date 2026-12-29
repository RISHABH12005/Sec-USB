# Sec-USB developer guide

## Source tree and boundaries

```text
secusb_usb.py                Desktop launcher with --smoke-test
secusb/
  __main__.py                python -m secusb
  ui.py                      Tk pages, session lifecycle, worker dispatch
  vault.py                   Archive operations, backups, verify and restore
  crypto.py                  Versioned headers, scrypt and AES-256-GCM
  filenames.py               Portable names and extraction destinations
  locking.py, securetmp.py   File locks and private temporary storage
  library.py, audit.py       Local UI state and event logging
  player.py, categories.py   Temporary playback and file classification
  passwords.py, errors.py    Password feedback and domain exceptions
tests/                       Disposable fixtures and Tk regression tests
installer/                   Windows build script and Inno Setup definition
.github/workflows/           Per-platform CI build and validation
docs/                        Installation, platform notes, status and threat model
```

Tk owns dialogs and widgets. Long operations run through `SecusbApp._run_task`.
The worker returns its result through a queue. Tk asks about import collisions
after the worker has released the vault lock. Approval starts a fresh operation
that rechecks the vault and numbers conflicting files. Cancellation leaves the
vault untouched.

Choose a mounted drive or folder on Overview to set the starting directory for
Open and Create. The native file dialog still determines the final path.
Extraction always asks where to write plaintext. Its last location is held
separately for this process. Documents and Desktop use directories under the
home folder, falling back to home if absent.

Recents are session-only. The first successful unlock or settings save
migrates recognized legacy preferences to local state version 2. Favorite
fingerprints are resolved against unlocked entries. Predictable names remain
guessable. See [security notes](../SECURITY.md) for migration caveats and
[storage limits and benchmarks](STORAGE.md) for capacity, metadata and tests.

## Run and test

Use Python 3.10 or later with Tcl/Tk. Create a virtual environment with
`python -m venv .venv` and activate it with `.venv\Scripts\Activate.ps1`
in PowerShell or `source .venv/bin/activate` on Linux and macOS.

```sh
python -m pip install -r requirements.txt pytest ruff
python secusb_usb.py
python secusb_usb.py --smoke-test
python -m pytest -q -rs
python -m ruff check secusb tests secusb_usb.py
git diff --check
```

The smoke flag constructs the hidden window and exits. Tk tests need a display.
Check skip reasons, especially symlink privileges on Windows. Use temporary
directories for manual tests. Import nested binary files, decline and accept
collisions, lock, reopen, and compare extracted bytes with the originals.
Test a missing location by removing an empty disposable directory.

## Build on each target OS

Install build dependencies with `python -m pip install -r requirements-build.txt`.
On Windows with Inno Setup 6 installed, run
`.\installer\build-windows.ps1 -Python .\.venv\Scripts\python.exe`.
The script produces `dist/Sec-USB.exe` and
`installer/output/Sec-USB-Setup.exe`.

On Linux run `python -m PyInstaller --clean --onefile --name Sec-USB --add-data "secusb/sec-usb.png:secusb" secusb_usb.py`.
On macOS run `python -m PyInstaller --clean --windowed --name Sec-USB --add-data "secusb/sec-usb.png:secusb" secusb_usb.py`.
Verify the resulting launcher and round-trip disposable data on each target.
See [project status](PROJECT_STATUS.md) for outstanding package and device checks.

## Windows build record

On Windows 11 AMD64 the local build used CPython 3.13.15, the versions in
`installer/requirements-windows.txt` and Inno Setup 6.7.4. The isolated build
venv inherited existing user packages. To repeat in a fresh venv, install
`python -m pip install -r installer/requirements-windows.txt` there and pass
`-Python` and `-InnoCompiler` to the build script. The vendor's
[portable mode](https://jrsoftware.org/inno-setup/documentation/topic_technotes.htm)
allows the compiler to live under a build directory. Use `-PortableOnly`
to omit Inno Setup. This procedure repeats the build steps. Timestamps and
the tool environment can change executable hashes.

| Previous 1.2.0 preview unsigned artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| dist/SecureVault.exe | 15,498,152 | `07E37DF38B097307414713D0C56A12661CE1D9A2CFB45570788137B1A27B06A0` |
| installer/output/SecureVault-Setup.exe | 17,112,543 | `CE26DE5810F20DBBB958B085B2BB91AC3FB637B484B89E70F11DF80DBCFBBD45` |

The portable launcher passed `--smoke-test`. The normal installer was compiled
only. To check payload delivery without changing application registration,
compile `ISCC.exe /DIsolatedTest installer\Sec-USB.iss` and use the
test-only installer under `build/phase3` with `/VERYSILENT /NORESTART /NOICONS`
and an explicit `/DIR` pointing to a fresh temporary folder. This variant
omits shortcuts, registration, previous install lookup and uninstaller.
The extracted executable matched the portable SHA-256 and passed the same
launch test. Standard install, upgrade and uninstall belong in a clean VM.

### Redesigned Sec-USB Windows build
The current local portable launcher passed its smoke test and the isolated
installer delivered a byte-identical, smoke-tested payload. These are unsigned.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| dist/Sec-USB.exe | 15,549,533 | DB3CA43BE90C406340D0A5E9817ADB6DE46A6715F672FB1779612399826629CB |
| installer/output/Sec-USB-Setup.exe | 17,177,113 | ABF45DF6900C1707F6F693DC85E44E256998E7815DA430437CAE36F2F1324743 |

## Cross-host vault exchange

Use only disposable fixtures. Their public test password is in
`tests/support.py`. From the checkout with dependencies installed, use a
fresh destination file and an existing parent directory.

```sh
python -m tests.interop create windows.smusb
python -m tests.interop verify windows.smusb
```

Transfer only the generated fixture to the second test host. Verify there,
then create a new fixture there and verify it on the original host. Repeat
for Intel and ARM Macs. The generator uses the production KDF. Random salts
and nonces mean ciphertext hashes differ. The verifier checks exact extracted
bytes, SHA-256, normalized Unicode paths, entry count and the empty directory
`tree/nested/empty`. Expected hashes are pinned in `tests/interop.py`.

| Fixture member | SHA-256 |
| --- | --- |
| tree/nested/binary.dat | `dd7e5c49d123e860c8bb7016bada722b5d0baa37ef8b19d5e270cf2a3000c31d` |
| tree/zero | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| tree/café/資料.txt | `66395fe38fe2eb6d37fddfa44917d9270f1b940d63afd122f361fe2b37b36697` |

Windows 3.12 and 3.13 verified each other's vaults in both directions.
The local fixtures are `build/phase3/win312.smusb` and
`build/phase3/win313.smusb`. The Phase 3 Windows and Debian source exchange passed.
See the [compatibility matrix](PLATFORM_SUPPORT.md).

## Desktop controls

The file manager shows folders first. Ctrl+F focuses search. Enter moves
from search to the results and opens a selected folder in the file list.
Escape clears search. Alt+Up or Backspace moves to the parent folder.
Alt+Left and Alt+Right traverse history. F2 renames the selected item and
Delete requests removal. Ctrl+L locks the vault, clears search and recent
history, and returns to Overview.

Favorites and Recents support multiple selection and extract only selected
items. Clearing Recents affects the current session. The confirmation setting
only applies to individual files. Multiple items and folders always prompt,
with No as the default. Backup verification and recovery are accessible
from Security while locked.

Long operations show elapsed time and an indeterminate activity bar. There
is no safe cancellation control or percentage estimate yet. Keep the drive
connected until completion. The security card records the last successful
manual verification time and resets on the next task.

Windows test-window captures using synthetic data at 940 x 640 and simulated
144 DPI are available locally under `build/phase4/final-*.png`. Native screen
reader testing, multi-monitor DPI changes and other operating systems still
need verification.

## Debian package

Run `python3 installer/build_deb.py` from the source root with Python 3.10+
and dpkg-deb 1.21.9 or later. The build uses an explicit module list, a
temporary staging directory and a fixed source epoch. Update MODULES when
adding runtime modules. Only the launcher, Python sources, desktop entry
and license are in the payload. The package uses distribution dependencies
and has no maintainer scripts. Building requires no installation or network.

Debian 13 x86_64 with dpkg-deb 1.22.22 produced two identical 47,832-byte
builds from the same Windows checkout bytes. Source line endings matter.
The unsigned local artifact `dist/securevault_1.2.0-1_all.deb` has SHA-256
`1fa44cddeb23566dba419bc7165e96d20219cff50f5b167c1e3528b6a2ab502c`.

```sh
deb=dist/securevault_1.2.0-1_all.deb
sha256sum "$deb"
dpkg-deb --info "$deb"
dpkg-deb --contents "$deb"
stage=$(mktemp -d)
dpkg-deb -x "$deb" "$stage"
diff -r secusb "$stage/usr/share/securevault/secusb" --exclude=__pycache__
cmp secusb_usb.py "$stage/usr/share/securevault/secusb_usb.py"
"$stage/usr/bin/securevault" --smoke-test
```

The last check requires a graphical desktop. In the headless test environment
the launcher reached Tk initialization and stopped because DISPLAY was unset.
The extracted sources matched the originals. Python 3.13.5 with cryptography
43.0.0 verified an incoming fixture using the package modules. Python 3.12.16
verified the reciprocal fixture against the source checkout. The image could
import Tk and cryptography but lacked their dpkg registration. Dependency
resolution, installation and removal need a clean Debian or Ubuntu VM.

## Archive internals

### Vault format (version 2)

```text
offset  size  field
0       8     magic "SMUSBv02"
8       1     format version
9       1     KDF id (1 = scrypt)
10      4     scrypt N (big-endian)
14      4     scrypt r
18      4     scrypt p
22      16    random salt
38      12    random AES-GCM nonce
50      ...   ciphertext
end-16  16    AES-GCM authentication tag
```

### Safe updates

Every add, rename, or delete uses a temporary archive and atomic replacement. Only deletion creates an automatic backup.

1. Decrypt the current vault into a private per-process scratch directory.
2. Verify the vault has not changed on disk since unlock.
3. Build and validate the new archive (safe names, no duplicates, size limit).
4. Check free space for the temporary update. Deletion also reserves space for a backup.
5. For deletion only, copy the current encrypted vault to a backup and verify its size and SHA-256.
6. Encrypt the new archive to a temporary file, fsync it, and atomically replace the vault.
7. Refresh the on-disk signature.

If any step before the atomic replace fails, the original vault is untouched. An external change
to the vault is detected by size, modification time, and a SHA-256 hash of the first 64 bytes.
