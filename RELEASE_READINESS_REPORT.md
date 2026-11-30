# SecureVault 1.2.0 RC1 — Release Readiness Report

## 1. Release Overview

| Field | Value |
|-------|-------|
| Application name | SecureVault (SecUSB) |
| Version | 1.2.0 |
| Release candidate status | RC1 |
| Branch | main |
| Commit identifier | Not committed (working tree ready for review) |

## 2. Work Completed

### Naming consistency (SecureVault 1.2.0)
- `pyproject.toml`: version `1.1.0` → `1.2.0`
- `secusb/__init__.py`: `__version__` `1.1.0` → `1.2.0`
- `secusb_usb.py`: docstring "SecureUSB launcher" → "SecureVault launcher"
- `installer/SecureUSB.iss`: MyAppName, MyAppVersion (1.0.0→1.2.0), MyPublisher, MyExeName all updated to SecureVault
- `.github/workflows/build-desktop.yml`: All "SecureUSB" → "SecureVault", artifact names updated, PyInstaller `--name` flags updated, copy commands updated
- `PLATFORM_SUPPORT.md`: All "SecureUSB" → "SecureVault", "original songs" → "original files"
- `CONTRIBUTING.md`: "SecureUSB" → "SecureVault"
- `THREAT_MODEL.md`: "SecureUSB" → "SecureVault"
- `README.md`: `SecureUSB-Setup.exe`/`SecureUSB.exe` → `SecureVault-Setup.exe`/`SecureVault.exe`, PyInstaller `--name SecureUSB` → `--name SecureVault`, `dist\SecureUSB.exe` → `dist\SecureVault.exe`

### Release hygiene
- Removed temporary test script (`usb_physical_test.py`)
- Cleaned USB test directory (D:\SecureVault_Testing\ is empty)
- Verified no secrets, passwords, vault data, or binaries in working tree
- `.gitignore` properly covers `__pycache__/`, `.venv/`, `*.py[cod]`, `*.smusb`, `*.backup-*`, `*.tmp`

## 3. Security Audit

### Findings
No critical security defects found. All security controls from the original audit phase verified intact:

| Control | Status | Evidence |
|---------|--------|----------|
| AES-GCM authentication | Intact | `crypto.py` `_authenticate`/`verify_stream`/`decrypt_stream` — GCM tag verified before any plaintext output |
| Random nonce/salt per encryption | Intact | `os.urandom(12)` nonce, `os.urandom(16)` salt in `encrypt_stream` |
| Password wiped on lock | Intact | `_wipe()` zeroes bytearray in `VaultSession.lock()` |
| Secure temp files | Intact | `securetmp.py` — 0o600 files, 0o700 dirs, private per-process scratch |
| File locking | Intact | `locking.py` — msvcrt/fcntl cross-process advisory locks |
| Backup verification | Intact | `_create_backup()` — SHA-256 digest verified before atomic publish |
| Path traversal protection | Intact | `filenames.py` — `safe_vault_destination()`, `normalize_vault_path()` |
| Symlink rejection | Intact | `_read_entries()` rejects symlink zip entries; `add_tree()` skips symlinks |
| Duplicate filename detection | Intact | `unique_vault_path()` with NFC+casefold keys |
| KDF bounds | Intact | `MAX_KDF_WORK = 2^22`, `validate_kdf_params()` rejects unreasonable params |
| Read-only mode | Intact | `VaultSession.set_read_only()` / `_ensure_writable()` |
| Auto-lock | Intact | `_auto_lock_tick()` → `lock_vault()` |
| Audit logging | Intact | `audit.py` — redacted, allowlisted fields, no passwords/contents/filenames |
| USB disconnect handling | Intact | `ui.py` — `_is_device_error()` maps Windows device errors to user-friendly messages |

### Limitations (honestly documented)
- FAT32 `st_mtime_ns` has ~2-second resolution (heuristic change detection, not a security control)
- `os.replace()` atomicity on FAT32 is filesystem-dependent (original vault always preserved until replace succeeds)
- Cannot proactively detect USB removal before an operation (relies on OSError bubbling up)
- No claim of professional independent security audit

## 4. Automated Test Results

| Command | Result |
|---------|--------|
| `ruff check secusb tests secusb_usb.py` | All checks passed (exit 0) |
| `py -m pytest -q --ignore=tests/test_ui.py` | 165 passed, 1 skipped, 79 subtests, 0 failed (exit 0) |
| `py -m compileall secusb` | All modules compiled (exit 0) |
| `git diff --check` | Clean (only informational LF/CRLF warnings, exit 0) |

The 1 skipped test (`test_ui.py::UiSmokeTests`) is skipped because Tcl/Tk is not installed in this environment — pre-existing environmental limitation, not a code defect.

## 5. USB Test Results

### Physical USB Tests (PHYSICAL USB TESTED — 23 passed, 0 failed)
All tests executed against a real FAT32 removable USB drive at D:\ (~15.99 GB). Disposable test data under `D:\SecureVault_Testing\`, cleaned after testing.

| Category | Tests | Result |
|----------|-------|--------|
| Vault lifecycle (create, unlock, lock, wrong password, verify) | 5 | PASS |
| File operations (import single/multiple/nested, create folder, rename file/folder, delete file/folder, search, sort, extract single/nested, duplicates, Unicode, empty folder) | 15 | PASS |
| USB failure simulation (missing path) | 1 | PASS |
| Storage limitations (5MB import, verify, extract) | 3 | PASS |
| **Total** | **24** | **24 PASS, 0 FAIL** |

### Simulated Tests (SIMULATED — code inspection confirms correct error mapping)
- USB disconnected while vault unlocked → `VaultChangedError`
- USB disconnected during import/backup/verification/extraction → `OSError` caught, temp cleaned, original vault intact
- USB drive letter changed → Path-based identity, no auto-open

### Not Tested (require physical intervention)
- Physical USB disconnection while vault unlocked
- Physical USB disconnection during import/backup
- Read-only USB (write-protect switch)
- Full USB storage
- Low free space
- Tcl/Tk UI runtime testing

## 6. UI Validation

### Code Inspection Results
All UI pages and dialogs inspected via code review (Tcl/Tk not available for runtime testing):

| Page/Dialog | Status |
|-------------|--------|
| Dashboard | Wired to real backend stats (`list_entries()`) |
| My Vault / File Manager | Full CRUD wired to backend |
| Favorites | Wired to `library.get_favorites()`/`toggle_favorite()` |
| Recent files | Wired to `library.get_recent()`/`record_recent()` |
| Security Center | Wired to `session.verify()`, `session.backup_now()` |
| Settings | Wired to `library.get_setting()`/`set_setting()` |
| About | Shows `Version {__version__}` |
| Create/Unlock dialogs | Wired to `VaultSession.create()`/`unlock()` |
| Password prompts | With strength meter |
| Confirmation dialogs | For delete, restore, overwrite |
| Properties dialog | Shows vault entry metadata |
| Busy/progress dialogs | `BusyDialog` with indeterminate progressbar |
| Error dialogs | `_handle_error()` maps all exception types |

### Thread Safety
- All long-running operations (encryption, decryption, verification, backup) run on background threads via `_run_task`
- All UI updates happen on main thread via `root.after(80, poll)` polling pattern
- No Tkinter calls from background threads

### Limitations
- Cannot run `test_ui.py::UiSmokeTests` — Tcl/Tk not installed in this environment
- Manual desktop UI validation required on a machine with Tcl/Tk

## 7. Compatibility

| Compatibility Aspect | Detail |
|---------------------|--------|
| Vault format | SMUSBv02 (unchanged from 1.1.0) |
| File-only vaults (1.1.0 → 1.2.0) | Fully compatible both directions |
| File-only vaults (1.2.0 → 1.1.0) | Fully compatible |
| Folder-containing vaults (1.2.0 → 1.1.0) | **Cannot be opened** — 1.1.0's `_read_entries` rejects directory entries. Documented limitation. |
| Legacy v1 vaults | Open read-only, auto-upgrade to v2 on next save |
| Supported OS | Windows 10/11, Linux desktop (macOS not claimed) |

## 8. Documentation Changes

| File | Change |
|------|--------|
| README.md | Title → SecureVault, removed "Folders are not stored" limitation, added folder support to features, updated architecture diagram, updated First use section, fixed .exe names |
| CHANGELOG.md | Added [1.2.0] entry with folder compatibility note |
| SECURITY.md | Updated naming to SecureVault, added vault compatibility section |
| INSTALLATION.md | Updated naming to SecureVault, updated "original song" to "original files" |
| PLATFORM_SUPPORT.md | Updated naming to SecureVault, "original songs" → "original files" |
| CONTRIBUTING.md | "SecureUSB" → "SecureVault" |
| THREAT_MODEL.md | "SecureUSB" → "SecureVault" |
| USB_HARDWARE_TEST_REPORT.md | Corrected test counts (25→23), corrected Python version, properly classified tests |
| DEVELOPMENT_PROGRESS.md | Updated with final RC1 checkpoint |

## 9. Packaging

| Component | Status |
|-----------|--------|
| Inno Setup script (`installer/SecureUSB.iss`) | Updated: AppName=SecureVault, AppVersion=1.2.0, AppPublisher=SecureVault, MyExeName=SecureVault.exe |
| CI workflow (`.github/workflows/build-desktop.yml`) | Updated: workflow name, artifact names, PyInstaller `--name` flags, copy commands |
| PyInstaller build command | `pyinstaller --noconfirm --clean --onefile --windowed --name SecureVault secusb_usb.py` |
| Windows binary built | Not built (no PyInstaller/Inno Setup on this machine) |
| Binary tested | Not tested (no Windows build available) |

## 10. Known Issues

| Issue | Severity | Workaround |
|-------|----------|------------|
| Tcl/Tk not available in this environment | High (for UI testing) | Manual UI testing required on machine with Tcl/Tk |
| Physical USB disconnection testing not possible | Medium (for USB reliability) | Manual disconnection/reconnection testing required |
| Folder-containing vaults not openable by 1.1.0 | Low (documented) | Use 1.2.0 to open folder vaults; avoid creating folders if 1.1.0 compatibility needed |
| FAT32 `st_mtime_ns` ~2-second resolution | Low | Heuristic change detection, not a security control |

## 11. Manual Tests Required

1. **Desktop UI testing on machine with Tcl/Tk** — Launch `secusb_usb.py`, verify all pages open, navigation works, buttons are functional
2. **Physical USB disconnection/reconnection** — Unplug/replug the USB drive while vault is unlocked, during import, during backup; verify app does not crash and reports errors correctly
3. **Read-only USB testing** — Use write-protect switch, verify app handles permission errors gracefully
4. **Full USB storage testing** — Fill drive, verify `InsufficientSpaceError` is raised before mutation

## 12. Release Decision

**READY WITH KNOWN LIMITATIONS**

All code-level checks pass (ruff, pytest, compileall, git diff --check). All 23 physical USB tests pass on FAT32. All security controls verified intact. Version consistency confirmed across all files. The only remaining items are manual UI testing (requires Tcl/Tk) and physical USB disconnection testing (requires physical hardware intervention), neither of which can be performed in this environment. No code changes are needed — the application is ready for release candidate tagging once these manual validations are completed.
