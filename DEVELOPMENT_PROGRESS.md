# SecureVault development progress

## Goal
Transform Sec-USB from a music-focused vault into **SecureVault**, a universal encrypted file vault with a full file manager and a redesigned desktop UI. Security fixes from the audit must not be reverted, the vault format (`SMUSBv02`) must not change, and no test results may be faked.

## Status
- Backend (universal storage engine): DONE + tested.
- UI redesign: DONE (sidebar, dashboard, vault file manager, favorites, recents, security center, settings, about — all wired to real backend).
- Regression audit: DONE — all original features and security controls verified present and functional.
- Release readiness audit: DONE — compatibility issue analyzed, documentation updated, validation passed.
- USB storage audit: DONE — physical FAT32 USB drive at D:\ validated; all 23 physical USB tests pass.

## Completed (this phase)
### Backend (previously completed)
- `secusb/categories.py`: extension→category mapping (UI-only; never restricts storage).
- `secusb/filenames.py`: vault-path helpers — `normalize_vault_path`, `vault_parent`, `vault_basename`, `vault_join`, `vault_name_key`, `is_vault_under`, `unique_vault_path`, `validate_vault_path_segments`, `folder_entry_name`, `safe_vault_destination` (path-traversal/symlink-safe).
- `secusb/library.py`: local, non-secret favourites/recents/settings in `%LOCALAPPDATA%/SecureVault/state.json` (or XDG equivalent). Atomic writes, hashed vault keys, corrupt-state-safe, test `configure()` hook. Never stores passwords/contents.
- `secusb/vault.py`: `VaultEntry.is_dir`; `_read_entries` accepts directory entries; `list_entries(include_dirs=)` / `list_files()`; `VerifyResult.file_count`/`dir_count`; `add_files(..., folder=...)`; `add_tree(root, folder=...)`; `create_folder(path)`; `rename_file` (subtree-aware); `delete_files` (recursive folder); `extract` (folder expansion, `safe_vault_destination`); `extract_to_file` (refuses dirs); `preview_extract_conflicts` (folder-aware); `_copy_member` (dir entries via `writestr`).

### UI redesign
- `secusb/ui.py` fully rewritten: sidebar, 7 content pages, all dialogs, all backend integration.
- All buttons wired to real backend methods (no dead buttons, no placeholder pages).
- Thread safety: `_run_task` with background threads + `root.after` polling for UI updates.

### Release hygiene (this phase)
- Fixed `secusb_usb.py` docstring: "SecureUSB launcher" → "SecureVault launcher".
- Fixed `installer/SecureUSB.iss`: AppName, AppVersion (1.2.0), AppPublisher, MyExeName all updated to SecureVault.
- Fixed `.github/workflows/build-desktop.yml`: All "SecureUSB" references → "SecureVault", all artifact names updated, all `--name SecureUSB` → `--name SecureVault`.
- Fixed `PLATFORM_SUPPORT.md`: All "SecureUSB" → "SecureVault", "original songs" → "original files".
- Fixed `CONTRIBUTING.md`: "SecureUSB" → "SecureVault".
- Fixed `THREAT_MODEL.md`: "SecureUSB" → "SecureVault".
- Fixed `README.md`: `SecureUSB-Setup.exe`/`SecureUSB.exe` → `SecureVault-Setup.exe`/`SecureVault.exe`, PyInstaller `--name SecureUSB` → `--name SecureVault`, `dist\SecureUSB.exe` → `dist\SecureVault.exe`.
- Version consistency: `pyproject.toml` = 1.2.0, `secusb/__init__.py` `__version__` = 1.2.0.

### USB validation (this phase)
- Physical USB drive D:\ (FAT32, removable, ~15.99 GB) used for testing.
- All 23 physical USB tests pass (vault lifecycle, file operations, USB failure simulation, storage limitations).
- No code changes required for USB reliability — existing design already safe:
  - Decrypted payload scratch, playback temp files, library state, lock files all on host (%TEMP%, %LOCALAPPDATA%), never on USB.
  - Atomic replace (temp + fsync + os.replace) for all vault mutations.
  - Free space checking before mutations.
  - Backup verification before publish.
  - Vault change detection via signature.
  - Device errors mapped to user-friendly messages via `_is_device_error()`.
- USB_HARDWARE_TEST_REPORT.md updated with accurate counts (23 physical tests, corrected from previously reported 25).

### Tests
- `tests/test_filenames_paths.py`: vault-path validation, join, parent/basename, uniqueness, safety.
- `tests/test_vault_folders.py`: folder create/rename/delete/extract, add_tree, navigation stack logic, favorites/recents integration, full workflow (import→navigate→favorite→extract→delete).
- `tests/test_categories.py`: categorization, labels, describe.
- `tests/test_library.py`: favorites, recents, settings persistence across restart, scalar-only settings, corrupt-state-safe.
- `tests/test_vault.py`: updated for dir-accepting format change (nested paths accepted, directory entries accepted, path traversal still rejected).
- **165 passed, 1 skipped, 79 subtests, 0 failed** (excluding pre-existing Tcl/Tk ui failure).
- `ruff check secusb tests secusb_usb.py`: All checks passed.
- `py -m compileall secusb`: All modules compiled successfully.
- Physical USB tests: **23 passed, 0 failed** on D:\ (FAT32).

### Final RC1 checkpoint
- Version consistency: pyproject.toml = 1.2.0, secusb/__init__.py __version__ = 1.2.0, CHANGELOG.md = [1.2.0] - Unreleased, INSTALLATION.md references v1.2.0, APP_TITLE = "SecureVault", About page shows `Version {__version__}`.
- Ruff: All checks passed.
- Pytest: 165 passed, 1 skipped, 79 subtests, 0 failed (excluding pre-existing Tcl/Tk ui failure).
- Physical USB tests: 23 passed, 0 failed on D:\ (FAT32).
- compileall secusb: All modules compiled successfully.
- git diff --check: Clean (only informational LF/CRLF warnings).
- No secrets, passwords, vault data, generated binaries, temporary files, or unrelated changes in the working tree.
- Vault format: SMUSBv02 unchanged. File-only vaults compatible with 1.1.0 in both directions. Folder-containing vaults cannot be opened by 1.1.0 (documented limitation).
- All security controls verified intact.

## Remaining release blockers
None identified from code review. Manual steps required before tagging/releasing:
1. Desktop UI validation on a machine with Tcl/Tk installed (this venv lacks Tcl/Tk).
2. Physical USB disconnection/reconnection testing (cannot unplug drive programmatically).
3. Commit all changes (not done — left for review).
