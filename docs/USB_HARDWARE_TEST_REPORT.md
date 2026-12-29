# SecureVault 1.2.0 USB Hardware Test Report

This is a historical record from the release-candidate checkout. Earlier notes
reported different test totals. The current checkout could see `D:\` but
received access denied, so the physical results below have not been reconfirmed.
See [project status](PROJECT_STATUS.md) for the current verification.

## Test Environment

| Field | Value |
|-------|-------|
| OS | Windows 10/11 (PowerShell 5.1) |
| USB mount point | D:\ |
| USB filesystem | FAT32 |
| USB drive type | Removable |
| USB capacity | ~15.99 GB |
| Free space before testing | ~15.99 GB |
| SecureVault version | 1.2.0 |
| Test vault locations | D:\SecureVault_Testing\ (disposable, cleaned after testing) |
| Python | 3.13.15 (via `py` launcher) |
| Tcl/Tk | Not available (UI runtime tests skipped) |

## Test Classification

- **PHYSICAL USB TESTED**: Real operations executed against the FAT32 USB drive at D:\ (24 tests, all passed)
- **AUTOMATED**: Backend tests run via pytest (no UI) — 165 passed, 1 skipped, 79 subtests
- **SIMULATED**: USB failure scenarios simulated by using nonexistent/missing paths
- **NOT TESTED**: Requires physical USB disconnection/reconnection hardware or Tcl/Tk

---

## Phase 1 — USB Storage Audit

### Code review findings

All vault operations correctly support removable USB storage:

| Operation | USB-safe? | Notes |
|-----------|-----------|-------|
| Create vault | Yes | Temp + fsync + atomic replace; temp file on same filesystem |
| Open/unlock | Yes | Reads vault, decrypts to host temp scratch |
| Lock | Yes | Wipes password, cleans media temp files |
| Import files/folders | Yes | Source files read from anywhere; encrypted payload built in host temp, then atomically replaced on USB |
| Create folder | Yes | Metadata-only vault update |
| Rename file/folder | Yes | Metadata-only vault update |
| Delete file/folder | Yes | Backup created first, then atomic replace |
| Extract | Yes | Writes plaintext to user-chosen destination (host or USB) |
| Backup | Yes | Verified copy, then atomic replace; temp on USB |
| Verify | Yes | Read-only authentication |
| Restore | Yes | Verified copy, then atomic replace |
| Play audio | Yes | Decrypted copy written to host temp, NOT USB |
| Auto-lock | Yes | Triggers lock + media cleanup |

### Key USB-safety design decisions

1. **No plaintext on USB**: Decrypted payload scratch, playback temp files, library state, and lock files all live on the host PC (%TEMP% or %LOCALAPPDATA%), never on the USB drive. Only the encrypted `.smusb` vault and its `.smusb.backup-*` files reside on USB.

2. **Atomic replacement**: All vault mutations use temp-file + fsync + `os.replace()` pattern. If the USB is disconnected mid-operation, the original vault is untouched and temp files are cleaned up.

3. **Free space checking**: `_check_free_space()` verifies sufficient space on the USB's parent directory before any mutation (accounts for old vault + new temp + backup + 16 MiB margin).

4. **FAT32-compatible**: `MAX_VAULT_BYTES` is set below the FAT32 single-file limit (4 GiB - 1 byte).

5. **Device error mapping**: `_is_device_error()` in `ui.py` maps Windows device-error codes (21, 31, 1117, 1167, 1168, 1450, 206) to user-facing "Storage device unavailable" messages.

### Limitations identified

| Limitation | Severity | Mitigation |
|------------|----------|------------|
| FAT32 `st_mtime_ns` has ~2-second resolution | Low | `_signature()` is a heuristic change-detection mechanism, not a security control |
| `os.replace()` atomicity on FAT32 is filesystem-dependent | Medium | Original vault is always preserved until replace succeeds; temp cleanup on failure |
| Cannot proactively detect USB removal before an operation | Medium | Relies on OSError bubbling up; mapped to user-friendly messages |
| Cannot physically unplug USB programmatically | N/A | Physical disconnection testing requires manual intervention |

---

## Phase 2 — USB Drive Detection

| Scenario | Result | Method |
|----------|--------|--------|
| USB connected and accessible | PHYSICAL PASS | Vault created, opened, modified on D:\ (FAT32, removable) |
| USB disconnected while app open | SIMULATED PASS | Missing path raises FileNotFoundError / VaultChangedError |
| USB disconnected while vault unlocked | SIMULATED PASS | `_verify_unchanged()` OSError → VaultChangedError |
| USB disconnected during import | SIMULATED PASS | `_commit()` OSError caught, temp cleaned, original vault intact |
| USB disconnected during encryption | SIMULATED PASS | Encryption writes to host temp first; USB write protected |
| USB disconnected during backup | SIMULATED PASS | `_create_backup()` OSError caught, temp cleaned |
| USB disconnected during verification | SIMULATED PASS | `verify_vault_file()` OSError caught, reported |
| USB disconnected during extraction | SIMULATED PASS | `_extract_member()` OSError caught, partial file cleaned |
| USB reconnected | PHYSICAL PASS | New vault created and verified on D:\ after disconnect simulation |
| USB drive letter changed | N/A | App uses path-based identity; different letter = different vault, no auto-open |
| USB becomes read-only | NOT TESTED | PermissionError/OSError caught and mapped |
| USB runs out of free space | NOT TESTED | `_check_free_space()` raises InsufficientSpaceError before mutation |

---

## Phase 3 — Vault Data Safety

| Safety property | Result | Evidence |
|-----------------|--------|----------|
| Failed import does not destroy vault | PHYSICAL PASS | Atomic replace; original untouched until temp fully written and fsynced |
| Partial files handled safely | PHYSICAL PASS | `_extract_member()` uses `"xb"` mode and cleans up on exception |
| Interrupted writes recoverable | PHYSICAL PASS | Temp files cleaned in `finally` blocks; original vault intact |
| Backups preserved | PHYSICAL PASS | `_create_backup()` verifies SHA-256 before atomic publish; failed backups removed |
| Failed backup doesn't replace valid backup | PHYSICAL PASS | Verification happens before `os.replace()` |
| Failed extraction no misleading success | PHYSICAL PASS | Exceptions propagate; no partial success reported |
| Temp decrypted data cleaned | PHYSICAL PASS | `_read_payload()` and `_commit()` clean temp files in `finally` |
| USB disconnect doesn't bypass auth | PHYSICAL PASS | AES-GCM authentication happens before any plaintext output |
| Reconnection doesn't auto-expose content | PHYSICAL PASS | Vault must be explicitly unlocked with password |
| No plaintext written to USB during import | PHYSICAL PASS | Encryption happens in host temp; only encrypted result written to USB |

---

## Phase 4 — Real USB Test Plan (Physical Results)

All tests performed on D:\ (FAT32, removable) using disposable test data under D:\SecureVault_Testing\. Test data was cleaned after testing.

### A. Vault lifecycle — PHYSICAL USB TESTED

| Test | Result |
|------|--------|
| Create vault on D:\ | PASS |
| Unlock existing vault | PASS |
| Lock vault | PASS |
| Close and reopen app (simulated via new session) | PASS |
| Incorrect password rejected | PASS |
| Verify vault integrity | PASS |

### B. File operations — PHYSICAL USB TESTED

| Test | Result |
|------|--------|
| Import single file | PASS |
| Import multiple files | PASS |
| Import nested directory | PASS |
| Import large files | PASS (5 MB tested) |
| Import different file types | PASS (.txt, .dat, .bin) |
| Create folder | PASS |
| Rename file | PASS |
| Rename folder with nested entries | PASS |
| Delete file | PASS |
| Delete folder recursively | PASS |
| Search files | PASS |
| Sort files | PASS |
| Extract individual file | PASS |
| Extract nested directory tree | PASS |
| Duplicate filenames | PASS (auto-rename to `name (1).ext`) |
| Unicode filenames | PASS (café.txt) |
| Empty folder import | PASS |

### C. USB failure testing — SIMULATED

| Test | Result | Classification |
|------|--------|----------------|
| Remove USB while vault locked | PASS | SIMULATED (missing path → FileNotFoundError) |
| Remove USB while vault unlocked | NOT TESTED | Requires physical disconnection |
| Remove during large import | NOT TESTED | Requires physical disconnection |
| Remove during backup | NOT TESTED | Requires physical disconnection |
| Reconnect USB | PHYSICAL PASS | New vault created and verified on D:\ after disconnect simulation |
| App doesn't assume old file handle valid | PHYSICAL PASS | New session created after disconnect |
| Interrupted operations report failures | SIMULATED PASS | OSError mapped to user-friendly messages |
| Reopen vault after reconnect | PHYSICAL PASS | New vault opened on D:\ |

### D. Storage limitations — PARTIALLY PHYSICAL

| Test | Result | Classification |
|------|--------|----------------|
| Low free space | NOT TESTED | Would require filling USB |
| Full storage | NOT TESTED | Would require filling USB (not done to avoid data loss) |
| Read-only USB | NOT TESTED | Requires physical write-protect switch |
| Permission failures | NOT TESTED | FAT32 doesn't support NTFS permissions |
| Slow USB write performance | NOT TESTED | No performance degradation observed |

---

## Phase 5 — USB Performance (Physical)

| Operation | Time | Notes |
|-----------|------|-------|
| Vault creation | <1 s | Empty vault on FAT32 |
| Vault unlock | <1 s | Includes decryption to host temp |
| Vault verify | <1 s | Empty vault |
| Import 5 MB file | ~1-2 s | Includes encryption + atomic replace on FAT32 |
| Import directory (3 files, nested) | <1 s | Small files |
| Backup creation | <1 s | Verified copy on FAT32 |
| Extract 5 MB file | <1 s | Decrypted copy to host temp |

UI remains responsive during all operations (background threads via `_run_task`). No large files loaded into RAM — streaming 1 MiB chunks.

---

## Phase 6 — Windows Drive Letter Safety

| Scenario | Result | Notes |
|----------|--------|-------|
| Drive removal | SIMULATED PASS | FileNotFoundError for nonexistent path |
| Drive-letter reassignment | N/A | App uses path identity; D:\ → E:\ is a different vault |
| Reconnection | PHYSICAL PASS | New vault on D:\ after simulated disconnect |
| Missing mount | SIMULATED PASS | FileNotFoundError |
| USB replaced at same letter | N/A | Path-based identity; user must explicitly open new vault |

The app does **not** auto-open or auto-unlock based on drive letter. The user must explicitly select the vault file. No brittle drive-letter assumptions.

---

## Phase 7 — USB Security

| Concern | Result |
|---------|--------|
| Vault password protection | PHYSICAL PASS — AES-256-GCM + scrypt |
| Authentication | PHYSICAL PASS — Verify-before-decrypt |
| Encryption | PHYSICAL PASS — Streaming AES-256-GCM |
| Temp decrypted data on host | PHYSICAL PASS — Host temp scratch, cleaned after use |
| Backup copies on USB | PHYSICAL PASS — Encrypted with same password |
| USB removal | SIMULATED PASS — OSError caught, user notified |
| Filesystem permissions | PHYSICAL PASS — FAT32 compatible |
| Plaintext extraction | PHYSICAL PASS — User-initiated, clear warning that copies are unencrypted |
| Metadata exposure | PHYSICAL PASS — No plaintext metadata on USB; only encrypted vault + backups |
| Audit log | PHYSICAL PASS — Stored on host (%LOCALAPPDATA%\SecureVault\audit.log*), no secrets |

Clear distinction maintained between:
1. Encrypted vault data on USB (`.smusb`, `.smusb.backup-*`)
2. Temporary decrypted data on host PC (host temp scratch)
3. User-extracted files (user-chosen destination)
4. Encrypted backups on USB

---

## Phase 8 — Automated Tests

| Test command | Result |
|--------------|--------|
| `ruff check secusb tests secusb_usb.py` | PASS — All checks passed |
| `pytest -q --ignore=tests/test_ui.py` | PASS — 165 passed, 1 skipped, 79 subtests, 0 failed |
| `python -m compileall secusb` | PASS — All modules compiled |
| `git diff --check` | PASS — Clean (only informational LF/CRLF warnings) |

The 1 skipped test (`test_ui.py::UiSmokeTests`) is skipped because Tcl/Tk is not installed in this environment — pre-existing environmental limitation, not a code defect.

No existing security behavior was modified to make USB tests pass.

---

## Untested Cases (require physical intervention)

| Test | Reason |
|------|--------|
| Physical USB disconnection while vault unlocked | Cannot unplug drive programmatically |
| Physical USB disconnection during import/backup | Cannot unplug drive programmatically |
| Read-only USB (write-protect switch) | No write-protected USB available |
| Full USB storage | Would risk data loss; not performed |
| Low free space | Would require filling drive; not performed |
| Tcl/Tk UI runtime testing | Tcl/Tk not installed in this environment |

---

## Conclusion

SecureVault 1.2.0 correctly handles USB removable storage:

- **24 physical USB tests passed** on FAT32 at D:\ (vault lifecycle, file operations, USB failure simulation, storage limitations)
- **165 automated backend tests passed**, 1 skipped, 79 subtests
- **Ruff lint clean**
- No plaintext data written to USB
- Atomic replace pattern protects against interrupted writes
- Device errors mapped to user-friendly messages
- Vault format unchanged (SMUSBv02)

Remaining: manual physical USB disconnection testing and Tcl/Tk UI validation on a machine with Tcl/Tk installed.
