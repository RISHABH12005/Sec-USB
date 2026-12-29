# SecureVault 1.2.0 project status

The Windows source build passed the desktop smoke test and vault tests. Release
verification still requires testing the installer and a physical USB drive.

## Completed

- The vault engine supports password-protected storage for files and folders,
  including import, rename, delete, extract, verify, backup, and restore.
- The Windows smoke test covers vault creation, file listing, Favorites, clearing
  Recents, locking, and reopening. Separate local vault verification confirmed that
  extracted and restored bytes matched the original and a wrong password was rejected.
- Fixed unlock crashes in Recents and Security Center, stale Favorites widgets,
  and the installer filename mismatch. Security Center now offers integrity
  verification on demand and labels its backup count accurately.
- Organized user guides and hardware notes under `docs/`. This checklist replaces
  the overlapping progress, readiness, and final-validation reports.

## Verification and issues

| Area | Result |
| --- | --- |
| Windows source and vault tests | 188 passed, 79 subtests passed. The hidden launcher smoke test passed. The Windows symlink case was skipped because this session cannot create symlinks. |
| Project checks | Ruff, Python compilation, and Git whitespace checks passed. |
| Physical USB on `D:\` | Windows detects the drive. The workspace receives access denied, so the current checkout's USB workflow and unplug recovery remain unverified. [Historical hardware notes](USB_HARDWARE_TEST_REPORT.md) |
| Windows packaging | [Unsigned portable and setup executables built](DEVELOPMENT.md). Portable and isolated test payloads passed launch checks. Standard setup and uninstall remain unverified. |
| Linux and macOS | CI defines a Linux executable and an Intel macOS app bundle. Windows Python 3.12 and 3.13 exchanged fixtures. WSL failed with REGDB_E_CLASSNOTREG. The separate Phase 3 Windows and Debian 13 fixture exchange passed both ways. The Debian package passed reproducibility and extracted-layout tests. Linux graphical launch, package installation and macOS validation are pending. |
| Storage | [256 MiB, 1 GiB and 4,032 MiB local round trips](STORAGE.md) matched SHA-256. Empty folders and whole-second modification times have Windows regression coverage. |
| Local privacy | State v2 removes plaintext Favorites and legacy history on successful migration. See [limitations](../SECURITY.md). |
| Recents | Import, extraction, file rename and playback populate session history. Lock clears it. |
| Settings | Startup reads the saved timeout. Extraction, collision and delete preferences are wired to operations. |
| Drive selection | Overview selects a mounted folder for Open and Create. A disposable directory simulates disconnection in tests. |

## Desktop validation

All 13 focused GUI tests passed using the packaging interpreter. Portable
and isolated installer payload smoke tests passed. [Updated build hashes and
keyboard controls](DEVELOPMENT.md) reflect Phase 4. See the [compatibility matrix](PLATFORM_SUPPORT.md)
for the Phase 3 source verification. A 3,994 MiB random file passed the local round trip. Physical USB recovery remains unverified.

## Release checklist

1. Build the Windows executable and installer in CI. Test install, launch, vault
   open, and uninstall on a Windows 11 machine using a disposable vault.
2. Repeat create, import, lock, reopen, extract, verify, backup, and restore on a
   writable USB drive. Use a disposable vault for unplug and reconnect tests.
3. Test package installation and launch on Debian and Ubuntu, then test the
   macOS app on Intel and Apple Silicon before claiming support.
4. Validate settings, file history, and native drive dialogs on each platform.
   Validate multi-GB memory use and metadata across operating systems.
5. Publish the tested artifacts with the release. Code signing and an independent
   security review remain open.

The vault protects files stored inside it. Deleting the vault from the operating
system or formatting the USB drive can still destroy its contents. Keep an
independent backup.
