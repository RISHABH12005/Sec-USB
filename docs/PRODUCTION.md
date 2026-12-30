# Desktop release readiness

## Defensive assessment

Tests use generated local files. Run `python -m pytest -q -rs` in the project
environment with a working Tk display. Run the modules below individually for a
focused check. These checks cover known failure modes. They provide neither
third-party penetration testing nor certification.

| Tier | Scope and observed behavior | Reproduce with pytest |
| --- | --- | --- |
| Basic | Incorrect passwords and locked sessions fail. Idle lock dismisses private prompts. Read-only sessions permit export and block edits. | `tests/test_passwords.py tests/test_ui.py tests/test_vault.py` |
| Intermediate | Malformed, modified and truncated input is rejected. Authentication precedes decrypted output. Check unsafe paths, log redaction, file conflicts, recovery and rollback. | `tests/test_crypto.py tests/test_filenames_paths.py tests/test_audit.py tests/test_securetmp.py tests/test_transactions.py` |
| Advanced | Exercise cross-process locking, new salt and nonce on rewrite, bounded KDF parameters, ZIP limits, a seeded 48-file valid input set, late storage failures, mismatched artifacts and release policy. | `tests/test_locking.py tests/test_vault_folders.py tests/test_format_matrix.py tests/test_transactions.py` plus the package checks below |

### Findings and residual risk

- **High impact, previous output loss.** An interrupted single-file extraction
  could delete an existing destination. A later batch failure could leave
  earlier overwrites in place. Exports now stage all content first, propagate
  flush failures, recheck the vault and track previously existing files until
  publication completes. Normal exports require no permanent backup.
- **High impact, incomplete import.** A missing source could be skipped while
  other files were committed. Mixed selections, inaccessible directory walks
  and links in a selected tree now abort the update. Selecting a folder
  containing the open vault is refused. A wholly ineligible file selection
  still reports skipped inputs without changing the vault.
- **High impact, final-write uncertainty.** The temporary encrypted result is
  checked for size and authenticated before replacing the active file. Restore
  verifies its staged copy before replacing the destination. Failed staging
  leaves the old file in place. Deletion still requires a verified backup.
- **Release blocker, publisher trust.** Windows and Linux preview packages
  remain unsigned. The Mac bundle has an ad hoc integrity seal. Checksums
  detect corruption only when compared against a trusted source. The
  application has no trusted automatic updater.

The implementation uses the existing cryptography library. Each v2 write
requests a new 16-byte salt and 12-byte nonce from the OS and uses a 16-byte
GCM tag. Fresh vaults default to scrypt N=131072, r=8, p=1. Reads check
parameter bounds before derivation. The 512 MiB KDF memory limit, work
limit, 10,000 entries and 4,032 MiB size limits remain in force. A test of new
header values checks wiring only. It cannot prove randomness or cryptographic
strength. The ZIP central directory may allocate memory before entry validation.

See [storage limits and recovery](STORAGE.md) for interruption boundaries.
Concurrent mutation by another process, hostile filesystem behavior, firmware
caching and sudden power loss require separate validation. Local logs reveal
timing, sizes and event types. Python cannot guarantee process memory erasure.

## Production gates

1. For the exact commit, require successful desktop tests, dependency audit,
   all four package checks, digest verification and independent CodeQL review.
   The desktop workflow gates packaging on the first two. CodeQL is separate.
   Runtime dependency auditing does not audit all build tools.
2. Use an approved trusted Windows signing service or certificate. Sign and
   timestamp the app **before** building Setup, then sign and timestamp Setup.
   In PowerShell 7 run `installer/verify-windows.ps1` with `-Portable`, `-Setup`,
   `-Installed` and `-PublisherSha256` pointing to the three files and the approved
   leaf certificate SHA-256 digest, respectively. CI accepts that public digest
   as `SECUSB_WINDOWS_PUBLISHER_SHA256`. If set, any unsigned, invalid,
   untimestamped or differently signed package fails. Without the pin, the
   preview check only compares the installed and packaged EXE hashes. This
   script cannot issue certificates or sign packages.
3. Build each Mac architecture on its matching runner. Production needs
   Developer ID Application signing of nested code and the app, hardened
   runtime, a trusted timestamp, signed DMGs, notarization, stapling and
   Gatekeeper checks on a clean machine. The current ad hoc process cannot
   pass this gate. Never submit packages to Apple without authorization.
4. Test the final AppImage on an Ubuntu 24.04 x86_64 desktop, including normal
   launch with FUSE and extract-and-run. CI uses Xvfb and extract-and-run.
   It also extracts an internal Debian package and tests its Python entry
   point. This does not test dependency resolution, desktop integration,
   installation with apt, upgrades or removal.
5. Stable drafts remain blocked until a reviewed workflow enforces trusted
   production signing, notarization, checks and approval. Only explicit preview
   tags such as `v1.2.0-preview.2` can prepare a draft prerelease. Manual
   publishing remains a separate decision. This workflow cannot prevent an
   authorized repository owner from releasing outside it.

## Safe physical reconnect check

Only the drive owner should perform this test. Confirm the label, capacity,
filesystem and USB disk identity again, since drive letters can change. Use
a fresh test folder containing only a new vault of synthetic files. Record a
local manifest of paths and SHA-256 hashes. Lock and close the app, close all
other applications using the device and wait for Windows to confirm safe
removal. If the device is busy, stop. Never force dismount or removal.
Reconnect, identify the volume again, reopen the disposable vault and export
to a fresh local directory. Compare all paths, sizes, hashes and empty folders.
Remove only the identified test files after checking the results. A simulated
missing path or reopening a still-connected drive is not evidence of a
physical reconnect.
