# SecureVault

A desktop app that stores documents, source code, photos, videos, audio, folders, and other files inside a password-protected `.smusb` encrypted vault.

The vault is a single encrypted file. The app does **not** encrypt the USB drive itself,
does not hide files on the drive, and does not bypass formatting or autorun limits.

## Important security boundary

SecureVault encrypts the contents of its `.smusb` vault. It does not encrypt or lock the whole USB drive, and it cannot stop Windows or another computer from deleting the vault file or formatting the drive. For whole-drive protection on Windows, use **BitLocker To Go** on a supported removable drive and keep a separate backup. Keep the `.smusb` vault on the selected drive and unlock it with SecureVault when you need your files.

The media preview is only a convenience for opening audio/video files. SecureVault is a general-purpose file vault, not a music-only player. External apps may need temporary decrypted copies; extracted files are unencrypted outside the vault.

## Features

- Create, open, and lock an encrypted vault.
- Add files and folders; import entire folder trees.
- List, browse, rename, delete, and extract files and folders.
- Play a selected song with the Windows default player or a player you choose.
- Create an extra encrypted backup at any time.
- Automatic, verified encrypted backup before deleting files; adds and renames do not create backups.
- Streaming encryption, so large vaults are not loaded into memory.
- Safe filenames, case-insensitive duplicate detection, and path-traversal protection.
- Background work with progress dialogs, so the window does not freeze during scrypt or I/O.
- Clear warnings for every operation that exposes plaintext outside the vault.
- Dashboard with real vault statistics and quick actions.
- Favorites and recent files, persisted between sessions.
- Security center with integrity verification, backup status, and recommendations.
- Settings for auto-lock, read-only mode, and application preferences.

## Architecture

```text
secusb_usb.py / python -m secusb
        |
        v
  secusb/ui.py            Tkinter UI, worker threads, dialogs, auto-lock, read-only
        |
        +--> secusb/vault.py       VaultSession: create, unlock, add/extract/rename/delete,
        |                          backup, verify, restore, atomic commit
        |        |
        |        +--> secusb/crypto.py      v2 header, scrypt, AES-256-GCM streaming
        |        +--> secusb/filenames.py   name validation, duplicate keys, safe paths
        |        +--> secusb/securetmp.py   private per-process scratch directory
        |        +--> secusb/locking.py     cross-process vault update lock
        |
        +--> secusb/player.py      random-named temporary playback copies + cleanup
        +--> secusb/passwords.py   advisory password-strength scoring
        +--> secusb/audit.py       redacted, allowlisted security event log
        +--> secusb/errors.py      user-facing exception types
        +--> secusb/categories.py  file-extension categories (UI only)
        +--> secusb/library.py     local favourites, recents, settings
```

The vault is a single encrypted zip payload. Every mutation decrypts to a private scratch
directory, rebuilds and validates a new archive, encrypts it to a temporary file, and atomically
replaces the vault only after the whole operation succeeds. A failed or interrupted update leaves
the original vault untouched.

## Screenshots

Screenshots are not checked in yet. To add them, capture the main window, the create/unlock
dialog, and the backup/verify panel, save them under `docs/screenshots/`, and link them here. Do
not include real vault contents, filenames, or passwords in screenshots.

## Important limits

- **Only files inside the vault are encrypted.** The rest of the USB drive is ordinary storage.
- **Formatting cannot be prevented.** Windows, another computer, a phone, or a disk tool can
  erase or reformat the drive. Keep a separate backup.
- **Autorun is not reliable.** This app does not auto-start on Windows, Android, iPhone, smart
  TVs, or car stereos. Windows blocks autorun from removable drives by default.
- **External players need a decrypted copy.** Playback writes a temporary decrypted file to
  Windows' temp folder. The app tries to delete it on lock, exit, or **Clean temp files**, but
  Windows may keep it open while the player is running.
- **Extracted files are not encrypted.** They are ordinary copies outside the vault.
- **Originals are never moved or deleted.** Adding reads a file and stores an encrypted copy.
  Deleting from the vault does not touch files outside it.
- **Password loss is permanent.** There is no recovery key or back door. Keep an offline copy
  of the password.
- **Wrong password and damage look the same.** AES-GCM reports one authentication failure for
  both. If you are certain the password is correct, restore a backup.
- **Flash erasure is not guaranteed.** Deleting vaults or backups does not physically erase
  flash memory because of wear levelling. Use full-disk encryption for that threat model.
- **Folders are supported.** Create folders, import folder trees, navigate into folders, and extract folder trees. Vault names use `/` as the folder separator, and original timestamps/attributes are not preserved.
- **No third-party security audit.** This is a practical personal tool, not a replacement for
  professionally reviewed full-disk encryption.

## Install

### Windows installer (recommended)

Download `SecureVault-Setup.exe` from the latest successful workflow artifact or from GitHub Releases. Run the Setup wizard and follow its prompts. The standalone `SecureVault.exe` is also provided. These builds are not code-signed by default, so Windows SmartScreen may show a warning.

### macOS and Linux

Download the matching artifact from the repository's Actions tab after a successful build, or from a tagged GitHub Release. macOS builds are not signed/notarized by default. Linux support depends on the desktop environment and system libraries.

### Android and iPhone/iPad

**Mobile install packages are not available yet.** The current application uses Tkinter, which is a desktop UI. Android needs an APK built from a dedicated mobile app; iPhone/iPad requires an iOS app and Apple signing/distribution. See [PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md) for the platform plan.

### Run from source (Windows)

If you prefer to run the Python source instead of installing the packaged app, use Python 3.10 or newer with Tcl/Tk:

```bat
py -m venv .venv
.venv\\Scripts\\python -m pip install --upgrade pip
.venv\\Scripts\\python -m pip install -r requirements.txt
.venv\\Scripts\\python secusb_usb.py
```

## First use

1. Plug in the USB drive. **Do not format it.**
2. Click **Create vault** and save the `.smusb` file on the USB drive.
3. Use a long, unique passphrase of at least 12 characters.
4. Click **Import files** or **Import folder** to add your data. The originals stay where they are.
5. Optionally click **New folder** to organise files inside the vault.
6. Lock and reopen the vault to confirm the password works.
7. Keep a copy of the vault somewhere else before deleting originals.
8. Playback works through external players only. Other devices cannot read `.smusb`.

## Using the app

| Action | Notes |
| --- | --- |
| Create vault | Refuses to overwrite an existing file. |
| Open vault | Unlocks in a worker thread; the UI stays responsive. |
| Lock / Ctrl+L | Clears the in-memory password and removes temporary songs where possible. |
| Add files | Adds files and folders; duplicates get `name (1).ext`, unsafe names are sanitised. |
| Extract selected | Never overwrites unless you explicitly choose **Yes**. **No** creates numbered copies. |
| Rename | Validates the new name and rejects case-insensitive duplicates. |
| Delete from vault | Creates and verifies an encrypted backup first; deletion stops if the backup fails. Originals outside the vault are untouched. |
| Play / Play with... | Writes a temporary decrypted copy, then launches a player. |
| Backup now | Extra verified encrypted copy next to the vault. |
| Safety & limits | Full warning list inside the app. |

## Security design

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

- **Encryption:** AES-256-GCM, streamed in 1 MiB chunks.
- **Key derivation:** scrypt with `N=2^17`, `r=8`, `p=1` by default (about 128 MiB of memory,
  OWASP's current minimum for interactive logins). New vaults use the current default; existing
  vaults keep the parameters stored in their header.
- **Authentication:** the magic, version, KDF parameters, and salt are authenticated as
  additional data. Header tampering fails instead of silently weakening the vault.
- **Fresh randomness:** a new salt and nonce are generated for every save.
- **Password handling:** the session keeps the password in a wipeable byte buffer. Locking
  zeroes it. The app never intentionally writes the password to disk, logs, configuration, or
  the vault (Windows may still page process memory).
- **Header sanity:** unreasonable scrypt parameters are rejected before the KDF runs.
- **Legacy support:** version 1 vaults from the original starter script can be opened; the next
  save upgrades the vault to version 2.

### Safe updates

Every add, rename, or delete uses a temporary archive and atomic replacement. Only deletion creates an automatic backup.

1. Decrypt the current vault into a private per-process scratch directory.
2. Verify the vault has not changed on disk since unlock.
3. Build and validate the new archive (safe names, no duplicates, size limit).
4. Check free space for the temporary update; deletion also reserves space for a backup.
5. For deletion only, copy the current encrypted vault to a backup and verify its size and SHA-256.
6. Encrypt the new archive to a temporary file, fsync it, and atomically replace the vault.
7. Refresh the on-disk signature.

If any step before the atomic replace fails, the original vault is untouched. An external change
to the vault is detected by size, modification time, and a SHA-256 hash of the first 64 bytes.

### Backups and recovery

- Only deletion creates automatic backups. Adds and renames do not create extra copies.
- Automatic backups are named like
  `music.backup-20261024-214530-a1b2c3.smusb`, next to the vault.
- Backups are encrypted with the same password as the vault.
- A backup is written to a temporary file, verified, and then renamed into place, so an
  interrupted backup does not look like a valid one.
- **Backup now** creates an extra copy without changing the vault.
- **Verify** authenticates a vault or backup and reports its file count and size.
- **Restore** copies a verified backup to a new file, verifies the copy again, and refuses to
  overwrite an existing file unless you confirm it. Restoring over the currently open vault is
  blocked until you lock it.
- To recover, open a backup with **Open vault**, extract what you need, then create a fresh
  vault and add the files again.
- Backups accumulate until you delete them. They contain the same encrypted data and are not a
  substitute for an off-device backup.

### Filename and extraction safety

- Names are validated against Windows rules, reserved device names, control/bidi characters,
  trailing dots/spaces, and length limits.
- Vault members that contain duplicates or unsafe names are rejected at unlock.
  Directory components (folders) are accepted; unsafe paths are still refused.
- Extraction resolves the target inside the chosen folder and refuses any escape.
- Existing files are never overwritten unless the user explicitly confirms.
- Zip entries are streamed with a size check, so a malicious archive cannot claim a small size
  and inflate without bound.

### Temporary playback copies

- Directory: `%TEMP%\SecureUSB-*`.
- Each song is random-named, and the app attempts to restrict permissions where Windows allows.
- Files are deleted on lock, exit, or **Clean temp files**.
- Startup cleanup removes leftovers older than 24 hours.
- If Windows or the player still holds a file, the app reports it instead of hiding the failure.
  Close the player and retry.

Decrypted scratch zips used while encrypting/rewriting a vault are kept in a private per-process
scratch directory (`%TEMP%\SecureUSB-scratch-*`), not the shared system temp folder, and are
deleted immediately after use. Stale scratch directories are cleaned at startup.

### Operating modes

- **Read-only mode:** open a vault without being able to add, rename, or delete files. Useful
  when the vault is on read-only media or you only need to extract or play files.
- **Auto-lock:** the vault locks automatically after a configurable idle period (default 15
  minutes). Any click or key resets the timer.
- **Password strength:** a strength meter is shown when creating a vault.
- **Audit log:** create/unlock/lock, add/delete/rename, backup, verify, and restore events are
  written to a redacted append-only log in your local application data folder. Passwords and
  filenames are never recorded.

## Tests

```bat
.venv\Scripts\python -m unittest discover -s tests -t . -v
```

Result on Windows 11 with the environment above: **126 tests, all passing**. The suite covers the
vault format, authentication failures, legacy migration, filename/path safety, Unicode duplicate
keys, corrupt and malicious archives, backup verification and restore, atomic-replace failure,
external changes, temp-copy cleanup, cross-process locking, read-only mode, password scoring, the
redacted audit log, and a Tkinter UI smoke test (skipped automatically when no display is
available).

Lint:

```bat
.venv\Scripts\python -m pip install ruff
.venv\Scripts\ruff check secusb tests secusb_usb.py
```

Ruff settings live in `pyproject.toml`.

## Security documentation

- [SECURITY.md](SECURITY.md) — reporting vulnerabilities and the security model.
- [THREAT_MODEL.md](THREAT_MODEL.md) — assets, adversaries, threats, and mitigations.
- [CHANGELOG.md](CHANGELOG.md) — release history.
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup and review guidelines.

## Packaging (optional, not verified here)

PyInstaller is listed in `requirements-build.txt`. CI builds the packages on supported runners; always test a downloaded build with a copy of a vault before relying on it:

```bat
.venv\Scripts\python -m pip install -r requirements-build.txt
.venv\Scripts\pyinstaller --noconfirm --clean --onefile --windowed ^
  --name SecureVault secusb_usb.py
```

The result is `dist\SecureVault.exe`. Test it with a copy of a vault before relying on it.
Unsigned PyInstaller executables are sometimes flagged by antivirus software.

## Project layout

```text
secusb_usb.py       launcher
secusb/
  __main__.py            python -m secusb entry point
  audit.py               redacted append-only security event log
  crypto.py              vault header, scrypt, AES-GCM streaming, legacy format
  errors.py              user-facing exception types
  filenames.py           filename validation and safe destinations
  locking.py             cross-process vault update locks
  passwords.py           advisory password-strength meter
  player.py              temporary decrypted playback copies
  securetmp.py           private scratch directory for decrypted payloads
  ui.py                  dark Tkinter interface and dialogs
  vault.py               sessions, add/extract/rename/delete, backups, atomic updates
tests/                   unit and UI smoke tests
pyproject.toml           packaging, entry point, ruff settings
requirements.txt         runtime dependency
requirements-build.txt   optional PyInstaller dependency
SECURITY.md              vulnerability reporting and security model
THREAT_MODEL.md          assets, adversaries, and mitigations
CHANGELOG.md             release history
CONTRIBUTING.md          development and review guidelines
```

## Troubleshooting

- **"cryptography" is missing** — activate the venv or run the `pip install` command above.
- **Tkinter is missing** — reinstall Python from python.org with the Tcl/Tk option enabled.
- **Authentication failed** — check the password and keyboard layout. If it is definitely
  correct, the vault is damaged; use a backup.
- **"Vault changed outside this application"** — another program changed the vault. The app
  locks it for safety. Reopen it.
- **Not enough free space** — updates need room for temporary rewrite files; deletion also needs room for a verified backup of the current vault.
- **A temporary song will not delete** — close the player, then use **Clean temp files**.
- **The drive disappeared** — reconnect it without formatting, then reopen the vault.

## Roadmap

Prioritized, and not yet implemented unless a release note says so:

1. **Assurance:** fuzz the header parser and zip-payload reader; add property-based tests for
   filename validation; publish a dependency lock/SBOM and enable Dependabot alerts.
2. **Review:** commission an independent security review before calling any build
   production-ready.
3. **Distribution:** code-sign Windows/macOS builds and verify release artifacts.
4. **Hardening:** optional keyfile or second factor, best-effort memory locking, and a
   tamper-evident audit-log option.
5. **Usability:** multi-vault management and storage analytics, without expanding the trusted
   computing base.
6. **Platforms:** mobile clients are a separate product (the current UI is desktop Tkinter); see
   [PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md).

## Dependency and supply chain

- Runtime dependency: `cryptography>=42.0.0` (AES-GCM and scrypt). Keep it patched; CI installs
  from `pyproject.toml`. Build tooling (`pyinstaller`) is listed separately in
  `requirements-build.txt`.
- No other runtime packages are required. Prefer the standard library for file, path, locking, and
  JSON handling to keep the attack surface small.
- Builds are unsigned by default; verify downloads and test them on a copy of a vault.

## License and risk

See [LICENSE](LICENSE) for the applicable license. Keep independent backups of important data; do not rely on this application as the only protection for irreplaceable files.
