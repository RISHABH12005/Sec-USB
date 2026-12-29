# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.2.0] - Unreleased

SecureVault release: universal encrypted file vault with folder support and a
redesigned desktop UI. Vault format is unchanged (v2); existing file-only vaults
open normally. **Note:** folder-containing vaults created by this version cannot
be opened by 1.1.0, because 1.1.0's `_read_entries` rejects directory entries.
This is a forward-compatibility limitation only; the encryption format itself is
unchanged.

### Added

- **Folder support:** directory entries in the vault archive, folder creation,
  recursive folder import, folder-aware renaming, recursive deletion, and
  folder extraction.
- **Redesigned UI:** navigation sidebar, dashboard with real statistics, vault
  file manager with breadcrumbs and Back/Forward navigation, search, category
  filter, sorting, multi-selection, and context menus.
- **Favorites page:** add/remove favorite files, persisted between sessions.
- **Recents page:** displays saved history for the current vault and supports clearing it.
- **Security center:** vault integrity verification, encryption status, backup
  status, and security recommendations.
- **Settings page:** dark theme, an auto-lock control, and a read-only toggle.
  See [project status](docs/PROJECT_STATUS.md) for preferences that still need integration.
- **About page:** version, encryption information, platform, and documentation
  links.
- `secusb/categories.py`: extension-to-category mapping (UI only, never
  restricts storage).
- `secusb/library.py`: local non-secret favourites/recents/settings state.
- Tests for folders, categories, library persistence, and UI/backend
  integration.

### Changed

- The desktop application is named SecureVault. The Python module is `secusb`,
  and the package and GUI entry point use `secureusb`.
- `_read_entries` now accepts directory entries instead of rejecting them.
- `list_entries()` includes folders; `list_files()` returns files only.
- `VerifyResult` reports `file_count` (excluding folders) and `dir_count`.

## [1.1.0] - 2026-11-30

Security-hardening release. Vault format is unchanged (v2); existing vaults open
normally, and legacy v1 vaults still upgrade on the next save.

### Added

- **Verify** for the open vault and for a backup file, reporting file count and
  size without extracting.
- **Restore** a verified backup to a new file, with a second verification of the
  copy and an explicit overwrite confirmation.
- **Read-only mode** that refuses add/rename/delete while still allowing list,
  extract, and play.
- **Auto-lock** after an idle period (Never / 5 / 15 / 30 minutes / 1 hour).
- **Password strength meter** when creating a vault.
- **Audit log** of security events (create, unlock, lock, add, delete, rename,
  backup, verify, restore, failures) with redacted, allowlisted fields.
- Cross-process **vault lock** to prevent two instances from writing at once.
- Private per-process **scratch directory** for decrypted payloads.
- Larger default scrypt work factor: `N=2^17, r=8, p=1` for new vaults.
- Tests for locking, secure temp, verification/restore, passwords, audit,
  Unicode name keys, and read-only mode.
- `SECURITY.md`, `docs/THREAT_MODEL.md`, `CONTRIBUTING.md`, and this changelog.

### Changed

- Python package renamed from `securemusic` to `secusb`. The launcher is now
  `secusb_usb.py` and the UI class is `SecusbApp`.
- Decrypted scratch archives are written to a private directory instead of the
  shared system temp folder.
- Duplicate detection now compares NFC-normalised, case-folded names.
- Vault entry count is capped; KDF work is bounded.
- Backups are only created automatically before deletion; adds and renames do not
  back up.

### Fixed

- **Arbitrary code execution risk:** the default player no longer reuses an
  untrusted vault extension; only allowlisted audio extensions are opened with
  the system handler, everything else is refused.
- **Plaintext on failed authentication:** the vault is fully authenticated
  before any plaintext is written, so a wrong password or tampered file produces
  no output.
- Symlink entries inside a vault archive are rejected.
- Corrected UI wording that implied automatic backups before adds and renames.

### Security

- Hardened the backup/restore path with verify-first and SHA-256-checked copies.
- Bounded archive and KDF resource use to resist hostile inputs.
- Restricted scratch directories and temporary playback files.

## [1.0.0]

- Initial release: AES-256-GCM streaming vault, scrypt KDF, streaming updates,
  atomic replacement, backups before deletion, filename/path safety, and a dark
  Tkinter UI.
