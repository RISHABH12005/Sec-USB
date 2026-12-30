# Sec-USB

Sec-USB stores files and folders in one password-protected `.smusb` file.
Keep it on a computer or a mounted USB drive. To use it elsewhere, open the
same vault with a compatible version of Sec-USB and your passphrase.

**Keep an independent backup.** Encryption protects the contents of the vault.
Anyone who can delete the file or format the drive can still destroy it.
There is no password reset or recovery key.

## Install and launch

Use a trusted build and verify its SHA-256 digest against the release notes.
The [releases page](https://github.com/RISHABH12005/Sec-USB/releases) may still
contain older preview assets. Future verified release drafts are configured to
contain exactly these four application downloads:

| Platform | Download | How to start |
| --- | --- | --- |
| Windows x64 | `Sec-USB-Setup.exe` | Run the installer. |
| Linux x86_64 | `Sec-USB-Linux-x86_64.AppImage` | Mark executable (`chmod +x Sec-USB-Linux-x86_64.AppImage`), then run it. |
| macOS Intel | `Sec-USB-macOS-x86_64.dmg` | Open the disk image and copy the app to Applications. |
| macOS Apple Silicon | `Sec-USB-macOS-arm64.dmg` | Open the disk image and copy the app to Applications. |

Linux packaging targets Ubuntu 24.04 x86_64; other distributions require
compatibility testing. AppImage may require FUSE or extract-and-run mode.
Windows builds are unsigned; macOS preview builds are ad hoc signed, not
Developer ID signed or notarized. Do not bypass operating system security
warnings. No mobile client is included.

### Run from source

Start in the project directory with Python 3.10 or later, Tcl/Tk and a graphical
desktop. Use a virtual environment so dependencies stay local to this project.

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python secusb_usb.py
```

**Linux or macOS**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python secusb_usb.py
```

## Use a vault

1. On **Vault**, choose a drive or folder. Select **Create vault**, confirm
   the save location and choose a unique passphrase of at least 12 characters.
2. Use **Import files** or **Import folder**. Import leaves your originals
   outside the vault. Keep the drive connected until the operation finishes.
3. In **Security**, verify the vault and create an encrypted backup. Copy that
   backup to another device. Check a test extraction before relying on the vault.
4. Select **Lock** or press Ctrl+L, then safely eject the drive. On another
   computer, reconnect it and select **Open vault**.
5. Select files or folders and choose **Export**. The resulting copies are
   plaintext. Protect or remove them when you are done.

**Recovery.** Deleting a vault entry creates a verified encrypted backup beside
the vault. Imports and renames have no automatic backup. Use **Verify a backup**
and **Restore backup** in Security, preferably restoring to a new filename.
If a drive disconnects, reconnect it and reopen the vault before retrying.

## Security and storage limits

- Format v2 uses AES-256-GCM and scrypt. The app authenticates the ciphertext
  before writing decrypted archive data to private scratch storage. Older
  v1 vaults can open and upgrade on save. Folder entries require a compatible
  reader. The legacy 1.1.0 version cannot open vaults containing folders.
- A vault supports up to 10,000 files and folders. Both total uncompressed
  content and the encrypted file must fit within **4,032 MiB**. Leave room
  for archive overhead, temporary rewrites and backups.
- FAT32 allows up to 4 GiB minus one byte per file. The application limit
  also applies to exFAT, NTFS, ext4 and APFS. The host must mount the drive
  and permit the required operations. Physical USB round-trip testing passed on an NTFS SanDisk drive on Windows; other drives and filesystems are not thereby verified.
- Session history clears on lock. The default idle timeout is 15 minutes.
  Read-only mode prevents editing but still allows extraction. Exports reject symlinks
  and Windows reparse points below the selected destination.

## Validation and documentation

Windows checks cover a disposable vault on an external NTFS SanDisk drive,
including a nested project, a Unicode filename, a dotfile, empty folders,
PDF, video, audio and an archive. The original and exported paths and SHA-256
hashes matched. The [storage measurements](docs/STORAGE.md) include an earlier
3,994 MiB random-file check on local NTFS. A successful example does not
guarantee that every file near the limit will fit.

### Automated checks and releases

- The [desktop workflow](.github/workflows/build-desktop.yml) requires lint and
  pytest on Windows, Linux and both Mac architectures, plus a separate
  runtime dependency audit. Both jobs gate packaging.
- Packaging verifies platform-specific launches, artifact formats and SHA-256
  digests before creating a draft for a version tag (`v*`). The draft
  includes checksums in its notes; publication remains a separate decision.
- CodeQL security analysis runs on main, pull requests, scheduled checks
  and manual dispatch. It is a separate workflow from the package gate.
- The format matrix tests code and data samples, nested and empty folders,
  locked/read-only states and authentication failure. The application stores
  opaque bytes rather than executing or parsing imported code.

See the [installation and release guide](docs/INSTALLATION.md) for triggers,
package checks and verification commands. Check CI for the exact revision you use.

[Development and testing](docs/DEVELOPMENT.md) · [Platform matrix](docs/PLATFORM_SUPPORT.md) ·
[Storage measurements](docs/STORAGE.md) · [Project status](docs/PROJECT_STATUS.md) ·
[Security policy](SECURITY.md) · [Threat model](docs/THREAT_MODEL.md) · [MIT license](LICENSE)
