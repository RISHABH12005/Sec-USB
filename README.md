# Sec-USB

Sec-USB stores files and folders in one password-protected `.smusb` file.
Keep it on a computer or a mounted USB drive. To use it elsewhere, open the
same vault with a compatible version of Sec-USB and your passphrase.

**Keep an independent backup.** Encryption protects the contents of the vault.
Anyone who can delete the file or format the drive can still destroy it.
There is no password reset or recovery key.

## Install and launch

Use a trusted build and check its [SHA-256 digest](docs/DEVELOPMENT.md).
The [1.2.0 preview release](https://github.com/RISHABH12005/Sec-USB/releases) contains unsigned checkpoint packages. Current development builds use the Sec-USB name and a redesigned interface; older preview assets have legacy filenames.

| Platform | How to start | What has been verified |
| --- | --- | --- |
| Windows x64 | Run `dist/Sec-USB.exe` directly or use `installer/output/Sec-USB-Setup.exe`. | Windows 11 build 26300 passed portable and isolated installer launch checks. Standard installation, uninstall and Windows 10 remain unverified. |
| Debian or Ubuntu | From the project directory, run `sudo apt install ./dist/sec-usb_1.2.0-1_all.deb`, then `sec-usb`. | Debian 13 built the package twice and verified its extracted files and vault operations. System installation, graphical launch and Ubuntu validation remain pending. |
| macOS | Use the source instructions below for development. | Intel and Apple Silicon builds still need testing. |

The Debian package needs Python 3.10+, Tk and `python3-cryptography` 42 or newer
in the configured repositories. If the package is missing, see the
[build guide](docs/DEVELOPMENT.md). No mobile client is included.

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
  and permit the required operations. Physical USB behavior remains unverified.
- Session history clears on lock. The default idle timeout is 15 minutes.
  Read-only mode prevents editing but still allows extraction. Exports reject symlinks
  and Windows reparse points below the selected destination.

## Validation and documentation

The Windows suite passed 189 tests and 79 subtests. One symlink test was
skipped for lack of permission. Windows and Debian exchanged vault fixtures
in both directions. A 3,994 MiB random file round-tripped on local NTFS with
a matching SHA-256 digest. These checks do not replace a security audit.

[Development and testing](docs/DEVELOPMENT.md) · [Platform matrix](docs/PLATFORM_SUPPORT.md) ·
[Storage measurements](docs/STORAGE.md) · [Project status](docs/PROJECT_STATUS.md) ·
[Security policy](SECURITY.md) · [Threat model](docs/THREAT_MODEL.md) · [MIT license](LICENSE)
