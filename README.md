# Sec-USB

Protect your files and folders in a password-encrypted vault on a USB drive or computer. Open the vault with Sec-USB and your passphrase, even on a different computer with a compatible version.

Supports documents, photos, videos, audio, ZIP archives, source code and other file types.

## Download

Get the latest available build from [GitHub Releases](https://github.com/RISHABH12005/Sec-USB/releases).

| Platform | Format | Installation |
| --- | --- | --- |
| Windows (64-bit) | EXE | Run the installer |
| macOS (Apple Silicon) | DMG | Copy the app to Applications |
| macOS (Intel) | DMG | Copy the app to Applications |
| Linux (64-bit) | AppImage | Make executable and run |

Verify the SHA-256 checksum in the release notes. Windows preview installers are unsigned; macOS previews are not notarized. Do not bypass operating system security warnings. Linux builds target Ubuntu 24.04; other distributions may require compatibility testing.

## Get started

1. Connect your USB drive or choose a folder.
2. Select **Create vault** and choose a unique passphrase (at least 12 characters).
3. Use **Import files** or **Import folder** to encrypt your data.
4. Verify the vault and create an encrypted backup from **Security**.
5. Select **Lock**, then safely eject your drive.

To access your files again, open the vault, enter your passphrase and choose **Export** for the files or folders you need.

## Important information

- Sec-USB uses AES-256-GCM encryption and scrypt password-based key derivation.
- A vault supports up to 10,000 files and folders, with a maximum of **4,032 MiB (about 3.94 GiB)**, including the required storage overhead.
- Imports leave the original files untouched. Exported files are unencrypted.
- Keep a separate encrypted backup. Encryption does not prevent someone from deleting the vault or formatting the drive.
- There is no password reset or recovery key. Keep your passphrase safe.

## Documentation

[Installation guide](docs/INSTALLATION.md) · [Platform support](docs/PLATFORM_SUPPORT.md) · [Storage limits](docs/STORAGE.md) · [Development and testing](docs/DEVELOPMENT.md) · [Security policy](SECURITY.md) · [Threat model](docs/THREAT_MODEL.md)

[License](LICENSE)
