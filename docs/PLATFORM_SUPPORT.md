# Compatibility and verification matrix

The desktop evidence comes from OM16, Windows 11 x64 build 26300 on local
NTFS. A separate Debian host verified the Phase 3 vault exchange. A target is a proposed validation environment. No certification of
other versions, devices or operating systems is implied.

| Host | Evidence or required validation |
| --- | --- |
| Windows 11 x64 build 26300 | Source suite on Python 3.12.14. Portable build with 3.13.15 and isolated installer payload launched. Standard install and uninstall pending. |
| Windows 10 22H2 x64 and other Windows 11 builds | Intended desktop targets. Verify runtime, Tk scaling, launch and per-user installation separately. No x86 or native ARM64 artifact here. |
| Ubuntu 24.04 x64 | Existing CI packaging target. No local test because WSL could not start. |
| Debian 13 x86_64 | Source fixture exchange passed in both directions with Windows. The .deb was reproducible and extracted modules passed fixture checks. Installation, GUI and hardware remain unverified. |
| Ubuntu 22.04, Debian 12, Fedora 42/43, Linux Mint 22 | Source validation candidates only. Require compatible Python, Tk, cryptography and graphical session. Validate the packaged binary separately against each glibc and desktop environment. Check package dependency versions before using the .deb. No RPM was built. |
| macOS 15 Intel | Existing CI bundle target. No local build or test. |
| macOS 14 and 15 Intel and Apple Silicon, macOS 26 on compatible hardware | Validate native x86_64 and arm64 separately. No Apple Silicon build, Rosetta check, signing or notarization here. |

## Bidirectional source fixture verification

The Phase 3 source snapshot ZIP had SHA-256
`431DF857E30EB4B88E1E24E2E8727F043C5C9A43D512228DBBC37E096E62F845`.
Windows AMD64 CPython 3.12.14 created the fixture. Debian 13 x86_64 CPython
3.12.16 checked hashes, paths, Unicode, empty directories and zero-byte files.
The reciprocal Debian-created fixture had SHA-256
`459D04BA45F92B15E5BA8979F103F559482BCB90E66821DDFBA405006E40EA9B`.
After byte-for-byte transfer, the Windows host verified it using the same
archived source. This covers the storage format only. Linux packaging, macOS
and physical USB behavior still require separate testing.

## Mounted storage

Choose a mounted folder in Overview. The native picker determines the final
path. A readable path is needed to open the vault. Changes need permission
to create lock and temporary files and rename in the containing directory.
Extraction needs writable output space and the app also needs local scratch
space. Check available bytes on both volumes. Application read-only mode is
a separate control from a read-only mount.

| Filesystem | Windows | Linux | macOS | SecureVault test |
| --- | --- | --- | --- | --- |
| FAT32 | Native | vfat driver | MS-DOS FAT | Pending |
| exFAT | Native | exFAT driver | Native | Pending |
| NTFS | Native | Depends on driver and mount options | Typically read-only by default | Windows local C drive only |
| ext4 | No native desktop mount assumed | Native | No native mount assumed | Pending |
| APFS | No native mount assumed | No native mount assumed | Native | Pending |

These are operating system expectations. Check actual driver availability and
permissions. See [Microsoft](https://learn.microsoft.com/en-us/windows/win32/fileio/filesystem-functionality-comparison),
[Apple](https://support.apple.com/guide/disk-utility/file-system-formats-dsku19ed921c/mac)
and [Linux NTFS3](https://docs.kernel.org/filesystems/ntfs3.html).

- USB-A and USB-C are connectors. USB 2.0, USB 3.x and USB4 are transport
  candidates. None was physically tested here. The app operates on files
  after the host has mounted a volume.
- GPT and MBR are handled by the host. Neither partition scheme was exercised
  or modified. No raw device operations or formatting are needed.
- Capacity examples for hardware tests include 8, 32, 64, 128, 256 and
  512 GB, 1 TB and larger drives. No physical capacity was validated.
  FAT32 limits one file to 4 GiB minus one byte. SecureVault applies its own
  lower 4,032 MiB limit on every volume regardless of drive size. See
  [storage limits](STORAGE.md) for details.
- Tests simulate missing mounts, insufficient space, read-only sessions and
  unsupported vault versions. They do not reproduce power loss, driver caching,
  physical unplug or filesystem-specific locking. Keep independent backups.

## Desktop packages

The [build instructions](DEVELOPMENT.md) describe the Windows artifacts and
cross-host fixture exchange. The existing workflow defines packaging and
artifact upload. A local build does not establish CI success or publication.

## Mobile app work still required

The desktop executable is not an Android APK or iOS app. Mobile needs a separate UI and platform integration. Before claiming cross-device vault compatibility, mobile builds must use the same documented vault format, safely handle passwords and temporary plaintext, and pass shared test vectors for create/unlock/add/extract/delete/backup. Do not use a mobile build to modify the only copy of an important vault until compatibility tests pass.

## Data safety

- Keep original files and a second copy of important vaults until the app is fully validated.
- Do not format the USB drive to install this software.
- The vault encrypts its contents, not the entire USB drive.
- Deleting a file from the vault creates an encrypted backup first; add and rename operations do not create automatic backups.
