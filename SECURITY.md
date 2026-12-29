# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.1.x | Yes |
| 1.0.x | No (upgrade recommended) |

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories:

<https://github.com/RISHABH12005/Sec-USB/security/advisories/new>

Do not open a public issue for a vulnerability. Include the version, platform, a
description of the impact, and steps to reproduce. You can expect an
acknowledgement within a few days. Please give the maintainer a reasonable window
to fix the issue before any public disclosure.

## Scope

SecureVault protects the contents of a single `.smusb` vault file. In scope:

- Vault format and cryptography (header handling, scrypt, AES-256-GCM).
- Password handling and key derivation.
- Archive parsing, filename validation, and extraction safety.
- Temporary plaintext copies and their permissions or cleanup.
- Backup, verify, and restore logic.
- The desktop UI's handling of untrusted vault contents.

### Vault compatibility

Vault format version 2 (`SMUSBv02`) is unchanged between 1.1.0 and this release.
File-only vaults are fully compatible in both directions. However,
folder-containing vaults created by this version **cannot be opened by 1.1.0**,
because 1.1.0's `_read_entries` rejects directory entries with a
`VaultFormatError`. This is a forward-compatibility limitation only: the
encryption format itself is identical, and 1.1.0 can still open any file-only
vault created by this version. Open the vault in this version first if you need
folder support, or avoid creating folders if you need 1.1.0 compatibility.

Out of scope:

- Protecting the whole USB drive, preventing formatting, or preventing deletion
  of the vault file. Use full-disk encryption (for example BitLocker To Go) for
  that threat model.
- Physical attacks, cold-boot attacks, memory scraping of the running process, or
  malware already running with the user's privileges.
- Recovering a lost or forgotten password. There is no recovery key or back door.

## Security model in brief

- **Encryption:** AES-256-GCM over a streamed zip payload, with the header bound
  as additional authenticated data.
- **Key derivation:** scrypt with `N=2^17`, `r=8`, `p=1` by default for new
  vaults (about 128 MiB). Existing vaults keep the parameters stored in their
  header. Unreasonably large parameters are rejected before the KDF runs.
- **Verify before decrypt:** the whole ciphertext is authenticated before any
  plaintext is written, so a wrong password or tampered file never produces
  plaintext output.
- **No plaintext in the shared temp folder:** decrypted scratch archives live in
  a private per-process directory with restricted permissions and are deleted
  after use. Temporary playback copies are random-named and cleaned up.
- **Safe names:** control/bidi characters, reserved device names, traversal, and
  duplicates (case-insensitive and Unicode-normalised) are rejected.
- **Limits:** entry counts, archive read sizes, and KDF work are bounded to
  resist resource-exhaustion archives.
- **Concurrency:** cross-process locks prevent two instances from interleaving
  writes to the same vault.
- **Least privilege for playback:** only recognised audio extensions can be
  opened with the system default handler; arbitrary extensions are refused so a
  crafted vault entry cannot launch an executable or script.

See [the threat model](docs/THREAT_MODEL.md) for the full threat analysis.

## Handling secrets

- The session keeps the password in a wipeable byte buffer and zeroes it on lock.
- Audit events exclude passwords, file contents and filenames. Recents are
  held in memory until lock. State v2 stores SHA-256 fingerprints of Favorites
  scoped to a vault path hash. Names can still be guessed by testing candidates.
  The number and ordering of Favorites are visible.
- After unlock the app atomically replaces recognized v1 local preferences,
  converting Favorite names to fingerprints and dropping old plaintext history.
  Saving preferences also writes the sanitized state. A failed atomic replacement
  leaves the prior file intact. This migration leaves encrypted vaults alone.
  Old copies in backups and filesystem history may remain. Earlier apps cannot
  resolve the new Favorite IDs and may discard them if they rewrite preferences.
- Windows may still page process memory or hold temporary player files open on
  disk; full-disk encryption reduces that exposure.

## Best practices for users

- Use a long, unique passphrase. Prefer a multi-word passphrase you can remember.
- Keep an independent, off-device backup of the vault and of the password.
- Keep the operating system and Python dependencies patched.
- Run the app from a trusted, code-signed build when possible.
