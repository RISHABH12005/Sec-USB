# Threat Model

This document describes what Sec-USB defends against, what it assumes, and what
remains out of scope. It covers the desktop app using vault format v2.

## Assets

1. **Vault contents** — file names, file bytes, and archive structure inside a
   `.smusb` file.
2. **Vault password** — held in memory only while unlocked.
3. **Derived key material and plaintext scratch data** — transient.
4. **User data outside the vault** — originals, extracted copies, backups.
5. **Vault integrity** — detection of tampering and truncation. A valid older copy can still be replayed.

## Trust boundaries

- The **vault file** is untrusted input. Anyone can supply one.
- The **USB drive and filesystem** are not trusted to be private, stable, or
  malware-free.
- The **host OS and running user process** are trusted. Malware with the user's
  privileges is out of scope.
- **External players** are trusted by the user when chosen, but their handling of
  temporary plaintext is outside the app's control.
- The **system temp folder** is shared with other users and processes, so
  plaintext scratch data must not be left there by default.

## Adversaries

| Adversary | Capability |
| --- | --- |
| Thief / lost drive | Has the `.smusb` file but not the password |
| Malicious vault author | Crafts a `.smusb` or zip payload to attack the parser or the user |
| Local unprivileged process | Reads shared temp files, watches the filesystem |
| Concurrent app instance | Opens and writes the same vault at the same time |
| Opportunistic malware/AV | Runs as the same user (out of scope, but avoid obvious pitfalls) |

## Threats and mitigations

| ID | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| T1 | Offline password guessing on a stolen vault | scrypt `N=2^17, r=8, p=1`, random 16-byte salt, AES-256-GCM | Weak user passwords can still be guessed |
| T2 | Tampering with the header to weaken KDF or change format | Header fields are bound as AEAD additional data; unreasonable KDF parameters rejected | None known |
| T3 | Decrypting attacker-chosen ciphertext and writing garbage | Full authentication before decryption into private scratch, then a second tag check before use | Scratch storage and the operating system must be trusted |
| T4 | Zip-slip / path traversal on add, rename, extract | Validate names and reject links or reparse points below the export root | Concurrent changes to the host filesystem are outside the trust model |
| T5 | Reserved device names, control/bidi chars, trailing dots/spaces | Rejected by filename validation | None known |
| T6 | Duplicate names differing by case or Unicode form | NFC + case-folded comparison key | None known |
| T7 | Symlink or special entry inside the vault zip | Symlink entries refused at unlock | None known |
| T8 | Decompression/CPU/memory exhaustion archive | Entry count cap, streamed read with size check, KDF work cap | Very large legitimate files can still be slow |
| T9 | Plaintext left in shared temp | Use per-process scratch and filter stale files by name, age and type. Skip links and reparse points | Windows depends on filesystem ACLs. Cleanup is best effort and cannot guarantee secure erasure |
| T10 | Crafted entry opened with the default handler executes code | Default-open only for allowlisted audio extensions; arbitrary extensions refused | A malicious media file may still exploit the chosen player |
| T11 | Two instances corrupt a vault by interleaving writes | Cross-process file lock around updates; on-disk signature check | Locks are advisory outside the app |
| T12 | Silent external modification during an update | Size, mtime, and SHA-256 signature of the header checked before commit | Not a defense against a determined active attacker |
| T13 | Interrupted write leaves a corrupt vault | Build new archive, fsync, atomic replace; verified backup before deletion | Filesystem may lose an fsync'd file after power loss |
| T14 | Backup is corrupt but looks valid | Backup written to a temp file, verified, then atomically published; verify/restore re-check | Backups share the same password and drive failure domain |
| T15 | Read-only media is modified or an unwanted change is made | Read-only mode refuses mutations; UI disables mutating actions | A determined user can toggle it off |
| T16 | Login/action tampering goes unnoticed | Redacted append-only audit log of security events | Log is best-effort and local; not tamper-evident |
| T17 | Sensitive data leaks into logs | Event callers use fixed names, counts and coarse reasons. The audit field allowlist drops unknown keys | Local logs reveal event timing and sizes. Callers must keep accepted string values free of private data |

## Assumptions

- The cryptography library (`cryptography`) is correct and unmodified.
- The OS provides working `os.urandom`, file locking, and atomic `os.replace`.
- The user chooses and protects a strong password, and keeps independent backups.
- The machine is not already compromised by malware running as the user.

## Out of scope

- Whole-drive encryption, formatting prevention, or autorun behavior.
- Password recovery or key escrow.
- Coercion, physical attacks, cold-boot, DMA, or side-channel attacks.
- Malware with the user's privileges, keyloggers, or screen capture.
- Guaranteed physical erasure of flash memory (wear levelling).
- Metadata confidentiality beyond what is encrypted: the vault file's size,
  name, and timestamps are visible.
