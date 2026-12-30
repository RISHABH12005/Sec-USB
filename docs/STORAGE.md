# Storage limits and Windows measurements

## What fits

Both the sum of uncompressed file sizes and the final encrypted file are limited
to 4,227,858,432 bytes (4,032 MiB). ZIP headers, encryption overhead and compression
expansion can make a smaller input exceed the output limit. The writer checks
the completed encrypted temporary file before atomic replacement. The archive
limit remains 10,000 entries including folders. KDF limits are unchanged.

FAT32 has a single-file ceiling just under 4 GiB. NTFS and exFAT support larger
files, but the application limit applies on every filesystem. See Microsoft's
[file system comparison](https://learn.microsoft.com/en-us/windows/win32/fileio/filesystem-functionality-comparison).
Available space for backups, temporary archives and the replacement file
can impose a lower practical limit. Capacity is finite.

## Transaction boundaries

An update writes the replacement in the vault's directory, flushes it,
checks the encrypted length, authenticates it and rechecks the original
before atomic replacement. A restore verifies the staged copy before
publication. Normal import and export do not create a permanent second
backup. Deletion retains its existing verified recovery copy.

Export stages the complete selection in a private, randomly named
`.secusb-export-*` directory on the destination volume. These staged files
contain plaintext. Choose storage you trust and allow space for the full
export. Previous outputs are kept until the batch completes. When supported,
a temporary hard link retains the previous file during atomic replacement.
On filesystems without hard links the previous file is moved aside before
replacement, so that name can be briefly absent. A handled failure attempts
to restore previous files in reverse order and remove only new output and
empty directories created by this operation.

A multi-file export has no single filesystem-wide commit point. If rollback
or cleanup fails, preserve the reported staging folder. It may contain
unencrypted original files under `previous/` with their relative paths.
Do not overwrite or delete those files until recovery is verified.
A crash, lost drive, forced unplug, power failure, formatting, external
modification or media damage can prevent cleanup or rollback. Keep
independent backups of important data.

## Execution and compatibility

The desktop vault path uses 1 MiB copy and cipher chunks. File sizes are
supplied to the ZIP writer before streaming so it can reserve ZIP64 headers.
Tests lower Python's ZIP64 threshold to exercise import and rewrite without
allocating a multi-gigabyte fixture. The authenticated v2 envelope, legacy
reader, scrypt and AES-256-GCM remain unchanged. Authentication precedes
decryption to private scratch storage. Edits still rewrite the whole archive.
Scratch space scales with payload size. During rewrite both old and new ZIPs
can occupy local storage. The ZIP library also allocates central-directory
metadata before the application validates all entries. Measurements below
cover ordinary single-file vaults, not a worst-case RAM bound.

Tree imports retain paths relative to the selected root. An entirely empty
root is represented by its own name. Nested empty folders survive a rewrite.
Imports store modification times in the standard ZIP extended timestamp
field (0x5455), in whole UTC seconds from 0 through 2,147,483,647. Extraction
applies them where supported to files and newly created explicit directories.
Existing destination directories keep their normal filesystem behavior.
Timestamps outside that range, subsecond precision, creation times, ownership,
permissions, extended attributes and alternate streams are not preserved.
Existing entries lacking the field have no original timestamp to restore.

## Measured on OM16

Windows, CPython 3.12, local C drive, separate fresh process per row, one
random binary file, default production scrypt parameters. Timed with
`perf_counter` from import through lock, reopen and extraction. Source
generation, empty vault creation and final SHA-256 comparison were excluded
from elapsed time. Rates use input MiB divided by elapsed seconds.
Peak working set comes from Windows GetProcessMemoryInfo for the process
including setup and hash verification. These are single runs, not USB rates.

| Input | Encrypted bytes | Import | Unlock | Extract | Total | Overall MiB/s | Peak working set |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 MiB | 268,517,543 | 7.6139 s | 0.7264 s | 1.3101 s | 9.6504 s | 26.527 | 163,049,472 bytes |
| 1 GiB | 1,074,069,561 | 30.3896 s | 2.2250 s | 4.9199 s | 37.5345 s | 27.282 | 163,385,344 bytes |

Both extracted SHA-256 digests matched their sources.

- 256 MiB `f3ba257ee01f797b63e4b32379e0d59d7748c59da96a0075e8a9dadef22076de`
- 1 GiB `166cb50060e87ab0d74ba27d20ebdc70acb8b6bc5462896993090b343b0f835a`

## Plaintext ceiling check

The Windows local NTFS run imported, locked, reopened and extracted a
4,032 MiB zero-filled file (4,227,858,432 bytes) using default scrypt.
SHA-256 matched on both sides at
`287bb84568b1a851cd0208585bf68fea260e9431ee4256ff076f472c4a64662e`.
The encrypted output was only 4,109,521 bytes because zeros compress well.
Total time was 23.017 seconds, including 16.1497 seconds for import,
0.2765 for unlock and 6.5909 for extraction. Peak working set was
163,393,536 bytes. This exercised real ZIP64 member sizes and the exact
plaintext ceiling.

## Near-limit random data

On Windows 11 local NTFS a disposable 3,994 MiB random file produced a
4,189,290,372-byte vault. Import took 160.597 seconds, unlock 8.0414 seconds
and extraction 17.0568 seconds. Total time was 185.6952 seconds at 21.508 MiB/s.
Peak process working set was 163,209,216 bytes. SHA-256 matched before and after
at `fb13ccdb9f5b1e4d08e6d02ee3baf2c15cbe2cabce5db34818740b897fa0ba92`.

A separate regression lowered the limit to 1,024 bytes, supplied that many
random bytes and verified that excess encrypted output raised VaultTooLargeError
and left the old vault byte-identical. This tested the rejection path without
a second multi-gigabyte rewrite. Physical USB testing is still pending.
