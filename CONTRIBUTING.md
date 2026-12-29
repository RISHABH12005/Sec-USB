# Contributing

Thanks for helping improve SecureVault. This is a security-sensitive desktop app, so
changes to vault handling, cryptography, archive parsing, and temporary files get
extra scrutiny.

## Development setup

Windows (PowerShell), Python 3.10+ with Tcl/Tk:

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\python secusb_usb.py
```

Run the tests and lint before sending a change:

```powershell
.\.venv\Scripts\python -m pytest -q
.\.venv\Scripts\ruff check secusb tests secusb_usb.py
```

## Guidelines

- Keep the vault format backward compatible. Existing `.smusb` files must keep
  opening; legacy v1 vaults must still upgrade on save. If a format change is
  unavoidable, document it and add a migration path and tests first.
- Do not change the default KDF, encryption scheme, or header layout without a
  clear security rationale and new tests.
- Never write plaintext, the password, the key, or full file names to logs,
  configuration, or crash output.
- Decrypted temporary data must go through `secusb.securetmp`, not the shared
  temp folder. Playback copies must use the existing temp manager.
- Keep user-facing errors actionable and free of secrets.
- Follow the existing style: Ruff (`line-length = 100`, rules `E, F, I, UP, B`),
  type hints, and small focused functions.

## Tests

- Add a regression test for every bug fix, especially around path traversal,
  archive limits, authentication, locking, and backup/restore.
- Tests use a deliberately cheap scrypt setting (`tests/support.py`) so the suite
  stays fast. Do not make tests depend on the production KDF cost.
- UI tests skip automatically when no display is available.

## Security-sensitive changes

If your change touches cryptography, the vault format, filename validation,
temporary files, restore, or the player, include:

1. The threat you are addressing and the expected behavior.
2. Tests for the failure case, not just the happy path.
3. An entry in `CHANGELOG.md` and, when relevant, `SECURITY.md` or
   `docs/THREAT_MODEL.md`.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Pull requests

- Keep commits focused and the message descriptive.
- Make sure tests and lint pass.
- Note any user-visible behavior changes and update the README where needed.
