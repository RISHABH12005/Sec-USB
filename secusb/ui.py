"""Dark Tkinter interface for Sec-USB.

A single-window desktop application with a navigation sidebar and stacked
content pages.  Every vault operation calls the real backend in
``secusb/vault.py`` through ``_run_task`` so long encryption / decryption /
verification work never blocks the Tkinter main thread.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import queue
import shutil
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__, library
from .audit import configure as configure_audit
from .audit import log_event
from .categories import categorize, category_choices, category_label, describe
from .errors import (
    AuthenticationError,
    BackupError,
    DuplicateNameError,
    FileOperationError,
    InsufficientSpaceError,
    InvalidFilenameError,
    MediaError,
    PasswordPolicyError,
    ReadOnlyError,
    SecureUSBError,
    UnknownFileError,
    VaultChangedError,
    VaultFormatError,
    VaultLockedError,
    VaultTooLargeError,
)
from .filenames import (
    vault_basename,
    vault_name_key,
    vault_parent,
)
from .passwords import estimate_strength
from .player import (
    CleanupReport,
    TempMediaManager,
    cleanup_stale_temp_dirs,
    is_audio,
    open_default,
    open_with,
)
from .securetmp import cleanup_stale_dirs
from .vault import (
    MIN_PASSWORD_LENGTH,
    AddResult,
    DeleteResult,
    ExtractResult,
    VaultEntry,
    VaultSession,
    VerifyResult,
    cleanup_stale_payload_files,
    restore_backup,
    verify_vault_file,
)

APP_TITLE = "Sec-USB"
AUTOLOCK = {"Never": 0, "5 minutes": 5, "15 minutes": 15, "30 minutes": 30, "1 hour": 60}


def _autolock_choice() -> str:
    value = library.get_setting("autolock")
    return value if value in AUTOLOCK else "15 minutes"

# ------------------------------------------------------------------ design tokens

BG = "#101722"
SURFACE = "#172231"
SURFACE_ALT = "#223147"
BORDER = "#304258"
FG = "#f3f7fb"
MUTED = "#b5c3d4"
ACCENT = "#5ee1cf"
ACCENT_STRONG = "#98f2e4"
ACCENT_TEXT = "#102035"
SUCCESS = "#57d7a5"
SUCCESS_BG = "#16342a"
DANGER = "#ff8282"
DANGER_BG = "#392128"
WARN = "#f5c66b"
WARN_BG = "#382f1f"

MAC = platform.system() == "Darwin"
FONT = ".AppleSystemUIFont" if MAC else "Segoe UI" if os.name == "nt" else "sans-serif"
FONT_BOLD = (FONT, 10, "bold")

# ------------------------------------------------------------------ helpers


def _center_on_parent(window: tk.Toplevel, parent: tk.Misc) -> None:
    window.update_idletasks()
    width = window.winfo_width()
    height = window.winfo_height()
    px, py = parent.winfo_rootx(), parent.winfo_rooty()
    pw, ph = parent.winfo_width(), parent.winfo_height()
    x = px + max(0, (pw - width) // 2)
    y = py + max(0, (ph - height) // 3)
    window.geometry(f"+{x}+{y}")


def _dark_entry(parent: tk.Misc, *, show: str | None = None) -> tk.Entry:
    return tk.Entry(
        parent,
        bg=SURFACE_ALT,
        fg=FG,
        insertbackground=FG,
        relief="flat",
        highlightthickness=1,
        highlightbackground=BORDER,
        highlightcolor=ACCENT,
        font=(FONT, 11),
        show=show or "",
        width=40,
    )


def _fmt_size(value: int) -> str:
    if value < 1024:
        return f"{value} B"
    if value < 1024**2:
        return f"{value / 1024:.1f} KB"
    if value < 1024**3:
        return f"{value / 1024:.1f} MB"
    return f"{value / 1024**3:.2f} GB"


def _same_path(first: Path, second: Path) -> bool:
    try:
        return os.path.normcase(str(first.resolve())) == os.path.normcase(
            str(second.resolve())
        )
    except OSError:
        return os.path.normcase(os.path.abspath(str(first))) == os.path.normcase(
            os.path.abspath(str(second))
        )


def _summarize_pairs(pairs: list[tuple[str, str]], limit: int = 5) -> str:
    lines = [f"{old}  ->  {new}" for old, new in pairs[:limit]]
    if len(pairs) > limit:
        lines.append(f"...and {len(pairs) - limit} more")
    return "\n".join(lines)


_DEVICE_WINERRORS = {21, 31, 1117, 1167, 1168, 1450, 206}
_DEVICE_ERRNOS = {
    getattr(errno, name)
    for name in (
        "ENODEV",
        "EIO",
        "ENETUNREACH",
        "EHOSTDOWN",
        "ENETRESET",
        "ECONNABORTED",
    )
    if hasattr(errno, name)
}


def _is_device_error(exc: OSError) -> bool:
    winerror = getattr(exc, "winerror", None)
    if winerror in _DEVICE_WINERRORS:
        return True
    return getattr(exc, "errno", None) in _DEVICE_ERRNOS


def _enable_dpi_awareness() -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:  # noqa: BLE001 - best effort
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:  # noqa: BLE001
            pass


# ------------------------------------------------------------------ dialogs


class PasswordDialog(tk.Toplevel):
    """Modal password prompt. Returns a string in ``result`` or None."""

    def __init__(
        self,
        parent: tk.Misc,
        *,
        title: str,
        prompt: str,
        confirm: bool = False,
        min_length: int | None = None,
    ) -> None:
        super().__init__(parent)
        self.result: str | None = None
        self._min_length = min_length
        self.configure(bg=BG)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self._cancel)

        frame = tk.Frame(self, bg=BG, padx=26, pady=24)
        frame.pack(fill="both", expand=True)

        tk.Label(
            frame, text=title, bg=BG, fg=FG, font=(FONT, 13, "bold")
        ).pack(anchor="w")
        tk.Label(
            frame,
            text=prompt,
            bg=BG,
            fg=MUTED,
            wraplength=430,
            justify="left",
            font=(FONT, 9),
        ).pack(anchor="w", pady=(6, 14))

        tk.Label(
            frame, text="PASSWORD", bg=BG, fg=MUTED, font=(FONT, 8, "bold")
        ).pack(anchor="w")
        self._password = _dark_entry(frame, show="*")
        self._password.pack(fill="x", pady=(4, 10))

        if confirm:
            self._strength_var = tk.StringVar(value="")
            self._strength = tk.Label(
                frame,
                textvariable=self._strength_var,
                bg=BG,
                fg=MUTED,
                font=(FONT, 8),
            )
            self._strength.pack(anchor="w", pady=(0, 8))

            tk.Label(
                frame,
                text="CONFIRM PASSWORD",
                bg=BG,
                fg=MUTED,
                font=(FONT, 8, "bold"),
            ).pack(anchor="w")
            self._confirmation = _dark_entry(frame, show="*")
            self._confirmation.pack(fill="x", pady=(4, 10))
        else:
            self._confirmation = None

        self._password.bind("<KeyRelease>", self._update_strength, add="+")
        if self._confirmation is not None:
            self._confirmation.bind("<KeyRelease>", self._update_strength, add="+")

        if min_length:
            tk.Label(
                frame,
                text=(
                    f"Use at least {min_length} characters. A long, unique passphrase "
                    "is stronger than a short password."
                ),
                bg=BG,
                fg=MUTED,
                wraplength=430,
                justify="left",
                font=(FONT, 8),
            ).pack(anchor="w")

        self._error = tk.Label(
            frame,
            text="",
            bg=BG,
            fg=DANGER,
            wraplength=430,
            justify="left",
            font=(FONT, 9),
        )
        self._error.pack(anchor="w", pady=(8, 0))

        buttons = tk.Frame(frame, bg=BG)
        buttons.pack(fill="x", pady=(16, 0))
        ttk.Button(
            buttons, text="Cancel", style="Ghost.TButton", command=self._cancel
        ).pack(side="right")
        ttk.Button(
            buttons, text="Continue", style="Accent.TButton", command=self._submit
        ).pack(side="right", padx=(0, 8))

        self.bind("<Return>", lambda _event: self._submit())
        self.bind("<Escape>", lambda _event: self._cancel())
        self.update_idletasks()
        _center_on_parent(self, parent)
        self._password.focus_set()
        try:
            self.grab_set()
        except tk.TclError:
            pass
        parent.wait_window(self)

    def _update_strength(self, _event=None) -> None:
        strength = estimate_strength(self._password.get())
        colors = {0: DANGER, 1: WARN, 2: SUCCESS, 3: SUCCESS}
        if hasattr(self, "_strength"):
            self._strength_var.set(
                f"Strength: {strength.label.title()} — {strength.advice}"
            )
            self._strength.configure(fg=colors[strength.score])

    def _clear(self) -> None:
        self._password.delete(0, "end")
        if self._confirmation is not None:
            self._confirmation.delete(0, "end")

    def _cancel(self) -> None:
        self._clear()
        self.result = None
        self.destroy()

    def _submit(self) -> None:
        password = self._password.get()
        if not password:
            self._error.configure(text="Enter a password.")
            return
        if self._min_length is not None and len(password) < self._min_length:
            self._error.configure(
                text=f"Use at least {self._min_length} characters."
            )
            return
        if self._confirmation is not None:
            if password != self._confirmation.get():
                self._error.configure(text="The passwords do not match.")
                return
        self._clear()
        self.result = password
        self.destroy()


class TextPromptDialog(tk.Toplevel):
    """Small modal single-line text prompt used for renaming and folders."""

    def __init__(
        self,
        parent: tk.Misc,
        *,
        title: str,
        prompt: str,
        initial: str = "",
    ) -> None:
        super().__init__(parent)
        self.result: str | None = None
        self.configure(bg=BG)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self._cancel)

        frame = tk.Frame(self, bg=BG, padx=26, pady=24)
        frame.pack(fill="both", expand=True)
        tk.Label(frame, text=title, bg=BG, fg=FG, font=(FONT, 13, "bold")).pack(
            anchor="w"
        )
        tk.Label(
            frame,
            text=prompt,
            bg=BG,
            fg=MUTED,
            wraplength=460,
            justify="left",
            font=(FONT, 9),
        ).pack(anchor="w", pady=(6, 14))
        self._entry = _dark_entry(frame)
        self._entry.insert(0, initial)
        self._entry.select_range(0, "end")
        self._entry.pack(fill="x")
        self._error = tk.Label(
            frame, text="", bg=BG, fg=DANGER, font=(FONT, 9), wraplength=460
        )
        self._error.pack(anchor="w", pady=(8, 0))

        buttons = tk.Frame(frame, bg=BG)
        buttons.pack(fill="x", pady=(16, 0))
        ttk.Button(
            buttons, text="Cancel", style="Ghost.TButton", command=self._cancel
        ).pack(side="right")
        ttk.Button(
            buttons, text="OK", style="Accent.TButton", command=self._submit
        ).pack(side="right", padx=(0, 8))

        self.bind("<Return>", lambda _event: self._submit())
        self.bind("<Escape>", lambda _event: self._cancel())
        self.update_idletasks()
        _center_on_parent(self, parent)
        self._entry.focus_set()
        try:
            self.grab_set()
        except tk.TclError:
            pass
        parent.wait_window(self)

    def _cancel(self) -> None:
        self.result = None
        self.destroy()

    def _submit(self) -> None:
        value = self._entry.get().strip()
        if not value:
            self._error.configure(text="Enter a name.")
            return
        self.result = value
        self.destroy()


class ConfirmDialog(tk.Toplevel):
    """Modal yes/no confirmation with a custom message."""

    def __init__(
        self,
        parent: tk.Misc,
        *,
        title: str,
        message: str,
        yes_label: str = "Yes",
        no_label: str = "No",
        danger: bool = False,
    ) -> None:
        super().__init__(parent)
        self.result: bool = False
        self.configure(bg=BG)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self._no)

        frame = tk.Frame(self, bg=BG, padx=26, pady=24)
        frame.pack(fill="both", expand=True)
        tk.Label(frame, text=title, bg=BG, fg=FG, font=(FONT, 13, "bold")).pack(
            anchor="w"
        )
        tk.Label(
            frame,
            text=message,
            bg=BG,
            fg=MUTED,
            wraplength=460,
            justify="left",
            font=(FONT, 9),
        ).pack(anchor="w", pady=(6, 16))

        buttons = tk.Frame(frame, bg=BG)
        buttons.pack(fill="x")
        ttk.Button(
            buttons,
            text=no_label,
            style="Danger.TButton" if danger else "Ghost.TButton",
            command=self._no,
        ).pack(side="right")
        ttk.Button(
            buttons,
            text=yes_label,
            style="Accent.TButton" if not danger else "Danger.TButton",
            command=self._yes,
        ).pack(side="right", padx=(0, 8))

        self.bind("<Return>", lambda _event: self._yes())
        self.bind("<Escape>", lambda _event: self._no())
        self.update_idletasks()
        _center_on_parent(self, parent)
        try:
            self.grab_set()
        except tk.TclError:
            pass
        parent.wait_window(self)

    def _yes(self) -> None:
        self.result = True
        self.destroy()

    def _no(self) -> None:
        self.result = False
        self.destroy()


class BusyDialog(tk.Toplevel):
    """Non-cancellable progress window for slow KDF/IO work."""

    def __init__(self, parent: tk.Misc, message: str) -> None:
        super().__init__(parent)
        self.configure(bg=BG)
        self.title(APP_TITLE)
        self.resizable(False, False)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", lambda: None)

        frame = tk.Frame(self, bg=BG, padx=26, pady=22)
        frame.pack(fill="both", expand=True)
        tk.Label(
            frame,
            text=message,
            bg=BG,
            fg=FG,
            wraplength=380,
            justify="left",
            font=(FONT, 10),
        ).pack(anchor="w")
        self._bar = ttk.Progressbar(frame, mode="indeterminate", length=340)
        self._bar.pack(fill="x", pady=(16, 0))
        self._bar.start(35)
        self._started = time.monotonic()
        self._elapsed = tk.Label(frame, bg=BG, fg=MUTED, font=(FONT, 9))
        self._elapsed.pack(anchor="w", pady=(10, 0))
        self._tick()
        self._show(parent)

    def _tick(self) -> None:
        seconds = int(time.monotonic() - self._started)
        self._elapsed.configure(
            text=f"{seconds // 60:02}:{seconds % 60:02}   Keep the drive connected."
        )
        self._timer = self.after(1000, self._tick)

    def _show(self, parent) -> None:

        self.update_idletasks()
        _center_on_parent(self, parent)
        try:
            self.grab_set()
        except tk.TclError:
            pass
        self.lift()
        self.focus_set()

    def close(self) -> None:
        self.after_cancel(self._timer)
        try:
            self._bar.stop()
        except tk.TclError:
            pass
        try:
            self.grab_release()
        except tk.TclError:
            pass
        self.destroy()


class SafetyDialog(tk.Toplevel):
    """Safety and limitations information."""

    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent)
        self.configure(bg=BG)
        self.title("Safety and limits")
        self.bind("<Escape>", lambda _: self.destroy())
        self.transient(parent)
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", self.destroy)

        frame = tk.Frame(self, bg=BG, padx=26, pady=24)
        frame.pack(fill="both", expand=True)
        tk.Label(
            frame,
            text="Safety and limits",
            bg=BG,
            fg=FG,
            font=(FONT, 14, "bold"),
        ).pack(anchor="w")
        tk.Label(
            frame,
            text=(
                "Sec-USB protects only the files stored inside its encrypted "
                "vault file. Read this before relying on it."
            ),
            bg=BG,
            fg=MUTED,
            wraplength=560,
            justify="left",
            font=(FONT, 9),
        ).pack(anchor="w", pady=(6, 12))


        topics = (
            ("Keep a backup",
             "A deleted vault or formatted USB drive cannot be recovered by the app."),
            ("Remember your password", "There is no password reset or recovery key."),
            ("Exported files", "Extracted files are readable outside the encrypted vault."),
            ("Opening media",
             "Temporary decrypted copies may remain in use until a player closes."),
            ("USB behavior",
             "The app does not auto-run, and cannot stop a device from erasing a drive."),
        )
        for title, detail in topics:
            row = tk.Frame(frame, bg=SURFACE, padx=14, pady=9)
            row.pack(fill="x", pady=(0, 4))
            tk.Label(row, text=title, bg=SURFACE, fg=FG,
                     font=(FONT, 10, "bold"), anchor="w").pack(fill="x")
            tk.Label(row, text=detail, bg=SURFACE, fg=MUTED, wraplength=510,
                     font=(FONT, 9), anchor="w", justify="left").pack(fill="x", pady=(3, 0))

        buttons = tk.Frame(frame, bg=BG)
        buttons.pack(fill="x", pady=(14, 0))
        ttk.Button(
            buttons, text="Close", style="Ghost.TButton", command=self.destroy
        ).pack(side="right")


class PropertiesDialog(tk.Toplevel):
    """Show details for a selected file or folder."""

    def __init__(
        self,
        parent: tk.Misc,
        *,
        title: str,
        rows: list[tuple[str, str]],
    ) -> None:
        super().__init__(parent)
        self.configure(bg=BG)
        self.title(title)
        self.bind("<Escape>", lambda _: self.destroy())
        self.resizable(False, False)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self.destroy)

        frame = tk.Frame(self, bg=BG, padx=26, pady=24)
        frame.pack(fill="both", expand=True)
        tk.Label(
            frame, text=title, bg=BG, fg=FG, font=(FONT, 13, "bold")
        ).pack(anchor="w")

        table = tk.Frame(frame, bg=SURFACE)
        table.pack(fill="both", expand=True, pady=(10, 0))
        for index, (label, value) in enumerate(rows):
            tk.Label(
                table,
                text=label,
                bg=SURFACE,
                fg=MUTED,
                font=(FONT, 9),
                anchor="w",
                width=22,
            ).grid(row=index, column=0, sticky="w", padx=14, pady=5)
            tk.Label(
                table,
                text=value,
                bg=SURFACE,
                fg=FG,
                font=(FONT, 9),
                anchor="w",
                wraplength=340,
                justify="left",
            ).grid(row=index, column=1, sticky="w", padx=14, pady=5)

        ttk.Button(
            frame, text="Close", style="Ghost.TButton", command=self.destroy
        ).pack(anchor="e", pady=(16, 0))
        self.update_idletasks()
        _center_on_parent(self, parent)
        try:
            self.grab_set()
        except tk.TclError:
            pass
        parent.wait_window(self)


# ------------------------------------------------------------------ pages


# Closing these prompts on lock also discards unfinished edits and passwords.
_PRIVATE_DIALOGS = (PropertiesDialog, TextPromptDialog, PasswordDialog, ConfirmDialog)


class Page(tk.Frame):
    """Base class for a content page."""

    def __init__(self, parent: tk.Misc, app: SecusbApp) -> None:
        super().__init__(parent, bg=BG, padx=24, pady=20)
        self.app = app

    def on_show(self) -> None:
        """Called when the page becomes visible."""



class DashboardPage(Page):
    """A focused entry point: one place to create or open an encrypted vault."""

    def __init__(self, parent: tk.Misc, app: SecusbApp) -> None:
        super().__init__(parent, app)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        self.start = tk.Frame(self, bg=BG)
        self.start.grid(row=0, column=0)
        if app._brand_mark:
            self._logo = app._window_icon.subsample(4)
            tk.Label(self.start, image=self._logo, bg=BG).pack(pady=(0, 14))
        tk.Label(self.start, text="Encrypted storage", font=(FONT, 24, "bold"),
                 bg=BG, fg=FG).pack()
        tk.Label(
            self.start, text="Keep files in a password-protected vault on a USB drive "
            "or this computer.", wraplength=510, justify="center", font=(FONT, 12),
            bg=BG, fg=MUTED,
        ).pack(pady=(8, 24))

        actions = tk.Frame(self.start, bg=BG)
        actions.pack()
        app._header_open = ttk.Button(
            actions, text="Open vault", style="Accent.TButton", command=app.open_vault,
            width=15, padding=(14, 12),
        )
        app._header_open.pack(side="left", padx=5)
        app._header_create = ttk.Button(
            actions, text="Create vault", command=app.create_vault, width=15, padding=(14, 12),
        )
        app._header_create.pack(side="left", padx=5)

        location = tk.Frame(self.start, bg=BG)
        location.pack(pady=(28, 0))
        tk.Label(location, text="Start in", bg=BG, fg=MUTED, font=(FONT, 9)).pack(side="left")
        self._location = tk.Entry(
            location, textvariable=app._location_var, width=26, state="readonly",
            readonlybackground=BG, fg=FG, relief="flat", font=(FONT, 9),
            highlightbackground=BG, highlightcolor=ACCENT, highlightthickness=1,
        )
        self._location.pack(side="left", padx=8)
        self._location.bind("<FocusIn>", lambda _: self._location.selection_range(0, "end"))
        self._change_location = ttk.Button(
            location, text="Choose drive or folder", command=app.choose_location,
            style="Ghost.TButton",
        )
        self._change_location.pack(side="left")
        self._storage = tk.Label(self.start, bg=BG, fg=MUTED, font=(FONT, 9))
        self._storage.pack(pady=(6, 0))
        tk.Label(self.start, text="Keep a backup. Lost passwords cannot be recovered.",
                 bg=BG, fg=MUTED, font=(FONT, 9)).pack(pady=(24, 0))

    def on_show(self) -> None:
        self.app._sync_ui()
        self._change_location.configure(
            state="normal" if self.app.session is None and not self.app._busy else "disabled")

class VaultPage(Page):
    """Full file manager: listing, navigation, search, filters, actions."""

    def __init__(self, parent: tk.Misc, app: SecusbApp) -> None:
        super().__init__(parent, app)
        self._nav_stack: list[str] = [""]
        self._nav_index = 0
        self._context_target: str | None = None
        self._build()

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        top = tk.Frame(self, bg=BG)
        top.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        top.columnconfigure(1, weight=1)
        self._vault_pill = tk.Label(top, text="LOCKED")
        self._vault_pill.configure(width=20, anchor="w")

        nav = tk.Frame(top, bg=BG)
        nav.grid(row=0, column=0, sticky="w", padx=(0, 8))
        self._btn_back = ttk.Button(
            nav, text="Back", command=self.app.nav_back
        )
        self._btn_back.pack(side="left")
        self._btn_back.configure(state="disabled")
        self._btn_forward = ttk.Button(
            nav, text="Forward", command=self.app.nav_forward
        )
        self._btn_forward.pack(side="left", padx=(6, 0))
        self._btn_forward.configure(state="disabled")
        self._up = ttk.Button(nav, text="Up", command=self._parent, width=4, state="disabled")
        self._up.pack(side="left", padx=(6, 0))

        # Breadcrumb
        self._crumb = tk.Frame(top, bg=SURFACE)
        self._crumb.grid(row=0, column=1, sticky="ew")
        self._crumb.columnconfigure(0, weight=1)
        self._trail = tk.Frame(self._crumb, bg=SURFACE)
        self._trail.grid(row=0, column=0, sticky="ew", padx=10, pady=3)
        self._trail_path = None
        ttk.Button(
            self._crumb, text="Vault location", command=self._show_location,
            style="Ghost.TButton",
        ).grid(row=0, column=1, padx=6, pady=3)

        # Toolbar + filters
        bar = tk.Frame(self, bg=SURFACE)
        bar.grid(row=2, column=0, sticky="nsew")
        bar.columnconfigure(1, weight=1)
        bar.rowconfigure(1, weight=1)

        toolbar = tk.Frame(bar, bg=SURFACE)
        toolbar.grid(row=0, column=0, columnspan=2, sticky="ew", padx=10, pady=(10, 8))
        self.btn_add = ttk.Button(
            toolbar, text="Import files", style="Accent.TButton",
            command=self.app.add_files,
        )
        self.btn_add.pack(side="left")
        self.btn_import_folder = ttk.Button(
            toolbar, text="Import folder", command=self.app.import_folder
        )
        self.btn_import_folder.pack(side="left", padx=(8, 0))
        self.btn_new_folder = ttk.Button(
            toolbar, text="New folder", command=self.app.new_folder
        )
        self.btn_new_folder.pack(side="left", padx=(8, 0))
        self.btn_rename = ttk.Button(
            toolbar, text="Rename", command=self.app.rename_selected
        )
        self.btn_rename.pack(side="left", padx=(8, 0))
        self.btn_delete = ttk.Button(
            toolbar,
            text="Delete",
            style="Danger.TButton",
            command=self.app.delete_selected,
        )
        self.btn_delete.pack(side="left", padx=(8, 0))
        self.btn_extract = ttk.Button(
            toolbar, text="Export", command=self.app.extract_selected
        )
        self.btn_extract.pack(side="left", padx=(8, 0))
        for button in toolbar.winfo_children():
            button.configure(width=0)

        filters = tk.Frame(bar, bg=SURFACE)
        filters.grid(row=1, column=0, columnspan=2, sticky="ew", padx=10, pady=(2, 12))
        tk.Label(
            filters, text="Search", bg=SURFACE, fg=MUTED, font=(FONT, 8)
        ).pack(side="left")
        self._search_var = tk.StringVar(value="")
        self._search_entry = _dark_entry(filters)
        self._search_entry.configure(textvariable=self._search_var, width=11)
        self._search_entry.pack(side="left", padx=(4, 10))
        self._search_var.trace_add("write", lambda *_: self._refresh())
        ttk.Button(
            filters, text="Clear", command=lambda: self._search_var.set(""),
        ).pack(side="left", padx=(0, 12))

        tk.Label(
            filters, text="Category", bg=SURFACE, fg=MUTED, font=(FONT, 8)
        ).pack(side="left")
        self._category_var = tk.StringVar(value="All files")
        self._category_combo = ttk.Combobox(
            filters,
            textvariable=self._category_var,
            values=[label for label, _ in category_choices()],
            state="readonly",
            width=14,
        )
        self._category_combo.pack(side="left", padx=(4, 6))
        self._category_combo.bind(
            "<<ComboboxSelected>>", lambda _e: self._refresh()
        )

        self._sort_var = tk.StringVar(value="Name")
        self._descending = False

        # Tree
        tree_frame = tk.Frame(bar, bg=SURFACE)
        bar.rowconfigure(1, weight=0)
        bar.rowconfigure(2, weight=1)
        tree_frame.grid(row=2, column=0, columnspan=2, sticky="nsew", padx=10, pady=(0, 10))
        tree_frame.columnconfigure(0, weight=1)
        tree_frame.rowconfigure(0, weight=1)

        self.tree = ttk.Treeview(
            tree_frame,
            columns=("name", "size", "type"),
            show="headings",
            selectmode="extended",
            height=12,
        )
        for key in ("Name", "Size", "Type"):
            self.tree.heading(
                key.lower(), anchor="e" if key == "Size" else "w",
                command=lambda field=key: self._sort_by(field),
            )
        self._heading_labels()
        self.tree.bind("<F6>", self._cycle_order)
        self.tree.bind("<Shift-F6>", lambda _: self._sort_by(self._sort_var.get()))
        tk.Label(filters, text="F6  Sort     Shift+F6  Reverse", bg=SURFACE, fg=MUTED,
                 font=(FONT, 8)).pack(side="right", padx=6)

        self.tree.column("name", width=320, minwidth=180, anchor="w")
        self.tree.column("size", width=120, minwidth=100, anchor="e")
        self.tree.column("type", width=100, minwidth=80, anchor="w")
        self.tree.tag_configure("folder", foreground=ACCENT_STRONG)
        self.tree.tag_configure("audio", foreground=ACCENT_STRONG)
        self.tree.grid(row=0, column=0, sticky="nsew")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", self._on_double_click)
        self.tree.bind("<Return>", self._on_double_click)
        self.tree.bind("<Button-3>", self._on_right_click)
        self.tree.bind("<Shift-F10>", self._keyboard_menu)
        self.tree.bind("<Menu>", self._keyboard_menu)
        self.tree.bind("<Alt-Up>", self._parent)
        self.tree.bind("<BackSpace>", self._parent)
        self.tree.bind("<Alt-Left>", lambda _: self.app.nav_back())
        self.tree.bind("<Alt-Right>", lambda _: self.app.nav_forward())
        self.tree.bind("<F2>", lambda _: self.btn_rename.invoke())
        self.tree.bind("<Delete>", lambda _: self.btn_delete.invoke())
        self._search_entry.bind("<Escape>", self._clear_search)
        self._search_entry.bind("<Return>", self._focus_results)
        self._empty_files = tk.Label(
            tree_frame, bg=SURFACE, fg=MUTED, font=(FONT, 11), padx=12, pady=8,
        )

        # Context menu
        self._context_menu = tk.Menu(self.tree, tearoff=0)
        self._context_menu.add_command(
            label="Open", command=self._ctx_open
        )
        self._context_menu.add_command(
            label="Export", command=self._ctx_extract
        )
        self._context_menu.add_command(
            label="Rename", command=self._ctx_rename
        )
        self._context_menu.add_command(
            label="Delete", command=self._ctx_delete
        )
        self._context_menu.add_separator()
        self._context_menu.add_command(
            label="Properties", command=self._ctx_properties
        )

        # Selection info
        self._selection_var = tk.StringVar(value="Nothing selected")
        info = tk.Frame(self, bg=SURFACE)
        info.grid(row=3, column=0, sticky="ew")
        tk.Label(info, textvariable=self.app._count_var, bg=SURFACE, fg=MUTED).pack(
            side="right", padx=12,
        )
        tk.Label(
            info,
            textvariable=self._selection_var,
            bg=SURFACE,
            fg=MUTED,
            font=(FONT, 8),
            anchor="w",
        ).pack(side="left", fill="x", expand=True, padx=12, pady=6)

    def _heading_labels(self) -> None:
        for field in ("Name", "Size", "Type"):
            arrow = ("  \u2193" if self._descending else "  \u2191")
            suffix = arrow if self._sort_var.get() == field else ""
            self.tree.heading(field.lower(), text=field + suffix)

    def _cycle_order(self, _event=None) -> str:
        fields = ("Name", "Size", "Type")
        return self._sort_by(fields[(fields.index(self._sort_var.get()) + 1) % len(fields)])

    def _sort_by(self, field: str) -> str:
        if self.app.session and not self.app._busy:
            self._descending = self._sort_var.get() == field and not self._descending
            self._sort_var.set(field)
            self._heading_labels()
            self._refresh()
            if self.tree.selection():
                self.tree.see(self.tree.selection()[0])
        return "break"

    def _show_location(self) -> None:
        session = self.app.session
        if not session or not session.unlocked or self.app._busy:
            return
        try:
            usage = shutil.disk_usage(session.path.parent)
            space = f"{_fmt_size(usage.free)} free of {_fmt_size(usage.total)}"
        except OSError:
            space = "Unavailable. Check the drive connection."
        PropertiesDialog(
            self.app.root, title="Vault location",
            rows=[("Vault", session.path.name), ("Folder", str(session.path.parent)),
                  ("Storage", space), ("Access", "Read only" if session.read_only else "Editable")],
        )

    def _breadcrumbs(self, path: str) -> None:
        if self._trail_path == path:
            return
        self._trail_path = path
        for widget in self._trail.winfo_children():
            widget.destroy()
        parts = ["Vault root"] + (path.split("/") if path else [])
        for index, label in enumerate(parts):
            if 0 < index < len(parts) - 2:
                if index == 1:
                    tk.Label(self._trail, text=" / ...", bg=SURFACE, fg=MUTED).pack(side="left")
                continue
            if index:
                tk.Label(self._trail, text=" / ", bg=SURFACE, fg=MUTED).pack(side="left")
            if index == len(parts) - 1:
                tk.Label(self._trail, text=label, anchor="w", bg=SURFACE, fg=FG,
                         font=(FONT, 10)).pack(side="left", fill="x", expand=True)
            else:
                target = "/".join(parts[1:index + 1])
                short = label if len(label) <= 18 else label[:15] + "..."
                ttk.Button(
                    self._trail, text=short, style="Ghost.TButton",
                    command=lambda folder=target: self._navigate(folder),
                ).pack(side="left")

    def _clear_search(self, _event=None) -> None:
        self._search_var.set("")
        self.tree.focus_set()

    def _focus_results(self, _event=None) -> None:
        self.tree.focus_set()
        items = self.tree.get_children()
        if items and not self.tree.selection():
            self.tree.focus(items[0])
            self.tree.selection_set(items[0])
            self.tree.see(items[0])

    def _navigate(self, target: str) -> None:
        if self.app._busy or not self.app.session:
            return
        self._nav_stack[self._nav_index + 1:] = [target]
        self._nav_index += 1
        self._show_folder()

    def _show_folder(self) -> None:
        self._category_var.set("All files")
        self._clear_search()
        self.tree.yview_moveto(0)

    def _parent(self, _event=None) -> None:
        current = self._current_folder()
        if current and self.app.session and not self.app._busy:
            self._navigate(vault_parent(current))

    def _current_folder(self) -> str:
        return self._nav_stack[self._nav_index].rstrip("/")

    def _refresh(self) -> None:
        previously_selected = set(self.app._selected_names())
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.app._iid_to_name.clear()

        session = self.app.session
        if session is None or not session.unlocked:
            self._empty_files.configure(text="Open or create a vault to browse files.")
            self._empty_files.place(relx=0.5, rely=0.5, anchor="center")
            self._vault_pill.configure(text="No vault open")
            for child in self.app.root.winfo_children():
                if isinstance(child, _PRIVATE_DIALOGS):
                    child.destroy()
            self._breadcrumbs("")
            self.app._count_var.set("0 files")
            self._selection_var.set("Nothing selected")
            self._btn_back.configure(state="disabled")
            self._btn_forward.configure(state="disabled")
            self._up.configure(state="disabled")
            self._nav_stack = [""]
            self._nav_index = 0
            self._context_target = None
            self._category_var.set("All files")
            if self._search_var.get():
                self._search_var.set("")
            for button in (self.btn_add, self.btn_import_folder, self.btn_new_folder,
                           self.btn_rename, self.btn_delete, self.btn_extract):
                button.configure(state="disabled")
            return

        self._vault_pill.configure(text=session.path.name)
        current = self._current_folder()
        self._up.configure(state="normal" if current else "disabled")
        self._breadcrumbs(current)

        entries = [
            e for e in session.list_entries()
            if vault_parent(e.name) == current
        ]
        search = self._search_var.get().strip().casefold()
        category = self._category_var.get()
        sort_by = self._sort_var.get()

        def matches(entry: VaultEntry) -> bool:
            if search and search not in entry.name.casefold():
                return False
            if category != "All files" and category_label(categorize(entry.name)) != category:
                return False
            return True

        filtered = [e for e in entries if matches(e)]
        if filtered:
            self._empty_files.place_forget()
        else:
            self._empty_files.configure(
                text=("No matching items." if entries else
                      "This folder is empty." if session.read_only else
                      "This folder is empty. Import files to get started."),
            )
            self._empty_files.place(relx=0.5, rely=0.5, anchor="center")
        reverse = self._descending
        if sort_by == "Size":
            filtered.sort(
                key=lambda e: (not e.is_dir, e.size, vault_name_key(e.name)),
                reverse=reverse,
            )
        elif sort_by == "Type":
            filtered.sort(
                key=lambda e: (not e.is_dir, describe(e.name), vault_name_key(e.name)),
                reverse=reverse,
            )
        else:
            filtered.sort(
                key=lambda e: (not e.is_dir, vault_name_key(e.name)), reverse=reverse
            )

        if reverse:
            filtered.sort(key=lambda entry: not entry.is_dir)
        for index, entry in enumerate(filtered):
            iid = f"row{index}"
            if entry.is_dir:
                self.tree.insert(
                    "",
                    "end",
                    iid=iid,
                    values=(vault_basename(entry.name), "", "Folder"),
                    tags=("folder",),
                )
            else:
                suffix = Path(entry.name).suffix.lower()
                if is_audio(entry.name):
                    type_label = (
                        f"{suffix[1:].upper()} audio" if suffix else "audio"
                    )
                elif suffix:
                    type_label = suffix[1:].upper()
                else:
                    type_label = "file"
                self.tree.insert(
                    "",
                    "end",
                    iid=iid,
                    values=(vault_basename(entry.name), _fmt_size(entry.size), type_label),
                    tags=("audio",) if is_audio(entry.name) else (),
                )
            self.app._iid_to_name[iid] = entry.name

        if previously_selected:
            for iid, name in self.app._iid_to_name.items():
                if name in previously_selected:
                    self.tree.selection_add(iid)

        file_count = sum(1 for e in filtered if not e.is_dir)
        dir_count = len(filtered) - file_count
        if dir_count:
            self.app._count_var.set(
                f"{file_count} file{'s' if file_count != 1 else ''}, "
                f"{dir_count} folder{'s' if dir_count != 1 else ''}"
            )
        else:
            self.app._count_var.set(
                f"{file_count} file{'s' if file_count != 1 else ''}"
            )
        self.app._update_selection_info()

        nav_enabled = self.app.session is not None and self.app.session.unlocked
        self._btn_back.configure(
            state="normal" if (nav_enabled and self._nav_index > 0) else "disabled"
        )
        self._btn_forward.configure(
            state="normal"
            if (nav_enabled and self._nav_index < len(self._nav_stack) - 1)
            else "disabled"
        )
        self.app._sync_ui()

    def _on_select(self, _event=None) -> None:
        self.app._update_selection_info()
        self.app._sync_ui()

    def _selected_names(self) -> list[str]:
        return self.app._selected_names()

    def _on_double_click(self, _event=None) -> None:
        names = self._selected_names()
        if len(names) != 1:
            return
        name = names[0]
        session = self.app.session
        if session is None:
            return
        entry = session._entries.get(name)
        if entry is None:
            return
        if entry.is_dir:
            self._navigate(name)

    def _on_right_click(self, event: tk.Event) -> None:
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self._popup(iid, event.x_root, event.y_root)

    def _keyboard_menu(self, _event=None) -> str:
        selected = self.tree.selection()
        if selected:
            iid = self.tree.focus()
            if iid not in selected:
                iid = selected[0]
            self.tree.see(iid)
            self.tree.update_idletasks()
            box = self.tree.bbox(iid)
            if box:
                x, y, _, height = box
                self._popup(iid, self.tree.winfo_rootx() + x + 16,
                            self.tree.winfo_rooty() + y + height)
        return "break"

    def _popup(self, iid: str, x: int, y: int) -> None:
        if self.app._busy:
            return
        if iid not in self.tree.selection():
            self.tree.selection_set(iid)
        self.tree.focus(iid)
        single = len(self.tree.selection()) == 1
        name = self.app._iid_to_name.get(iid, "")
        session = self.app.session
        if session is None:
            return
        entry = session._entries.get(name)
        if entry is None:
            return
        self._context_target = name
        is_dir = entry.is_dir
        menu = self._context_menu
        menu.entryconfig(0, state="normal" if single and is_dir else "disabled")
        menu.entryconfig(5, state="normal" if single else "disabled")
        editable = not session.read_only and not self.app._busy
        menu.entryconfig(2, state="normal" if editable and single else "disabled")
        menu.entryconfig(3, state="normal" if editable else "disabled")
        try:
            self._context_menu.tk_popup(x, y)
        finally:
            self._context_menu.grab_release()

    def _ctx_name(self) -> str | None:
        return self._context_target

    def _ctx_open(self) -> None:
        name = self._ctx_name()
        if not name:
            return
        session = self.app.session
        if session is None:
            return
        entry = session._entries.get(name)
        if entry and entry.is_dir:
            self._navigate(name)

    def _ctx_extract(self) -> None:
        name = self._ctx_name()
        if name:
            self.app.extract_selected()

    def _ctx_rename(self) -> None:
        name = self._ctx_name()
        if name:
            self.app.rename_selected(specific=name)

    def _ctx_delete(self) -> None:
        name = self._ctx_name()
        if name:
            self.app.delete_selected()



    def _ctx_properties(self) -> None:
        name = self._ctx_name()
        if not name:
            return
        session = self.app.session
        if session is None:
            return
        entry = session._entries.get(name)
        if entry is None:
            return
        is_dir = entry.is_dir
        kind = "Folder" if is_dir else "File"
        if not is_dir and name.lower().endswith(".ts"):
            kind = describe(name)
        rows = [
            ("Name", vault_basename(name)),
            ("Type", kind),
            ("Path in vault", name),
            ("Size", "—" if is_dir else _fmt_size(entry.size)),
        ]
        PropertiesDialog(
            self.app.root,
            title="Properties",
            rows=rows,
        )




class SecurityPage(Page):
    """Security center: integrity, encryption, backups, recommendations."""

    def __init__(self, parent: tk.Misc, app: SecusbApp) -> None:
        super().__init__(parent, app)
        self._build()

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)

        header = tk.Frame(self, bg=BG)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        tk.Label(
            header, text="Vault security", bg=BG, fg=FG, font=(FONT, 16, "bold")
        ).pack(side="left")
        cards = tk.Frame(self, bg=BG)
        cards.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        self._sec_integrity = self._sec_card(cards, "Last vault check", "Not checked")
        self._sec_backup = self._sec_card(cards, "Backups in this folder", "None")

        actions = tk.Frame(self, bg=BG)
        actions.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        tk.Label(
            actions,
            text="Check and back up your vault",
            bg=BG,
            fg=MUTED,
            font=(FONT, 9, "bold"),
        ).pack(anchor="w", pady=(0, 8))
        action_row = tk.Frame(actions, bg=BG)
        action_row.pack(fill="x")
        self.btn_sec_verify = ttk.Button(
            action_row, text="Check vault", command=self.app.verify_open_vault
        )
        self.btn_sec_verify.pack(side="left")
        self.btn_sec_backup = ttk.Button(
            action_row, text="Create backup", command=self.app.backup_now
        )
        self.btn_sec_backup.pack(side="left", padx=(8, 0))
        self.btn_sec_restore = ttk.Button(
            action_row, text="Restore backup", command=self.app.restore_backup_dialog
        )
        self.btn_sec_restore.pack(side="left", padx=(8, 0))
        self.btn_sec_verify_backup = ttk.Button(
            action_row, text="Verify a backup", command=self.app.verify_backup_dialog
        )
        self.btn_sec_verify_backup.pack(side="left", padx=(8, 0))

        rec = tk.Frame(self, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        rec.grid(row=3, column=0, sticky="new")
        self.rowconfigure(3, weight=1)
        rec.columnconfigure(0, weight=1)
        tk.Label(
            rec,
            text="What is protected",
            bg=SURFACE,
            fg=FG,
            font=(FONT, 11, "bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=16, pady=(9, 5))
        body = tk.Frame(rec, bg=SURFACE)
        body.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 8))
        body.columnconfigure(0, weight=1)
        for index, text in enumerate(
            [
                "Your password unlocks the files inside this vault.",
                "Copy a backup to another drive in case this one fails.",
                "Originals and exports stay readable. Drives can still be erased.",
            ]
        ):
            tk.Label(
                body,
                text="•  " + text,
                bg=SURFACE,
                fg=MUTED,
                font=(FONT, 9),
                anchor="w",
                wraplength=620,
                justify="left",
            ).grid(row=index, column=0, sticky="w", pady=3)
        ttk.Button(body, text="Safety and limits", command=self.app.show_safety).grid(
            row=3, column=0, sticky="w", pady=(8, 0))

    def _sec_card(self, parent: tk.Misc, label: str, value: str) -> tk.Label:
        card = tk.Frame(parent, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        card.pack(side="left", fill="x", expand=True, padx=(0, 8))
        tk.Label(
            card, text=label, bg=SURFACE, fg=MUTED, font=(FONT, 8, "bold")
        ).pack(anchor="w", padx=14, pady=(12, 2))
        value_label = tk.Label(
            card, text=value, bg=SURFACE, fg=ACCENT_STRONG, font=(FONT, 10, "bold")
        )
        value_label.pack(anchor="w", padx=14, pady=(0, 12))
        return value_label

    def on_show(self) -> None:
        self.app._sync_ui()
        self._refresh()

    def _refresh(self) -> None:
        session = self.app.session
        if session is None or not session.unlocked:
            self._sec_integrity.configure(text="—")
            self._sec_backup.configure(text="—")
            for button in (self.btn_sec_restore, self.btn_sec_verify_backup):
                button.configure(state="normal")
            for button in (self.btn_sec_verify, self.btn_sec_backup):
                button.configure(state="disabled")
            return
        self._sec_integrity.configure(text=self.app._verification)
        backups = sorted(
            session.path.parent.glob(f"{session.path.stem}.backup-*.smusb")
        )
        self._sec_backup.configure(text=str(len(backups)))
        for button in (self.btn_sec_verify, self.btn_sec_backup,
                       self.btn_sec_restore, self.btn_sec_verify_backup):
            button.configure(state="normal")


class SettingsPage(Page):
    """Application settings: theme, auto-lock, read-only, preferences.

    All values are persisted through :mod:`secusb.library` so they survive
    application restarts.
    """

    def __init__(self, parent: tk.Misc, app: SecusbApp) -> None:
        super().__init__(parent, app)
        self._theme_var = tk.StringVar(value="Dark")
        self._autolock_var = tk.StringVar(value="15 minutes")
        self._extract_dir_var = tk.StringVar(value="Last used folder")
        self._import_behavior_var = tk.StringVar(value="Rename on collision")
        self._confirm_delete_var = tk.BooleanVar(value=True)
        self._build()

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)

        header = tk.Frame(self, bg=BG)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        tk.Label(
            header, text="Settings", bg=BG, fg=FG, font=(FONT, 16, "bold")
        ).pack(side="left")

        pref = tk.Frame(self, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        pref.grid(row=1, column=0, sticky="ew", pady=(0, 16))
        pref.columnconfigure(0, weight=1)
        pref.columnconfigure(1, weight=1)



        self._autolock_row = self._pref_row(
            pref, 0, "Lock after inactivity",
            ttk.Combobox(
                pref, textvariable=self._autolock_var,
                values=tuple(AUTOLOCK),
                state="readonly", width=18,
            ),
        )
        self._autolock_row.bind(
            "<<ComboboxSelected>>", lambda _e: self._save_autolock()
        )

        self._extract_dir_row = self._pref_row(
            pref, 1, "Start export chooser in",
            ttk.Combobox(
                pref, textvariable=self._extract_dir_var,
                values=("Last used folder", "Documents", "Desktop"),
                state="readonly", width=18,
            ),
        )
        self._extract_dir_row.bind(
            "<<ComboboxSelected>>", lambda _e: self._save_extract_dir()
        )

        self._import_row = self._pref_row(
            pref, 2, "When importing duplicate names",
            ttk.Combobox(
                pref, textvariable=self._import_behavior_var,
                values=("Rename on collision", "Ask on collision"),
                state="readonly", width=18,
            ),
        )
        self._import_row.bind(
            "<<ComboboxSelected>>", lambda _e: self._save_import_behavior()
        )

        self._confirm_row = self._pref_row(
            pref, 3, "Ask before deleting a file",
            ttk.Checkbutton(
                pref, variable=self._confirm_delete_var,
                command=self._save_confirm_delete,
            ),
        )

        actions = tk.Frame(self, bg=BG)
        actions.grid(row=2, column=0, sticky="ew", pady=(0, 16))
        tk.Label(
            actions,
            text="Read-only protection",
            bg=BG,
            fg=MUTED,
            font=(FONT, 9, "bold"),
        ).pack(anchor="w", pady=(0, 8))
        action_row = tk.Frame(actions, bg=BG)
        action_row.pack(fill="x")
        self.btn_set_readonly = ttk.Button(
            action_row, text="Toggle read-only", command=self.app._toggle_read_only
        )
        self.btn_set_readonly.pack(side="left")
        tk.Label(
            actions, text="Read-only mode blocks changes, but still lets you export files.\n"
                 "Folder and multi-item deletion always requires confirmation.",
            bg=BG, fg=MUTED, font=(FONT, 9), anchor="w", justify="left",
        ).pack(anchor="w", pady=(12, 0))

    def _pref_row(
        self, parent: tk.Misc, index: int, label: str, control: tk.Misc
    ) -> tk.Misc:
        tk.Label(
            parent, text=label, bg=SURFACE, fg=MUTED,
            font=(FONT, 9, "bold"), anchor="w",
        ).grid(row=index, column=0, sticky="w", padx=16, pady=(10, 2))
        control.grid(row=index, column=1, sticky="e", padx=16, pady=(10, 2))
        return control

    def _load_settings(self) -> None:
        self._theme_var.set(library.get_setting("theme", "Dark"))
        self._autolock_var.set(_autolock_choice())
        self._extract_dir_var.set(
            library.get_setting("extract_dir", "Last used folder")
        )
        self._import_behavior_var.set(
            library.get_setting("import_behavior", "Rename on collision")
        )
        self._confirm_delete_var.set(
            library.get_setting("confirm_delete", True) is not False
        )

    def _save_theme(self) -> None:
        library.set_setting("theme", self._theme_var.get())

    def _save_autolock(self) -> None:
        library.set_setting("autolock", self._autolock_var.get())
        self.app._auto_lock_minutes = AUTOLOCK[_autolock_choice()]
        log_event("auto_lock_configured", minutes=self.app._auto_lock_minutes)

    def _save_extract_dir(self) -> None:
        library.set_setting("extract_dir", self._extract_dir_var.get())

    def _save_import_behavior(self) -> None:
        library.set_setting("import_behavior", self._import_behavior_var.get())

    def _save_confirm_delete(self) -> None:
        library.set_setting("confirm_delete", self._confirm_delete_var.get())

    def on_show(self) -> None:
        self.app._sync_ui()
        self._load_settings()
        session = self.app.session
        state = "Enabled" if (session and session.read_only) else "Disabled"
        self.btn_set_readonly.configure(
            text=("Disable read-only" if state == "Enabled" else "Enable read-only")
        )


class AboutPage(Page):
    """About dialog content embedded as a page."""

    def __init__(self, parent: tk.Misc, app: SecusbApp) -> None:
        super().__init__(parent, app)
        self._build()

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)

        card = tk.Frame(self, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        card.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        card.columnconfigure(0, weight=1)
        inner = tk.Frame(card, bg=SURFACE)
        inner.pack(fill="both", expand=True, padx=24, pady=22)
        tk.Label(
            inner, text=APP_TITLE, bg=SURFACE, fg=FG,
            font=(FONT, 20, "bold"),
        ).pack(anchor="w")
        tk.Label(
            inner,
            text=f"Version {__version__}",
            bg=SURFACE,
            fg=ACCENT_STRONG,
            font=(FONT, 11),
        ).pack(anchor="w", pady=(4, 0))
        tk.Label(
            inner,
            text=(
                "A password-protected, AES-256-GCM encrypted file vault for "
                "documents, code, photos, videos, and audio."
            ),
            bg=SURFACE,
            fg=MUTED,
            font=(FONT, 9),
            wraplength=620,
            justify="left",
        ).pack(anchor="w", pady=(12, 0))
        tk.Label(
            inner,
            text=(
                "Encryption: AES-256-GCM streaming with scrypt key derivation.  "
                "Vault format: SMUSBv02.  Passwords are never stored."
            ),
            bg=SURFACE,
            fg=MUTED,
            font=(FONT, 8),
            wraplength=620,
            justify="left",
        ).pack(anchor="w", pady=(10, 0))

        plat = tk.Frame(self, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1)
        plat.grid(row=1, column=0, sticky="ew", pady=(0, 16))
        plat.columnconfigure(0, weight=1)
        inner2 = tk.Frame(plat, bg=SURFACE)
        inner2.pack(fill="both", expand=True, padx=24, pady=16)
        tk.Label(
            inner2, text="Platform", bg=SURFACE, fg=MUTED,
            font=(FONT, 8, "bold"),
        ).pack(anchor="w")
        tk.Label(
            inner2,
            text=f"{'macOS' if MAC else platform.system()}  •  Python  {platform.python_version()}",
            bg=SURFACE,
            fg=FG,
            font=(FONT, 9),
        ).pack(anchor="w", pady=(4, 0))

        links = tk.Frame(self, bg=BG)
        links.grid(row=2, column=0, sticky="ew", pady=(0, 16))
        for text, url in (
            ("Repository", "https://github.com/RISHABH12005/Sec-USB"),
            ("Documentation", "https://github.com/RISHABH12005/Sec-USB/blob/main/README.md"),
            ("Security policy", "https://github.com/RISHABH12005/Sec-USB/blob/main/SECURITY.md"),
        ):
            btn = ttk.Button(
                links, text=text,
                command=lambda u=url: self.app._open_url(u),
            )
            btn.pack(side="left", padx=(0, 10))

    def on_show(self) -> None:
        self.app._sync_ui()


# ------------------------------------------------------------------ main application


class SecusbApp:
    """Main application window."""

    def _fit_window(self) -> None:
        """Size the window to fit its content."""
        self.root.update_idletasks()
        width = min(1024, self.root.winfo_screenwidth() - 32)
        height = min(700, self.root.winfo_screenheight() - 88)
        self.root.geometry(f"{width}x{height}")
        self.root.minsize(min(940, width), min(640, height))

    @property
    def state_pill(self) -> tk.Label:
        """The state pill label on the vault page."""
        vault_page = self._pages.get("vault")
        if vault_page is not None:
            return vault_page._vault_pill
        raise AttributeError("Vault page not loaded")

    @property
    def btn_add(self) -> ttk.Button:
        """The Add files button on the vault page."""
        vault_page = self._pages.get("vault")
        if vault_page is not None:
            return vault_page.btn_add
        raise AttributeError("Vault page not loaded")

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.session: VaultSession | None = None
        self.media: TempMediaManager | None = None
        self._busy = False
        self._verification = "Not checked yet"
        self._iid_to_name: dict[str, str] = {}
        self._playback_warned = False
        self._read_only_var = tk.BooleanVar(value=False)
        self._auto_lock_minutes = AUTOLOCK[_autolock_choice()]
        self._last_extract_dir = Path.home()
        self._vault_dir = Path.home()
        self._location_var = tk.StringVar(value="Home folder")
        self._last_activity = time.monotonic()
        self._last_dir = Path.home()

        self._status_var = tk.StringVar(
            value=("⌘O   Open      ⌘N   Create      ⌘L   Lock" if MAC else
                   "Ctrl+O   Open      Ctrl+N   Create      Ctrl+L   Lock")
        )
        self._vault_var = tk.StringVar(value="No vault open")
        self._session_state = tk.StringVar(value="LOCKED")
        self._count_var = tk.StringVar(value="0 files")

        root.title(f"{APP_TITLE} {__version__}")
        root.configure(bg=BG)
        self._brand_mark = None
        try:
            mark = tk.PhotoImage(master=root, file=str(Path(__file__).with_name("sec-usb.png")))
            root.iconphoto(True, mark)
            self._brand_mark = mark.subsample(8, 8)
            self._window_icon = mark
        except tk.TclError:
            pass
        _configure_theme(root)

        self._build_shell()
        self._build_pages()
        self._show_page("dashboard")
        self._fit_window()
        root.bind("<Control-f>", self._find_files)
        self._header_open.focus_set()
        for button in (self._header_open, self._header_create, self._header_lock,
                       *self._nav_buttons.values()):
            button.bind("<Return>", self._activate_button)
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.bind("<Control-n>", lambda _event: self.create_vault())
        root.bind("<Control-o>", lambda _event: self.open_vault())
        root.bind("<Control-l>", lambda _event: self.lock_vault())
        root.bind_all("<Button-1>", self._mark_activity, add="+")
        root.bind_all("<Key>", self._mark_activity, add="+")
        root.after(1200, self._cleanup_old_temp_dirs)
        if MAC:
            root.bind("<Command-n>", lambda _: self.create_vault())
            root.bind("<Command-o>", lambda _: self.open_vault())
            root.bind("<Command-l>", lambda _: self.lock_vault())
            root.bind("<Command-f>", self._find_files)
        root.after(30_000, self._auto_lock_tick)

    # ---------------------------------------------------------------- shell

    @staticmethod
    def _activate_button(event: tk.Event) -> str:
        event.widget.invoke()
        return "break"

    def _build_shell(self) -> None:
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(1, weight=1)
        top = tk.Frame(outer, bg=SURFACE, padx=18, pady=12)
        top.grid(row=0, column=0, sticky="ew")
        if self._brand_mark:
            tk.Label(top, image=self._brand_mark, bg=SURFACE).pack(side="left")
        tk.Label(top, text=APP_TITLE, bg=SURFACE, fg=FG, font=(FONT, 13, "bold")).pack(
            side="left", padx=(6, 24))
        self._nav_buttons = {}
        for label, page_id, command in (
            ("Vault", "dashboard", self._nav_dashboard),
            ("Security", "security", self._nav_security),
            ("Settings", "settings", self._nav_settings),
            ("About", "about", self._nav_about),
        ):
            btn = ttk.Button(top, text=label, style="Nav.TButton", command=command)
            btn.pack(side="left", padx=2)
            self._nav_buttons[page_id] = btn

        self._state_pill = tk.Label(
            top, textvariable=self._session_state, bg=SURFACE_ALT, fg=MUTED,
            padx=9, pady=5, font=(FONT, 9, "bold"),
        )
        self._state_pill.pack(side="right", padx=8)
        self._header_lock = ttk.Button(top, text="Lock", command=self.lock_vault)
        self._header_lock.pack(side="right")
        tk.Label(
            top, textvariable=self._vault_var, bg=SURFACE, fg=FG,
            font=(FONT, 10), anchor="e", width=1, justify="left",
        ).pack(side="left", fill="x", padx=12, expand=True)

        self._content = tk.Frame(outer, bg=BG)
        self._content.grid(row=1, column=0, sticky="nsew")
        self._content.columnconfigure(0, weight=1)
        self._content.rowconfigure(0, weight=1)
        self._content.bind("<Configure>", self._limit_reading_width)

        # Status bar
        status_shell = tk.Frame(
            outer, bg=SURFACE,
            highlightbackground=BORDER, highlightthickness=1,
        )
        status_shell.grid(row=2, column=0, columnspan=2, sticky="ew")
        self.status_label = tk.Label(
            status_shell,
            textvariable=self._status_var,
            bg=SURFACE,
            fg=MUTED,
            anchor="w",
            justify="left",
            padx=12,
            pady=6,
            font=(FONT, 9),
            wraplength=1040,
        )
        self.status_label.pack(fill="x")
        status_shell.bind(
            "<Configure>", lambda e: self.status_label.configure(wraplength=max(300, e.width - 30))
        )

    def _build_pages(self) -> None:
        self._pages: dict[str, Page] = {}
        for page_id, page_class in (
            ("dashboard", DashboardPage),
            ("vault", VaultPage),
            ("security", SecurityPage),
            ("settings", SettingsPage),
            ("about", AboutPage),
        ):
            page = page_class(self._content, self)
            page.grid(row=0, column=0, sticky="nsew")
            page.grid_remove()
            self._pages[page_id] = page

    def _limit_reading_width(self, event: tk.Event) -> None:
        margin = max(0, (event.width - 820) // 2)
        for name in ("security", "settings", "about"):
            page = self._pages.get(name)
            if page and page.winfo_manager():
                page.grid_configure(padx=margin)

    def _show_page(self, page_id: str) -> None:
        page = self._pages[page_id]
        for other in self._pages.values():
            if other is not page:
                other.grid_remove()
        margin = 0 if page_id in ("dashboard", "vault") else max(
            0, (self._content.winfo_width() - 820) // 2)
        page.grid(padx=margin)
        page.tkraise()
        for pid, btn in self._nav_buttons.items():
            if pid == page_id or (page_id == "vault" and pid == "dashboard"):
                btn.configure(style="NavActive.TButton")
            else:
                btn.configure(style="Nav.TButton")
        page.on_show()

    def _find_files(self, _event=None) -> str:
        if self.session and not self._busy:
            self._nav_vault()
            search = self._pages["vault"]._search_entry
            search.focus_set()
            search.selection_range(0, tk.END)
        return "break"

    def _nav_dashboard(self) -> None:
        self._show_page("vault" if self.session and self.session.unlocked else "dashboard")

    def _nav_vault(self) -> None:
        self._show_page("vault")



    def _nav_security(self) -> None:
        self._show_page("security")

    def _nav_settings(self) -> None:
        self._show_page("settings")

    def _nav_about(self) -> None:
        self._show_page("about")

    def nav_back(self) -> None:
        page = self._pages.get("vault")
        if not isinstance(page, VaultPage):
            return
        self._move_history(page, -1)

    def nav_forward(self) -> None:
        page = self._pages.get("vault")
        if isinstance(page, VaultPage):
            self._move_history(page, 1)

    def _move_history(self, page: VaultPage, direction: int) -> None:
        if not self.session or self._busy:
            return
        valid = {e.name.rstrip("/") for e in self.session.list_entries() if e.is_dir}
        index = page._nav_index + direction
        while 0 <= index < len(page._nav_stack):
            folder = page._nav_stack[index].rstrip("/")
            if folder != page._current_folder() and (not folder or folder in valid):
                page._nav_index = index
                page._show_folder()
                return
            page._nav_stack.pop(index)
            if direction < 0:
                page._nav_index -= 1
                index -= 1
        page._refresh()

    def import_folder(self) -> None:
        session = self._require_session()
        if session is None:
            return
        folder = filedialog.askdirectory(
            parent=self.root,
            title="Select a folder to import",
            initialdir=str(self._last_dir),
        )
        if not folder:
            return
        self._last_dir = Path(folder)
        self._import(session, session.add_tree, folder, "Importing folder...")

    def _import(self, session, add, sources, message: str) -> None:
        folder = self._pages["vault"]._current_folder()
        ask = library.get_setting("import_behavior") == "Ask on collision"

        def work():
            try:
                return add(sources, folder=folder, allow_rename=not ask)
            except DuplicateNameError as exc:
                if not ask:
                    raise
                return exc

        def complete(result):
            if not isinstance(result, DuplicateNameError):
                self._after_add(result)
                return
            if not messagebox.askyesno(
                APP_TITLE,
                f"{result} already exists. Keep both copies by numbering all "
                "conflicting names in this import?",
                parent=self.root, default="no",
            ):
                self._set_status("Import cancelled. No files were added.", "info")
                return
            if self.session is session and session.unlocked:
                self._run_task(message, lambda: add(sources, folder=folder), self._after_add)

        self._run_task(message, work, complete)

    def _extraction_start(self) -> Path:
        choice = library.get_setting("extract_dir")
        location = (
            Path.home() / choice if choice in ("Documents", "Desktop")
            else self._last_extract_dir
        )
        return location if location.is_dir() else Path.home()

    def _select_and_extract(self, names: list[str]) -> None:
        session = self._require_session()
        if session is None:
            return
        folder = filedialog.askdirectory(
            parent=self.root,
            title="Choose a folder for decrypted copies",
            initialdir=str(self._extraction_start()),
        )
        if not folder:
            return
        destination = Path(folder)
        self._last_extract_dir = destination
        try:
            conflicts = session.preview_extract_conflicts(names, destination)
        except SecureUSBError as exc:
            self._handle_error(exc)
            return
        overwrite = False
        if conflicts:
            answer = messagebox.askyesnocancel(
                APP_TITLE,
                f"{len(conflicts)} file(s) already exist in the destination.\n\n"
                "Yes: overwrite the existing files.\n"
                "No: keep the existing files and save numbered copies.\n"
                "Cancel: do nothing.",
                parent=self.root,
            )
            if answer is None:
                return
            overwrite = bool(answer)
        self._run_task(
            "Extracting decrypted copies...",
            lambda: session.extract(names, destination, overwrite=overwrite),
            lambda result: self._after_extract(result, destination),
        )

    def rename_selected(self, specific: str | None = None) -> None:
        session = self._require_session()
        if session is None:
            return
        if specific is not None:
            current = specific
        else:
            names = self._selected_names()
            if len(names) != 1:
                messagebox.showinfo(
                    APP_TITLE, "Select exactly one file to rename.",
                    parent=self.root,
                )
                return
            current = names[0]
        dialog = TextPromptDialog(
            self.root,
            title="Rename encrypted item",
            prompt="Enter a new name. The item stays in its current folder.",
            initial=vault_basename(current),
        )
        new_name = dialog.result
        if new_name is None:
            return
        if self.session is not session or self._busy or session.read_only:
            return
        if "/" in new_name or chr(92) in new_name:
            messagebox.showerror(APP_TITLE, "Enter a name without a folder path.", parent=self.root)
            return
        parent = vault_parent(current.rstrip("/"))
        if parent:
            new_name = f"{parent}/{new_name}"
        if new_name == current.rstrip("/"):
            return
        self._run_task(
            "Renaming the encrypted item...",
            lambda: session.rename_file(current, new_name),
            lambda backup: self._after_rename(current, new_name, backup),
        )

    # -------------------------------------------------------------- UI state

    def _sync_ui(self) -> None:
        unlocked = bool(self.session and self.session.unlocked)
        read_only = unlocked and bool(self.session and self.session.read_only)
        editable = unlocked and not read_only and not self._busy
        state = "READ ONLY" if read_only else "UNLOCKED" if unlocked else "LOCKED"
        self._nav_buttons["dashboard"].configure(text="Files" if unlocked else "Vault")
        self._session_state.set("WORKING" if self._busy else state)
        self._state_pill.configure(
            fg=WARN if read_only else SUCCESS if unlocked else MUTED,
            bg=WARN_BG if read_only else SUCCESS_BG if unlocked else SURFACE_ALT,
        )
        self._vault_var.set(self.session.path.name if unlocked else "")
        settings = self._pages.get("settings")
        if settings:
            settings.btn_set_readonly.configure(
                text="Disable read-only" if read_only else "Enable read-only",
                state="normal" if unlocked and not self._busy else "disabled",
            )
        can_open = "normal" if not unlocked and not self._busy else "disabled"
        self._header_open.configure(state=can_open)
        self._header_create.configure(state=can_open)
        self._header_lock.configure(state="normal" if unlocked and not self._busy else "disabled")
        if unlocked:
            if not self._header_lock.winfo_manager():
                self._header_lock.pack(
                    side="right", before=self._header_lock.master.winfo_children()[-1])
        else:
            self._header_lock.pack_forget()
        nav_pages = self._pages.get("vault")
        if isinstance(nav_pages, VaultPage):
            selection = nav_pages._selected_names()
            for button in (nav_pages.btn_rename, nav_pages.btn_delete, nav_pages.btn_extract):
                if not selection:
                    button.pack_forget()
                elif not button.winfo_manager():
                    button.pack(side="left", padx=(8, 0))
            nav_pages.btn_add.configure(style="TButton" if selection else "Accent.TButton")
            nav_pages.btn_extract.configure(style="Accent.TButton")
            for button in (
                nav_pages.btn_add, nav_pages.btn_import_folder, nav_pages.btn_new_folder,
            ):
                button.configure(state="normal" if editable else "disabled")
            nav_pages.btn_rename.configure(
                state="normal" if editable and len(selection) == 1 else "disabled",
            )
            nav_pages.btn_delete.configure(state="normal" if editable and selection else "disabled")
            nav_pages.btn_extract.configure(
                state="normal" if unlocked and selection and not self._busy else "disabled",
            )

    def _set_status(self, message: str, kind: str = "info") -> None:
        self._status_var.set(message if len(message) <= 180 else message[:177] + "...")
        colors = {
            "info": MUTED,
            "success": SUCCESS,
            "warn": WARN,
            "error": DANGER,
        }
        self.status_label.configure(fg=colors.get(kind, MUTED))

    def _require_session(self) -> VaultSession | None:
        if self.session is None or not self.session.unlocked:
            messagebox.showinfo(
                APP_TITLE, "Create or unlock a vault first.", parent=self.root
            )
            return None
        return self.session

    def _selected_names(self) -> list[str]:
        page = self._pages.get("vault")
        if not isinstance(page, VaultPage):
            return []
        return [
            page.app._iid_to_name[iid]
            for iid in page.tree.selection()
            if iid in page.app._iid_to_name
        ]

    def _update_selection_info(self) -> None:
        page = self._pages.get("vault")
        if not isinstance(page, VaultPage):
            return
        names = page._selected_names()
        if not names:
            page._selection_var.set("Nothing selected")
            return
        if len(names) == 1:
            page._selection_var.set(f"Selected: {names[0]}")
        else:
            page._selection_var.set(f"{len(names)} items selected")

    def _run_task(self, message: str, work, on_success) -> None:
        if self._busy:
            return
        prior_focus = self.root.focus_get()
        self._busy = True
        self._set_status(message)
        self._sync_ui()
        dialog = BusyDialog(self.root, message)
        results: queue.Queue = queue.Queue()

        def runner() -> None:
            try:
                results.put((True, work()))
            except BaseException as exc:  # noqa: BLE001 - reported in UI thread
                results.put((False, exc))

        threading.Thread(target=runner, daemon=True).start()

        def poll() -> None:
            try:
                ok, payload = results.get_nowait()
            except queue.Empty:
                self.root.after(80, poll)
                return
            self._busy = False
            self._sync_ui()
            dialog.close()
            if prior_focus and prior_focus.winfo_exists():
                prior_focus.focus_set()
            if ok:
                try:
                    on_success(payload)
                except Exception as exc:  # noqa: BLE001
                    self._handle_error(exc)
            else:
                self._handle_error(payload)

        self.root.after(80, poll)

    def _handle_error(self, exc: BaseException) -> None:
        self._reset_verification()
        short = "Operation failed."
        if isinstance(exc, AuthenticationError):
            messagebox_title = "Incorrect password or damaged vault"
            message = (
                "Authentication failed.\n\n"
                "The password is incorrect, or the encrypted vault data is damaged. "
                "AES-GCM cannot distinguish these two cases by design. Check the "
                "password, and if you are certain it is correct, restore an "
                "encrypted backup."
            )
            short = "Incorrect password or damaged vault."
        elif isinstance(exc, VaultFormatError):
            messagebox_title = "Vault cannot be opened"
            message = f"{exc}\n\nNo files were changed."
            short = "Invalid or damaged vault."
        elif isinstance(exc, VaultChangedError):
            messagebox_title = "Vault changed on disk"
            message = f"{exc}\n\nThe vault was locked for safety."
            short = "Vault changed on disk; locked."
            self._force_lock()
        elif isinstance(exc, VaultLockedError):
            messagebox_title = "Vault locked"
            message = "The vault is locked. Open it again before continuing."
            short = "Vault is locked."
        elif isinstance(exc, PasswordPolicyError):
            messagebox_title = "Password policy"
            message = str(exc)
            short = "Password does not meet the policy."
        elif isinstance(exc, InvalidFilenameError):
            messagebox_title = "Invalid filename"
            message = str(exc)
            short = "Invalid filename."
        elif isinstance(exc, DuplicateNameError):
            messagebox_title = "Duplicate name"
            message = str(exc)
            short = "Duplicate filename."
        elif isinstance(exc, UnknownFileError):
            messagebox_title = "File not found"
            message = str(exc)
            short = "File not found in vault."
        elif isinstance(exc, BackupError):
            messagebox_title = "Backup failed"
            message = f"{exc}\n\nNo changes were made."
            short = "Backup failed; no changes made."
        elif isinstance(exc, InsufficientSpaceError):
            messagebox_title = "Not enough space"
            message = f"{exc}\n\nNo changes were made."
            short = "Not enough free space."
        elif isinstance(exc, VaultTooLargeError):
            messagebox_title = "Vault size limit"
            message = str(exc)
            short = "Vault size limit reached."
        elif isinstance(exc, MediaError):
            messagebox_title = "Player problem"
            message = str(exc)
            short = "Could not open the song."
        elif isinstance(exc, FileOperationError):
            messagebox_title = "File operation failed"
            message = str(exc)
            short = "File operation failed."
        elif isinstance(exc, SecureUSBError):
            messagebox_title = "Operation failed"
            message = str(exc)
            short = "Operation failed."
        elif isinstance(exc, PermissionError):
            messagebox_title = "Permission denied"
            message = (
                f"Access denied to {exc.filename or 'the file'}.\n\n"
                "Close any program using it and check the folder permissions."
            )
            short = "Permission denied."
        elif isinstance(exc, OSError) and _is_device_error(exc):
            messagebox_title = "Storage device unavailable"
            message = (
                "The storage device is not available or was disconnected.\n\n"
                "Plug the drive back in, make sure it is not write-protected, "
                "and try again.\n\n"
                f"({exc})"
            )
            short = "Storage device unavailable."
        elif isinstance(exc, OSError):
            messagebox_title = "File error"
            message = f"{exc}\n\nNo changes were made unless the operation reported success."
            short = "File error."
        else:
            messagebox_title = "Unexpected error"
            message = f"An unexpected error occurred:\n\n{type(exc).__name__}: {exc}"
            short = "Unexpected error."
        if isinstance(
            exc,
            (
                AuthenticationError,
                VaultFormatError,
                VaultChangedError,
                ReadOnlyError,
                BackupError,
            ),
        ):
            log_event("operation_failed", reason=type(exc).__name__)

        messagebox.showerror(messagebox_title, message, parent=self.root)
        self._set_status(short, "error")

    def _force_lock(self) -> None:
        self._cleanup_media()
        if self.session is not None:
            library.end_session(str(self.session.path))
            self.session.lock()
        self.session = None
        self._refresh_all()
        self._nav_dashboard()
        self._header_open.focus_set()

    def _mark_activity(self, _event=None) -> None:
        self._last_activity = time.monotonic()

    def _auto_lock_tick(self) -> None:
        try:
            if (
                self.session is not None
                and self.session.unlocked
                and not self._busy
                and self._auto_lock_minutes > 0
                and time.monotonic() - self._last_activity
                >= self._auto_lock_minutes * 60
            ):
                self.lock_vault()
                self._set_status("Vault auto-locked after inactivity.", "info")
        finally:
            self.root.after(30_000, self._auto_lock_tick)

    def _toggle_read_only(self) -> None:
        if self.session is None or not self.session.unlocked:
            self._read_only_var.set(False)
            messagebox.showinfo(
                APP_TITLE, "Open a vault first.", parent=self.root
            )
            return
        self.session.set_read_only(not self.session.read_only)
        log_event(
            "read_only_changed", read_only=self.session.read_only
        )
        self._sync_ui()
        self._refresh_all()
        self._set_status(
            "Read-only enabled. You can still extract files."
            if self.session.read_only else "Vault editing enabled."
        )



    def _refresh_all(self) -> None:
        page = self._pages.get("vault")
        if isinstance(page, VaultPage):
            page._refresh()
        for pid in ("dashboard", "security"):
            p = self._pages.get(pid)
            if p is not None:
                p.on_show()

    # ------------------------------------------------------------- lifecycle

    def choose_location(self) -> None:
        if self._busy or self.session is not None:
            return
        folder = filedialog.askdirectory(
            parent=self.root, title="Choose a mounted USB drive or vault folder",
            mustexist=True, initialdir=str(
                self._vault_dir if self._vault_dir.is_dir() else Path.home()
            ),
        )
        if folder:
            if not Path(folder).is_absolute() or not Path(folder).is_dir():
                messagebox.showerror(
                    APP_TITLE, "Choose an available folder or a mounted drive.",
                    parent=self.root,
                )
                return
            self._vault_dir = Path(folder)
            self._location_var.set(str(folder))
            try:
                usage = shutil.disk_usage(self._vault_dir)
                info = f"{_fmt_size(usage.free)} free of {_fmt_size(usage.total)}"
            except OSError:
                info = "Storage information unavailable"
            self._pages["dashboard"]._storage.configure(text=info)

    def _location_available(self) -> bool:
        if self._vault_dir.is_dir():
            return True
        messagebox.showerror(
            APP_TITLE, "Vault folder unavailable. Reconnect the drive or choose another folder.",
            parent=self.root,
        )
        return False

    def create_vault(self) -> None:
        if self._busy or self.session is not None or not self._location_available():
            return
        path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Create an encrypted vault",
            initialdir=str(self._vault_dir),
            initialfile="Sec-USB-vault.smusb",
            defaultextension=".smusb",
            filetypes=[("Sec-USB encrypted vault", "*.smusb"), ("All files", "*.*")],
        )
        if not path:
            return
        destination = Path(path)
        self._pages["dashboard"]._storage.configure(text="")
        self._vault_dir = destination.parent
        self._location_var.set(str(self._vault_dir))
        if destination.exists():
            messagebox.showerror(
                APP_TITLE,
                "That file already exists. This app never overwrites an existing "
                "file when creating a vault. Choose a new name.",
                parent=self.root,
            )
            return
        dialog = PasswordDialog(
            self.root,
            title="Set the vault password",
            prompt=(
                "This password encrypts every file in the vault. It is never stored. "
                "If you lose it, the vault cannot be recovered."
            ),
            confirm=True,
            min_length=MIN_PASSWORD_LENGTH,
        )
        password = dialog.result
        if password is None:
            return
        self._run_task(
            "Creating the encrypted vault...",
            lambda: VaultSession.create(destination, password),
            lambda session: self._after_unlock(session, created=True),
        )

    def open_vault(self) -> None:
        if self._busy or self.session is not None or not self._location_available():
            return
        path = filedialog.askopenfilename(
            parent=self.root,
            title="Open a Sec-USB vault",
            initialdir=str(self._vault_dir),
            filetypes=[
                ("Sec-USB encrypted vault", "*.smusb"),
                ("All files", "*.*"),
            ],
        )
        if not path:
            return
        source = Path(path)
        self._pages["dashboard"]._storage.configure(text="")
        self._vault_dir = source.parent
        self._location_var.set(str(self._vault_dir))
        dialog = PasswordDialog(
            self.root,
            title="Unlock vault",
            prompt=f"Enter the password for {source.name}.",
        )
        password = dialog.result
        if password is None:
            return
        self._run_task(
            "Unlocking the vault...",
            lambda: VaultSession.unlock(source, password),
            lambda session: self._after_unlock(session, created=False),
        )

    def _after_unlock(self, session: VaultSession, *, created: bool) -> None:
        self.session = session
        self._verification = "Not checked yet"
        self._mark_activity()
        page = self._pages.get("vault")
        if isinstance(page, VaultPage):
            page._nav_stack = [""]
            page._nav_index = 0
        self._refresh_all()
        self._nav_vault()
        page.tree.focus_set()
        count = len(session.list_files())
        header = session.header
        if header is not None:
            log_event(
                "vault_created" if created else "vault_opened",
                entry_count=count,
                vault_format=header.version,
                kdf_n=header.n,
                kdf_r=header.r,
                kdf_p=header.p,
                read_only=session.read_only,
            )
        if created:
            self._set_status(
                "Vault created and unlocked. Add files to encrypt them.",
                "success",
            )
        else:
            self._set_status(
                f"Vault unlocked. {count} encrypted file"
                f"{'s' if count != 1 else ''} available.",
                "success",
            )

        if not library.migrate_legacy_state():
            self._set_status("Unlocked. Older local history could not be migrated.", "warn")

    def lock_vault(self) -> None:
        if self._busy:
            return
        if self.session is not None:
            count = len(self.session.list_files())
        else:
            count = 0
        report = self._cleanup_media()
        if self.session is not None:
            log_event("vault_locked", entry_count=count)
            library.end_session(str(self.session.path))
            self.session.lock()
            self.session = None
        self._refresh_all()
        self._nav_dashboard()
        self._header_open.focus_set()
        if report and report.failed:
            self._set_status(
                f"Vault locked. {len(report.failed)} temporary file(s) are still "
                "in use and will be retried.",
                "warn",
            )
            messagebox.showwarning(
                APP_TITLE,
                f"{len(report.failed)} decrypted temporary file(s) could not be "
                "deleted because a media player is still using them.\n\n"
                "Close the player and retry. They are in:\n"
                f"{self.media.directory if self.media else 'the temporary folder'}",
                parent=self.root,
            )
        else:
            self._set_status(
                "Vault locked. The password was cleared and decrypted temporary "
                "files were removed where possible.",
                "info",
            )

    # ------------------------------------------------------------- operations

    def add_files(self) -> None:
        session = self._require_session()
        if session is None:
            return
        paths = filedialog.askopenfilenames(
            parent=self.root,
            title="Select files to add to your encrypted vault",
            initialdir=str(self._last_dir),
        )
        if not paths:
            return
        self._last_dir = Path(paths[0]).parent
        self._import(session, session.add_files, paths, f"Encrypting {len(paths)} file(s)...")

    def _record_files(self, files: list[str]) -> None:
        if self.session and files:
            library.record_activity(str(self.session.path), files)

    def _after_add(self, result: AddResult) -> None:
        self._reset_verification()
        self._record_files(result.added)
        self._refresh_all()
        if not result.added and not result.folders_added:
            skipped = "; ".join(
                f"{Path(path).name}: {reason}" for path, reason in result.skipped[:5]
            )
            self._set_status("No files were added.", "warn")
            messagebox.showwarning(
                APP_TITLE,
                "No files were added." + (f"\n\n{skipped}" if skipped else ""),
                parent=self.root,
            )
            return
        self._set_status(
            f"Added {len(result.added)} file(s) and {result.folders_added} folder(s).", "success"
        )
        log_event(
            "files_added",
            count=len(result.added),
            size=result.total_bytes,
            renamed=len(result.renamed),
            skipped=len(result.skipped),
        )
        details = [f"Added {len(result.added)} file(s) to the encrypted vault."]
        if result.renamed:
            details.append(
                "Renamed to avoid collisions:\n" + _summarize_pairs(result.renamed)
            )
        if result.skipped:
            details.append(
                "Skipped:\n"
                + "\n".join(
                    f"{Path(path).name}: {reason}"
                    for path, reason in result.skipped[:5]
                )
            )
        if result.backup is not None:
            details.append(f"Encrypted backup: {result.backup.name}")
        if result.renamed or result.skipped:
            messagebox.showinfo(APP_TITLE, "\n\n".join(details), parent=self.root)

    def new_folder(self) -> None:
        session = self._require_session()
        if session is None:
            return
        dialog = TextPromptDialog(
            self.root,
            title="New folder",
            prompt="Folder name. Use '/' for subfolders (for example 'docs/reports').",
        )
        if not dialog.result:
            return
        parent = self._pages["vault"]._current_folder()
        name = f"{parent}/{dialog.result}" if parent else dialog.result
        self._run_task(
            "Creating folder...",
            lambda: session.create_folder(name),
            self._after_new_folder,
        )

    def _after_new_folder(self, path: str | None) -> None:
        self._reset_verification()
        self._refresh_all()
        if path is None:
            self._set_status("That folder already exists.", "info")
            return
        self._set_status(f"Created folder {vault_basename(path)}.", "success")
        log_event(
            "folder_created", count=1, size=0, renamed=0, skipped=0,
        )

    def extract_selected(self) -> None:
        session = self._require_session()
        if session is None:
            return
        names = self._selected_names()
        if not names:
            messagebox.showinfo(
                APP_TITLE, "Select one or more items first.", parent=self.root
            )
            return
        self._select_and_extract(names)

    def _after_extract(self, result: ExtractResult, destination: Path) -> None:
        self._record_files(result.files)
        self._refresh_all()
        self._set_status(
            "Extracted decrypted copies. These files are NOT protected by the vault.",
            "warn",
        )
        log_event("files_extracted", count=len(result.written))
        lines = [
            f"Extracted {len(result.written)} item(s) to:\n{destination}",
            "These copies are plain, unencrypted files. Anyone with access to the "
            "folder can read them. Protect or delete them when you are finished.",
        ]
        if result.renamed:
            lines.append(
                "Existing files were kept; numbered copies were created:\n"
                + _summarize_pairs(result.renamed)
            )
        messagebox.showwarning(APP_TITLE, "\n\n".join(lines), parent=self.root)

    def delete_selected(self, specific: list[str] | None = None) -> None:
        session = self._require_session()
        if session is None or self._busy or session.read_only:
            return
        if specific is not None:
            names = specific
        else:
            names = self._selected_names()
        if not names:
            messagebox.showinfo(
                APP_TITLE, "Select one or more items first.", parent=self.root
            )
            return
        preview = "\n".join(f"• {vault_basename(n)}" for n in names[:6])
        if len(names) > 6:
            preview += f"\n...and {len(names) - 6} more"
        folders = {e.name.rstrip("/") for e in session.list_entries() if e.is_dir}
        recursive = any(name.rstrip("/") in folders for name in names)
        confirm = recursive or len(names) > 1 or library.get_setting("confirm_delete") is not False
        warning = "Includes all files and subfolders.\n" if recursive else ""
        if confirm and not messagebox.askyesno(
            "Delete from vault",
            f"Remove {len(names)} item(s) from the encrypted vault?\n\n{preview}\n\n"
            f"{warning}An encrypted backup is created first. Original files stay unchanged.",
            parent=self.root, default="no", icon="warning",
        ):
            return
        if session is not self.session or session.read_only:
            return
        self._run_task(
            "Deleting from the vault and creating an encrypted backup...",
            lambda: session.delete_files(names),
            self._after_delete,
        )

    def _after_delete(self, result: DeleteResult) -> None:
        self._reset_verification()
        self._refresh_all()
        message = f"Removed {len(result.removed)} item(s) from the vault."
        if result.backup is not None:
            message += f" Encrypted backup: {result.backup.name}"
        self._set_status(message, "success")
        log_event("files_removed", count=len(result.removed))

    def _after_rename(self, old: str, new: str, backup: Path | None) -> None:
        self._reset_verification()
        if self.session and any(entry.name == new for entry in self.session.list_files()):
            self._record_files([new])
        self._refresh_all()
        message = f"Renamed {old!r} to {new!r}."
        if backup is not None:
            message += f" Encrypted backup: {backup.name}"
        self._set_status(message, "success")
        log_event("file_renamed", count=1)

    def backup_now(self) -> None:
        session = self._require_session()
        if session is None:
            return
        self._run_task(
            "Creating and verifying an encrypted backup...",
            session.backup_now,
            self._after_backup,
        )

    def _after_backup(self, backup: Path) -> None:
        self._refresh_all()
        self._set_status(f"Encrypted backup created and verified: {backup.name}", "success")
        try:
            log_event("backup_created", size=backup.stat().st_size)
        except OSError:
            pass

    # ----------------------------------------------------- verify and restore

    def _reset_verification(self) -> None:
        self._verification = "Not checked yet"
        if self.session:
            self._pages["security"]._sec_integrity.configure(text=self._verification)

    def verify_open_vault(self) -> None:
        session = self._require_session()
        if session is None:
            return
        self._run_task(
            "Verifying the encrypted vault...",
            session.verify,
            self._after_verify_open,
        )

    def _after_verify_open(self, result: VerifyResult) -> None:
        self._verification = time.strftime("Verified at %H:%M")
        self._refresh_all()
        self._set_status(
            f"Vault verified: {result.file_count} file(s), "
            f"{_fmt_size(result.total_bytes)}.",
            "success",
        )
        log_event(
            "vault_verified",
            entry_count=result.file_count,
            size=result.total_bytes,
        )
        messagebox.showinfo(
            APP_TITLE,
            "The open vault is intact.\n\n"
            f"Files: {result.file_count}\n"
            f"Folders: {result.dir_count}\n"
            f"Decrypted size: {_fmt_size(result.total_bytes)}\n"
            f"KDF: scrypt (N={result.header.n}, r={result.header.r}, "
            f"p={result.header.p})",
            parent=self.root,
        )

    def verify_backup_dialog(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.root,
            title="Choose an encrypted backup to verify",
            initialdir=str(self._last_dir),
            filetypes=[
                ("Sec-USB encrypted vault", "*.smusb"),
                ("All files", "*.*"),
            ],
        )
        if not path:
            return
        source = Path(path)
        self._last_dir = source.parent
        dialog = PasswordDialog(
            self.root,
            title="Verify backup",
            prompt=f"Enter the password for {source.name}.",
        )
        password = dialog.result
        if password is None:
            return
        self._run_task(
            "Verifying the encrypted backup...",
            lambda: verify_vault_file(source, password),
            lambda result: self._after_verify_backup(source, result),
        )

    def _after_verify_backup(self, source: Path, result: VerifyResult) -> None:
        self._set_status(f"Backup verified: {source.name}", "success")
        log_event(
            "backup_verified",
            entry_count=result.file_count,
            size=result.total_bytes,
        )
        messagebox.showinfo(
            APP_TITLE,
            f"{source.name} is a valid encrypted backup.\n\n"
            f"Files: {result.file_count}\n"
            f"Decrypted size: {_fmt_size(result.total_bytes)}",
            parent=self.root,
        )

    def restore_backup_dialog(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.root,
            title="Choose an encrypted backup to restore",
            initialdir=str(self._last_dir),
            filetypes=[
                ("Sec-USB encrypted vault", "*.smusb"),
                ("All files", "*.*"),
            ],
        )
        if not path:
            return
        source = Path(path)
        self._last_dir = source.parent
        dialog = PasswordDialog(
            self.root,
            title="Restore backup",
            prompt=(
                f"Enter the password for {source.name}. The backup is verified "
                "before anything is written."
            ),
        )
        password = dialog.result
        if password is None:
            return
        self._run_task(
            "Verifying the backup before restore...",
            lambda: verify_vault_file(source, password),
            lambda result: self._begin_restore(source, password, result),
        )

    def _begin_restore(
        self, source: Path, password: str, result: VerifyResult
    ) -> None:
        destination = filedialog.asksaveasfilename(
            parent=self.root,
            title="Restore the verified backup to...",
            initialdir=str(self._last_dir),
            initialfile=f"restored-{source.name}",
            defaultextension=".smusb",
            filetypes=[
                ("Sec-USB encrypted vault", "*.smusb"),
                ("All files", "*.*"),
            ],
        )
        if not destination:
            return
        target = Path(destination)
        self._last_dir = target.parent
        if self.session is not None and _same_path(target, self.session.path):
            messagebox.showerror(
                APP_TITLE,
                "That vault is currently open. Lock it before restoring over it, "
                "or choose a different destination.",
                parent=self.root,
            )
            return
        overwrite = False
        if target.exists():
            if not messagebox.askyesno(
                APP_TITLE,
                f"{target.name} already exists. Replace it with the verified backup?",
                parent=self.root,
            ):
                return
            overwrite = True
        self._run_task(
            "Restoring and verifying the backup...",
            lambda: restore_backup(
                source, target, password, overwrite=overwrite
            ),
            self._after_restore,
        )

    def _after_restore(self, result: VerifyResult) -> None:
        self._reset_verification()
        self._set_status(f"Backup restored and verified: {result.path.name}", "success")
        log_event(
            "vault_restored",
            entry_count=result.file_count,
            size=result.total_bytes,
        )
        messagebox.showinfo(
            APP_TITLE,
            f"Restored {result.file_count} file(s) to:\n{result.path}\n\n"
            "The restored vault was verified. Open it with its password to use it.",
            parent=self.root,
        )

    # --------------------------------------------------------------- playback

    def play_selected(self) -> None:
        self._play(use_default=True)

    def play_with_selected(self) -> None:
        self._play(use_default=False)

    def _play(self, *, use_default: bool) -> None:
        session = self._require_session()
        if session is None:
            return
        names = self._selected_names()
        if len(names) != 1:
            messagebox.showinfo(
                APP_TITLE, "Select exactly one song in the list.", parent=self.root
            )
            return
        name = names[0]
        if not is_audio(name):
            if use_default:
                messagebox.showerror(
                    APP_TITLE,
                    f"{name!r} is not a recognised audio file, so it cannot be "
                    "opened with the default player. Use 'Play with...' to choose "
                    "a media player program.",
                    parent=self.root,
                )
                return
        self._run_task(
            "Preparing the audio file...",
            lambda: self._prepare_play(name),
            lambda path: self._open_play(path, use_default, name),
        )

    def _prepare_play(self, name: str) -> str:
        if self.media is None:
            self.media = TempMediaManager()
        return self.media.materialize(self.session, name)

    def _open_play(self, path: str, use_default: bool, name: str) -> None:
        if use_default:
            open_default(path)
        else:
            open_with(path)
        self._record_files([name])
        self._refresh_all()

    def _cleanup_media(self) -> CleanupReport | None:
        if self.media is None:
            return None
        return self.media.cleanup()

    def _cleanup_old_temp_dirs(self) -> None:
        def work() -> None:
            try:
                cleanup_stale_temp_dirs(older_than_seconds=24 * 60 * 60)
            except OSError:
                pass
            try:
                cleanup_stale_payload_files(older_than_seconds=24 * 60 * 60)
            except OSError:
                pass
            try:
                cleanup_stale_dirs(older_than_seconds=24 * 60 * 60)
            except OSError:
                pass

        threading.Thread(target=work, daemon=True).start()

    # ----------------------------------------------------------------- safety

    def show_safety(self) -> None:
        SafetyDialog(self.root)

    def _open_url(self, url: str) -> None:
        import webbrowser
        webbrowser.open(url)

    def on_close(self) -> None:
        if self._busy:
            self.root.bell()
            return
        if self.session is not None:
            confirmed = messagebox.askyesno(
                APP_TITLE,
                "Lock the vault and exit?\n\nTemporary decrypted copies will be "
                "deleted where possible.",
                parent=self.root,
            )
            if not confirmed:
                return
        report = self._cleanup_media()
        if self.session is not None:
            library.end_session(str(self.session.path))
            self.session.lock()
            self.session = None
        if report is not None and report.failed:
            messagebox.showwarning(
                APP_TITLE,
                f"{len(report.failed)} temporary decrypted file(s) could not be "
                "deleted because a media player is still using them.\n\n"
                "Delete them after closing the player.",
                parent=self.root,
            )
        self.root.destroy()


# ------------------------------------------------------------------ utilities

def _card(parent: tk.Misc) -> tuple[tk.Frame, tk.Frame]:
    shell = tk.Frame(
        parent,
        bg=SURFACE,
        highlightbackground=BORDER,
        highlightthickness=1,
        bd=0,
    )
    inner = tk.Frame(shell, bg=SURFACE)
    inner.pack(fill="both", expand=True, padx=16, pady=14)
    return shell, inner


def _configure_theme(root: tk.Tk) -> None:
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    style.configure(
        ".",
        background=BG,
        foreground=FG,
        fieldbackground=SURFACE_ALT,
        bordercolor=BORDER,
        darkcolor=SURFACE,
        lightcolor=SURFACE,
        troughcolor=SURFACE_ALT,
        focuscolor=ACCENT,
        font=(FONT, 10),
    )
    style.configure("TFrame", background=BG)
    style.configure(
        "TCombobox", background=SURFACE_ALT, arrowcolor=FG, padding=4, bordercolor=BORDER
    )
    style.map(
        "TCombobox", fieldbackground=[("readonly", SURFACE_ALT)],
        foreground=[("readonly", FG)], selectbackground=[("readonly", SURFACE_ALT)],
        selectforeground=[("readonly", FG)], background=[("active", BORDER)],
        bordercolor=[("focus", ACCENT)],
    )
    root.option_add("*TCombobox*Listbox.background", SURFACE_ALT)
    root.option_add("*TCombobox*Listbox.foreground", FG)
    root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
    root.option_add("*TCombobox*Listbox.selectForeground", ACCENT_TEXT)
    style.configure("TLabel", background=BG, foreground=FG)
    style.configure("TSeparator", background=BORDER)
    style.configure("TCheckbutton", background=SURFACE, foreground=FG)
    style.map(
        "TCheckbutton",
        background=[("active", SURFACE)],
        foreground=[("disabled", MUTED)],
    )

    style.configure(
        "TButton",
        background=SURFACE_ALT,
        foreground=FG,
        padding=(10, 7),
        borderwidth=0,
        relief="flat",
        focusthickness=1,
        width=0,
        font=(FONT, 9),
    )
    style.map(
        "TButton",
        background=[("disabled", SURFACE), ("pressed", BG), ("active", BORDER)],
        foreground=[("disabled", "#8997ab")],
    )

    style.configure(
        "Accent.TButton",
        background=ACCENT,
        focuscolor=ACCENT_TEXT,
        foreground=ACCENT_TEXT,
        font=(FONT, 9, "bold"),
    )
    style.map(
        "Accent.TButton",
        background=[
            ("disabled", SURFACE_ALT),
            ("pressed", "#49c6b5"),
            ("active", ACCENT_STRONG),
        ],
        foreground=[("disabled", "#9eacc0")],
    )

    style.configure(
        "Ghost.TButton",
        background=SURFACE,
        foreground=MUTED,
        padding=(12, 7),
    )
    style.map(
        "Ghost.TButton",
        background=[("active", SURFACE_ALT), ("pressed", SURFACE_ALT)],
        foreground=[("active", FG), ("disabled", "#8997ab")],
    )

    style.configure(
        "Danger.TButton",
        background=DANGER_BG,
        foreground=DANGER,
        font=(FONT, 9, "bold"),
    )
    style.map(
        "Danger.TButton",
        background=[("active", "#4a2932"), ("pressed", "#4a2932"), ("disabled", SURFACE)],
        foreground=[("active", "#ffa0a0"), ("disabled", "#a58e97")],
    )

    style.configure(
        "Nav.TButton",
        background=SURFACE,
        foreground=FG,
        padding=(12, 8),
        anchor="w",
        borderwidth=0,
        relief="flat",
        font=(FONT, 9),
    )
    style.map(
        "Nav.TButton",
        background=[("active", SURFACE_ALT), ("pressed", SURFACE_ALT)],
        foreground=[("active", FG), ("disabled", MUTED)],
    )

    style.configure(
        "NavActive.TButton",
        background=SURFACE_ALT,
        foreground=ACCENT_STRONG,
        padding=(12, 8),
        anchor="w",
        borderwidth=0,
        relief="flat",
        font=(FONT, 9, "bold"),
    )
    style.map(
        "NavActive.TButton",
        background=[("active", BORDER), ("pressed", BORDER)],
        foreground=[("active", ACCENT_STRONG)],
    )

    style.configure(
        "Treeview",
        background=SURFACE,
        fieldbackground=SURFACE,
        foreground=FG,
        borderwidth=0,
        rowheight=max(32, int(root.winfo_fpixels("17p")) + 6),
        font=(FONT, 9),
    )
    style.configure(
        "Treeview.Heading",
        background=SURFACE_ALT,
        foreground=MUTED,
        relief="flat",
        borderwidth=0,
        padding=(8, 7),
        font=(FONT, 8, "bold"),
    )
    style.map(
        "Treeview",
        background=[("selected", "#245b62")],
        foreground=[("selected", "#ffffff")],
    )
    style.map(
        "Treeview.Heading",
        background=[("active", BORDER)],
        foreground=[("active", FG)],
    )

    style.configure(
        "TEntry",
        fieldbackground=SURFACE_ALT,
        foreground=FG,
        insertcolor=FG,
        bordercolor=BORDER,
        lightcolor=BORDER,
        darkcolor=BORDER,
        padding=6,
    )

    style.configure(
        "Horizontal.TProgressbar",
        background=ACCENT,
        troughcolor=SURFACE_ALT,
        bordercolor=SURFACE_ALT,
        lightcolor=ACCENT,
        darkcolor=ACCENT,
    )

    style.configure("TSpinbox", fieldbackground=SURFACE_ALT, foreground=FG)


def main(*, smoke_test: bool = False) -> None:
    _enable_dpi_awareness()
    if not smoke_test:
        configure_audit()
    root = tk.Tk()
    if smoke_test:
        root.withdraw()
        try:
            SecusbApp(root)
            root.update_idletasks()
        finally:
            root.destroy()
        return
    app = SecusbApp(root)
    root.iconname(APP_TITLE)
    root.mainloop()
    del app


if __name__ == "__main__":
    main()
