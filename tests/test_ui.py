from __future__ import annotations

import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from secusb import library
from secusb.ui import SecusbApp, TextPromptDialog
from secusb.vault import VaultSession
from tests.support import PASSWORD, TEST_KDF


class UiSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Tk expects one Tcl interpreter per GUI thread. Isolate windows per test.
        try:
            cls.host = tk.Tk()
        except (tk.TclError, RuntimeError, OSError) as exc:
            raise unittest.SkipTest(f"Tcl/Tk could not initialize: {exc}") from exc
        cls.host.withdraw()
        cls.addClassCleanup(cls.host.destroy)

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="secusb-ui-test-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.root = tk.Toplevel(self.host)
        self.root.withdraw()
        self.addCleanup(self._destroy_root)
        self.addCleanup(library.configure, library.state_path())
        library.configure(self.tmp / "state.json")
        cleanup = patch.object(SecusbApp, "_cleanup_old_temp_dirs")
        cleanup.start()
        self.addCleanup(cleanup.stop)
        self.app = SecusbApp(self.root)
        self.root.update_idletasks()

    def _destroy_root(self) -> None:
        try:
            self.host.unbind_all("<Button-1>")
            self.host.unbind_all("<Key>")
            for timer in self.root.tk.call("after", "info"):
                self.root.after_cancel(timer)
            self.root.destroy()
        except tk.TclError:
            pass

    def test_theme_builds_and_unlock_add_lock_flow(self) -> None:
        self.assertEqual(self.app.state_pill.cget("text"), "LOCKED")
        self.assertEqual(str(self.app._header_open.cget("state")), "normal")
        self.assertEqual(str(self.app._header_lock.cget("state")), "disabled")
        self.assertEqual(str(self.app.btn_add.cget("state")), "disabled")

        vault_path = self.tmp / "ui.smusb"
        session = VaultSession.create(vault_path, PASSWORD, params=TEST_KDF)
        self.addCleanup(session.lock)
        self.app._after_unlock(session, created=True)
        self.root.update_idletasks()

        self.assertIs(self.app.session, session)
        self.assertEqual(self.app._session_state.get(), "UNLOCKED")
        self.assertEqual(str(self.app._header_open.cget("state")), "disabled")
        self.assertEqual(self.app.state_pill.cget("text"), vault_path.name)
        self.assertEqual(str(self.app.btn_add.cget("state")), "normal")
        security_page = self.app._pages["security"]
        self.assertEqual(security_page._sec_integrity.cget("text"), "Not checked yet")
        self.assertEqual(security_page._sec_backup.cget("text"), "0")
        vault_page = self.app._pages["vault"]
        self.assertEqual(vault_page.tree.get_children(), ())

        source = self.tmp / "song.mp3"
        source.write_bytes(b"fake audio bytes")
        session.add_files([source])
        library.toggle_favorite(str(vault_path), "song.mp3")
        library.record_recent(str(vault_path), "song.mp3")
        self.app._refresh_all()
        self.root.update_idletasks()
        self.assertEqual(len(vault_page.tree.get_children()), 1)
        self.assertEqual(self.app._count_var.get(), "1 file")
        vault_page._search_var.set("missing")
        self.assertEqual(vault_page.tree.get_children(), ())
        self.assertEqual(vault_page._empty_files.cget("text"), "No matching items.")
        vault_page._search_var.set("")
        vault_page._category_var.set("Audio")
        vault_page._refresh()
        [item] = vault_page.tree.get_children()
        # Wait for the real selection event without draining the whole native
        # event queue: update() can hang on withdrawn Aqua Tk windows.
        if self.root.tk.call("tk", "windowingsystem") == "aqua":
            # Aqua Tk 9 defers virtual selection events on withdrawn windows.
            self.root.attributes("-alpha", 0)
            self.root.deiconify()
            self.root.update_idletasks()
        selection_seen = False

        def on_selection(_event):
            nonlocal selection_seen
            if vault_page.tree.selection() == (item,):
                selection_seen = True
                self.root.quit()

        binding = vault_page.tree.bind("<<TreeviewSelect>>", on_selection, add="+")
        watchdog = self.root.after(1000, self.root.quit)
        try:
            vault_page.tree.selection_set(item)
            self.root.mainloop()
        finally:
            self.root.after_cancel(watchdog)
            vault_page.tree.unbind("<<TreeviewSelect>>", binding)
        self.assertTrue(selection_seen, "Treeview selection event was not dispatched")
        self.assertEqual(vault_page._selection_var.get(), "Selected: song.mp3")
        self.assertEqual(str(vault_page.btn_rename.cget("state")), "normal")
        session.set_read_only(True)
        self.app._sync_ui()
        self.assertEqual(self.app._session_state.get(), "READ ONLY")
        self.assertEqual(str(vault_page.btn_add.cget("state")), "disabled")
        self.assertEqual(str(vault_page.btn_extract.cget("state")), "normal")

        self.assertEqual(library.get_recent(str(vault_path)), ["song.mp3"])
        self.app._force_lock()
        self.assertEqual(library.get_recent(str(vault_path)), [])
        self.root.update_idletasks()
        self.assertEqual(self.app.state_pill.cget("text"), "No vault open")
        self.assertIsNone(self.app.session)
        self.assertFalse(session.unlocked)

        reopened = VaultSession.unlock(vault_path, PASSWORD)
        self.addCleanup(reopened.lock)
        self.app._after_unlock(reopened, created=False)
        self.assertEqual(len(vault_page.tree.get_children()), 1)
        self.app._force_lock()

    def _open_test_session(self):
        session = VaultSession.create(self.tmp / "sample.smusb", PASSWORD, params=TEST_KDF)
        self.addCleanup(session.lock)
        self.app._after_unlock(session, created=True)
        self.app._run_task = lambda message, work, done: done(work())
        return session

    def test_unavailable_location_preserves_previous_folder(self):
        self.app._vault_dir = self.tmp
        with (
            patch("secusb.ui.filedialog.askdirectory", return_value="Phone") as choose,
            patch("secusb.ui.messagebox.showerror") as error,
        ):
            self.app.choose_location()
            self.assertEqual(choose.call_args.kwargs["initialdir"], str(self.tmp))
            error.assert_called_once()
            self.assertEqual(self.app._vault_dir, self.tmp)

    def test_long_location_does_not_expand_home(self):
        page = self.app._pages["dashboard"]
        self.root.update_idletasks()
        size = (page.winfo_reqwidth(), page.winfo_reqheight())
        self.app._location_var.set("folder/" * 100)
        self.root.update_idletasks()
        self.assertEqual(size, (page.winfo_reqwidth(), page.winfo_reqheight()))
        self.assertEqual(page._location.get(), self.app._location_var.get())

    def test_location_is_shared_by_create_and_open_and_checks_disconnect(self):
        location = self.tmp / "mounted"
        location.mkdir()
        with patch("secusb.ui.filedialog.askdirectory", return_value=str(location)):
            self.app.choose_location()
        with patch("secusb.ui.filedialog.asksaveasfilename", return_value="") as create:
            self.app.create_vault()
            self.assertEqual(create.call_args.kwargs["initialdir"], str(location))
        with patch("secusb.ui.filedialog.askopenfilename", return_value="") as browse:
            self.app.open_vault()
            self.assertEqual(browse.call_args.kwargs["initialdir"], str(location))
            location.rmdir()
            with patch("secusb.ui.messagebox.showerror") as error:
                self.app.open_vault()
                error.assert_called_once()
            browse.assert_called_once()

    def test_autolock_survives_restart(self):
        settings = self.app._pages["settings"]
        settings._autolock_var.set("5 minutes")
        settings._save_autolock()
        library.configure(library.state_path())
        self.assertEqual(SecusbApp(self.root)._auto_lock_minutes, 5)

    def test_import_collision_and_session_history(self):
        session = self._open_test_session()
        key = str(session.path)
        self.assertEqual(library.get_recent(key), [])
        source = self.tmp / "private.bin"
        source.write_bytes(b"first")
        library.set_setting("import_behavior", "Ask on collision")
        with (
            patch("secusb.ui.filedialog.askopenfilenames", return_value=(str(source),)),
            patch("secusb.ui.messagebox.askyesno", return_value=False) as ask,
            patch("secusb.ui.messagebox.showinfo"),
        ):
            self.app.add_files()
            ask.assert_not_called()
            self.assertEqual(library.get_recent(key), [source.name])
            before = session.path.read_bytes()
            source.write_bytes(b"second")
            self.app.add_files()
            ask.assert_called_once()
            self.assertEqual(session.path.read_bytes(), before)
            ask.return_value = True
            self.app.add_files()
        self.assertEqual(library.get_recent(key), ["private (1).bin", source.name])
        library.save()
        state = library.state_path().read_text()
        self.assertNotIn("private", state)
        self.assertNotIn("sample.smusb", state)
        self.app._force_lock()
        self.assertEqual(library.get_recent(key), [])

    def test_folder_collision_cancels_before_commit(self):
        session = self._open_test_session()
        folder = self.tmp / "tree"
        folder.mkdir()
        (folder / "item").write_bytes(b"item")
        session.add_tree(folder)
        before = session.path.read_bytes()
        library.set_setting("import_behavior", "Ask on collision")
        with (
            patch("secusb.ui.filedialog.askdirectory", return_value=str(folder)),
            patch("secusb.ui.messagebox.askyesno", return_value=False) as ask,
        ):
            self.app.import_folder()
            ask.assert_called_once()
        self.assertEqual(session.path.read_bytes(), before)

    def test_extraction_and_delete_preferences(self):
        session = self._open_test_session()
        source = self.tmp / "payload.bin"
        source.write_bytes(b"payload")
        session.add_files([source])
        desktop = self.tmp / "Desktop"
        desktop.mkdir()
        library.set_setting("extract_dir", "Desktop")
        with (
            patch("secusb.ui.Path.home", return_value=self.tmp),
            patch("secusb.ui.filedialog.askdirectory", return_value=str(desktop)) as choose,
            patch("secusb.ui.messagebox.showwarning"),
        ):
            self.app._select_and_extract([source.name])
            self.assertEqual(choose.call_args.kwargs["initialdir"], str(desktop))
        self.assertEqual((desktop / source.name).read_bytes(), source.read_bytes())
        self.assertEqual(library.get_recent(str(session.path)), [source.name])
        library.set_setting("extract_dir", "Last used folder")
        self.assertEqual(self.app._extraction_start(), desktop)
        with patch("secusb.ui.messagebox.askyesno", return_value=False) as ask:
            self.app.delete_selected([source.name])
            self.assertEqual(len(session.list_files()), 1)
            library.set_setting("confirm_delete", False)
            self.app.delete_selected([source.name])
            ask.assert_called_once()
            self.assertEqual(session.list_files(), [])
        self.assertTrue(list(self.tmp.glob("*.backup-*.smusb")))

    def test_browse_and_import_in_current_folder(self):
        session = self._open_test_session()
        session.create_folder("docs")
        self.app._refresh_all()
        page = self.app._pages["vault"]
        page.tree.selection_set(page.tree.get_children()[0])
        page._on_double_click()
        source = self.tmp / "note.txt"
        source.write_bytes(b"note")
        with patch("secusb.ui.filedialog.askopenfilenames", return_value=(str(source),)):
            self.app.add_files()
        self.assertEqual(list(self.app._iid_to_name.values()), ["docs/note.txt"])
        self.assertEqual(session.list_files()[0].name, "docs/note.txt")

    def test_busy_tick_does_not_report_a_lock(self):
        session = self._open_test_session()
        self.app._last_activity -= 3600
        self.app._busy = True
        with patch.object(self.app, "_set_status") as status:
            self.app._auto_lock_tick()
            status.assert_not_called()
        self.assertTrue(session.unlocked)
        self.app._busy = False
        self.app._auto_lock_tick()
        self.assertFalse(session.unlocked)

    def test_simplified_navigation_has_no_history_pages_or_visible_scrollbars(self):
        self.assertEqual(set(self.app._nav_buttons), {"dashboard", "security", "settings", "about"})
        self.assertNotIn("favorites", self.app._pages)
        self.assertNotIn("recents", self.app._pages)
        self.assertEqual(self.root.title().split()[0], "Sec-USB")
        self.assertIsNotNone(self.app._brand_mark)
        def widgets(parent):
            for child in parent.winfo_children():
                yield child
                yield from widgets(child)
        self.assertFalse(any(w.winfo_class() in ("Scrollbar", "TScrollbar")
                             for w in widgets(self.root)))
        self.assertEqual(self.app._header_open.winfo_manager(), "pack")
        self.assertEqual(self.app._header_lock.winfo_manager(), "")
        self._open_test_session()
        self.app._nav_dashboard()
        self.assertEqual(self.app._pages["vault"].winfo_manager(), "grid")
        self.assertEqual(self.app._pages["dashboard"].winfo_manager(), "")
        self.assertEqual(self.app._header_lock.winfo_manager(), "pack")

    def test_navigation_and_selection_follow_vault_state(self):
        nav = self.app._nav_buttons["dashboard"]
        self.assertEqual(nav["text"], "Vault")
        session = self._open_test_session()
        self.assertEqual(nav["text"], "Files")
        session.create_folder("Reports")
        self.app._refresh_all()
        page = self.app._pages["vault"]
        self.assertEqual(page.btn_extract.winfo_manager(), "")
        self.assertEqual(page.btn_add["style"], "Accent.TButton")
        page.tree.selection_set(page.tree.get_children()[0])
        self.app._sync_ui()
        self.assertEqual(page.btn_extract.winfo_manager(), "pack")
        self.assertEqual(page.btn_extract["style"], "Accent.TButton")
        self.assertEqual(page.btn_add["style"], "TButton")
        self.app._header_lock.invoke()
        self.assertEqual(nav["text"], "Vault")
        self.assertEqual(page.btn_extract.winfo_manager(), "")

    def test_properties_explain_ambiguous_ts_extension(self):
        session = self._open_test_session()
        source = self.tmp / "recording.TS"
        source.write_bytes(b"sample")
        session.add_files([source])
        self.app._refresh_all()
        page = self.app._pages["vault"]
        with (
            patch.object(page, "_ctx_name", return_value=source.name),
            patch("secusb.ui.PropertiesDialog") as dialog,
        ):
            page._ctx_properties()
            rows = dict(dialog.call_args.kwargs["rows"])
            self.assertEqual(rows["Type"], "TS file (TypeScript or MPEG transport stream)")

    def test_sort_preserves_selection_and_folder_navigation(self):
        session = self._open_test_session()
        session.create_folder("Team/Design")
        small, large = self.tmp / "a.txt", self.tmp / "z.txt"
        small.write_bytes(b"a")
        large.write_bytes(b"zz")
        session.add_files([large, small])
        self.app._refresh_all()
        page = self.app._pages["vault"]
        page.tree.selection_set(page.tree.get_children()[1])
        page._cycle_order()
        self.assertEqual(page._sort_var.get(), "Size")
        page._sort_by("Size")
        names = [page.tree.item(i, "values")[0] for i in page.tree.get_children()]
        self.assertEqual(names, ["Team", "z.txt", "a.txt"])
        self.assertEqual(page._selected_names(), ["a.txt"])
        page._navigate("Team/Design")
        page._trail.winfo_children()[0].invoke()
        self.assertEqual(page._current_folder(), "")
        self.app.nav_back()
        self.assertEqual(page._current_folder(), "Team/Design")
        self.app.lock_vault()
        self.assertEqual(page._trail_path, "")

    def test_location_only_queries_open_vault_folder(self):
        page = self.app._pages["vault"]
        with patch("secusb.ui.shutil.disk_usage") as usage, patch(
            "secusb.ui.PropertiesDialog"
        ) as dialog:
            page._show_location()
            usage.assert_not_called()
            session = self._open_test_session()
            usage.reset_mock()
            usage.side_effect = OSError()
            page._show_location()
            usage.assert_called_once_with(session.path.parent)
            rows = dict(dialog.call_args.kwargs["rows"])
            self.assertEqual(rows["Folder"], str(self.tmp))
            self.assertIn("Unavailable", rows["Storage"])

    def test_lock_closes_location_details(self):
        self._open_test_session()
        self.root.after(80, self.app.lock_vault)
        self.app._pages["vault"]._show_location()
        self.assertIsNone(self.app.session)

    def test_nested_rename_keeps_folder_and_rejects_path(self):
        session = self._open_test_session()
        session.create_folder("Team/docs")
        self.app._refresh_all()
        page = self.app._pages["vault"]
        page._navigate("Team")
        page.tree.selection_set(page.tree.get_children()[0])
        with patch("secusb.ui.TextPromptDialog") as prompt:
            prompt.return_value.result = "archive"
            self.app.rename_selected()
            self.assertEqual(prompt.call_args.kwargs["initial"], "docs")
            self.assertIn("Team/archive/", {e.name for e in session.list_entries()})
            prompt.return_value.result = "other/path"
            with patch("secusb.ui.messagebox.showerror") as error:
                self.app.rename_selected(specific="Team/archive/")
                error.assert_called_once()

    def test_multi_menu_export_and_delete_only_selected_dummy_items(self):
        session = self._open_test_session()
        files = [self.tmp / name for name in ("a.txt", "b.txt", "c.txt")]
        for f in files:
            f.write_text(f.name)
        session.add_files(files)
        self.app._refresh_all()
        page = self.app._pages["vault"]
        a, b, _ = page.tree.get_children()
        page.tree.selection_set(a, b)
        menu = page._context_menu
        with patch.object(menu, "tk_popup"):
            page._popup(b, 0, 0)
        self.assertEqual(page._selected_names(), ["a.txt", "b.txt"])
        for i in (0, 2, 5):
            self.assertEqual(menu.entrycget(i, "state"), "disabled")
        out = self.tmp / "output"
        out.mkdir()
        with (
            patch("secusb.ui.filedialog.askdirectory", return_value=str(out)),
            patch("secusb.ui.messagebox.showwarning"),
        ):
            menu.invoke(1)
        self.assertEqual(sorted(x.read_text() for x in out.iterdir()), ["a.txt", "b.txt"])
        with patch("secusb.ui.messagebox.askyesno", return_value=False):
            menu.invoke(3)
        self.assertEqual(len(session.list_files()), 3)
        with patch("secusb.ui.messagebox.askyesno", return_value=True):
            menu.invoke(3)
        self.assertEqual([e.name for e in session.list_files()], ["c.txt"])
        self.assertTrue(all(f.is_file() for f in files))
        self.assertTrue(list(self.tmp.glob("sample.backup-*.smusb")))

    def test_preferences_help_and_read_only_controls(self):
        app = self.app
        settings = app._pages["settings"]
        app._nav_buttons["settings"].invoke()
        self.assertTrue(settings.btn_set_readonly.instate(["disabled"]))
        session = self._open_test_session()
        app._nav_buttons["settings"].invoke()
        settings.btn_set_readonly.invoke()
        self.assertTrue(session.read_only)
        self.assertTrue(app.btn_add.instate(["disabled"]))
        self.assertEqual(app._pages["vault"]._empty_files["text"], "This folder is empty.")
        settings.btn_set_readonly.invoke()
        self.assertFalse(session.read_only)
        for row, key, value in (
            (settings._autolock_row, "autolock", "5 minutes"),
            (settings._extract_dir_row, "extract_dir", "Documents"),
            (settings._import_row, "import_behavior", "Ask on collision"),
        ):
            row.set(value)
            row.event_generate("<<ComboboxSelected>>")
            self.assertEqual(library.get_setting(key), value)
        settings._confirm_row.invoke()
        self.assertFalse(library.get_setting("confirm_delete"))
        app._nav_buttons["about"].invoke()
        links = app._pages["about"].winfo_children()[-1]
        with patch("webbrowser.open") as browser:
            for button in links.winfo_children():
                button.invoke()
            self.assertEqual(browser.call_count, 3)
            for call in browser.call_args_list:
                self.assertTrue(call.args[0].startswith("https://github.com/RISHABH12005/Sec-USB"))

    def test_context_actions_keep_labels_and_honor_read_only(self):
        session = self._open_test_session()
        session.create_folder("docs")
        library.toggle_favorite(str(session.path), "docs/")
        self.app._refresh_all()
        page = self.app._pages["vault"]
        menu = page._context_menu
        session.set_read_only(True)
        with (
            patch.object(page.tree, "identify_row", return_value="row0"),
            patch.object(menu, "tk_popup"),
        ):
            page._on_right_click(SimpleNamespace(y=0, x_root=0, y_root=0))
        self.assertEqual(menu.entrycget(2, "label"), "Rename")
        self.assertEqual(menu.entrycget(5, "label"), "Properties")
        for i in (2, 3):
            self.assertEqual(menu.entrycget(i, "state"), "disabled")

    def test_folder_deletion_is_opt_in_and_history_skips_missing_paths(self):
        session = self._open_test_session()
        session.create_folder("docs/subfolder")
        library.set_setting("confirm_delete", False)
        page = self.app._pages["vault"]
        self.app._refresh_all()
        page._search_var.set("docs")
        page._focus_results()
        page._on_double_click()
        self.assertEqual(page._search_var.get(), "")
        self.assertEqual(page._current_folder(), "docs")
        page._parent()
        self.assertEqual(page._current_folder(), "")
        with patch("secusb.ui.messagebox.askyesno", return_value=False) as ask:
            self.app.delete_selected(["docs/"])
            self.assertEqual(ask.call_args.kwargs["default"], "no")
        self.assertEqual(len(session.list_entries()), 2)
        session.delete_files(["docs/"])
        self.app.nav_back()
        self.assertEqual(page._current_folder(), "")
        self.assertEqual(page._nav_stack, [""])

    def test_lock_resets_view_and_exposes_backup_recovery(self):
        self._open_test_session()
        self.app._find_files()
        page = self.app._pages["vault"]
        page._search_var.set("confidential")
        self.app._toggle_read_only()
        settings = self.app._pages["settings"]
        self.assertEqual(settings.btn_set_readonly["text"], "Disable read-only")
        self.app.lock_vault()
        self.assertEqual(page._search_var.get(), "")
        self.assertEqual(page.winfo_manager(), "")
        self.assertEqual(self.app._pages["dashboard"].winfo_manager(), "grid")
        self.app._nav_security()
        security = self.app._pages["security"]
        self.assertEqual(str(security.btn_sec_restore["state"]), "normal")
        self.assertEqual(str(security.btn_sec_verify_backup["state"]), "normal")
        self.assertEqual(str(security.btn_sec_verify["state"]), "disabled")

    def test_worker_shows_busy_state_and_returns_to_locked(self):
        done = tk.BooleanVar(value=False)
        self.app._run_task("Checking test fixture...", lambda: True, done.set)
        self.assertEqual(self.app._session_state.get(), "WORKING")
        timeout = self.root.after(3000, lambda: done.set(False))
        self.root.wait_variable(done)
        self.root.after_cancel(timeout)
        self.assertTrue(done.get())
        self.assertFalse(self.app._busy)
        self.assertEqual(self.app._session_state.get(), "LOCKED")

    def test_idle_lock_dismisses_private_name_prompt(self):
        session = self._open_test_session()
        self.app._auto_lock_minutes = 1

        def idle():
            self.app._last_activity -= 70
            self.app._auto_lock_tick()

        timed_out = []

        def close_if_still_open():
            timed_out.append(True)
            for child in self.root.winfo_children():
                if isinstance(child, TextPromptDialog):
                    child.destroy()

        self.root.after(80, idle)
        timer = self.root.after(2000, close_if_still_open)
        dialog = TextPromptDialog(self.root, title="Rename", prompt="Name", initial="Private")
        self.root.after_cancel(timer)
        self.assertFalse(timed_out)
        self.assertFalse(session.unlocked)
        self.assertIsNone(dialog.result)

    def test_check_survives_backup_and_resets_on_change(self):
        session = self._open_test_session()
        del self.app._run_task  # Use the real asynchronous worker.
        with patch("secusb.ui.messagebox.showinfo"):
            self.app._after_verify_open(session.verify())
        checked = self.app._verification
        self.assertIn("Verified", checked)
        done = tk.BooleanVar(value=False)
        after = self.app._after_backup

        def finish(path):
            after(path)
            done.set(True)

        with patch.object(self.app, "_after_backup", finish):
            self.app.backup_now()
            timeout = self.root.after(5000, lambda: done.set(False))
            self.root.wait_variable(done)
            self.root.after_cancel(timeout)
        self.assertTrue(done.get())
        self.assertEqual(self.app._verification, checked)
        self.app._after_new_folder(session.create_folder("project"))
        self.assertEqual(self.app._verification, "Not checked yet")

    def test_export_worker_recovers_after_storage_failure(self):
        session = self._open_test_session()
        source = self.tmp / "report.txt"
        source.write_bytes(b"vault copy")
        session.add_files([source])
        self.app._refresh_all()
        page = self.app._pages["vault"]
        page.tree.selection_set(page.tree.get_children()[0])
        page._on_select()
        output = self.tmp / "out"
        output.mkdir()
        previous = output / source.name
        previous.write_bytes(b"previous")
        del self.app._run_task  # Exercise the real worker and the failure callback.
        done = tk.BooleanVar(value=False)
        with (
            patch("secusb.ui.filedialog.askdirectory", return_value=str(output)),
            patch("secusb.ui.messagebox.askyesnocancel", return_value=True),
            patch("secusb.ui.messagebox.showerror", side_effect=lambda *a, **k: done.set(True)),
            patch("secusb.ui.messagebox.showwarning") as success,
            patch("secusb.vault._stream_member", side_effect=OSError("write interrupted")),
        ):
            page.btn_extract.invoke()
            timeout = self.root.after(5000, lambda: done.set(False))
            self.root.wait_variable(done)
            self.root.after_cancel(timeout)
        self.assertTrue(done.get())
        success.assert_not_called()
        self.assertFalse(self.app._busy)
        self.assertEqual(list(output.iterdir()), [previous])
        self.assertEqual(previous.read_bytes(), b"previous")
        self.assertEqual(source.read_bytes(), b"vault copy")
        self.assertTrue(session.unlocked)
