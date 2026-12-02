"""Automated tests for password.py (unit and integration levels).

Run from the project folder:
    python3 -m unittest -v test_password

The integration tests open a real (hidden) tkinter window, so they need a
desktop session. On a machine with no screen use:
    xvfb-run -a python3 -m unittest -v test_password

No test touches the real password_log.csv: every log is a temporary file.
"""

import csv
import os
import tempfile
import unittest
from collections import Counter
from unittest import mock

import password as pw

ALL_SETS = ["lowercase", "uppercase", "digits", "symbols"]


class TempLogMixin:
    """Gives each test a private folder and a PasswordLog inside it."""

    def make_log(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.csv_path = os.path.join(self.tmp.name, "log.csv")
        self.txt_path = os.path.join(self.tmp.name, "log.txt")
        return pw.PasswordLog(self.csv_path, self.txt_path)

    def read_csv_text(self):
        with open(self.csv_path, encoding="utf-8-sig") as handle:
            return handle.read()


# --------------------------------------------------------------------------
# Unit tests
# --------------------------------------------------------------------------
class TestInputValidator(unittest.TestCase):
    def test_valid_lengths(self):
        for text, expected in (("4", 4), ("5", 5), ("16", 16), ("127", 127), ("128", 128), (" 20 ", 20)):
            self.assertEqual(pw.InputValidator.validate(text, ["digits"]), expected)

    def test_rejects_too_short_and_too_long(self):
        with self.assertRaisesRegex(ValueError, "at least 4"):
            pw.InputValidator.validate("3", ALL_SETS)
        with self.assertRaisesRegex(ValueError, "at most 128"):
            pw.InputValidator.validate("129", ALL_SETS)

    def test_rejects_non_whole_numbers(self):
        for text in ("", "   ", "abc", "12.5", "1e3", "four"):
            with self.assertRaisesRegex(ValueError, "whole number", msg=repr(text)):
                pw.InputValidator.validate(text, ALL_SETS)

    def test_negative_length_is_too_short(self):
        with self.assertRaisesRegex(ValueError, "at least 4"):
            pw.InputValidator.validate("-5", ALL_SETS)

    def test_needs_a_character_set(self):
        with self.assertRaisesRegex(ValueError, "at least one character set"):
            pw.InputValidator.validate("16", [])

    def test_length_is_checked_before_sets(self):
        with self.assertRaisesRegex(ValueError, "whole number"):
            pw.InputValidator.validate("abc", [])

    def test_purpose_accepts_1_to_100_characters(self):
        self.assertEqual(pw.InputValidator.validate_purpose("G"), "G")
        self.assertEqual(pw.InputValidator.validate_purpose("x" * 100), "x" * 100)

    def test_purpose_trims_and_collapses_spaces(self):
        self.assertEqual(pw.InputValidator.validate_purpose("  Personal   Gmail\nAccount "), "Personal Gmail Account")

    def test_purpose_rejects_empty_and_too_long(self):
        for text in ("", "   ", "\n\t"):
            with self.assertRaises(ValueError, msg=repr(text)):
                pw.InputValidator.validate_purpose(text)
        with self.assertRaisesRegex(ValueError, "100 characters"):
            pw.InputValidator.validate_purpose("x" * 101)


class TestCharacterPool(unittest.TestCase):
    def test_sizes(self):
        build = pw.CharacterPool.build_pool
        self.assertEqual(len(build(ALL_SETS)), 88)
        self.assertEqual(len(build(["lowercase"])), 26)
        self.assertEqual(len(build(["uppercase"])), 26)
        self.assertEqual(len(build(["digits"])), 10)
        self.assertEqual(len(build(["symbols"])), 26)
        self.assertEqual(build([]), "")

    def test_order_is_fixed_and_there_are_no_duplicates(self):
        pool = pw.CharacterPool.build_pool(["symbols", "lowercase"])
        self.assertTrue(pool.startswith("abc"))
        self.assertEqual(len(set(pool)), len(pool))

    def test_digits_include_zero(self):
        self.assertIn("0", pw.CharacterPool.build_pool(["digits"]))

    def test_symbol_set(self):
        self.assertEqual(pw.CHARACTER_SETS["symbols"], "!@#$%^&*()-_=+[]{};:,.<>?/")


class TestPasswordGenerator(unittest.TestCase):
    def test_length_and_pool(self):
        pool = pw.CharacterPool.build_pool(["digits"])
        for length in (4, 16, 128):
            result = pw.PasswordGenerator.generate(length, pool)
            self.assertEqual(len(result), length)
            self.assertTrue(set(result) <= set(pool))

    def test_uses_secrets_choice(self):
        with mock.patch("password.secrets.choice", return_value="a") as fake:
            self.assertEqual(pw.PasswordGenerator.generate(5, "abc"), "aaaaa")
        self.assertEqual(fake.call_count, 5)

    def test_unique_skips_used_passwords(self):
        with mock.patch.object(pw.PasswordGenerator, "generate", side_effect=["P", "P", "Q"]):
            self.assertEqual(pw.PasswordGenerator.generate_unique(1, "ab", {"P"}), "Q")

    def test_unique_gives_up_with_runtime_error(self):
        with self.assertRaisesRegex(RuntimeError, "not in the log"):
            pw.PasswordGenerator.generate_unique(1, "ab", {"a", "b"})

    def test_distribution_sanity(self):
        pool = pw.CharacterPool.build_pool(ALL_SETS)
        counts = Counter()
        for _ in range(10000):
            counts.update(pw.PasswordGenerator.generate(16, pool))
        expected = 10000 * 16 / 88
        self.assertEqual(len(counts), 88)
        for char, seen in counts.items():
            self.assertTrue(0.85 * expected <= seen <= 1.15 * expected, (char, seen))

    def test_source_has_no_random_module(self):
        with open(pw.__file__, encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("import random", source)
        self.assertNotIn("from random", source)


class TestEntropy(unittest.TestCase):
    def test_default_value(self):
        self.assertAlmostEqual(pw.EntropyCalculator.entropy(16, 88), 103.35, places=2)

    def test_appendix_c_table(self):
        table = {
            10: (13.29, 26.58, 39.86, 53.15),
            26: (18.80, 37.60, 56.41, 75.21),
            52: (22.80, 45.60, 68.41, 91.21),
            62: (23.82, 47.63, 71.45, 95.27),
            88: (25.84, 51.68, 77.52, 103.35),
        }
        for size, values in table.items():
            for length, expected in zip((4, 8, 12, 16), values):
                self.assertAlmostEqual(
                    pw.EntropyCalculator.entropy(length, size), expected, delta=0.02, msg=(size, length)
                )

    def test_labels_at_every_edge(self):
        label = pw.EntropyCalculator.strength_label
        cases = [
            (0, "Weak"), (39.99, "Weak"), (40, "Fair"), (59.99, "Fair"),
            (60, "Good"), (79.99, "Good"), (80, "Strong"), (99.99, "Strong"),
            (100, "Excellent"), (128, "Excellent"), (128.01, "Exceptional"), (500, "Exceptional"),
        ]
        for bits, expected in cases:
            self.assertEqual(label(bits), expected, bits)

    def test_default_password_is_excellent(self):
        bits = pw.EntropyCalculator.entropy(16, 88)
        self.assertEqual(pw.EntropyCalculator.strength_label(bits), "Excellent")

    def test_maximum_length_is_exceptional(self):
        bits = pw.EntropyCalculator.entropy(128, 88)
        self.assertGreater(bits, 128)
        self.assertEqual(pw.EntropyCalculator.strength_label(bits), "Exceptional")


class TestPasswordLog(TempLogMixin, unittest.TestCase):
    def test_new_log_is_empty_and_creates_no_file(self):
        log = self.make_log()
        self.assertEqual(log.entries, [])
        self.assertEqual(log.passwords, set())
        self.assertFalse(os.path.exists(self.csv_path))

    def test_first_add_creates_file_with_header(self):
        log = self.make_log()
        log.add("pw1!", "Gmail")
        with open(self.csv_path, newline="", encoding="utf-8-sig") as handle:
            rows = list(csv.reader(handle))
        self.assertEqual(rows[0], ["Timestamp", "Purpose", "Password"])
        self.assertEqual(rows[1][1:], ["Gmail", "pw1!"])
        self.assertEqual(len(rows), 2)

    def test_timestamp_format(self):
        log = self.make_log()
        log.add("a", "b")
        self.assertRegex(log.entries[0][0], r"^\d{2}/\d{2}/\d{4} \d{2}:\d{2} (AM|PM)$")

    def test_commas_and_quotes_survive_a_restart(self):
        log = self.make_log()
        log.add("x", 'Netflix, "family" account')
        self.assertIn('"Netflix, ""family"" account"', self.read_csv_text())
        again = pw.PasswordLog(self.csv_path, self.txt_path)
        self.assertEqual(again.entries[0][1], 'Netflix, "family" account')

    def test_persists_and_search_is_newest_first(self):
        log = self.make_log()
        log.add("first", "one")
        log.add("second", "two")
        again = pw.PasswordLog(self.csv_path, self.txt_path)
        self.assertEqual(len(again.entries), 2)
        self.assertEqual([row[2] for row in again.search("")], ["second", "first"])
        self.assertEqual(again.passwords, {"first", "second"})

    def test_search_words_any_order_any_case_any_column(self):
        log = self.make_log()
        log.add("abc123", "Work Gmail")
        log.add("zzz999", "Netflix")
        year = log.entries[0][0][6:10]
        self.assertEqual(len(log.search("GMAIL")), 1)
        self.assertEqual(len(log.search("gmail work")), 1)
        self.assertEqual(len(log.search("work gmail")), 1)
        self.assertEqual(len(log.search("abc")), 1)
        self.assertEqual(len(log.search(year)), 2)
        self.assertEqual(len(log.search("gmail netflix")), 0)
        self.assertEqual(len(log.search("zzzz")), 0)
        self.assertEqual(len(log.search("   ")), 2)

    def test_clear_keeps_only_the_header(self):
        log = self.make_log()
        log.add("a", "b")
        log.clear()
        self.assertEqual(log.entries, [])
        self.assertEqual(log.passwords, set())
        self.assertEqual(self.read_csv_text().strip(), "Timestamp,Purpose,Password")

    def test_imports_legacy_text_log_once(self):
        self.make_log()
        with open(self.txt_path, "w", encoding="utf-8") as handle:
            handle.write("2026-10-27 09:05:00\told!pass1\n")
        log = pw.PasswordLog(self.csv_path, self.txt_path)
        self.assertEqual(log.entries, [("10/27/2026 09:05 AM", "(not recorded)", "old!pass1")])
        self.assertTrue(os.path.exists(self.csv_path))
        self.assertIn("old!pass1", self.read_csv_text())

    def test_old_time_format_is_rewritten(self):
        self.make_log()
        with open(self.csv_path, "w", newline="", encoding="utf-8") as handle:
            handle.write("Timestamp,Purpose,Password\n2026-10-27 09:05:00,Mail,pw\n")
        log = pw.PasswordLog(self.csv_path, self.txt_path)
        self.assertEqual(log.entries[0], ("10/27/2026 09:05 AM", "Mail", "pw"))
        self.assertIn("10/27/2026 09:05 AM", self.read_csv_text())
        self.assertNotIn("2026-10-27", self.read_csv_text())

    def test_current_format_is_left_alone(self):
        log = self.make_log()
        log.add("a", "b")
        before = self.read_csv_text()
        pw.PasswordLog(self.csv_path, self.txt_path)
        self.assertEqual(self.read_csv_text(), before)

    def test_unwritable_file_raises_oserror(self):
        log = self.make_log()
        log.add("a", "b")
        os.chmod(self.csv_path, 0o444)
        self.addCleanup(os.chmod, self.csv_path, 0o644)
        if os.access(self.csv_path, os.W_OK):
            self.skipTest("running as a user that ignores file permissions")
        with self.assertRaises(OSError):
            log.add("c", "d")


# --------------------------------------------------------------------------
# Integration tests (real window, dialogs replaced with mock)
# --------------------------------------------------------------------------
class AppTestCase(TempLogMixin, unittest.TestCase):
    def setUp(self):
        import tkinter as tk

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.csv_path = os.path.join(self.tmp.name, "log.csv")
        self.txt_path = os.path.join(self.tmp.name, "log.txt")
        # PasswordApp builds its own PasswordLog(): point it at the temp folder.
        for name, value in (("LOG_FILE", self.csv_path), ("LEGACY_LOG_FILE", self.txt_path)):
            patcher = mock.patch.object(pw, name, pw.Path(value))
            patcher.start()
            self.addCleanup(patcher.stop)
        try:
            self.root = tk.Tk()
        except tk.TclError:
            self.skipTest("no display available")
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.app = pw.PasswordApp(self.root)
        self.log = self.app.log


class TestMainWindow(AppTestCase):
    def test_start_state(self):
        self.assertEqual(self.app.length_var.get(), "16")
        self.assertTrue(all(var.get() for var in self.app.set_vars.values()))
        self.assertEqual(self.app.password_var.get(), "")
        self.assertEqual(self.root.title(), "Password Generator")

    def test_generate_with_defaults(self):
        self.app.on_generate()
        self.assertEqual(len(self.app.password_var.get()), 16)
        self.assertEqual(self.app.entropy_var.get(), "Entropy: 103.35 bits (Excellent)")
        self.assertTrue(self.app.strength_bar.find_withtag("marker"))

    def test_bad_input_shows_message_and_clears_result(self):
        self.app.on_generate()
        for text, fragment in (("3", "at least 4"), ("129", "at most 128"), ("abc", "whole number"), ("", "whole number")):
            self.app.on_generate()  # put a password on screen first
            self.app.length_var.set(text)
            self.app.on_generate()
            self.assertIn(fragment, self.app.message_var.get())
            self.assertEqual(self.app.password_var.get(), "")
            self.assertEqual(self.app.entropy_var.get(), "")
            self.assertFalse(self.app.strength_bar.find_withtag("marker"))
            self.app.length_var.set("16")

    def test_no_set_selected(self):
        for var in self.app.set_vars.values():
            var.set(False)
        self.app.on_generate()
        self.assertEqual(self.app.message_var.get(), "Select at least one character set.")

    def test_digits_only_at_length_30(self):
        for name in ("lowercase", "uppercase", "symbols"):
            self.app.set_vars[name].set(False)
        self.app.length_var.set("30")
        self.app.on_generate()
        self.assertTrue(self.app.password_var.get().isdigit())
        self.assertEqual(self.app.entropy_var.get(), "Entropy: 99.66 bits (Strong)")

    def test_minimum_and_maximum_length(self):
        self.app.length_var.set("4")
        self.app.on_generate()
        self.assertEqual(len(self.app.password_var.get()), 4)
        self.assertIn("(Weak)", self.app.entropy_var.get())
        self.app.length_var.set("128")
        self.app.on_generate()
        self.assertEqual(len(self.app.password_var.get()), 128)
        self.assertIn("(Exceptional)", self.app.entropy_var.get())

    def test_generate_never_returns_a_logged_password(self):
        self.log.add("P", "x")
        with mock.patch.object(pw.PasswordGenerator, "generate", side_effect=["P", "Q"]):
            self.app.on_generate()
        self.assertEqual(self.app.password_var.get(), "Q")

    def test_generate_reports_when_no_new_password_exists(self):
        self.log.add("0", "x")
        self.app.length_var.set("4")
        with mock.patch.object(pw, "MIN_LENGTH", 1), mock.patch.object(pw, "CHARACTER_SETS", {"digits": "0"}):
            self.app.length_var.set("1")
            self.app.on_generate()
        self.assertIn("not in the log", self.app.message_var.get())
        self.assertEqual(self.app.password_var.get(), "")

    def test_generate_alone_writes_nothing(self):
        for _ in range(5):
            self.app.on_generate()
        self.assertFalse(os.path.exists(self.csv_path))

    def test_fixed_window_and_grid_layout(self):
        self.assertEqual(self.root.resizable(), (False, False))
        with open(pw.__file__, encoding="utf-8") as handle:
            self.assertNotIn(".place(", handle.read())


class TestCopy(AppTestCase):
    def test_copy_without_password(self):
        self.app.on_copy()
        self.assertEqual(self.app.message_var.get(), "Generate a password first.")
        self.assertEqual(self.log.entries, [])

    def test_copy_sets_clipboard_and_logs_with_purpose(self):
        self.app.on_generate()
        password = self.app.password_var.get()
        with mock.patch.object(self.app, "ask_purpose", return_value="Personal Gmail Account"):
            self.app.on_copy()
        self.assertEqual(self.root.clipboard_get(), password)
        self.assertEqual(len(self.log.entries), 1)
        self.assertEqual(self.log.entries[0][1:], ("Personal Gmail Account", password))
        self.assertTrue(self.app.entropy_var.get().endswith("Copied and logged"))
        self.assertEqual(self.app.message_var.get(), "")

    def test_cancelled_prompt_copies_and_saves_nothing(self):
        self.app.on_generate()
        self.root.clipboard_clear()
        self.root.clipboard_append("untouched")
        with mock.patch.object(self.app, "ask_purpose", return_value=None):
            self.app.on_copy()
        self.assertEqual(self.root.clipboard_get(), "untouched")
        self.assertEqual(self.log.entries, [])
        self.assertEqual(self.app.message_var.get(), "Copy cancelled.")

    def test_invalid_purpose_is_asked_again(self):
        self.app.on_generate()
        with mock.patch("password.simpledialog.askstring", side_effect=["  ", "x" * 101, "  Bank   site "]), \
                mock.patch("password.messagebox.showwarning") as warn:
            self.app.on_copy()
        self.assertEqual(warn.call_count, 2)
        self.assertEqual(self.log.entries[0][1], "Bank site")

    def test_copy_twice_does_not_add_a_second_entry(self):
        self.app.on_generate()
        with mock.patch.object(self.app, "ask_purpose", return_value="Bank") as ask:
            self.app.on_copy()
            self.app.on_copy()
        self.assertEqual(ask.call_count, 1)
        self.assertEqual(len(self.log.entries), 1)
        self.assertTrue(self.app.entropy_var.get().endswith("Copied (already in the log)"))

    def test_log_failure_still_copies_and_keeps_running(self):
        self.app.on_generate()
        password = self.app.password_var.get()
        with mock.patch.object(self.app, "ask_purpose", return_value="Bank"), \
                mock.patch.object(self.log, "add", side_effect=OSError("Permission denied")):
            self.app.on_copy()
        self.assertEqual(self.root.clipboard_get(), password)
        message = self.app.message_var.get()
        self.assertTrue(message.startswith("Copied, but the log could not be saved:"))
        self.assertIn("Permission denied", message)

    def test_copy_refreshes_an_open_logs_window(self):
        self.app.on_logs()
        self.app.on_generate()
        with mock.patch.object(self.app, "ask_purpose", return_value="Fresh"):
            self.app.on_copy()
        table = self.app.log_window.table
        top = table.item(table.get_children()[0], "values")
        self.assertEqual(top[1], "Fresh")


class TestLogWindow(AppTestCase):
    def fill(self):
        self.log.add("abc!1", "Work Gmail")
        self.log.add("def!2", "Netflix")
        self.log.add("ghi!3", "Bank Gmail")
        self.log.add("jkl!4", "Steam")

    def rows(self, window):
        return [window.table.item(i, "values") for i in window.table.get_children()]

    def test_opens_once_and_lists_newest_first(self):
        self.fill()
        self.app.on_logs()
        window = self.app.log_window
        self.assertEqual(window.title(), "Password Logs")
        self.app.on_logs()
        self.assertIs(self.app.log_window, window)
        self.assertEqual([r[2] for r in self.rows(window)], ["jkl!4", "ghi!3", "def!2", "abc!1"])
        self.assertEqual(window.count_var.get(), "4 saved")
        self.assertEqual(str(window.copy_button.cget("state")), "disabled")

    def test_empty_log(self):
        self.app.on_logs()
        self.assertEqual(self.app.log_window.count_var.get(), "0 saved")

    def test_search_filters_as_you_type_and_clear_restores(self):
        self.fill()
        self.app.on_logs()
        window = self.app.log_window
        window.search_var.set("GMAIL")
        self.assertEqual(len(self.rows(window)), 2)
        self.assertEqual(window.count_var.get(), "2 of 4 shown")
        window.search_var.set("gmail work")
        self.assertEqual(len(self.rows(window)), 1)
        window.search_var.set("zzzz")
        self.assertEqual(window.count_var.get(), "0 of 4 shown")
        window.clear_search()
        self.assertEqual(len(self.rows(window)), 4)
        self.assertEqual(window.count_var.get(), "4 saved")

    def test_copy_selected_puts_password_on_clipboard_without_adding_a_row(self):
        self.fill()
        self.app.on_logs()
        window = self.app.log_window
        window.table.selection_set(window.table.get_children()[0])
        window.update()
        self.assertEqual(str(window.copy_button.cget("state")), "normal")
        window.copy_selected()
        self.assertEqual(self.root.clipboard_get(), "jkl!4")
        self.assertEqual(window.count_var.get(), "Copied password for: Steam")
        self.assertEqual(len(self.log.entries), 4)

    def test_copy_with_nothing_selected_does_nothing(self):
        self.fill()
        self.app.on_logs()
        self.root.clipboard_clear()
        self.root.clipboard_append("untouched")
        self.app.log_window.copy_selected()
        self.assertEqual(self.root.clipboard_get(), "untouched")

    def test_clear_log_no_then_yes(self):
        self.fill()
        self.app.on_logs()
        window = self.app.log_window
        with mock.patch("password.messagebox.askyesno", return_value=False):
            window.clear()
        self.assertEqual(len(self.log.entries), 4)
        with mock.patch("password.messagebox.askyesno", return_value=True):
            window.clear()
        self.assertEqual(self.log.entries, [])
        self.assertEqual(window.count_var.get(), "0 saved")
        self.assertEqual(self.read_csv_text().strip(), "Timestamp,Purpose,Password")


if __name__ == "__main__":
    unittest.main(verbosity=2)
