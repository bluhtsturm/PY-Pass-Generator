"""Regression tests for pwgen.py. Run with: python3 -m unittest

No network access, no real clipboard, no real API key.
"""

import contextlib
import getpass
import hashlib
import http.client
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

import pwgen

PASSWORD = "demo-password"
SUFFIX = hashlib.sha1(PASSWORD.encode()).hexdigest().upper()[5:]
PADDING = "0" * 35 + ":0"
BREACH = {
    "Name": "Demo",
    "Title": "Demo Title",
    "BreachDate": "2020-01-02",
    "PwnCount": 1234,
    "DataClasses": ["Passwords"],
}


def http_error(code, headers=None):
    return urllib.error.HTTPError("https://example.invalid", code, "reason", headers or {}, None)


class PwgenTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        env = {"HOME": tmp.name, "XDG_CONFIG_HOME": tmp.name, "APPDATA": tmp.name}
        for patcher in (
            patch.dict(os.environ, env, clear=True),
            patch.object(pwgen, "LANG", "en"),
            patch.object(pwgen, "_clipboard_value", None),
            patch.object(pwgen, "_clipboard_read", None),
            patch("urllib.request.urlopen", side_effect=AssertionError("network access")),
            patch("subprocess.run", side_effect=AssertionError("external command")),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def menu(self, *answers):
        """Run the menu with these answers, then quit. Returns prompts and output."""
        out = io.StringIO()
        remaining = iter([*answers, "0"])

        def fake_input(prompt):
            print(prompt)
            return next(remaining)

        with contextlib.redirect_stdout(out), patch("builtins.input", fake_input):
            self.assertEqual(pwgen.main_menu(), pwgen.EXIT_OK)
        self.assertIn(pwgen.t("bye"), out.getvalue())
        return out.getvalue()

    def lookup(self, kind, answer):
        """Check a password or an address; `answer` is a body, (status, body) or exception."""
        if isinstance(answer, str):
            answer = (200, answer)
        os.environ["HIBP_API_KEY"] = "fixture-key"
        with patch.object(pwgen, "http_get", side_effect=[answer]), patch.object(
            getpass, "getpass", return_value=PASSWORD
        ):
            out = self.menu("3") if kind == "password" else self.menu("4", "demo@example.invalid")
        self.assertNotIn(PASSWORD, out)
        self.assertNotIn("fixture-key", out)
        return out


class LookupTest(PwgenTest):
    def assert_no_verdict(self, out, reason):
        self.assertIn(reason, out)
        for key in ("hibp_pw_clean", "hibp_email_clean"):
            self.assertNotIn(pwgen.t(key), out)
        self.assertNotIn("appears", out)

    def test_password_verdicts(self):
        other = "A" * 35 + ":7"
        for body in (f"{other}\r\n{PADDING}", f"{other}\r\n{SUFFIX}:0\r\n"):
            self.assertIn(pwgen.t("hibp_pw_clean"), self.lookup("password", body))
        out = self.lookup("password", f"{other}\r\n{SUFFIX}:1234\r\n{PADDING}")
        self.assertIn("1,234 times", out)

    def test_password_unusable_answer_is_not_an_all_clear(self):
        answers = [
            "",
            "\r\n",
            "<html>maintenance</html>",
            f"{PADDING}\r\n{SUFFIX}:12x4",
            f"{PADDING}\r\n{SUFFIX}",
            (204, ""),
            (202, PADDING),
        ]
        for lang in ("de", "en"):
            pwgen.LANG = lang
            for answer in answers:
                with self.subTest(lang=lang, answer=answer):
                    out = self.lookup("password", answer)
                    self.assert_no_verdict(out, pwgen.t("hibp_bad_response"))

    def test_email_verdicts(self):
        self.assertIn(pwgen.t("hibp_email_clean"), self.lookup("email", http_error(404)))
        out = self.lookup("email", json.dumps([BREACH]))
        self.assertIn("Demo Title (2020-01-02), 1,234 accounts: Passwords", out)
        # Everything but the name is optional.
        self.assertIn("- Demo (?), 0 accounts: -", self.lookup("email", '[{"Name": "Demo"}]'))

    def test_email_unusable_answer_is_not_a_verdict(self):
        broken = [{**BREACH, key: None} for key in ("Title", "BreachDate", "PwnCount")]
        broken += [{**BREACH, "DataClasses": value} for value in (None, "text", [1])]
        broken += [{}, "text", None]
        answers = ["", "<html>", "null", '{"detail": "unavailable"}', (202, "[]")]
        answers += [json.dumps([BREACH, entry]) for entry in broken]
        for answer in answers:
            with self.subTest(answer=answer):
                out = self.lookup("email", answer)
                self.assert_no_verdict(out, pwgen.t("hibp_bad_response"))

    def test_transport_errors_return_to_menu(self):
        errors = [
            TimeoutError("timed out"),
            ConnectionResetError("reset"),
            http.client.IncompleteRead(b""),
            http.client.RemoteDisconnected("closed"),
            urllib.error.URLError("no route"),
        ]
        for kind in ("password", "email"):
            for exc in errors:
                with self.subTest(kind=kind, exc=exc):
                    self.assert_no_verdict(self.lookup(kind, exc), "network error")

    def test_http_errors_keep_their_messages(self):
        self.assert_no_verdict(self.lookup("email", http_error(401)), "HTTP 401")
        out = self.lookup("email", http_error(429, {"Retry-After": "6"}))
        self.assert_no_verdict(out, "wait 6 seconds")
        self.assert_no_verdict(self.lookup("password", http_error(503)), "HTTP 503")
        self.assert_no_verdict(self.lookup("password", http_error(404)), "HTTP 404")

    def test_ctrl_c_during_lookup_returns_to_menu(self):
        for kind in ("password", "email"):
            with self.subTest(kind=kind):
                out = self.lookup(kind, KeyboardInterrupt())
                self.assert_no_verdict(out, pwgen.t("aborted"))

    def test_password_is_not_read_when_echo_stays_on(self):
        def fallback(prompt):
            return getpass.fallback_getpass(prompt, stream=io.StringIO())

        for lang in ("de", "en"):
            pwgen.LANG = lang
            stdin = io.StringIO(PASSWORD + "\n")
            with self.subTest(lang=lang), patch.object(sys, "stdin", stdin), patch.object(
                getpass, "getpass", fallback
            ), patch.object(pwgen, "http_get") as http_get:
                self.assertIn(pwgen.t("no_hidden_input"), self.menu("3"))
                self.assertEqual(stdin.tell(), 0)
                http_get.assert_not_called()


class FileTest(PwgenTest):
    def key_file(self, content):
        path = pwgen.config_dir() / "hibp_api_key"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def test_api_key_sources(self):
        self.assertIsNone(pwgen.load_api_key())
        self.key_file(b" from-file \n")
        self.assertEqual(pwgen.load_api_key(), "from-file")
        os.environ["HIBP_API_KEY"] = "from-env"
        self.assertEqual(pwgen.load_api_key(), "from-env")

    def test_unreadable_api_key_file(self):
        path = self.key_file(b"secret")
        with patch.object(Path, "read_text", side_effect=PermissionError(13, "denied")):
            self.assertIn(f"{path} (denied)", self.menu("4"))
        self.key_file("secret".encode("utf-16"))
        self.assertIn(pwgen.t("file_not_utf8", path=path), self.menu("4"))

    def test_malformed_api_key_is_not_printed(self):
        for content in ("secret\nsecond", "\ufeffsecret", "secret\u2026"):
            with self.subTest(content=content):
                self.key_file(content.encode("utf-8"))
                out = self.menu("4")
                self.assertIn(pwgen.t("hibp_malformed_key"), out)
                self.assertNotIn("secret", out)

    def test_unreadable_wordlist(self):
        with patch.object(Path, "read_text", side_effect=PermissionError(13, "denied")):
            out = self.menu("2", "e")
        self.assertIn(pwgen.WORDLIST_FILES["en"] + " (denied)", out)

    def test_bundled_wordlists(self):
        for lang in pwgen.WORDLIST_FILES:
            words = pwgen.load_wordlist(lang)
            self.assertEqual((len(words), len(set(words))), (7776, 7776))


class ClipboardTest(PwgenTest):
    def setUp(self):
        super().setUp()
        self.board = Mock(content="")
        self.board.copy.side_effect = lambda value: setattr(self.board, "content", value)
        self.board.paste.side_effect = lambda: self.board.content

    def exit_message(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            pwgen._clear_clipboard()
        return out.getvalue()

    def test_pyperclip(self):
        with patch.dict(sys.modules, {"pyperclip": self.board}):
            pwgen.copy_to_clipboard("secret")
            self.assertEqual(self.exit_message(), "")
            self.assertEqual(self.board.content, " ")

            pwgen.copy_to_clipboard("secret")
            self.board.content = "note"
            self.assertEqual(self.exit_message(), "")
            self.assertEqual(self.board.content, "note")

    def test_unreadable_clipboard_is_kept_and_reported(self):
        with patch.dict(sys.modules, {"pyperclip": self.board}):
            pwgen.copy_to_clipboard("secret")
            self.board.content = "note"
            self.board.paste.side_effect = RuntimeError("no access")
            self.assertIn(pwgen.t("clipboard_not_cleared"), self.exit_message())
            self.assertEqual(self.board.content, "note")

    def test_native_tools(self):
        def run(cmd, input=None, **kwargs):
            if cmd[0] not in ("xclip", "pbcopy", "pbpaste", "clip", "powershell"):
                raise FileNotFoundError(cmd[0])
            if input is not None:
                self.board.content = input.decode()
            return Mock(stdout=self.board.content.encode() + b"\r\n")

        for platform in ("linux", "darwin", "win32"):
            for later, expected in ((None, " "), ("note", "note")):
                with self.subTest(platform=platform, later=later), patch.dict(
                    sys.modules, {"pyperclip": None}
                ), patch.object(sys, "platform", platform), patch("subprocess.run", run):
                    pwgen.copy_to_clipboard("secret")
                    self.board.content = later or self.board.content
                    self.assertEqual(self.exit_message(), "")
                    self.assertEqual(self.board.content, expected)


class PromptTest(PwgenTest):
    def passphrase_args(self, *answers):
        """(count, separator) that the menu passes on for these answers."""
        with patch.object(pwgen, "generate_passphrase", return_value="demo") as generate:
            out = self.menu("2", "e", *answers, "n", "n", "n")
        return generate.call_args.args[1:3], out

    def test_separator_keeps_spaces(self):
        for typed, used in ((" ", " "), (" - ", " - "), ("", "-"), ("_", "_")):
            with self.subTest(typed=typed):
                self.assertEqual(self.passphrase_args("", typed)[0], (8, used))

    def test_default_respects_edited_bounds(self):
        with patch.object(pwgen, "MIN_WORDS", 12):
            args, out = self.passphrase_args("", "")
        self.assertEqual(args[0], 12)
        self.assertIn("(12-40) [12]", out)

        for bounds, expected in (({"MIN_PW_LENGTH": 32}, 32), ({"MAX_PW_LENGTH": 16}, 16)):
            with self.subTest(bounds=bounds), patch.multiple(pwgen, **bounds), patch.object(
                pwgen, "generate_password", return_value="demo"
            ) as generate:
                out = self.menu("1", "", "", "", "", "n")
                self.assertEqual(generate.call_args.args[0], expected)
                self.assertIn(f"[{expected}]", out)

    def test_yes_no_needs_a_clear_answer(self):
        cases = [
            (["jetzt nicht", "n"], False),
            (["vielleicht", "yep", "JA"], True),
            (["j"], True),
            (["y"], True),
            (["yes"], True),
            (["nein"], False),
            (["No"], False),
        ]
        for lang in ("de", "en"):
            pwgen.LANG = lang
            for answers, expected in cases:
                out = io.StringIO()
                with self.subTest(lang=lang, answers=answers), patch(
                    "builtins.input", side_effect=answers
                ), contextlib.redirect_stdout(out):
                    self.assertIs(pwgen.ask_yes_no("?", not expected), expected)
                    retries = out.getvalue().count(pwgen.t("yes_no_invalid"))
                    self.assertEqual(retries, len(answers) - 1)
        with patch("builtins.input", return_value=""):
            self.assertIs(pwgen.ask_yes_no("?", True), True)
            self.assertIs(pwgen.ask_yes_no("?", False), False)

    def test_language_priority(self):
        cases = [
            ({"LC_ALL": "en_US.UTF-8", "LANG": "de_DE.UTF-8"}, "en"),
            ({"LC_ALL": "de_DE.UTF-8", "LANG": "en_US.UTF-8"}, "de"),
            ({"LC_ALL": "C", "LANG": "de_DE.UTF-8"}, "en"),
            ({"LC_ALL": "", "LANG": "de_DE.UTF-8"}, "de"),
            ({"LANGUAGE": "de:en", "LANG": "en_US.UTF-8"}, "de"),
            ({"LANG": "de_DE.UTF-8"}, "de"),
        ]
        for env, expected in cases:
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True):
                self.assertEqual(pwgen.detect_language(), expected)
        with patch.object(pwgen, "main_menu", side_effect=lambda preset: pwgen.LANG):
            os.environ["LC_ALL"] = "en_US.UTF-8"
            self.assertEqual(pwgen.main(["--lang", "de"]), "de")


if __name__ == "__main__":
    unittest.main()
