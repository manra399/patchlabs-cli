"""The one-time 'how did you find PatchLabs?' question: when it is asked, what it sends, and that it asks once."""
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from patchlabs_cli import found  # noqa: E402


class Tty:
    def __init__(self, tty=True):
        self.tty = tty

    def isatty(self):
        return self.tty


def args(**kw):
    return types.SimpleNamespace(json=kw.get("json", False), offline=kw.get("offline", False))


class TestFound(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        env = {k: v for k, v in os.environ.items() if k not in found.CI_VARS and k != "PATCHLABS_NO_ASK"}
        env["XDG_CONFIG_HOME"] = self.home
        self.env = mock.patch.dict(os.environ, env, clear=True)
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def test_asks_in_a_terminal_once(self):
        self.assertTrue(found.should_ask(args(), Tty(), Tty()))
        sent = []
        key = found.ask(read=lambda _: "2", write=lambda _: None, send=lambda k: sent.append(k) or True)
        self.assertEqual((key, sent), ("claude", ["claude"]))
        self.assertFalse(found.should_ask(args(), Tty(), Tty()))

    def test_enter_skips_and_sends_nothing(self):
        sent = []
        self.assertIsNone(found.ask(read=lambda _: "", write=lambda _: None, send=sent.append))
        self.assertEqual(sent, [])
        self.assertFalse(found.should_ask(args(), Tty(), Tty()))  # skipped still counts as asked

    def test_bad_input_and_ctrl_d_send_nothing(self):
        sent = []
        for read in (lambda _: "99", lambda _: "chatgpt"):
            self.assertIsNone(found.ask(read=read, write=lambda _: None, send=sent.append))

        def eof(_):
            raise EOFError
        self.assertIsNone(found.ask(read=eof, write=lambda _: None, send=sent.append))
        self.assertEqual(sent, [])

    def test_never_in_ci_pipe_json_offline_or_opt_out(self):
        self.assertFalse(found.should_ask(args(), Tty(False), Tty()))
        self.assertFalse(found.should_ask(args(), Tty(), Tty(False)))
        self.assertFalse(found.should_ask(args(json=True), Tty(), Tty()))
        self.assertFalse(found.should_ask(args(offline=True), Tty(), Tty()))
        for var in ("CI", "GITHUB_ACTIONS", "PATCHLABS_NO_ASK"):
            with mock.patch.dict(os.environ, {var: "1"}):
                self.assertFalse(found.should_ask(args(), Tty(), Tty()))

    def test_send_body_is_only_the_answer(self):
        seen = {}

        def fake_urlopen(req, timeout):
            seen.update(url=req.full_url, body=req.data, timeout=timeout)
            return mock.MagicMock()
        with mock.patch.object(found, "urlopen", fake_urlopen):
            self.assertTrue(found._send("perplexity"))
        self.assertEqual(seen["url"], "https://api.patchlabs.dev/t")
        self.assertEqual(seen["body"], b'{"p": "/found/perplexity", "r": "cli"}')
        self.assertLessEqual(seen["timeout"], 3)

    def test_counter_down_is_quiet(self):
        with mock.patch.object(found, "urlopen", side_effect=OSError("down")):
            self.assertFalse(found._send("other"))


if __name__ == "__main__":
    unittest.main()
