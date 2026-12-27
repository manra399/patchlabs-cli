"""PL-046: OpenAI models that are shut down or about to be."""
import datetime
import os
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
os.environ["PATCHLABS_OFFLINE"] = "1"

from patchlabs_cli.codescan import scan  # noqa: E402
from patchlabs_cli.codescan.common import Repo  # noqa: E402
from patchlabs_cli.codescan.model_shutdowns import check_model_shutdowns  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "codescan")


def hits(name, today):
    repo = Repo(os.path.join(FIX, name), time.monotonic() + 60)
    return sorted((f["file"], f["line_no"], f["severity"], f["object"]) for f in check_model_shutdowns(repo, today))


class TestPL046(unittest.TestCase):
    def test_true_positives_on_12_dec_2026(self):
        self.assertEqual(hits("pl046_tp", datetime.date(2026, 12, 12)), [
            (".env.example", 2, "medium", "gpt-4.1-mini"),
            ("src/lib/ai.ts", 4, "medium", "gpt-4o"),
            ("supabase/functions/chat/index.ts", 6, "high", "gpt-5-mini"),
            ("worker.py", 4, "high", "o3"),
        ])

    def test_severity_follows_the_date(self):
        early = dict(((f, n), s) for f, n, s, _ in hits("pl046_tp", datetime.date(2026, 10, 1)))
        self.assertEqual(early[("supabase/functions/chat/index.ts", 6)], "low")
        self.assertEqual(early[("src/lib/ai.ts", 4)], "low")
        late = {s for _, _, s, _ in hits("pl046_tp", datetime.date(2027, 1, 14))}
        self.assertEqual(late, {"high"})

    def test_near_misses(self):
        # lookup-table keys, comments, a non-model label, current models, a non-model env var and test files
        self.assertEqual(hits("pl046_fp", datetime.date(2026, 12, 12)), [])

    def test_wired_into_scan(self):
        res = scan(os.path.join(FIX, "pl046_tp"), offline=True)
        ids = [f["id"] for f in res["findings"]]
        self.assertEqual(ids.count("PL-046"), 4)
        f = next(f for f in res["findings"] if f["id"] == "PL-046" and f["object"] == "gpt-5-mini")
        self.assertIn("gpt-6.1-terra", f["fix"])
        self.assertFalse(f["proven"])

    def test_speech_models_need_the_realtime_api(self):
        # OpenAI's named replacement for these cannot run on /v1/audio/speech, so the fix must not be a name swap
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "speak.ts"), "w") as fh:
                fh.write("import OpenAI from 'openai';\nopenai.audio.speech.create({ model: 'tts-1', input: t });\n"
                         "openai.chat.completions.create({ model: 'gpt-4o', messages });\n")
            fixes = {f["object"]: f["fix"] for f in check_model_shutdowns(Repo(d, time.monotonic() + 60), datetime.date(2026, 12, 27))}
        self.assertIn("Realtime API", fixes["tts-1"])
        self.assertNotIn("Realtime API", fixes["gpt-4o"])


if __name__ == "__main__":
    unittest.main()
