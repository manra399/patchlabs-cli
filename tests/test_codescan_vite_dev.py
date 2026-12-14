"""PL-048: Vite dev server open to the network on a Vite with CVE-2026-140097."""
import os
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
os.environ["PATCHLABS_OFFLINE"] = "1"

from patchlabs_cli.codescan import scan  # noqa: E402
from patchlabs_cli.codescan.common import Repo  # noqa: E402
from patchlabs_cli.codescan.vite_dev import affected, check_vite_dev, fixed_in  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "codescan")


def hits(name):
    repo = Repo(os.path.join(FIX, name), time.monotonic() + 60)
    return sorted((f["file"], f["line_no"], f["severity"], f["object"]) for f in check_vite_dev(repo))


class TestPL048(unittest.TestCase):
    def test_ranges_match_the_advisory(self):
        for v in ("4.0.0", "5.4.21", "6.4.5", "7.3.7", "8.0.3", "8.1.6", "8.2.4", "8.3.6"):
            self.assertTrue(affected(v), v)
        for v in ("3.2.0", "6.4.6", "7.3.8", "8.1.7", "8.2.5", "8.3.7", "8.4.0", "9.0.0"):
            self.assertFalse(affected(v), v)
        self.assertIsNone(affected("latest"))
        self.assertEqual(fixed_in("5.4.10"), "6.4.6")
        self.assertEqual(fixed_in("7.1.0"), "7.3.8")
        self.assertEqual(fixed_in("8.2.0"), "8.2.5")

    def test_true_positives(self):
        # Lovable template (host "::", Vite 5 from package-lock) and a script with a bare --host (Vite 6 from bun.lock)
        self.assertEqual(hits("pl048_tp"), [
            ("apps/web/package.json", 4, "high", "vite 6.3.5"),
            ("vite.config.ts", 6, "high", "vite 5.4.10"),
        ])

    def test_near_misses(self):
        # fixed Vite with host "::", host localhost, --host 127.0.0.1, Vite 8.4 with host true
        self.assertEqual(hits("pl048_fp"), [])

    def test_wired_into_scan(self):
        res = scan(os.path.join(FIX, "pl048_tp"), offline=True)
        found = [f for f in res["findings"] if f["id"] == "PL-048"]
        self.assertEqual(len(found), 2)
        f = next(f for f in found if f["object"] == "vite 5.4.10")
        self.assertIn("vite@^6.4.6", f["fix"])
        self.assertIn("127.0.0.1", f["fix"])
        self.assertIn("GHSA-p4f5-76q4-ffq7", f["advisory"])


if __name__ == "__main__":
    unittest.main()
