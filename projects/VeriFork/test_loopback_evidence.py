"""Negative controls for the offline checker. All trace edits stay in memory."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parent
FOLDER = ROOT/"evidence/loopback/run1"
CHECK = runpy.run_path(str(ROOT/"verify_loopback.py"))
TRACE = json.loads((FOLDER/"trace.json").read_bytes())


class EvidenceTests(unittest.TestCase):
    def test_original(self):
        CHECK["verify"](FOLDER)

    def test_rejects_changes(self):
        def slow(n, latency):
            def change(p):
                for batch in p["batches"][:n]:
                    batch["us"][0] = latency
            return change

        cases = [
            ("pause outcome", lambda p: p["pause"].update(blocked=200)),
            ("store changed", lambda p: p["pause"]["after"].update({"verifork.wal":"f"*64})),
            ("cold checkpoint", lambda p: p["settled"].update({"verifork.sb":"f"*64})),
            ("sample count", lambda p: p["batches"][0]["us"].pop()),
            ("publication count", lambda p: p["batches"][1]["ready"].update(committed=3)),
            ("batch receipt", lambda p: p["batches"][7].update(receipt="a"*64)),
            ("replayed receipt", lambda p: p["reopen"]["samples"][10].__setitem__(1, "c"*64)),
            ("wrong readiness", lambda p: p["pause"]["stopped"].update(tick=48)),
            ("readiness latency", lambda p: p["pause"]["stopped"].update(us=475001)),
            ("phase p95", slow(21, 500001)),
            ("phase p99", slow(4, 1000001)),
            ("phase max", slow(1, 2000001)),
        ]
        for expected, mutate in cases:
            with self.subTest(expected=expected):
                data = deepcopy(TRACE)
                mutate(data["trials"][0][0])
                with self.assertRaisesRegex(ValueError, expected):
                    CHECK["compute"](FOLDER, test_trace=data)


if __name__ == "__main__":
    unittest.main()
