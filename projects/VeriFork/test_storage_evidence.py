"""Read-only negative controls for the two storage traces."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parent
DAEMON = runpy.run_path(str(ROOT/"storage_drill.py"))
WORKER = runpy.run_path(str(ROOT/"wal_drill.py"))


class StorageEvidence(unittest.TestCase):
    def test_supervisor(self):
        original = json.loads((ROOT/"evidence/storage.json").read_bytes())
        def check(report):
            DAEMON["validate"](report)
            WORKER["validate_supervisor"](report)
        check(original)
        for name, change in [
            ("unblocked", lambda r: r["post_limit"].update(write=200)),
            ("missing caller", lambda r: r.update(callers=7)),
            ("wrong receipt", lambda r: r.update(original=r["resumed"])),
            ("wrong journal", lambda r: r["prior"].update({"verifork.wal": "a"*64})),
            ("temporary file", lambda r: r.update(stale_temporary_files=1)),
        ]:
            with self.subTest(case=name):
                report = copy.deepcopy(original)
                change(report["runs"][0])
                with self.assertRaises(ValueError):
                    check(report)

    def test_worker(self):
        original = json.loads((ROOT/"evidence/wal.json").read_bytes())
        check = WORKER["validate"]
        check(original)
        for name, change in [
            ("missing case", lambda rows: rows.pop()),
            ("false recovery", lambda rows: rows[0]["ready"].update(recoveries=0)),
            ("wrong limit", lambda rows: rows[1].update(soft_limit=0)),
            ("partial success", lambda rows: rows[2].update(http=200)),
            ("stale state", lambda rows: rows[3]["ready"].update(tick=3)),
            ("partial journal", lambda rows: rows[5].update(observed_wal="a"*64)),
            ("unselected restore", lambda rows: rows[6]["recovery"].update(checkpoint="a"*64)),
            ("missing refusal", lambda rows: rows[7]["recovery"]["refused"].pop()),
            ("extra commit", lambda rows: rows[8]["final"].update(commits=6)),
            ("pending tamper", lambda rows: rows[9]["recovery"]["suspect"].update({WORKER["META"]: "a"*64})),
            ("changed receipt", lambda rows: rows[10].update(fourth=rows[10]["fifth"])),
            ("lost history", lambda rows: rows[12].update(final_wal=rows[0]["final_wal"])),
            ("failed control", lambda rows: rows[-1].update(worker_exited=True)),
        ]:
            with self.subTest(case=name):
                report = copy.deepcopy(original)
                change(report["rows"])
                with self.assertRaises(ValueError):
                    check(report)


if __name__ == "__main__":
    unittest.main()
