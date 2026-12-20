import json
import subprocess
import sys
import unittest
from pathlib import Path

from detect import evaluate, load_events, load_labels, replay


FIXTURES = Path(__file__).parent / "fixtures"


class ReplayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.history = load_events(FIXTURES / "baseline.csv")
        cls.events = load_events(FIXTURES / "replay.csv")
        cls.results = {row["event_id"]: row for row in replay(cls.history, cls.events, 60)}

    def test_window_boundary_and_duplicate_evidence(self):
        self.assertEqual(self.results["s01"]["failure_evidence"], ["f01", "f02", "f03", "f04"])
        self.assertEqual(self.results["s04"]["failure_evidence"], [])

    def test_simultaneous_events_do_not_establish_order(self):
        self.assertEqual(self.results["s07"]["score"], 0)
        self.assertFalse(self.results["s07"]["profile_available"])

    def test_successful_account_must_be_a_target(self):
        self.assertEqual(self.results["s09"]["failure_evidence"], [])

    def test_rejects_overlapping_periods(self):
        with self.assertRaisesRegex(ValueError, "predate"):
            list(replay(self.events, self.events, 60))

    def test_labeled_results_at_two_thresholds(self):
        results = list(self.results.values())
        labels = load_labels(FIXTURES / "labels.json", results)
        default = evaluate(results, labels, 60)
        relaxed = evaluate(results, labels, 40)
        self.assertEqual(default["outcomes"], {
            "tp": ["s01", "s08"], "fp": [], "tn": ["s02", "s03", "s04", "s07", "s09"],
            "fn": ["s05", "s06"],
        })
        self.assertEqual(relaxed["outcomes"]["fp"], ["s03", "s04"])
        self.assertEqual(relaxed["outcomes"]["fn"], ["s06"])


class CommandLineTest(unittest.TestCase):
    def run_cli(self, *args, labeled=True):
        command = [sys.executable, "-B", "detect.py", "fixtures/baseline.csv", "fixtures/replay.csv"]
        if labeled:
            command.extend(("--labels", "fixtures/labels.json"))
        return subprocess.run(command + list(args), cwd=FIXTURES.parent, capture_output=True,
                              text=True, check=True).stdout

    def test_default_table_shows_alerts_and_metrics(self):
        report = self.run_cli()
        self.assertRegex(report, r"(?m)^s01\s+ayu\s+")
        self.assertRegex(report, r"(?m)^s08\s+eka\s+")
        self.assertNotRegex(report, r"(?m)^s05\s+eka\s+")
        self.assertIn("f01, f02, f03, f04", report)
        self.assertIn("100.0%", report)
        self.assertIn("50.0%", report)

    def test_json_comparison_uses_same_scores_at_every_threshold(self):
        output = json.loads(self.run_cli("--format", "json", "--compare-thresholds", "40", "85", "60"))
        self.assertEqual(len(output["sign_ins"]), 9)
        self.assertEqual([summary["threshold"] for summary in output["threshold_comparison"]],
                         [85, 60, 40])
        self.assertEqual(output["evaluation"]["outcomes"]["tp"], ["s01", "s08"])
        relaxed = output["threshold_comparison"][-1]
        self.assertEqual(relaxed["outcomes"]["fp"], ["s03", "s04"])
        self.assertAlmostEqual(relaxed["f1"], 2 / 3)
        self.assertAlmostEqual(relaxed["alerts_per_1000"], 5000 / 9)

    def test_unlabeled_replay_shows_alerts_without_metrics(self):
        report = self.run_cli(labeled=False)
        self.assertIn("Alert: 2", report)
        self.assertIn("Tambahkan --labels", report)
        self.assertNotIn("Evaluasi berdasarkan label", report)


if __name__ == "__main__":
    unittest.main()
