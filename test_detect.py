import unittest
from pathlib import Path

from detect import evaluate, load_events, replay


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
        default = evaluate(list(self.results.values()), FIXTURES / "labels.json")
        relaxed = evaluate(list(replay(self.history, self.events, 40)), FIXTURES / "labels.json")
        self.assertEqual(default["outcomes"], {
            "tp": ["s01", "s08"], "fp": [], "tn": ["s02", "s03", "s04", "s07", "s09"],
            "fn": ["s05", "s06"],
        })
        self.assertEqual(relaxed["outcomes"]["fp"], ["s03", "s04"])
        self.assertEqual(relaxed["outcomes"]["fn"], ["s06"])


if __name__ == "__main__":
    unittest.main()
