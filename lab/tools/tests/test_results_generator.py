import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS_DIR))
import results_generator  # noqa: E402


class ResultsGeneratorTests(unittest.TestCase):
    def test_reconciles_totals_and_preserves_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg = Path(tmp) / "scenarios.json"
            reg.write_text(
                json.dumps(
                    {
                        "registryVersion": "1.0.0",
                        "scenarios": [
                            {
                                "id": "INJ-001",
                                "module": "legacy",
                                "priority": "P0",
                                "signal": "S1",
                                "actual": {"status": "UNTESTED", "findings": [], "boundary": None, "history": []},
                            },
                            {
                                "id": "WEB-026",
                                "module": "web",
                                "priority": "P1",
                                "signal": "S2",
                                "actual": {
                                    "status": "BOUNDARY",
                                    "findings": [],
                                    "boundary": {"stage": "scan", "reason": "No SAST binary"},
                                    "history": [],
                                },
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            report = results_generator.build_report(reg)
            self.assertEqual(report["totals"]["registryGroups"], 2)
            self.assertEqual(report["totals"]["untested"], 1)
            self.assertEqual(report["totals"]["boundaries"], 1)
            md = results_generator.render_markdown(report)
            self.assertIn("WEB-026", md)
            self.assertIn("No SAST binary", md)
            self.assertIn("## 1. Trial identity", md)


if __name__ == "__main__":
    unittest.main()
