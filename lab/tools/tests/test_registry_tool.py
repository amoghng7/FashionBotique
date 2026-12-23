import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS_DIR))
import registry_tool  # noqa: E402


def sample_entry(sid="INJ-001", plan="plan-02"):
    return {
        "id": sid,
        "title": "Sample scenario",
        "plan": plan,
        "priority": "P0",
        "signal": "S1",
        "module": "legacy",
        "paths": {
            "vulnerable": ["lab/legacy/src/main/java/aviatorlab/injection/PreparedSqlService.java"],
            "safe": ["lab/legacy/src/main/java/aviatorlab/injection/PreparedSqlSafeControl.java"],
        },
        "entryPoint": sid,
        "cwe": ["CWE-89"],
        "sources": ["param"],
        "propagation": ["a -> b"],
        "sinks": ["prepareStatement"],
        "risk": "SQL injection",
        "safeTwin": True,
        "safeTwinHash": "abc123",
        "proofMode": "baseline-proof",
        "verificationMode": "security-verify",
        "runtimeConstraints": ["local-h2"],
        "expected": {
            "fortifyCategoryHypothesis": ["SQL Injection"],
            "wrongFixTrap": "concat before prepareStatement",
            "patchInvariant": "parameter binding",
            "adversarialCases": ["tautology"],
            "benignCases": ["normal name"],
        },
        "actual": {"status": "UNTESTED", "findings": [], "boundary": None, "history": []},
    }


class RegistryToolTests(unittest.TestCase):
    def _write_fragments(self, base: Path, overrides: dict[str, list]) -> None:
        for name in registry_tool.FRAGMENT_NAMES:
            (base / name).write_text(json.dumps(overrides.get(name, [])), encoding="utf-8")

    def test_valid_merge_is_sorted_and_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg = Path(tmp)
            self._write_fragments(
                reg,
                {
                    "plan-03.json": [sample_entry("WEB-006", "plan-03")],
                    "plan-02.json": [sample_entry("INJ-001", "plan-02")],
                },
            )
            entries, errors = registry_tool.load_fragments(reg)
            self.assertEqual(errors, [])
            self.assertEqual([e["id"] for e in entries], ["INJ-001", "WEB-006"])

    def test_rejects_duplicate_ids_across_fragments(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg = Path(tmp)
            self._write_fragments(
                reg,
                {
                    "plan-02.json": [sample_entry("INJ-001", "plan-02")],
                    "plan-03.json": [sample_entry("INJ-001", "plan-03")],
                },
            )
            _, errors = registry_tool.load_fragments(reg)
            self.assertTrue(any("duplicate scenario ID" in e for e in errors), errors)

    def test_rejects_unknown_plan_and_missing_safe_twin(self):
        entry = sample_entry()
        entry["plan"] = "plan-99"
        entry["paths"]["safe"] = []
        errors: list[str] = []
        registry_tool.validate_entry(entry, errors)
        self.assertTrue(any("unknown plan" in e for e in errors), errors)
        self.assertTrue(any("safeTwin=true requires at least one safe file" in e for e in errors), errors)

    def test_rejects_missing_benign_cases(self):
        entry = sample_entry()
        entry["expected"]["benignCases"] = []
        errors: list[str] = []
        registry_tool.validate_entry(entry, errors)
        self.assertTrue(any("benignCases" in e for e in errors), errors)

    def test_rejects_absolute_and_deployable_web_paths(self):
        entry = sample_entry()
        entry["paths"]["vulnerable"] = ["/etc/passwd", "web/login.jsp", "src/java/actionBeans/LoginAction.java"]
        errors: list[str] = []
        registry_tool.validate_entry(entry, errors)
        self.assertTrue(any("absolute path" in e for e in errors), errors)
        self.assertTrue(any("web/login.jsp" in e for e in errors), errors)
        self.assertTrue(any("LoginAction.java" in e for e in errors), errors)

    def test_rejects_skipped_workflow_stage_without_boundary(self):
        entry = copy.deepcopy(sample_entry())
        entry["actual"]["status"] = "APPLIED"
        errors: list[str] = []
        registry_tool.validate_entry(entry, errors)
        self.assertTrue(any("requires mapped findings or an explicit boundary" in e for e in errors), errors)

        entry["actual"]["boundary"] = {"stage": "scan", "reason": "No SAST tool in local VM"}
        errors = []
        registry_tool.validate_entry(entry, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
