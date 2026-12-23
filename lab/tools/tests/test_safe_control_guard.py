import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS_DIR))
import safe_control_guard  # noqa: E402


class SafeControlGuardTests(unittest.TestCase):
    def _setup_repo(self, root: Path, rel: str = "lab/safe/Control.java", content: str = "safe") -> Path:
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(content, encoding="utf-8")
        h = hashlib.sha256()
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(hashlib.sha256(f.read_bytes()).hexdigest().encode("ascii"))
        h.update(b"\n")
        reg = root / "scenarios.json"
        reg.write_text(
            json.dumps(
                {
                    "scenarios": [
                        {
                            "id": "INJ-001",
                            "safeTwin": True,
                            "safeTwinHash": h.hexdigest(),
                            "paths": {"safe": [rel]},
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        return reg

    def test_unchanged_safe_control_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = self._setup_repo(root)
            report = safe_control_guard.verify_safe_controls(root, reg)
            self.assertTrue(report["passed"])
            self.assertEqual(report["checked"], 1)

    def test_modified_safe_control_fails_unless_acknowledged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = self._setup_repo(root)
            (root / "lab/safe/Control.java").write_text("modified", encoding="utf-8")
            report = safe_control_guard.verify_safe_controls(root, reg)
            self.assertFalse(report["passed"])
            self.assertEqual(len(report["unauthorizedChanges"]), 1)

            ack_report = safe_control_guard.verify_safe_controls(root, reg, {"INJ-001"})
            self.assertTrue(ack_report["passed"])
            self.assertEqual(len(ack_report["acknowledgedChanges"]), 1)

    def test_missing_safe_control_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = self._setup_repo(root)
            (root / "lab/safe/Control.java").unlink()
            report = safe_control_guard.verify_safe_controls(root, reg)
            self.assertFalse(report["passed"])
            self.assertEqual(len(report["missingFiles"]), 1)


if __name__ == "__main__":
    unittest.main()
