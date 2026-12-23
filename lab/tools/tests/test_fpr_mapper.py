import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS_DIR))
import fpr_mapper  # noqa: E402

SYNTHETIC_FVDL = """<?xml version="1.0" encoding="UTF-8"?>
<FVDL xmlns="xmlns://www.fortifysoftware.com/schema/fvdl" version="1.12">
  <Vulnerabilities>
    <Vulnerability>
      <ClassInfo>
        <AnalyzerName>dataflow</AnalyzerName>
        <Type>SQL Injection</Type>
      </ClassInfo>
      <InstanceInfo>
        <InstanceID>INST-001</InstanceID>
      </InstanceInfo>
      <AnalysisInfo>
        <Unified>
          <Trace>
            <Primary>
              <Entry><Node><SourceLocation path="lab/legacy/src/main/java/aviatorlab/injection/PreparedSqlService.java" line="22"/></Node></Entry>
              <Entry><Node><SourceLocation path="lab/legacy/src/main/java/aviatorlab/injection/PreparedSqlService.java" line="26"/></Node></Entry>
            </Primary>
          </Trace>
        </Unified>
      </AnalysisInfo>
    </Vulnerability>
    <Vulnerability>
      <ClassInfo>
        <AnalyzerName>dataflow</AnalyzerName>
        <Type>SQL Injection</Type>
      </ClassInfo>
      <InstanceInfo>
        <InstanceID>INST-002</InstanceID>
      </InstanceInfo>
      <AnalysisInfo>
        <Unified>
          <Trace>
            <Primary>
              <Entry><Node><SourceLocation path="prefix/lab/legacy/src/main/java/aviatorlab/injection/PreparedSqlService.java" line="99"/></Node></Entry>
            </Primary>
          </Trace>
        </Unified>
      </AnalysisInfo>
    </Vulnerability>
  </Vulnerabilities>
</FVDL>
"""

SYNTHETIC_AUDIT = """<?xml version="1.0" encoding="UTF-8"?>
<ProjectInfo>
  <IssueList>
    <Issue instanceId="INST-001">
      <Tag><Name>Analysis</Name><Value>Exploitable</Value></Tag>
      <Tag><Name>RemediationId</Name><Value>REM-101</Value></Tag>
    </Issue>
  </IssueList>
</ProjectInfo>
"""


class FprMapperTests(unittest.TestCase):
    def test_maps_multiple_findings_and_moved_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            fpr = Path(tmp) / "synthetic.fpr"
            with zipfile.ZipFile(fpr, "w") as zf:
                zf.writestr("audit.fvdl", SYNTHETIC_FVDL)
                zf.writestr("audit.xml", SYNTHETIC_AUDIT)

            fpr_sha, findings = fpr_mapper.parse_fpr(fpr)
            self.assertEqual(len(findings), 2)
            registry = {
                "scenarios": [
                    {
                        "id": "INJ-001",
                        "paths": {
                            "vulnerable": ["lab/legacy/src/main/java/aviatorlab/injection/PreparedSqlService.java"],
                            "safe": ["lab/legacy/src/main/java/aviatorlab/injection/PreparedSqlSafeControl.java"],
                        },
                    }
                ]
            }
            mapped = fpr_mapper.map_findings_to_scenarios(registry, findings, fpr_sha)
            inj = mapped["scenarios"]["INJ-001"]
            self.assertEqual(len(inj["findings"]), 2)
            self.assertEqual(inj["findings"][0]["remediationId"], "REM-101")
            self.assertTrue(inj["findings"][0]["remediationOffered"])
            self.assertEqual(len(inj["history"]), 2)
            self.assertEqual(mapped["unmappedFindings"], [])

    def test_rejects_invalid_and_missing_fpr(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.fpr"
            with self.assertRaises(FileNotFoundError):
                fpr_mapper.parse_fpr(missing)

            bad = Path(tmp) / "not-a-zip.fpr"
            bad.write_text("not an fpr", encoding="utf-8")
            with self.assertRaises(ValueError):
                fpr_mapper.parse_fpr(bad)


if __name__ == "__main__":
    unittest.main()
