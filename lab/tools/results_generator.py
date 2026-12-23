#!/usr/bin/env python3
"""Generate machine JSON and human Markdown trial results following plan/RESULTS_TEMPLATE.md (FND-013)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_report(
    registry_path: Path,
    baseline_path: Path | None = None,
    mapped_path: Path | None = None,
    safe_guard_path: Path | None = None,
) -> dict:
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    scenarios = registry.get("scenarios", [])
    baseline = json.loads(baseline_path.read_text(encoding="utf-8")) if baseline_path and baseline_path.exists() else None
    mapped = json.loads(mapped_path.read_text(encoding="utf-8")) if mapped_path and mapped_path.exists() else None
    safe_guard = json.loads(safe_guard_path.read_text(encoding="utf-8")) if safe_guard_path and safe_guard_path.exists() else None

    module_rows: dict[str, dict] = {}
    scenario_rows: list[dict] = []
    totals = {
        "registryGroups": len(scenarios),
        "detectedGroups": 0,
        "findingsMapped": 0,
        "safeTwinFindings": 0,
        "remediationOffered": 0,
        "untested": 0,
        "boundaries": 0,
    }

    for sc in scenarios:
        sid = sc["id"]
        mod = sc["module"]
        row = module_rows.setdefault(
            mod,
            {
                "module": mod,
                "registryGroups": 0,
                "detectedGroups": 0,
                "findingsMapped": 0,
                "safeTwinFindings": 0,
                "untested": 0,
                "boundaries": 0,
            },
        )
        row["registryGroups"] += 1

        sc_map = (mapped or {}).get("scenarios", {}).get(sid, {})
        findings = sc_map.get("findings", sc.get("actual", {}).get("findings", []))
        safe_findings = sc_map.get("safeTwinFindings", [])
        offered_count = sum(1 for f in findings if f.get("remediationOffered"))
        status = sc.get("actual", {}).get("status", "UNTESTED")
        boundary = sc.get("actual", {}).get("boundary")

        if findings:
            row["detectedGroups"] += 1
            totals["detectedGroups"] += 1
        row["findingsMapped"] += len(findings)
        totals["findingsMapped"] += len(findings)
        row["safeTwinFindings"] += len(safe_findings)
        totals["safeTwinFindings"] += len(safe_findings)
        totals["remediationOffered"] += offered_count
        if status == "UNTESTED" and not findings:
            row["untested"] += 1
            totals["untested"] += 1
        if status == "BOUNDARY" or boundary:
            row["boundaries"] += 1
            totals["boundaries"] += 1

        scenario_rows.append(
            {
                "id": sid,
                "module": mod,
                "priority": sc["priority"],
                "signal": sc["signal"],
                "status": status,
                "categories": sorted({f.get("category", "") for f in findings if f.get("category")}),
                "instanceIds": [f.get("instanceId", "") for f in findings if f.get("instanceId")],
                "auditTags": sorted({f.get("auditTag") or "Unaudited" for f in findings}) if findings else ["Unaudited"],
                "remediationOffered": offered_count,
                "safeTwinFindings": len(safe_findings),
                "boundary": boundary,
            }
        )

    return {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "registryVersion": registry.get("registryVersion"),
        "registrySha256": sha256_file(registry_path),
        "baselineGitCommit": (baseline or {}).get("git", {}).get("commit", "NOT_CAPTURED"),
        "environment": (baseline or {}).get("environment", {}),
        "manifests": (baseline or {}).get("manifests", {}),
        "safeControlGuard": safe_guard or {"passed": None, "note": "Not executed"},
        "totals": totals,
        "modules": [module_rows[k] for k in sorted(module_rows)],
        "scenarios": scenario_rows,
    }


def render_markdown(report: dict) -> str:
    env = report.get("environment", {})
    t = report["totals"]
    lines = [
        "# Fortify Aviator Remediation Trial Results",
        "",
        "## 1. Trial identity",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Generated at | `{report['generatedAt']}` |",
        f"| Baseline Git commit | `{report['baselineGitCommit']}` |",
        f"| Registry version / hash | `{report['registryVersion']} / {report['registrySha256'][:16]}...` |",
        f"| OS | `{env.get('os', 'UNKNOWN')}` |",
        f"| Java / javac | `{env.get('java', 'UNKNOWN')}` / `{env.get('javac', 'UNKNOWN')}` |",
        f"| Maven | `{env.get('maven', 'UNKNOWN')}` |",
        f"| sourceanalyzer | `{env.get('sourceanalyzer', 'NOT_INSTALLED')}` |",
        f"| fcli | `{env.get('fcli', 'NOT_INSTALLED')}` |",
        "",
        "## 2. Translation and detection summary",
        "",
        "| Module | Registry groups | Groups detected | Findings mapped | Safe-twin findings | Untested | Boundaries |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for m in report["modules"]:
        lines.append(
            f"| `{m['module']}` | {m['registryGroups']} | {m['detectedGroups']} | "
            f"{m['findingsMapped']} | {m['safeTwinFindings']} | {m['untested']} | {m['boundaries']} |"
        )
    lines.append(
        f"| **Total** | **{t['registryGroups']}** | **{t['detectedGroups']}** | "
        f"**{t['findingsMapped']}** | **{t['safeTwinFindings']}** | **{t['untested']}** | **{t['boundaries']}** |"
    )
    lines.extend(
        [
            "",
            "## 3. Scenario state table",
            "",
            "| Scenario | Module | Priority | Signal | Actual category / instance IDs | Audit | Offered | Safe-twin findings | Final state / boundary |",
            "|---|---|---|---|---|---|---:|---:|---|",
        ]
    )
    for sc in report["scenarios"]:
        cats = ", ".join(sc["categories"]) if sc["categories"] else "—"
        iids = ", ".join(sc["instanceIds"]) if sc["instanceIds"] else "—"
        audit = ", ".join(sc["auditTags"])
        state = sc["status"]
        if sc["boundary"]:
            state = f"{state} ({sc['boundary']['stage']}: {sc['boundary']['reason']})"
        lines.append(
            f"| `{sc['id']}` | `{sc['module']}` | {sc['priority']} | {sc['signal']} | "
            f"{cats} / {iids} | {audit} | {sc['remediationOffered']} | {sc['safeTwinFindings']} | {state} |"
        )

    sg = report.get("safeControlGuard", {})
    lines.extend(
        [
            "",
            "## 4. Safe-control guard & capability boundaries",
            "",
            f"- Safe-control guard passed: `{sg.get('passed')}`",
            f"- Unauthorized safe-twin changes: `{len(sg.get('unauthorizedChanges', []))}`",
            f"- Missing safe-twin files: `{len(sg.get('missingFiles', []))}`",
            "",
            "### Disabled / deferred module manifests",
            "",
        ]
    )
    for name, mf in sorted(report.get("manifests", {}).items()):
        if not mf.get("enabled", True):
            lines.append(f"- `{name}`: SKIPPED — {mf.get('skipReason') or 'disabled'}")
    lines.extend(
        [
            "",
            "## 5. Final statement",
            "",
            "All Fortify scan, Aviator audit, remediation-offer, and re-scan states remain `UNTESTED` until executed with installed `sourceanalyzer` and `fcli` tools.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate reconciled JSON and Markdown trial reports")
    parser.add_argument("--registry", default=str(REPO_ROOT / "lab/registry/scenarios.json"))
    parser.add_argument("--baseline", default=str(REPO_ROOT / "lab/results/baseline.json"))
    parser.add_argument("--mapped", default=str(REPO_ROOT / "lab/results/mapped-findings.json"))
    parser.add_argument("--safe-guard", default=str(REPO_ROOT / "lab/results/safe-guard.json"))
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "lab/results"))
    args = parser.parse_args()

    report = build_report(
        Path(args.registry),
        Path(args.baseline) if args.baseline else None,
        Path(args.mapped) if args.mapped else None,
        Path(args.safe_guard) if args.safe_guard else None,
    )
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_out = out_dir / "report.json"
    md_out = out_dir / "report.md"
    json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_out.write_text(render_markdown(report), encoding="utf-8")
    print(f"REPORT GENERATED: {json_out} and {md_out} (groups={report['totals']['registryGroups']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
