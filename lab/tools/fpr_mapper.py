#!/usr/bin/env python3
"""Fortify FPR (audit.fvdl / audit.xml) parser and scenario mapper (FND-010).

Maps actual category, instance ID, analyzer, source/sink trace endpoints, audit tags,
and remediation availability to scenario IDs using normalized file paths rather than
fragile line numbers. Supports multiple findings per scenario and append-only history.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _local_name(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def _find_child(elem: ET.Element, name: str) -> ET.Element | None:
    for child in elem:
        if _local_name(child.tag) == name:
            return child
    return None


def _findall_descendants(elem: ET.Element, name: str) -> list[ET.Element]:
    return [node for node in elem.iter() if _local_name(node.tag) == name]


def _text(elem: ET.Element | None) -> str:
    return (elem.text or "").strip() if elem is not None else ""


def parse_audit_tags(zf: zipfile.ZipFile) -> dict[str, dict]:
    tags: dict[str, dict] = {}
    if "audit.xml" not in zf.namelist():
        return tags
    root = ET.fromstring(zf.read("audit.xml"))
    for issue in _findall_descendants(root, "Issue"):
        iid = issue.attrib.get("instanceId", "")
        if not iid:
            continue
        audit_tag = None
        remediation_offered = False
        remediation_id = None
        for tag in _findall_descendants(issue, "Tag"):
            name_el = _find_child(tag, "Name")
            val_el = _find_child(tag, "Value")
            if _text(name_el) == "Analysis":
                audit_tag = _text(val_el) or None
            if _text(name_el) == "RemediationId":
                val = _text(val_el)
                if val:
                    remediation_offered = True
                    remediation_id = val
        tags[iid] = {
            "auditTag": audit_tag,
            "remediationOffered": remediation_offered,
            "remediationId": remediation_id,
        }
    return tags


def parse_fpr(fpr_path: Path) -> tuple[str, list[dict]]:
    if not fpr_path.exists():
        raise FileNotFoundError(f"FPR file not found: {fpr_path}")
    if not zipfile.is_zipfile(fpr_path):
        raise ValueError(f"Input is not a valid FPR zip archive: {fpr_path}")

    fpr_sha = hashlib.sha256(fpr_path.read_bytes()).hexdigest()
    with zipfile.ZipFile(fpr_path, "r") as zf:
        if "audit.fvdl" not in zf.namelist():
            raise ValueError(f"FPR archive missing audit.fvdl: {fpr_path}")
        try:
            fvdl_root = ET.fromstring(zf.read("audit.fvdl"))
        except ET.ParseError as exc:
            raise ValueError(f"Malformed audit.fvdl XML in {fpr_path}: {exc}") from exc
        audit_tags = parse_audit_tags(zf)

    findings: list[dict] = []
    for vuln in _findall_descendants(fvdl_root, "Vulnerability"):
        class_info = _find_child(vuln, "ClassInfo")
        inst_info = _find_child(vuln, "InstanceInfo")
        analysis_info = _find_child(vuln, "AnalysisInfo")

        instance_id = _text(_find_child(inst_info, "InstanceID")) if inst_info is not None else ""
        analyzer = _text(_find_child(class_info, "AnalyzerName")) if class_info is not None else ""
        vtype = _text(_find_child(class_info, "Type")) if class_info is not None else ""
        subtype = _text(_find_child(class_info, "Subtype")) if class_info is not None else ""
        category = f"{vtype}: {subtype}" if subtype else vtype

        src_path = ""
        sink_path = ""
        src_desc = ""
        sink_desc = ""
        if analysis_info is not None:
            locs = _findall_descendants(analysis_info, "SourceLocation")
            if locs:
                sink_loc = locs[-1]
                src_loc = locs[0]
                src_path = src_loc.attrib.get("path", "").replace("\\", "/")
                sink_path = sink_loc.attrib.get("path", "").replace("\\", "/")
                src_desc = f"{src_path}:{src_loc.attrib.get('line', '?')}"
                sink_desc = f"{sink_path}:{sink_loc.attrib.get('line', '?')}"

        primary_path = sink_path or src_path
        meta = audit_tags.get(instance_id, {})
        findings.append(
            {
                "instanceId": instance_id,
                "category": category,
                "analyzer": analyzer,
                "path": primary_path,
                "source": src_desc,
                "sink": sink_desc,
                "auditTag": meta.get("auditTag"),
                "remediationOffered": bool(meta.get("remediationOffered", False)),
                "remediationId": meta.get("remediationId"),
            }
        )
    return fpr_sha, findings


def map_findings_to_scenarios(registry: dict, findings: list[dict], fpr_sha: str, existing_path: Path | None = None) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    mapped: dict[str, dict] = {}
    if existing_path and existing_path.exists():
        prev = json.loads(existing_path.read_text(encoding="utf-8"))
        mapped = prev.get("scenarios", {})

    path_index: list[tuple[str, str, str]] = []
    for scenario in registry.get("scenarios", []):
        sid = scenario["id"]
        for p in scenario.get("paths", {}).get("vulnerable", []):
            path_index.append((p.replace("\\", "/"), sid, "vulnerable"))
        for p in scenario.get("paths", {}).get("safe", []):
            path_index.append((p.replace("\\", "/"), sid, "safe"))
        mapped.setdefault(sid, {"findings": [], "safeTwinFindings": [], "history": []})

    unmapped: list[dict] = []
    for finding in findings:
        fpath = finding["path"]
        matched = False
        for reg_path, sid, role in path_index:
            if fpath == reg_path or fpath.endswith("/" + reg_path) or reg_path.endswith("/" + fpath):
                bucket = mapped[sid]["safeTwinFindings"] if role == "safe" else mapped[sid]["findings"]
                if not any(x["instanceId"] == finding["instanceId"] for x in bucket):
                    bucket.append({**finding, "pathRole": role})
                mapped[sid]["history"].append(
                    {
                        "timestamp": now,
                        "toolVersion": "fpr_mapper/1.0",
                        "event": "FINDING_MAPPED",
                        "detail": f"{finding['instanceId']} ({finding['category']}) mapped via {role} path (fpr={fpr_sha[:12]})",
                    }
                )
                matched = True
        if not matched:
            unmapped.append(finding)

    return {
        "updatedAt": now,
        "latestFprSha256": fpr_sha,
        "totalFindings": len(findings),
        "unmappedFindings": unmapped,
        "scenarios": mapped,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Map Fortify FPR findings to lab scenario IDs")
    parser.add_argument("--fpr", required=True, help="Path to .fpr archive")
    parser.add_argument("--registry", default=str(REPO_ROOT / "lab/registry/scenarios.json"))
    parser.add_argument("--out", default=str(REPO_ROOT / "lab/results/mapped-findings.json"))
    args = parser.parse_args()

    try:
        fpr_sha, findings = parse_fpr(Path(args.fpr))
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    registry = json.loads(Path(args.registry).read_text(encoding="utf-8"))
    out_path = Path(args.out)
    result = map_findings_to_scenarios(registry, findings, fpr_sha, out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"FPR MAPPED: findings={len(findings)} unmapped={len(result['unmappedFindings'])} -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
