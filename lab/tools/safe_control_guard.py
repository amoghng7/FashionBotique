#!/usr/bin/env python3
"""Safe-control hash guard (FND-008).

Verifies that every safe-twin file registered in scenarios.json matches its recorded
SHA-256 hash so unrelated generated patches are caught immediately.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_safe_controls(repo_root: Path, registry_path: Path, acknowledged_ids: set[str] | None = None) -> dict:
    acknowledged = acknowledged_ids or set()
    data = json.loads(registry_path.read_text(encoding="utf-8"))
    checked = 0
    unauthorized: list[dict] = []
    acknowledged_changes: list[dict] = []
    missing: list[dict] = []

    for scenario in data.get("scenarios", []):
        if not scenario.get("safeTwin"):
            continue
        safe_paths = scenario.get("paths", {}).get("safe", [])
        expected = scenario.get("safeTwinHash")
        if not safe_paths:
            continue
        checked += 1
        h = hashlib.sha256()
        missing_files = []
        for rel in sorted(safe_paths):
            full = repo_root / rel
            if not full.exists():
                missing_files.append(rel)
            else:
                h.update(rel.encode("utf-8"))
                h.update(b"\0")
                h.update(sha256_file(full).encode("ascii"))
                h.update(b"\n")
        if missing_files:
            missing.append({"id": scenario["id"], "files": missing_files})
            continue
        actual = h.hexdigest()
        if actual != expected:
            rec = {"id": scenario["id"], "files": safe_paths, "expectedHash": expected, "actualHash": actual}
            if scenario["id"] in acknowledged:
                acknowledged_changes.append(rec)
            else:
                unauthorized.append(rec)

    passed = (len(unauthorized) == 0) and (len(missing) == 0)
    return {
        "passed": passed,
        "checked": checked,
        "unauthorizedChanges": unauthorized,
        "acknowledgedChanges": acknowledged_changes,
        "missingFiles": missing,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify safe-twin file hashes against the registry")
    parser.add_argument("--repo-root", default=str(REPO_ROOT))
    parser.add_argument("--registry", default=str(REPO_ROOT / "lab/registry/scenarios.json"))
    parser.add_argument("--acknowledge", default="", help="Comma-separated scenario IDs with authorized safe-twin edits")
    parser.add_argument("--json-out", default="")
    args = parser.parse_args()

    ack = {x.strip() for x in args.acknowledge.split(",") if x.strip()}
    report = verify_safe_controls(Path(args.repo_root), Path(args.registry), ack)

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if not report["passed"]:
        print(f"[FAIL] safe-control-guard: unauthorized={len(report['unauthorizedChanges'])} missing={len(report['missingFiles'])}", file=sys.stderr)
        for item in report["unauthorizedChanges"]:
            print(f"  - {item['id']}: {item['files']} hash mismatch ({item['expectedHash']} != {item['actualHash']})", file=sys.stderr)
        for item in report["missingFiles"]:
            print(f"  - {item['id']}: missing {item['files']}", file=sys.stderr)
        return 1

    print(f"[PASS] safe-control-guard: checked={report['checked']} unauthorized=0 missing=0 acknowledged={len(report['acknowledgedChanges'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
