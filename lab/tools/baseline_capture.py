#!/usr/bin/env python3
"""Baseline snapshot capture tool (FND-009).

Records Git commit, tool/JDK/OS versions, scan manifests, source SHA-256 hashes,
frozen-baseline digests, and initial UNTESTED counts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def run_version(cmd: list[str]) -> str:
    if shutil.which(cmd[0]) is None:
        return "NOT_INSTALLED"
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        out = (proc.stdout or proc.stderr).strip()
        return out.splitlines()[0] if out else f"exit={proc.returncode}"
    except Exception as exc:
        return f"ERROR: {exc}"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_tree(repo_root: Path, rel_root: str) -> dict[str, str]:
    target = repo_root / rel_root
    hashes: dict[str, str] = {}
    if not target.exists():
        return hashes
    if target.is_file():
        hashes[rel_root] = sha256_file(target)
        return hashes
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if "target" in path.parts or "__pycache__" in path.parts:
            continue
        rel = path.relative_to(repo_root).as_posix()
        hashes[rel] = sha256_file(path)
    return hashes


def capture_baseline(repo_root: Path, registry_path: Path) -> dict:
    commit = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    dirty = bool(
        subprocess.run(
            ["git", "-C", str(repo_root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    )

    manifests = {}
    manifest_dir = repo_root / "lab" / "manifests"
    if manifest_dir.exists():
        for mf in sorted(manifest_dir.glob("*.scan.json")):
            manifests[mf.name] = json.loads(mf.read_text(encoding="utf-8"))

    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    status_counts: dict[str, int] = {}
    for s in registry.get("scenarios", []):
        st = s.get("actual", {}).get("status", "UNTESTED")
        status_counts[st] = status_counts.get(st, 0) + 1

    lab_hashes: dict[str, str] = {}
    for sub in ("lab/registry", "lab/manifests", "lab/legacy/src", "lab/jdk25/src", "lab/web", "lab/harness/src"):
        lab_hashes.update(hash_tree(repo_root, sub))

    frozen_hashes: dict[str, str] = {}
    for sub in ("src/java/aviatordemo", "test/aviatordemo", "web/WEB-INF/web.xml", "pom.xml"):
        frozen_hashes.update(hash_tree(repo_root, sub))

    return {
        "capturedAt": datetime.now(timezone.utc).isoformat(),
        "git": {"commit": commit, "dirty": dirty},
        "environment": {
            "os": platform.platform(),
            "python": run_version(["python3", "--version"]),
            "node": run_version(["node", "--version"]),
            "java": run_version(["java", "-version"]),
            "javac": run_version(["javac", "-version"]),
            "maven": run_version(["mvn", "-version"]),
            "sourceanalyzer": run_version(["sourceanalyzer", "-version"]),
            "fcli": run_version(["fcli", "--version"]),
        },
        "registry": {
            "version": registry.get("registryVersion"),
            "sha256": sha256_file(registry_path),
            "scenarioCount": len(registry.get("scenarios", [])),
            "statusCounts": status_counts,
        },
        "manifests": manifests,
        "commands": {
            "validate": "python3 lab/tools/registry_tool.py validate",
            "mergeCheck": "python3 lab/tools/registry_tool.py merge --check",
            "buildTest": "mvn -f lab/pom.xml test",
            "webSamples": "python3 lab/web/verify_web_samples.py",
        },
        "translationLogs": [],
        "sourceHashes": lab_hashes,
        "frozenBaselineHashes": frozen_hashes,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Capture reproducible lab baseline snapshot")
    parser.add_argument("--repo-root", default=str(REPO_ROOT))
    parser.add_argument("--registry", default=str(REPO_ROOT / "lab/registry/scenarios.json"))
    parser.add_argument("--out", default=str(REPO_ROOT / "lab/results/baseline.json"))
    args = parser.parse_args()

    snapshot = capture_baseline(Path(args.repo_root), Path(args.registry))
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    print(f"BASELINE CAPTURED: {out_path} (commit={snapshot['git']['commit'][:12]}, scenarios={snapshot['registry']['scenarioCount']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
