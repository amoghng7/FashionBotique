#!/usr/bin/env python3
"""Registry validator, deterministic fragment merger, and dispatcher checker (FND-003, FND-004).

Uses Python 3.12 standard library only (zero external packages).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REGISTRY_DIR = REPO_ROOT / "lab" / "registry"
SCHEMA_PATH = REGISTRY_DIR / "schema" / "scenario.schema.json"
MERGED_PATH = REGISTRY_DIR / "scenarios.json"
FRAGMENT_NAMES = [f"plan-0{i}.json" for i in range(2, 8)]

VALID_PLANS = {"plan-02", "plan-03", "plan-04", "plan-05", "plan-06", "plan-07"}
VALID_PRIORITIES = {"P0", "P1", "P2"}
VALID_SIGNALS = {"S1", "S2", "S3"}
VALID_MODULES = {"legacy", "jdk25", "frameworks", "web", "polyglot"}
VALID_STATUSES = {
    "UNTESTED",
    "IMPLEMENTED",
    "TRANSLATED",
    "DETECTED",
    "AUDITED",
    "REMEDIATION_OFFERED",
    "PREVIEWED",
    "APPLIED",
    "IDENTICAL",
    "SKIPPED",
    "FAILED",
    "COMPILES",
    "VERIFIED",
    "CLOSED",
    "BOUNDARY",
}
REQUIRED_TOP_KEYS = {
    "id",
    "title",
    "plan",
    "priority",
    "signal",
    "module",
    "paths",
    "entryPoint",
    "cwe",
    "sources",
    "propagation",
    "sinks",
    "risk",
    "safeTwin",
    "safeTwinHash",
    "proofMode",
    "verificationMode",
    "runtimeConstraints",
    "expected",
    "actual",
}
REQUIRED_EXPECTED_KEYS = {
    "fortifyCategoryHypothesis",
    "wrongFixTrap",
    "patchInvariant",
    "adversarialCases",
    "benignCases",
}
REQUIRED_ACTUAL_KEYS = {"status", "findings", "history"}
ADVANCED_STAGES_REQUIRING_FINDING = {"DETECTED", "AUDITED", "REMEDIATION_OFFERED", "PREVIEWED", "APPLIED", "CLOSED"}
ID_PATTERN = re.compile(r"^[A-Z]+-[0-9]{3}$")
CWE_PATTERN = re.compile(r"^CWE-[0-9]+$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_paths(repo_root: Path, rel_paths: list[str]) -> str:
    """Compute a deterministic combined SHA-256 hash across one or more safe-twin files."""
    h = hashlib.sha256()
    for rel in sorted(rel_paths):
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(sha256_file(repo_root / rel).encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def validate_rel_path(path_str: str, sid: str, field: str, errors: list[str]) -> None:
    if not isinstance(path_str, str) or not path_str.strip():
        errors.append(f"{sid}.{field}: must be a non-empty string")
        return
    if path_str.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", path_str):
        errors.append(f"{sid}.{field}: absolute path not allowed: {path_str}")
        return
    norm = path_str.replace("\\", "/")
    parts = norm.split("/")
    if ".." in parts:
        errors.append(f"{sid}.{field}: parent traversal '..' not allowed: {path_str}")
        return
    for forbidden in ("web/", "src/", "test/aviatordemo/", "lib/"):
        if norm.startswith(forbidden):
            errors.append(f"{sid}.{field}: deployable/frozen root path forbidden: {path_str}")
            return
    if not norm.startswith("lab/"):
        errors.append(f"{sid}.{field}: scenario path must reside under lab/: {path_str}")


def validate_entry(entry: dict, errors: list[str]) -> None:
    sid = entry.get("id", "<missing-id>") if isinstance(entry, dict) else "<non-object>"
    if not isinstance(entry, dict):
        errors.append(f"{sid}: scenario entry must be a JSON object")
        return

    missing = sorted(REQUIRED_TOP_KEYS - set(entry.keys()))
    if missing:
        errors.append(f"{sid}: missing required keys: {missing}")
    extra = sorted(set(entry.keys()) - REQUIRED_TOP_KEYS)
    if extra:
        errors.append(f"{sid}: unexpected keys: {extra}")

    if not isinstance(entry.get("id"), str) or not ID_PATTERN.match(entry["id"]):
        errors.append(f"{sid}.id: must match ^[A-Z]+-[0-9]{{3}}$")
    if entry.get("plan") not in VALID_PLANS:
        errors.append(f"{sid}.plan: unknown plan {entry.get('plan')!r}")
    if entry.get("priority") not in VALID_PRIORITIES:
        errors.append(f"{sid}.priority: invalid priority {entry.get('priority')!r}")
    if entry.get("signal") not in VALID_SIGNALS:
        errors.append(f"{sid}.signal: invalid signal {entry.get('signal')!r}")
    if entry.get("module") not in VALID_MODULES:
        errors.append(f"{sid}.module: invalid module {entry.get('module')!r}")

    paths = entry.get("paths")
    if not isinstance(paths, dict):
        errors.append(f"{sid}.paths: must be an object")
    else:
        vuln = paths.get("vulnerable")
        safe = paths.get("safe")
        if not isinstance(vuln, list) or not vuln:
            errors.append(f"{sid}.paths.vulnerable: must be a non-empty list")
        else:
            for idx, p in enumerate(vuln):
                validate_rel_path(p, sid, f"paths.vulnerable[{idx}]", errors)
        if not isinstance(safe, list):
            errors.append(f"{sid}.paths.safe: must be a list")
        else:
            if entry.get("safeTwin") is True and len(safe) == 0:
                errors.append(f"{sid}.paths.safe: safeTwin=true requires at least one safe file")
            for idx, p in enumerate(safe):
                validate_rel_path(p, sid, f"paths.safe[{idx}]", errors)

    cwe = entry.get("cwe")
    if not isinstance(cwe, list) or not cwe:
        errors.append(f"{sid}.cwe: must be a non-empty list")
    else:
        for c in cwe:
            if not isinstance(c, str) or not CWE_PATTERN.match(c):
                errors.append(f"{sid}.cwe: invalid CWE identifier {c!r}")

    expected = entry.get("expected")
    if not isinstance(expected, dict):
        errors.append(f"{sid}.expected: must be an object")
    else:
        missing_exp = sorted(REQUIRED_EXPECTED_KEYS - set(expected.keys()))
        if missing_exp:
            errors.append(f"{sid}.expected: missing keys {missing_exp}")
        for list_key in ("fortifyCategoryHypothesis", "adversarialCases", "benignCases"):
            val = expected.get(list_key)
            if not isinstance(val, list) or len(val) == 0:
                errors.append(f"{sid}.expected.{list_key}: must be a non-empty list")

    actual = entry.get("actual")
    if not isinstance(actual, dict):
        errors.append(f"{sid}.actual: must be an object")
    else:
        missing_act = sorted(REQUIRED_ACTUAL_KEYS - set(actual.keys()))
        if missing_act:
            errors.append(f"{sid}.actual: missing keys {missing_act}")
        status = actual.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"{sid}.actual.status: invalid status {status!r}")
        findings = actual.get("findings", [])
        if not isinstance(findings, list):
            errors.append(f"{sid}.actual.findings: must be a list")
            findings = []
        history = actual.get("history", [])
        if not isinstance(history, list):
            errors.append(f"{sid}.actual.history: must be a list")
            history = []
        boundary = actual.get("boundary")
        if status == "BOUNDARY" and (not isinstance(boundary, dict) or not boundary.get("stage") or not boundary.get("reason")):
            errors.append(f"{sid}.actual.boundary: BOUNDARY status requires stage and reason")
        if status in ADVANCED_STAGES_REQUIRING_FINDING and not findings and not boundary:
            errors.append(
                f"{sid}.actual.status: stage '{status}' requires mapped findings or an explicit boundary record"
            )
        if status == "CLOSED" and not history and not boundary:
            errors.append(f"{sid}.actual.history: CLOSED status requires append-only history or boundary record")


def load_fragments(registry_dir: Path) -> tuple[list[dict], list[str]]:
    errors: list[str] = []
    entries: list[dict] = []
    seen_ids: dict[str, str] = {}

    for frag_name in FRAGMENT_NAMES:
        frag_path = registry_dir / frag_name
        if not frag_path.exists():
            errors.append(f"Missing fragment file: {frag_name}")
            continue
        try:
            data = json.loads(frag_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{frag_name}: invalid JSON: {exc}")
            continue
        if not isinstance(data, list):
            errors.append(f"{frag_name}: root value must be a JSON array")
            continue
        expected_plan = frag_name.replace(".json", "")
        for item in data:
            validate_entry(item, errors)
            if isinstance(item, dict):
                sid = item.get("id")
                if item.get("plan") != expected_plan:
                    errors.append(f"{frag_name}: scenario {sid} declares plan {item.get('plan')!r}, expected {expected_plan!r}")
                if sid in seen_ids:
                    errors.append(f"{sid}: duplicate scenario ID found in {seen_ids[sid]} and {frag_name}")
                elif isinstance(sid, str):
                    seen_ids[sid] = frag_name
                entries.append(item)

    entries.sort(key=lambda e: e.get("id", ""))
    return entries, errors


def build_merged_document(entries: list[dict], schema_path: Path) -> dict:
    return {
        "_generated": "AUTO-GENERATED by lab/tools/registry_tool.py merge. Edit plan-02..07.json fragments instead.",
        "registryVersion": "1.0.0",
        "schemaSha256": sha256_file(schema_path),
        "scenarioCount": len(entries),
        "scenarios": entries,
    }


def extract_dispatcher_ids(java_file: Path) -> set[str]:
    text = java_file.read_text(encoding="utf-8")
    ids = set(re.findall(r'ids\.add\("([A-Z]+-[0-9]{3})"\)', text))
    ids.update(re.findall(r'\.register\(.*?"([A-Z]+-[0-9]{3})"', text))
    return ids


def cmd_validate(args: argparse.Namespace) -> int:
    registry_dir = Path(args.registry_dir)
    entries, errors = load_fragments(registry_dir)
    if errors:
        for err in errors:
            print(f"[ERROR] {err}", file=sys.stderr)
        print(f"VALIDATION FAILED: {len(errors)} error(s)", file=sys.stderr)
        return 1
    print(f"VALIDATION OK: {len(entries)} scenario(s) across {len(FRAGMENT_NAMES)} fragments")
    return 0


def cmd_merge(args: argparse.Namespace) -> int:
    registry_dir = Path(args.registry_dir)
    schema_path = Path(args.schema)
    out_path = Path(args.out)
    entries, errors = load_fragments(registry_dir)
    if errors:
        for err in errors:
            print(f"[ERROR] {err}", file=sys.stderr)
        return 1
    doc = build_merged_document(entries, schema_path)
    rendered = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if args.check:
        if not out_path.exists():
            print(f"[ERROR] Merged registry missing: {out_path}", file=sys.stderr)
            return 1
        existing = out_path.read_text(encoding="utf-8")
        if existing != rendered:
            print(f"[ERROR] Merged registry out of sync with fragments: {out_path}", file=sys.stderr)
            return 1
        print(f"MERGE CHECK OK: {out_path} matches fragments ({len(entries)} scenarios)")
        return 0
    out_path.write_text(rendered, encoding="utf-8")
    print(f"MERGED OK: wrote {len(entries)} scenario(s) to {out_path}")
    return 0


def cmd_check_dispatcher(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root)
    merged_path = Path(args.registry)
    data = json.loads(merged_path.read_text(encoding="utf-8"))
    scenarios = data["scenarios"]

    module_dispatchers = {
        "legacy": [repo_root / "lab/legacy/src/main/java/aviatorlab/LegacyScenarioDispatcher.java"],
        "jdk25": [repo_root / "lab/jdk25/src/main/java/aviatorlab/Jdk25ScenarioDispatcher.java"],
        "frameworks": [
            repo_root / "lab/frameworks/injection/src/main/java/aviatorlab/frameworks/injection/FrameworksInjectionDispatcher.java",
            repo_root / "lab/frameworks/web/src/main/java/aviatorlab/frameworks/web/FrameworksWebDispatcher.java",
            repo_root / "lab/frameworks/auth/src/main/java/aviatorlab/frameworks/auth/FrameworksAuthDispatcher.java",
            repo_root / "lab/frameworks/parsers/src/main/java/aviatorlab/frameworks/parsers/FrameworksParsersDispatcher.java",
        ],
    }
    errors: list[str] = []
    for mod, disp_paths in module_dispatchers.items():
        actual_ids: set[str] = set()
        found_any = False
        for disp_path in disp_paths:
            if not disp_path.exists():
                if mod == "frameworks":
                    continue
                errors.append(f"Missing dispatcher for module '{mod}': {disp_path}")
                continue
            found_any = True
            actual_ids.update(extract_dispatcher_ids(disp_path))
        if mod == "frameworks" and not found_any:
            continue
        expected_ids = {s["entryPoint"] for s in scenarios if s["module"] == mod}
        missing = sorted(expected_ids - actual_ids)
        extra = sorted(actual_ids - expected_ids)
        if missing:
            errors.append(f"{mod}: registry entry points missing from dispatcher: {missing}")
        if extra:
            errors.append(f"{mod}: dispatcher IDs missing from registry: {extra}")
    if errors:
        for err in errors:
            print(f"[ERROR] {err}", file=sys.stderr)
        return 1
    print("DISPATCHER CHECK OK: registry entry points match legacy, jdk25, and frameworks dispatchers")
    return 0


def cmd_update_safe_hash(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root)
    registry_dir = Path(args.registry_dir)
    updated = 0
    for frag_name in FRAGMENT_NAMES:
        frag_path = registry_dir / frag_name
        data = json.loads(frag_path.read_text(encoding="utf-8"))
        changed = False
        for entry in data:
            safe_paths = entry.get("paths", {}).get("safe", [])
            if entry.get("safeTwin") and safe_paths:
                digest = sha256_paths(repo_root, safe_paths)
                if entry.get("safeTwinHash") != digest:
                    entry["safeTwinHash"] = digest
                    changed = True
                    updated += 1
        if changed:
            frag_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"SAFE HASHES UPDATED: {updated} scenario(s)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="FashionBotique Aviator Lab Registry Tool")
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate plan-02..07.json fragments")
    p_val.add_argument("--registry-dir", default=str(REGISTRY_DIR))
    p_val.set_defaults(func=cmd_validate)

    p_merge = sub.add_parser("merge", help="Deterministically merge fragments into scenarios.json")
    p_merge.add_argument("--registry-dir", default=str(REGISTRY_DIR))
    p_merge.add_argument("--schema", default=str(SCHEMA_PATH))
    p_merge.add_argument("--out", default=str(MERGED_PATH))
    p_merge.add_argument("--check", action="store_true", help="Verify scenarios.json matches fragments without writing")
    p_merge.set_defaults(func=cmd_merge)

    p_disp = sub.add_parser("check-dispatcher", help="Verify registry entry points match Java dispatchers")
    p_disp.add_argument("--repo-root", default=str(REPO_ROOT))
    p_disp.add_argument("--registry", default=str(MERGED_PATH))
    p_disp.set_defaults(func=cmd_check_dispatcher)

    p_hash = sub.add_parser("update-safe-hash", help="Compute and update safeTwinHash across fragments")
    p_hash.add_argument("--repo-root", default=str(REPO_ROOT))
    p_hash.add_argument("--registry-dir", default=str(REGISTRY_DIR))
    p_hash.set_defaults(func=cmd_update_safe_hash)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
