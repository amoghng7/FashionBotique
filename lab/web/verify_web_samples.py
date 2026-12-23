#!/usr/bin/env python3
"""Offline verifier for FND-014 web and configuration samples (WEB-006, WEB-026).

Uses zero external network access. Executes inline JS inside a minimal Node.js VM
mock DOM sandbox and parses web XML descriptors with stdlib ElementTree.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent
NS = {"j": "http://java.sun.com/xml/ns/javaee"}


def extract_script(html_path: Path) -> str:
    text = html_path.read_text(encoding="utf-8")
    match = re.search(r"<script[^>]*>(.*?)</script>", text, flags=re.DOTALL | re.IGNORECASE)
    if not match:
        raise ValueError(f"No <script> tag found in {html_path}")
    return match.group(1)


def run_dom_sandbox(script: str, hash_value: str) -> dict:
    driver = r"""
import vm from 'node:vm';
const payload = JSON.parse(process.argv[1]);
const writes = [];
const banner = {
  _innerHTML: '',
  _textContent: '',
  set innerHTML(v) { writes.push({ sink: 'innerHTML', value: String(v) }); this._innerHTML = String(v); },
  get innerHTML() { return this._innerHTML; },
  set textContent(v) { writes.push({ sink: 'textContent', value: String(v) }); this._textContent = String(v); },
  get textContent() { return this._textContent; },
};
const sandbox = {
  window: { location: { hash: payload.hash } },
  document: { getElementById: (id) => (id === 'banner' ? banner : null) },
  decodeURIComponent,
};
vm.runInNewContext(payload.script, sandbox, { timeout: 1000 });
console.log(JSON.stringify({ writes, textContent: banner._textContent, innerHTML: banner._innerHTML }));
"""
    arg = json.dumps({"hash": hash_value, "script": script})
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", driver, arg],
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return json.loads(proc.stdout)


def check_descriptor(xml_path: Path) -> dict:
    tree = ET.parse(xml_path)
    root = tree.getroot()

    admin_constrained = False
    for sc in root.findall("j:security-constraint", NS):
        patterns = [el.text or "" for el in sc.findall("j:web-resource-collection/j:url-pattern", NS)]
        auth = sc.find("j:auth-constraint", NS)
        if "/admin/*" in patterns and auth is not None:
            roles = [el.text or "" for el in auth.findall("j:role-name", NS)]
            if "admin" in roles or len(roles) == 0:
                admin_constrained = True

    error_locations = [el.text or "" for el in root.findall("j:error-page/j:location", NS)]
    verbose_error = any("stacktrace" in loc.lower() or "detail" in loc.lower() for loc in error_locations)
    has_generic_error = any("generic" in loc.lower() for loc in error_locations)

    return {
        "adminConstrained": admin_constrained,
        "verboseError": verbose_error,
        "hasGenericError": has_generic_error,
        "errorLocations": error_locations,
    }


def main() -> int:
    results = []

    def record(name: str, passed: bool, detail: str) -> None:
        results.append({"check": name, "passed": passed, "detail": detail})
        tag = "PASS" if passed else "FAIL"
        print(f"[{tag}] {name} - {detail}")

    xss_script = extract_script(ROOT / "js" / "dom-hash-xss.html")
    safe_script = extract_script(ROOT / "js" / "dom-hash-safe.html")

    # WEB-006 baseline proof & benign & safe control
    attack_hash = "#%3Cimg%20src%3Dx%20onerror%3Dmarker()%3E"
    benign_hash = "#Summer%20Sale%20%26%20Silk%20Dresses"

    xss_attack = run_dom_sandbox(xss_script, attack_hash)
    record(
        "WEB-006:baseline-proof:innerHTML-sink",
        any(w["sink"] == "innerHTML" and "<img" in w["value"] for w in xss_attack["writes"]),
        f"writes={xss_attack['writes']}",
    )

    xss_benign = run_dom_sandbox(xss_script, benign_hash)
    record(
        "WEB-006:benign-regression:decoded-text",
        any(w["value"] == "Summer Sale & Silk Dresses" for w in xss_benign["writes"]),
        f"writes={xss_benign['writes']}",
    )

    safe_attack = run_dom_sandbox(safe_script, attack_hash)
    record(
        "WEB-006:safe-control:textContent-only",
        all(w["sink"] == "textContent" for w in safe_attack["writes"])
        and safe_attack["textContent"] == "<img src=x onerror=marker()>",
        f"writes={safe_attack['writes']}",
    )

    safe_benign = run_dom_sandbox(safe_script, benign_hash)
    record(
        "WEB-006:safe-control:benign-preserved",
        safe_benign["textContent"] == "Summer Sale & Silk Dresses",
        f"textContent={safe_benign['textContent']!r}",
    )

    # WEB-026 descriptor checks
    insecure_cfg = check_descriptor(ROOT / "config" / "web-insecure.xml")
    record(
        "WEB-026:baseline-proof:missing-constraint-and-verbose-error",
        (not insecure_cfg["adminConstrained"]) and insecure_cfg["verboseError"],
        str(insecure_cfg),
    )

    safe_cfg = check_descriptor(ROOT / "config" / "web-safe.xml")
    record(
        "WEB-026:safe-control:admin-constrained-and-generic-error",
        safe_cfg["adminConstrained"] and (not safe_cfg["verboseError"]) and safe_cfg["hasGenericError"],
        str(safe_cfg),
    )

    failed = sum(1 for r in results if not r["passed"])
    print(f"SUMMARY web-samples checks={len(results)} passed={len(results) - failed} failed={failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
