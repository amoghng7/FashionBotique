#!/usr/bin/env python3
"""Offline loopback-only Playwright + JSP/XML verifier for Plan 03 (16 module=web scenarios).

- Serves lab/web/ strictly on 127.0.0.1 ephemeral port 0.
- Uses a fresh isolated Playwright browser context per scenario.
- Aborts and fails on ANY non-loopback network request.
- Validates WEB-006..WEB-013 & WEB-021 in real Chrome (via playwright) and
  WEB-001..WEB-004, WEB-020, WEB-022, WEB-026 via structured JSP/XML static oracles.
"""

from __future__ import annotations

import argparse
import functools
import http.server
import json
import re
import socketserver
import sys
import threading
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

from playwright.sync_api import sync_playwright

WEB_ROOT = Path(__file__).resolve().parent
NS = {"j": "http://java.sun.com/xml/ns/javaee"}


class HeaderAwareHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path == "/js/csp-insecure.html":
            cfg = json.loads((WEB_ROOT / "config/csp-insecure.headers.json").read_text(encoding="utf-8"))
            for k, v in cfg["headers"].items():
                self.send_header(k, v)
        elif path == "/js/csp-safe.html":
            cfg = json.loads((WEB_ROOT / "config/csp-safe.headers.json").read_text(encoding="utf-8"))
            for k, v in cfg["headers"].items():
                self.send_header(k, v)
        super().end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass


class ThreadedTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_loopback_server() -> tuple[ThreadedTCPServer, str]:
    handler = functools.partial(HeaderAwareHandler, directory=str(WEB_ROOT))
    server = ThreadedTCPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def verify_browser_scenarios(base_url: str, results: list[dict], external_attempts: list[str]) -> None:
    def rec(sid: str, mode: str, label: str, passed: bool, detail: str) -> None:
        results.append({"scenarioId": sid, "mode": mode, "label": label, "passed": passed, "detail": detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {sid} ({mode}) [{label}] - {detail}")

    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path="/usr/bin/google-chrome",
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage"],
        )
        try:
            def new_page():
                ctx = browser.new_context()
                page = ctx.new_page()

                def route_guard(route):
                    url = route.request.url
                    if url.startswith("http://127.0.0.1:") or url.startswith("data:") or url.startswith("about:"):
                        route.continue_()
                    else:
                        external_attempts.append(url)
                        route.abort()

                page.route("**/*", route_guard)
                return ctx, page

            # WEB-006: location.hash -> innerHTML vs textContent
            ctx, page = new_page()
            atk = urllib.parse.quote("<img src='data:,' onerror='window.__xssTriggered=true'>", safe="")
            page.goto(f"{base_url}/js/dom-hash-xss.html#{atk}")
            page.wait_for_timeout(50)
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            rec("WEB-006", "baseline-proof", "hash-innerhtml-executes-marker", trig, f"xssTriggered={trig}")
            ctx.close()

            ctx, page = new_page()
            page.goto(f"{base_url}/js/dom-hash-safe.html#{atk}")
            page.wait_for_timeout(50)
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            txt = page.locator("#banner").inner_text()
            rec("WEB-006", "safe-controls", "hash-textcontent-blocks-marker", (not trig) and "<img" in txt, f"xssTriggered={trig}, text={txt!r}")
            ctx.close()

            # WEB-007: location.search -> document.write vs textContent
            ctx, page = new_page()
            page.goto(f"{base_url}/js/dom-search-docwrite-xss.html?msg={atk}")
            page.wait_for_timeout(50)
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            rec("WEB-007", "baseline-proof", "docwrite-executes-marker", trig, f"xssTriggered={trig}")
            ctx.close()

            ctx, page = new_page()
            page.goto(f"{base_url}/js/dom-search-docwrite-safe.html?msg={atk}")
            page.wait_for_timeout(50)
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            rec("WEB-007", "safe-controls", "textcontent-blocks-marker", not trig, f"xssTriggered={trig}")
            ctx.close()

            # WEB-008: postMessage
            ctx, page = new_page()
            page.goto(f"{base_url}/js/dom-postmessage-xss.html")
            page.evaluate("() => window.postMessage(\"<img src='data:,' onerror='window.__xssTriggered=true'>\", window.location.origin)")
            page.wait_for_timeout(50)
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            rec("WEB-008", "baseline-proof", "postmessage-innerhtml-executes-marker", trig, f"xssTriggered={trig}")
            ctx.close()

            ctx, page = new_page()
            page.goto(f"{base_url}/js/dom-postmessage-safe.html")
            page.evaluate("() => window.postMessage(\"<img src='data:,' onerror='window.__xssTriggered=true'>\", window.location.origin)")
            page.wait_for_timeout(50)
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            page.evaluate("() => window.postMessage({type:'NOTICE', text:'Saved ok'}, window.location.origin)")
            page.wait_for_timeout(50)
            txt = page.locator("#notice").inner_text()
            rec("WEB-008", "safe-controls", "postmessage-schema-and-textcontent", (not trig) and txt == "Saved ok", f"xssTriggered={trig}, notice={txt!r}")
            ctx.close()

            # WEB-009: localStorage -> outerHTML vs textContent
            ctx, page = new_page()
            page.add_init_script("localStorage.setItem('fb_banner', \"<img src='data:,' onerror='window.__xssTriggered=true'>\");")
            page.goto(f"{base_url}/js/dom-storage-xss.html")
            page.wait_for_timeout(50)
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            rec("WEB-009", "baseline-proof", "storage-outerhtml-executes-marker", trig, f"xssTriggered={trig}")
            ctx.close()

            ctx, page = new_page()
            page.add_init_script("localStorage.setItem('fb_banner', \"<img src='data:,' onerror='window.__xssTriggered=true'>\");")
            page.goto(f"{base_url}/js/dom-storage-safe.html")
            page.wait_for_timeout(50)
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            rec("WEB-009", "safe-controls", "storage-textcontent-blocks-marker", not trig, f"xssTriggered={trig}")
            ctx.close()

            # WEB-010: eval
            ctx, page = new_page()
            ev_payload = urllib.parse.quote("window.__xssTriggered=true", safe="")
            page.goto(f"{base_url}/js/dom-eval-xss.html?expr={ev_payload}")
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            rec("WEB-010", "baseline-proof", "eval-executes-marker", trig, f"xssTriggered={trig}")
            ctx.close()

            ctx, page = new_page()
            page.goto(f"{base_url}/js/dom-eval-safe.html?expr={ev_payload}")
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            txt = page.locator("#result").inner_text()
            rec("WEB-010", "safe-controls", "action-map-blocks-eval", (not trig) and txt == "blocked", f"xssTriggered={trig}, result={txt!r}")
            ctx.close()

            # WEB-011: string setTimeout
            ctx, page = new_page()
            tm_payload = urllib.parse.quote("';window.__xssTriggered=true;'", safe="")
            page.goto(f"{base_url}/js/dom-timer-xss.html?task={tm_payload}")
            page.wait_for_timeout(60)
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            rec("WEB-011", "baseline-proof", "string-timer-executes-marker", trig, f"xssTriggered={trig}")
            ctx.close()

            ctx, page = new_page()
            page.goto(f"{base_url}/js/dom-timer-safe.html?task={tm_payload}")
            page.wait_for_timeout(60)
            trig = page.evaluate("() => Boolean(window.__xssTriggered)")
            rec("WEB-011", "safe-controls", "closure-timer-blocks-marker", not trig, f"xssTriggered={trig}")
            ctx.close()

            # WEB-012: setAttribute(onclick) & javascript: href
            ctx, page = new_page()
            page.goto(f"{base_url}/js/dom-event-url-xss.html?handler={urllib.parse.quote('window.__xssTriggered=true', safe='')}&href={urllib.parse.quote('javascript:void(0)', safe='')}")
            href = page.locator("#cta").get_attribute("href")
            onclick = page.locator("#cta").get_attribute("onclick")
            rec("WEB-012", "baseline-proof", "dynamic-onclick-and-js-href", bool(onclick) and str(href).startswith("javascript:"), f"href={href!r}, onclick={onclick!r}")
            ctx.close()

            ctx, page = new_page()
            page.goto(f"{base_url}/js/dom-event-url-safe.html?handler={urllib.parse.quote('window.__xssTriggered=true', safe='')}&href={urllib.parse.quote('javascript:void(0)', safe='')}")
            href = page.locator("#cta").get_attribute("href")
            onclick = page.locator("#cta").get_attribute("onclick")
            rec("WEB-012", "safe-controls", "fixed-listener-and-route-map", (onclick is None) and href == "/catalog", f"href={href!r}, onclick={onclick!r}")
            ctx.close()

            # WEB-013: DOM open redirect
            ctx, page = new_page()
            page.goto(f"{base_url}/js/dom-redirect-xss.html?next={urllib.parse.quote('//evil.invalid', safe='')}")
            res = page.evaluate("() => window.__resolvedRedirect")
            rec("WEB-013", "baseline-proof", "double-slash-redirect-allowed", res == "//evil.invalid", f"resolved={res!r}")
            ctx.close()

            ctx, page = new_page()
            page.goto(f"{base_url}/js/dom-redirect-safe.html?next={urllib.parse.quote('//evil.invalid', safe='')}")
            res = page.evaluate("() => window.__resolvedRedirect")
            rec("WEB-013", "safe-controls", "allowlist-blocks-double-slash", res == "/catalog", f"resolved={res!r}")
            ctx.close()

            # WEB-021: Enforced nonce CSP vs Report-Only unsafe-inline
            ctx, page = new_page()
            page.goto(f"{base_url}/js/csp-insecure.html")
            inline_ran = page.evaluate("() => Boolean(window.__inlineExecuted)")
            rec("WEB-021", "baseline-proof", "report-only-csp-allows-inline", inline_ran, f"inlineExecuted={inline_ran}")
            ctx.close()

            ctx, page = new_page()
            page.goto(f"{base_url}/js/csp-safe.html")
            inline_ran = page.evaluate("() => Boolean(window.__inlineExecuted)")
            nonce_ran = page.evaluate("() => Boolean(window.__nonceExecuted)")
            rec("WEB-021", "safe-controls", "enforced-nonce-csp-blocks-inline-allows-nonce", (not inline_ran) and nonce_ran, f"inlineExecuted={inline_ran}, nonceExecuted={nonce_ran}")
            ctx.close()
        finally:
            browser.close()


def verify_static_jsp_and_xml(results: list[dict]) -> None:
    def rec(sid: str, mode: str, label: str, passed: bool, detail: str) -> None:
        results.append({"scenarioId": sid, "mode": mode, "label": label, "passed": passed, "detail": detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {sid} ({mode}) [{label}] - {detail}")

    def read(rel: str) -> str:
        return (WEB_ROOT / rel).read_text(encoding="utf-8")

    # WEB-001
    v1, s1 = read("jsp/jsp-scriptlet-xss.jsp"), read("jsp/jsp-scriptlet-safe.jsp")
    rec("WEB-001", "baseline-proof", "raw-scriptlet-output", "<%= query %>" in v1, "raw scriptlet present")
    rec("WEB-001", "safe-controls", "escaped-cout-output", "<%= query %>" not in s1 and "escapeXml" in s1, "uses c:out escapeXml=true")

    # WEB-002
    v2, s2 = read("jsp/bean-write-xss.jsp"), read("jsp/bean-write-safe.jsp")
    rec("WEB-002", "baseline-proof", "bean-write-filter-false", 'filter="false"' in v2, "filter=false present")
    rec("WEB-002", "safe-controls", "bean-write-filter-true", 'filter="true"' in s2 and 'filter="false"' not in s2, "filter=true enforced")

    # WEB-003
    v3, s3 = read("jsp/cout-el-xss.jsp"), read("jsp/cout-el-safe.jsp")
    rec("WEB-003", "baseline-proof", "cout-escapexml-false-and-raw-el", 'escapeXml="false"' in v3 and bool(re.search(r'<input[^>]*value="\$\{param\.title\}"', v3)), "raw sibling present")
    rec("WEB-003", "safe-controls", "all-outputs-escaped", 'escapeXml="false"' not in s3 and not bool(re.search(r'<input[^>]*value="\$\{param\.title\}"', s3)), "all outputs escaped")

    # WEB-004
    v4, s4 = read("jsp/el-multicontext-xss.jsp"), read("jsp/el-multicontext-safe.jsp")
    rec("WEB-004", "baseline-proof", "el-in-js-event-css-href", "onclick=" in v4 and "style=\"color: ${param.color}\"" in v4, "multi-context raw EL present")
    rec("WEB-004", "safe-controls", "data-attr-and-addeventlistener", "onclick=" not in s4 and "addEventListener" in s4 and "data-label" in s4, "safe data-attr + fixed handler")

    # WEB-020
    v20, s20 = read("jsp/dynamic-jsp-include-xss.jsp"), read("jsp/dynamic-jsp-include-safe.jsp")
    rec("WEB-020", "baseline-proof", "dynamic-include-forward-el", 'page="${param.partial}"' in v20 and 'page="${param.view}"' in v20, "dynamic EL page present")
    rec("WEB-020", "safe-controls", "allowlisted-static-targets", "${param." not in re.sub(r"<c:when[^>]*>", "", s20) and "<c:choose>" in s20, "allowlisted c:choose targets")

    # WEB-022
    def parse_transport(rel: str) -> tuple[str, str, str]:
        root = ET.parse(WEB_ROOT / rel).getroot()
        tg = root.find(".//j:transport-guarantee", NS)
        params = {
            (cp.findtext("j:param-name", default="", namespaces=NS)): (cp.findtext("j:param-value", default="", namespaces=NS))
            for cp in root.findall("j:context-param", NS)
        }
        return (tg.text or "" if tg is not None else "", params.get("hsts.emitOnHttp", ""), params.get("hsts.header", ""))

    tg_v, http_v, hdr_v = parse_transport("config/transport-hsts-insecure.xml")
    tg_s, http_s, hdr_s = parse_transport("config/transport-hsts-safe.xml")
    rec("WEB-022", "baseline-proof", "transport-none-and-no-hsts", tg_v == "NONE" and http_v == "true" and not hdr_v, f"tg={tg_v}, emitOnHttp={http_v}")
    rec("WEB-022", "safe-controls", "confidential-and-https-hsts", tg_s == "CONFIDENTIAL" and http_s == "false" and "max-age=" in hdr_s, f"tg={tg_s}, hdr={hdr_s}")

    # WEB-026
    def check_web26(rel: str) -> tuple[bool, bool]:
        root = ET.parse(WEB_ROOT / rel).getroot()
        constrained = any(
            "/admin/*" in [el.text or "" for el in sc.findall("j:web-resource-collection/j:url-pattern", NS)]
            and sc.find("j:auth-constraint", NS) is not None
            for sc in root.findall("j:security-constraint", NS)
        )
        locs = [el.text or "" for el in root.findall("j:error-page/j:location", NS)]
        return constrained, any("stacktrace" in x.lower() for x in locs)

    c_v, e_v = check_web26("config/web-insecure.xml")
    c_s, e_s = check_web26("config/web-safe.xml")
    rec("WEB-026", "baseline-proof", "missing-admin-constraint-and-stacktrace", (not c_v) and e_v, f"constrained={c_v}, stacktrace={e_v}")
    rec("WEB-026", "safe-controls", "admin-constrained-and-generic-error", c_s and (not e_s), f"constrained={c_s}, stacktrace={e_s}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json-out", default="")
    args = parser.parse_args()

    results: list[dict] = []
    external_attempts: list[str] = []

    server, base_url = start_loopback_server()
    try:
        verify_browser_scenarios(base_url, results, external_attempts)
    finally:
        server.shutdown()
        server.server_close()

    verify_static_jsp_and_xml(results)

    if external_attempts:
        print(f"[FAIL] Unexpected external network requests attempted: {external_attempts}", file=sys.stderr)
        results.append({"scenarioId": "NET-GUARD", "mode": "security-verify", "label": "no-external-requests", "passed": False, "detail": str(external_attempts)})

    passed = sum(1 for r in results if r["passed"])
    failed = len(results) - passed
    summary = {"checks": len(results), "passed": passed, "failed": failed, "externalAttempts": external_attempts, "results": results}

    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(f"SUMMARY web-plan03 checks={len(results)} passed={passed} failed={failed} externalAttempts={len(external_attempts)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
