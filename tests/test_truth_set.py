"""
Regression gate: the canary oracle must confirm real PP and stay silent on a
clean page that legitimately extends Object.prototype and fires its own alert().

These are synchronous pytest functions that drive the async engines via
asyncio.run(), so no pytest-asyncio configuration is required.
"""
from __future__ import annotations

import asyncio
import functools
import http.server
import threading
from pathlib import Path

import pytest
from playwright.async_api import async_playwright

from moppscan.payloads.generator import Payload, new_canary
from moppscan.core.injector import PPInjector
from moppscan.core.bulk_scanner import BulkScanner, BulkConfig
from moppscan.core.sspp import SSPPScanner, SSPPConfig

FIXTURES = str((Path(__file__).parent / "fixtures").resolve())
_HAS_NODE = __import__("shutil").which("node") is not None


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a, **k):  # silence
        pass


def _serve():
    handler = functools.partial(_Quiet, directory=FIXTURES)
    httpd = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{httpd.socket.getsockname()[1]}", httpd


def _detection_payload(vector="query"):
    ck, cv = new_canary()
    return Payload(param=f"__proto__[{ck}]", value=cv, vector=vector,
                   notation="bracket_proto", canary_key=ck, canary_value=cv)


def _xss_payload(param: str, gadget_id: str, cv: str) -> Payload:
    return Payload(param=param, value=f"<img/src/onerror=alert('{cv}')>",
                   vector="query", notation="bracket_proto", canary_value=cv,
                   gadget_id=gadget_id, is_xss=True)


async def _run_injector_checks(base):
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True, args=["--no-sandbox"])
        ctx = await browser.new_context()
        inj = PPInjector(context=ctx, timeout=15000, wait_after=0.8)
        vuln = await inj.inject_query(f"{base}/vuln_query.html", _detection_payload())
        clean = await inj.inject_query(f"{base}/clean.html", _detection_payload())
        hashr = await inj.inject_hash_all_strategies(
            f"{base}/vuln_hash.html", [_detection_payload("hash")])
        await browser.close()
        return vuln, clean, hashr


async def _run_gadget_checks(base):
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True, args=["--no-sandbox"])
        ctx = await browser.new_context()
        inj = PPInjector(context=ctx, timeout=15000, wait_after=0.8)
        # Page-driven innerHTML gadget (fires on load)
        ih = await inj.inject_query(
            f"{base}/gadget_innerhtml.html",
            _xss_payload("__proto__[widgetHtml]", "generic", "mpvih0001"))
        # Library gadget requiring ACTIVE triggering (page never fires it itself)
        jqg = await inj.inject_query(
            f"{base}/gadget_jquery.html",
            _xss_payload("__proto__[context]", "jquery", "mpvjq0002"))
        # Clean page must not produce a proof for the same XSS payload
        cln = await inj.inject_query(
            f"{base}/clean.html",
            _xss_payload("__proto__[widgetHtml]", "generic", "mpvih0003"))
        # The vulnerable source is still provable, but a target CSP blocks the
        # inline event-handler impact. The scanner must preserve that defense.
        csp_source = await inj.inject_query(
            f"{base}/gadget_csp_blocked.html", _detection_payload())
        csp_impact = await inj.inject_query(
            f"{base}/gadget_csp_blocked.html",
            _xss_payload("__proto__[widgetHtml]", "generic", "mpvih0004"))
        await browser.close()
        return ih, jqg, cln, csp_source, csp_impact


def test_oracle_truth_set():
    base, httpd = _serve()
    try:
        vuln, clean, hashr = asyncio.run(_run_injector_checks(base))
    finally:
        httpd.shutdown()

    assert vuln.confirmed, "vuln_query must be CONFIRMED"
    assert not clean.confirmed, "clean page FALSE POSITIVE (confirmed)"
    assert not clean.xss_proof, "clean page FALSE POSITIVE (xss_proof from page alert)"
    assert any(r.confirmed for r in hashr), "vuln_hash must be CONFIRMED via hash injection"


def test_gadget_proof():
    base, httpd = _serve()
    try:
        ih, jqg, cln, csp_source, csp_impact = asyncio.run(_run_gadget_checks(base))
    finally:
        httpd.shutdown()

    assert ih.xss_proof and ih.severity == "CRITICAL", "innerHTML gadget must prove XSS"
    assert jqg.xss_proof and jqg.gadget_triggered, "jQuery gadget must prove via active trigger"
    assert not cln.xss_proof, "clean page must not produce a gadget proof"
    assert csp_source.confirmed, "CSP fixture must still prove the pollution source"
    assert not csp_impact.xss_proof, "target CSP must block the inline-handler impact"


def test_bulk_truth_set():
    base, httpd = _serve()

    async def run():
        sc = BulkScanner(BulkConfig(concurrency=3, timeout=10000))
        out = {}
        async for r in sc.scan_urls([f"{base}/vuln_query.html",
                                     f"{base}/clean.html",
                                     f"{base}/vuln_hash.html"]):
            out[r.url.split("/")[-1]] = r
        return out

    try:
        out = asyncio.run(run())
    finally:
        httpd.shutdown()

    assert out["vuln_query.html"].confirmed_pp
    assert out["vuln_hash.html"].confirmed_pp
    assert not out["clean.html"].confirmed_pp


# ── Server-side PP ──────────────────────────────────────────────────────────────

import re
import subprocess


def _start_sspp_server(mode: str):
    p = subprocess.Popen(
        ["node", str(Path(FIXTURES) / "sspp_server.js"), "0", mode],
        stdout=subprocess.PIPE, text=True,
    )
    port = int(re.search(r"PORT=(\d+)", p.stdout.readline()).group(1))
    return p, port


@pytest.mark.skipif(not _HAS_NODE, reason="node not available")
def test_sspp_status_oracle():
    p, port = _start_sspp_server("vuln")
    try:
        r = asyncio.run(SSPPScanner(SSPPConfig(timeout=8.0)).scan(f"http://127.0.0.1:{port}/"))
    finally:
        p.terminate()
    assert r.vulnerable, "vuln server should be flagged via SSPP status oracle"
    status = next((f for f in r.findings if f.technique == "status" and f.confirmed), None)
    assert status and status.reset_ok, "status oracle must confirm AND reset cleanly"


@pytest.mark.skipif(not _HAS_NODE, reason="node not available")
def test_sspp_safe_server_clean():
    p, port = _start_sspp_server("safe")
    try:
        r = asyncio.run(SSPPScanner(SSPPConfig(timeout=8.0)).scan(f"http://127.0.0.1:{port}/"))
    finally:
        p.terminate()
    assert not r.vulnerable, "safe server must not be flagged (no false positive)"


# ── Passive SCA (JS fingerprinting → gadget DB) ─────────────────────────────────

from moppscan.analysis.sca import SCAEngine, version_in_range


def test_semver_range_matcher():
    assert version_in_range("4.17.10", "<= 4.17.15") is True
    assert version_in_range("4.17.21", "<= 4.17.15") is False
    assert version_in_range("2.6.10", "2.x") is True
    assert version_in_range("3.0.0", "2.x") is False
    assert version_in_range("1.0.0", "all") is True
    assert version_in_range(None, "<= 4.17.15") is None   # unknown version
    assert version_in_range("2.0.5", ">=2.0.0 <2.0.13") is True


def test_sca_page_mode():
    base, httpd = _serve()
    try:
        findings = asyncio.run(SCAEngine().analyze_page(f"{base}/sca_page.html"))
    finally:
        httpd.shutdown()
    libs = {f.library for f in findings}
    # version-matched, confirmed gadgets should be HIGH
    assert any(f.library == "Lodash" and f.version == "4.17.10" and f.severity == "HIGH"
               for f in findings), "Lodash 4.17.10 gadget must be HIGH"
    assert any(f.library == "DOMPurify" and f.version == "2.0.8" for f in findings)
    assert "jQuery BBQ" in libs, "vulnerable parser jQuery BBQ must be flagged"
    # the version-less bundle must not produce a finding
    assert not any("app.bundle.js" in f.js_url for f in findings)


def test_sca_bulk_skips_dead():
    base, httpd = _serve()
    urls = [f"{base}/js/lodash.min.js",
            f"{base}/js/nonexistent-vue-2.6.10.min.js"]  # 404 → must be dropped
    try:
        findings = asyncio.run(SCAEngine().analyze_urls(urls, fetch=True))
    finally:
        httpd.shutdown()
    assert any(f.library == "Lodash" for f in findings)
    assert not any("nonexistent" in f.js_url for f in findings), "dead JS must be skipped"
