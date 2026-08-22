"""
Standalone oracle verification against a local truth set.

Serves tests/fixtures over HTTP, then drives the real PPInjector to assert:
  - vuln_query.html       → CONFIRMED prototype pollution
  - vuln_hash.html        → CONFIRMED via hash injection
  - clean.html            → NOT confirmed, and NO xss_proof (despite a page alert)

Run: python tests/verify_oracle.py
Exit code 0 = all checks passed.
"""
from __future__ import annotations

import asyncio
import functools
import http.server
import threading
from pathlib import Path

from playwright.async_api import async_playwright

from moppscan.payloads.generator import Payload, new_canary
from moppscan.core.injector import PPInjector

FIXTURES = Path(__file__).parent / "fixtures"


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args, **kwargs):  # silence request logging
        pass


def _serve() -> tuple[str, http.server.HTTPServer]:
    handler = functools.partial(_QuietHandler, directory=str(FIXTURES))
    httpd = http.server.HTTPServer(("127.0.0.1", 0), handler)
    port = httpd.socket.getsockname()[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{port}", httpd


def _detection_payload(vector: str = "query") -> Payload:
    ck, cv = new_canary()
    return Payload(
        param=f"__proto__[{ck}]", value=cv, vector=vector, notation="bracket_proto",
        canary_key=ck, canary_value=cv, description="verifier detection payload",
    )


async def main() -> int:
    base, httpd = _serve()
    failures: list[str] = []
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            ctx = await browser.new_context()
            inj = PPInjector(context=ctx, timeout=15000, wait_after=0.8)

            # 1) vulnerable query page → must CONFIRM
            r = await inj.inject_query(f"{base}/vuln_query.html", _detection_payload("query"))
            print(f"[vuln_query] confirmed={r.confirmed} polluted={r.polluted} keys={r.polluted_keys}")
            if not r.confirmed:
                failures.append("vuln_query.html should be CONFIRMED but was not")

            # 2) clean page → must NOT confirm, and NO xss proof despite page alert()
            r = await inj.inject_query(f"{base}/clean.html", _detection_payload("query"))
            print(f"[clean]      confirmed={r.confirmed} polluted={r.polluted} "
                  f"xss_fired={r.xss_fired} xss_proof={r.xss_proof}")
            if r.confirmed:
                failures.append("clean.html FALSE POSITIVE: reported confirmed PP")
            if r.xss_proof:
                failures.append("clean.html FALSE POSITIVE: reported xss_proof from page alert()")

            # 3) vulnerable hash page → must CONFIRM via hash strategies
            results = await inj.inject_hash_all_strategies(
                f"{base}/vuln_hash.html", [_detection_payload("hash")]
            )
            hash_ok = any(x.confirmed for x in results)
            print(f"[vuln_hash]  confirmed={hash_ok} (strategies tried={len(results)})")
            if not hash_ok:
                failures.append("vuln_hash.html should be CONFIRMED via hash injection")

            await ctx.close()
            await browser.close()
    finally:
        httpd.shutdown()

    print("-" * 60)
    if failures:
        for f in failures:
            print("FAIL:", f)
        return 1
    print("ALL ORACLE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
