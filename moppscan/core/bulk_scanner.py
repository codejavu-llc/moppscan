"""
BulkScanner
-----------
Mass URL scanning engine for detecting prototype pollution across thousands of targets.

Design goals:
  - Speed: share a single browser context per worker, reuse pages
  - Low memory: no crawling, no gadget testing — PP detection only
  - Streaming output: results printed as they arrive, not buffered
  - Graceful: timeouts, WAF blocks, and errors don't crash the batch

Usage:
    scanner = BulkScanner(config)
    async for result in scanner.scan_urls(urls):
        print(result)
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import AsyncIterator, Awaitable, Callable
from urllib.parse import urlparse

from playwright.async_api import Browser, BrowserContext, async_playwright

from moppscan.core.util import apply_context_routes, detect_waf as _detect_waf, install_oracle
from moppscan.payloads.generator import new_canary

# Minimal PP detection payloads — only hash + query bracket notations.
# Full payload DB is too slow for mass scanning; these cover >95 % of real targets.
# {k} is filled with the canary key. Value is always the canary value.
_FAST_PAYLOADS: list[tuple[str, str]] = [
    # (vector, param-with-{k})
    # Hash-based: purl, jquery-bbq, jquery-deparam, arg.js
    ("hash", "__proto__[{k}]"),
    ("hash", "constructor[prototype][{k}]"),
    # Query-string based
    ("query", "__proto__[{k}]"),
    ("query", "constructor[prototype][{k}]"),
]


@dataclass
class BulkResult:
    url:           str
    status:        str         = "clean"   # "vuln" | "maybe" | "clean" | "error"
    confirmed_pp:  bool        = False
    polluted:      bool        = False
    poc_urls:      list[str]   = field(default_factory=list)
    polluted_keys: list[str]   = field(default_factory=list)
    libraries:     list[str]   = field(default_factory=list)
    waf:           str | None  = None
    error:         str | None  = None

    def to_tsv(self) -> str:
        poc = self.poc_urls[0] if self.poc_urls else ""
        libs = ",".join(self.libraries)
        # Collapse whitespace in every field so multi-line errors (e.g. Playwright
        # "Call log:" tracebacks) can't break the one-row-per-line TSV format.
        cells = [self.status.upper(), self.url, poc, libs, self.error or ""]
        cells = [" ".join(str(c).split()) for c in cells]
        return "\t".join(cells)

    def to_dict(self) -> dict:
        return {
            "url":          self.url,
            "status":       self.status,
            "confirmed_pp": self.confirmed_pp,
            "polluted":     self.polluted,
            "poc_urls":     self.poc_urls,
            "polluted_keys": self.polluted_keys,
            "libraries":    self.libraries,
            "waf":          self.waf,
            "error":        self.error,
        }


@dataclass
class BulkConfig:
    concurrency:    int   = 10        # parallel browser workers
    timeout:        int   = 12_000    # ms per page
    headless:       bool  = True
    proxy:          str | None = None
    ignore_ssl:     bool  = False
    # If True, stop testing a URL after first confirmed PP
    stop_on_first:  bool  = True
    # Detection does not need relaxed browser policy. Preserve target behavior.
    strip_csp:      bool  = False
    browser_type:   str   = "chromium"
    rate_limit:     float = 0.0       # seconds between requests (0 = max speed)
    # Process URLs in batches with a FRESH browser per batch. Caps state/memory
    # growth and isolates a Playwright driver crash to a single batch.
    batch_size:     int   = 250
    user_agent:     str   = ""
    extra_headers:  dict[str, str] = field(default_factory=dict)
    cookies:        list[str] = field(default_factory=list)
    storage_state:  str | None = None
    request_guard:  Callable[[str, bool], Awaitable[None]] | None = None


class BulkScanner:
    """
    Scans a list of URLs for prototype pollution using a pool of shared browser contexts.
    Streams BulkResult objects as soon as each URL is processed.
    """

    def __init__(self, config: BulkConfig | None = None) -> None:
        self.config = config or BulkConfig()

    async def scan_urls(self, urls: list[str]) -> AsyncIterator[BulkResult]:
        """
        Yield BulkResult for each URL. Processes URLs in batches, each with a fresh
        browser, so a Playwright driver crash (EPIPE on huge runs) costs at most one
        batch instead of the whole scan.
        """
        sem = asyncio.Semaphore(self.config.concurrency)
        bs = max(1, self.config.batch_size)
        for start in range(0, len(urls), bs):
            batch = urls[start:start + bs]
            async for result in self._scan_batch(batch, sem):
                yield result

    async def _scan_batch(self, urls: list[str], sem: asyncio.Semaphore) -> AsyncIterator[BulkResult]:
        """Scan one batch under a fresh browser; isolate crashes to this batch."""
        results: list[BulkResult] = []
        try:
            async with async_playwright() as pw:
                browser = await self._launch(pw)
                try:
                    n = min(self.config.concurrency, len(urls)) or 1
                    contexts = [await self._make_context(browser) for _ in range(n)]

                    async def worker(url: str, ctx: BrowserContext) -> BulkResult:
                        async with sem:
                            try:
                                r = await self._scan_one(url, ctx)
                            except Exception as exc:
                                r = BulkResult(url=url, status="error", error=str(exc)[:120])
                            if self.config.rate_limit > 0:
                                await asyncio.sleep(self.config.rate_limit)
                            return r

                    gathered = await asyncio.gather(
                        *(worker(u, contexts[i % n]) for i, u in enumerate(urls)),
                        return_exceptions=True,
                    )
                    for u, r in zip(urls, gathered):
                        results.append(r if isinstance(r, BulkResult)
                                       else BulkResult(url=u, status="error", error=str(r)[:120]))
                    for ctx in contexts:
                        try:
                            await ctx.close()
                        except Exception:
                            pass
                finally:
                    try:
                        await browser.close()
                    except Exception:
                        pass
        except Exception as exc:
            # Browser launch or driver-level failure: mark any unprocessed URLs as error.
            done = {r.url for r in results}
            for u in urls:
                if u not in done:
                    results.append(BulkResult(url=u, status="error",
                                              error=f"batch failure: {str(exc)[:80]}"))
        for r in results:
            yield r

    async def scan_urls_batch(self, urls: list[str]) -> list[BulkResult]:
        """Non-streaming version — returns all results when complete."""
        results = []
        async for r in self.scan_urls(urls):
            results.append(r)
        return results

    # ── Internal ──────────────────────────────────────────────────────────────

    async def _launch(self, pw) -> Browser:
        bt = self.config.browser_type.lower()
        chromium_args = [
            "--no-sandbox", "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
        ] if bt == "chromium" else []

        kwargs: dict = {"headless": self.config.headless, "args": chromium_args}
        if self.config.proxy:
            kwargs["proxy"] = {"server": self.config.proxy}

        try:
            launcher = getattr(pw, bt, None) or pw.chromium
            return await launcher.launch(**kwargs)
        except Exception:
            return await pw.chromium.launch(headless=self.config.headless, args=chromium_args)

    async def _make_context(self, browser: Browser) -> BrowserContext:
        kwargs: dict = {
            "ignore_https_errors": self.config.ignore_ssl,
            "extra_http_headers": self.config.extra_headers,
        }
        if self.config.user_agent:
            kwargs["user_agent"] = self.config.user_agent
        if self.config.storage_state:
            kwargs["storage_state"] = self.config.storage_state
        ctx = await browser.new_context(**kwargs)
        # Block heavy resources for speed while preserving security headers.
        await apply_context_routes(
            ctx,
            block_heavy=True,
            strip_headers=self.config.strip_csp,
            request_guard=self.config.request_guard,
        )
        return ctx

    async def _scan_one(self, url: str, ctx: BrowserContext) -> BulkResult:
        result = BulkResult(url=url)

        host = urlparse(url).hostname
        if host and self.config.cookies:
            browser_cookies = []
            for raw in self.config.cookies:
                if "=" not in raw:
                    continue
                name, _, value = raw.partition("=")
                browser_cookies.append({
                    "name": name.strip(),
                    "value": value,
                    "domain": host,
                    "path": "/",
                })
            if browser_cookies:
                await ctx.add_cookies(browser_cookies)

        # Test each payload until confirmed or exhausted
        for vector, param_tpl in _FAST_PAYLOADS:
            ck, cv = new_canary()
            param = param_tpl.format(k=ck)

            try:
                page = await ctx.new_page()
                try:
                    await install_oracle(page, ck, cv)

                    if vector == "hash":
                        nav_url = f"{url.split('#')[0]}#{param}={cv}"
                    else:
                        sep = "&" if "?" in url else "?"
                        nav_url = f"{url}{sep}{param}={cv}"

                    response = await page.goto(
                        nav_url,
                        timeout=self.config.timeout,
                        wait_until="domcontentloaded",
                    )

                    if response:
                        status = response.status
                        hdrs = dict(response.headers)
                        waf = _detect_waf(hdrs)
                        if waf:
                            result.waf = waf
                        if status in (403, 406, 429, 503):
                            result.status = "maybe"
                            result.error = f"WAF/blocked (HTTP {status})"
                            return result

                    await asyncio.sleep(0.6)

                    oracle = await page.evaluate(
                        "() => window.__pp_check ? window.__pp_check() : {}"
                    )

                    if oracle.get("confirmed"):
                        result.confirmed_pp  = True
                        result.polluted      = True
                        result.status        = "vuln"
                        result.polluted_keys = oracle.get("polluted_keys", [])
                        result.poc_urls.append(nav_url)

                        # Detect libraries while we have the page open
                        libs = await _probe_libraries(page)
                        result.libraries = libs

                        if self.config.stop_on_first:
                            return result

                finally:
                    await page.close()

            except asyncio.TimeoutError:
                result.error  = "timeout"
                result.status = "error"
                return result
            except Exception as exc:
                result.error  = str(exc)[:120]
                result.status = "error"
                return result

        if result.status == "clean" and result.polluted:
            result.status = "maybe"

        return result


# ── Helpers ──────────────────────────────────────────────────────────────────

async def _probe_libraries(page) -> list[str]:
    """Quick library fingerprint — returns list of detected library names."""
    try:
        raw = await page.evaluate("""
        () => {
            var libs = [];
            if (window.jQuery || window.$) libs.push('jquery/' + ((window.jQuery||window.$).fn&&(window.jQuery||window.$).fn.jquery||'?'));
            if (window.Vue)     libs.push('vue/' + (window.Vue.version||'?'));
            if (window._)       libs.push('lodash');
            if (window.Backbone) libs.push('backbone');
            if (window.purl || (window.jQuery && window.jQuery.url)) libs.push('purl');
            if (window.Arg)     libs.push('arg.js');
            if (window.Davis)   libs.push('davis.js');
            if (window.i18next) libs.push('i18next');
            return libs;
        }
        """)
        return raw if isinstance(raw, list) else []
    except Exception:
        return []


# ── File reader utility ───────────────────────────────────────────────────────

def read_url_file(path: str) -> list[str]:
    """
    Read a file of URLs (one per line).
    Skips blank lines and comment lines starting with #.
    Normalises: adds https:// if no scheme, strips trailing whitespace.
    """
    urls = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "://" not in line:
            line = "https://" + line
        urls.append(line)
    return urls
