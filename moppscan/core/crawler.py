"""
Crawler
-------
Playwright-based async crawler that:
  - Visits pages with full JS execution
  - Captures all loaded scripts (inline + external)
  - Extracts URL parameters, form inputs, and links
  - Applies stealth patches to evade basic bot detection
  - Records all XHR/Fetch/WebSocket endpoints for post-injection probing
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Awaitable, Callable
from urllib.parse import parse_qs, urljoin, urlparse, urlunparse

from playwright.async_api import Browser, BrowserContext, Page, Response, async_playwright

from moppscan.core.util import apply_context_routes, detect_waf as _detect_waf


# ── Config ────────────────────────────────────────────────────────────────────

@dataclass
class CrawlerConfig:
    max_depth:          int   = 3
    max_pages:          int   = 50
    timeout:            int   = 30_000   # ms
    headless:           bool  = True
    proxy:              str | None = None
    user_agent:         str   = ""
    stealth:            bool  = True
    rate_limit:         float = 0.3       # seconds between page loads
    same_origin:        bool  = True
    ignore_ssl:         bool  = False
    cookies:            list[dict] = field(default_factory=list)
    extra_headers:      dict[str, str] = field(default_factory=dict)
    storage_state:      str | None = None
    # Match the browser context's viewport/mobile emulation to whatever
    # user_agent claims (e.g. an iPhone UA on a 1280x720 desktop viewport is
    # itself an inconsistency some anti-bot checks key on). None means
    # Playwright's own default (1280x720, non-mobile, no touch) applies.
    viewport:           dict[str, int] | None = None
    is_mobile:          bool  = False
    has_touch:          bool  = False
    wait_until:         str   = "networkidle"
    # Preserve the target's security policy by default. Relaxed-policy research
    # must never be confused with an end-to-end exploit in the real environment.
    strip_csp:          bool  = False
    strip_xfo:          bool  = False
    # Block image/font/media requests — big speed/memory win, irrelevant to PP
    block_resources:    bool  = True
    # Browser engine: "chromium" | "firefox" | "webkit"
    browser_type:       str   = "chromium"
    request_guard:      Callable[[str, bool], Awaitable[None]] | None = None


# ── Result dataclass ──────────────────────────────────────────────────────────

@dataclass
class CrawlResult:
    url:             str
    status:          int
    title:           str               = ""
    scripts:         list[str]         = field(default_factory=list)   # external script URLs
    inline_scripts:  list[str]         = field(default_factory=list)   # inline JS content
    js_files:        list[str]         = field(default_factory=list)   # all JS responses seen
    links:           list[str]         = field(default_factory=list)
    params:          list[str]         = field(default_factory=list)   # URL query param names
    hash_present:    bool              = False
    forms:           list[dict]        = field(default_factory=list)
    xhr_endpoints:   list[str]         = field(default_factory=list)   # XHR/Fetch URLs captured
    websocket_urls:  list[str]         = field(default_factory=list)
    headers:         dict[str, str]    = field(default_factory=dict)
    waf_detected:    str | None        = None
    error:           str | None        = None


# WAF fingerprinting lives in moppscan.core.util.detect_waf (imported as _detect_waf).


# ── Stealth init script ────────────────────────────────────────────────────────

_STEALTH_SCRIPT = """
() => {
    // Hide webdriver flag
    Object.defineProperty(navigator, 'webdriver', { get: () => undefined });

    // Fake plugins
    Object.defineProperty(navigator, 'plugins', {
        get: () => [
            { name: 'Chrome PDF Plugin' },
            { name: 'Chrome PDF Viewer' },
            { name: 'Native Client' }
        ]
    });

    // Language
    Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });

    // chrome object
    if (!window.chrome) {
        window.chrome = {
            runtime: {},
            loadTimes: function() {},
            csi: function() {},
            app: {}
        };
    }

    // Permissions mock
    const _permQuery = navigator.permissions && navigator.permissions.query;
    if (_permQuery) {
        navigator.permissions.query = (p) =>
            p.name === 'notifications'
                ? Promise.resolve({ state: Notification.permission })
                : _permQuery.call(navigator.permissions, p);
    }

    // Canvas fingerprint noise
    const _toDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function(type) {
        if (type === 'image/png' && this.width === 220) {
            return 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==';
        }
        return _toDataURL.apply(this, arguments);
    };
}
"""


# ── Crawler ───────────────────────────────────────────────────────────────────

class PPCrawler:
    """Playwright-based crawler with stealth, WAF detection, and full JS execution."""

    def __init__(self, config: CrawlerConfig | None = None) -> None:
        self.config   = config or CrawlerConfig()
        self.visited:  set[str]        = set()
        self.results:  list[CrawlResult] = []
        self._pw      = None
        self._browser: Browser | None  = None
        self._ctx:     BrowserContext | None = None

    # ── Context manager ───────────────────────────────────────────────────────

    async def __aenter__(self) -> "PPCrawler":
        self._pw = await async_playwright().start()

        browser_type = self.config.browser_type.lower()

        # Chromium supports more launch args; Firefox/WebKit ignore unknown ones
        chromium_args = [
            "--no-sandbox",
            "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
        ] if browser_type == "chromium" else []

        launch_kwargs: dict = {
            "headless": self.config.headless,
            "args": chromium_args,
        }
        if self.config.proxy:
            launch_kwargs["proxy"] = {"server": self.config.proxy}

        try:
            launcher = getattr(self._pw, browser_type, None)
            if launcher is None:
                raise ValueError(f"Unknown browser type: {browser_type!r} — use chromium, firefox, or webkit")
            self._browser = await launcher.launch(**launch_kwargs)
        except Exception as exc:
            # Graceful fallback: if the requested browser isn't installed, use chromium
            import warnings
            warnings.warn(
                f"Browser '{browser_type}' unavailable ({exc}), falling back to chromium",
                RuntimeWarning, stacklevel=2,
            )
            self._browser = await self._pw.chromium.launch(
                headless=self.config.headless,
                args=chromium_args,
            )

        ctx_kwargs: dict = {
            "ignore_https_errors": self.config.ignore_ssl,
            "java_script_enabled": True,
            "extra_http_headers":  self.config.extra_headers,
        }
        if self.config.storage_state:
            ctx_kwargs["storage_state"] = self.config.storage_state
        if self.config.user_agent:
            ctx_kwargs["user_agent"] = self.config.user_agent
        if self.config.viewport is not None:
            ctx_kwargs["viewport"] = self.config.viewport
            ctx_kwargs["is_mobile"] = self.config.is_mobile
            ctx_kwargs["has_touch"] = self.config.has_touch

        self._ctx = await self._browser.new_context(**ctx_kwargs)

        if self.config.cookies:
            await self._ctx.add_cookies(self.config.cookies)

        if self.config.stealth:
            await self._ctx.add_init_script(_STEALTH_SCRIPT)

        # One combined route handler: block heavy resources (speed) and strip
        # CSP/XFO (so gadget scanning works on protected pages).
        await apply_context_routes(
            self._ctx,
            block_heavy=self.config.block_resources,
            strip_headers=(self.config.strip_csp or self.config.strip_xfo),
            request_guard=self.config.request_guard,
        )

        return self

    async def __aexit__(self, *_) -> None:
        if self._ctx:
            await self._ctx.close()
        if self._browser:
            await self._browser.close()
        if self._pw:
            await self._pw.stop()

    # ── Public API ─────────────────────────────────────────────────────────────

    async def crawl(self, start_url: str) -> list[CrawlResult]:
        """BFS crawl from start_url up to config.max_pages."""
        base_origin = urlparse(start_url).netloc
        queue: list[tuple[str, int]] = [(self._normalise(start_url), 0)]

        while queue and len(self.visited) < self.config.max_pages:
            url, depth = queue.pop(0)

            if url in self.visited:
                continue
            if depth > self.config.max_depth:
                continue
            if self.config.same_origin and urlparse(url).netloc != base_origin:
                continue

            self.visited.add(url)
            result = await self._visit(url)

            if result:
                self.results.append(result)
                for link in result.links:
                    full = urljoin(url, link)
                    full = self._normalise(full)
                    if full not in self.visited:
                        queue.append((full, depth + 1))

            await asyncio.sleep(self.config.rate_limit)

        return self.results

    async def visit_single(self, url: str) -> CrawlResult:
        """Visit a single URL and return its result (no link following)."""
        return await self._visit(url) or CrawlResult(url=url, status=0, error="visit failed")

    # ── Internal ──────────────────────────────────────────────────────────────

    async def _visit(self, url: str) -> CrawlResult | None:
        assert self._ctx is not None, "Use as async context manager"
        page = await self._ctx.new_page()
        result = CrawlResult(url=url, status=0)

        # Collect XHR/Fetch endpoints
        xhr_urls: list[str] = []
        ws_urls:  list[str] = []
        js_files: list[str] = []

        def on_request(req):
            rtype = req.resource_type
            if rtype in ("xhr", "fetch"):
                xhr_urls.append(req.url)
            elif rtype == "websocket":
                ws_urls.append(req.url)
            elif rtype == "script":
                js_files.append(req.url)

        page.on("request", on_request)

        try:
            response: Response | None = await page.goto(
                url,
                timeout=self.config.timeout,
                wait_until=self.config.wait_until,
            )

            if response:
                result.status  = response.status
                result.headers = dict(response.headers)
                result.waf_detected = _detect_waf(result.headers)

            # Title
            result.title = await page.title()

            # External <script src="…">
            result.scripts = await page.eval_on_selector_all(
                "script[src]", "els => els.map(e => e.src)"
            )

            # Inline scripts (truncated to 8 KB each)
            raw_inlines: list[str] = await page.eval_on_selector_all(
                "script:not([src])", "els => els.map(e => e.textContent || '')"
            )
            result.inline_scripts = [s[:8192] for s in raw_inlines if s.strip()]

            # Links
            raw_links: list[str] = await page.eval_on_selector_all(
                "a[href]", "els => els.map(e => e.getAttribute('href') || '')"
            )
            result.links = [
                l for l in raw_links
                if l and not l.startswith("#") and not l.lower().startswith("javascript:")
            ]

            # URL query param names
            parsed = urlparse(url)
            result.params = list(parse_qs(parsed.query).keys())
            result.hash_present = bool(parsed.fragment)

            # Forms
            result.forms = await page.evaluate("""
                () => Array.from(document.querySelectorAll('form')).map(f => ({
                    action: f.action || '',
                    method: (f.method || 'get').toLowerCase(),
                    inputs: Array.from(f.querySelectorAll('input,select,textarea')).map(i => ({
                        name:  i.name  || '',
                        type:  i.type  || 'text',
                        value: i.value || '',
                    }))
                }))
            """)

            result.xhr_endpoints  = list(set(xhr_urls))
            result.websocket_urls = list(set(ws_urls))
            result.js_files       = list(set(js_files))

        except Exception as exc:
            result.error = str(exc)

        finally:
            await page.close()

        return result

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _normalise(url: str) -> str:
        """Remove fragments, trailing slashes for dedup."""
        p = urlparse(url)
        return urlunparse(p._replace(fragment="")).rstrip("/")

    async def new_page(self) -> Page:
        """Return a fresh browser page (for injector use)."""
        assert self._ctx is not None
        return await self._ctx.new_page()

    @property
    def context(self) -> BrowserContext:
        assert self._ctx is not None
        return self._ctx
