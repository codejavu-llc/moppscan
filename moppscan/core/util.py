"""
Shared utilities
----------------
Single source of truth for helpers that were previously duplicated across the
crawler, injector, bulk scanner, heuristic engine and CLI:

  - the pollution-oracle prelude (canary delivery),
  - heavy-resource blocking (images/fonts/media) for speed,
  - security-header stripping (CSP/XFO) for gadget scanning,
  - cookie-domain extraction,
  - WAF fingerprinting.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Awaitable, Callable
from urllib.parse import urlparse

from playwright.async_api import BrowserContext, Page, Route

_SCRIPTS_DIR = Path(__file__).parent.parent / "browser_scripts"
DETECT_SCRIPT: str = (_SCRIPTS_DIR / "detect_pollution.js").read_text()

# Resource types that never matter for PP detection — blocking them is a large
# bandwidth/memory/time win on real sites.
HEAVY_RESOURCE_TYPES = frozenset({"image", "media", "font"})


def oracle_prelude(canary_key: str, canary_value: str) -> str:
    """JS that publishes the per-payload canary for detect_pollution.js to read."""
    return "window.__pp_canary = " + json.dumps(
        {"key": canary_key, "value": canary_value}
    ) + ";"


async def install_oracle(page: Page, canary_key: str, canary_value: str) -> None:
    """Install the canary prelude + detection oracle before any page script runs."""
    await page.add_init_script(oracle_prelude(canary_key, canary_value))
    await page.add_init_script(DETECT_SCRIPT)


def cookie_domain(url: str) -> str:
    """Host portion of a URL with the port stripped — safe for Playwright cookies."""
    return urlparse(url).netloc.split(":")[0]


# ── WAF fingerprinting ────────────────────────────────────────────────────────

_WAF_SIGS: dict[str, str] = {
    "cf-ray":               "Cloudflare",
    "x-sucuri-id":          "Sucuri",
    "x-akamai-transformed": "Akamai",
    "x-cache":              "CloudFront/CDN",
    "x-amzn-requestid":     "AWS WAF",
    "x-iinfo":              "Imperva Incapsula",
    "x-datadome":           "DataDome",
}


def detect_waf(headers: dict[str, str]) -> str | None:
    """Best-effort WAF/CDN fingerprint from response headers."""
    lower = {k.lower(): str(v).lower() for k, v in headers.items()}
    for hdr, name in _WAF_SIGS.items():
        if hdr in lower:
            return name
    server = lower.get("server", "")
    for needle, name in (("cloudflare", "Cloudflare"), ("akamai", "Akamai"),
                         ("sucuri", "Sucuri"), ("incapsula", "Imperva Incapsula")):
        if needle in server:
            return name
    return None


_STRIP_HEADERS = (
    "content-security-policy",
    "content-security-policy-report-only",
    "x-frame-options",
    "x-content-type-options",
)


def make_route_handler(
    block_heavy: bool = True,
    strip_headers: bool = True,
    request_guard: Callable[[str, bool], Awaitable[None]] | None = None,
):
    """
    Build a single Playwright route handler that (optionally) aborts heavy
    resource requests and strips security headers. Combining both into one
    handler avoids the previous bug where two separate routes fought over the
    same request.
    """
    async def handler(route: Route) -> None:
        request = route.request
        if block_heavy and request.resource_type in HEAVY_RESOURCE_TYPES:
            try:
                await route.abort()
            except Exception:
                try:
                    await route.continue_()
                except Exception:
                    pass
            return

        if request_guard is not None:
            try:
                await request_guard(request.url, request.is_navigation_request())
            except Exception:
                await route.abort("blockedbyclient")
                return

        if not strip_headers:
            await route.continue_()
            return

        try:
            response = await route.fetch()
            headers = dict(response.headers)
            for h in _STRIP_HEADERS:
                headers.pop(h, None)
                headers.pop(h.title(), None)
            await route.fulfill(
                status=response.status, headers=headers, body=await response.body()
            )
        except Exception:
            try:
                await route.continue_()
            except Exception:
                pass

    return handler


async def apply_context_routes(
    ctx: BrowserContext,
    block_heavy: bool = True,
    strip_headers: bool = True,
    request_guard: Callable[[str, bool], Awaitable[None]] | None = None,
) -> None:
    """Register the combined route handler on a context, if any behaviour is enabled."""
    if block_heavy or strip_headers or request_guard is not None:
        await ctx.route(
            "**/*",
            make_route_handler(block_heavy, strip_headers, request_guard),
        )
