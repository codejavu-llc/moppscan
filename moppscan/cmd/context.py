"""Shared CLI state: logger handle, global flags, small parsers."""

from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from moppscan.cmd.output import Logger
from moppscan.core.util import cookie_domain

log = Logger()

_DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)

_RANDOM_UAS = (
    _DEFAULT_UA,
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:125.0) Gecko/20100101 Firefox/125.0",
)


@dataclass
class GlobalOpts:
    concurrency: int = 10
    rate: float = 0.0
    timeout: int = 15
    insecure: bool = False
    proxy: str | None = None
    headers: list[str] = field(default_factory=list)
    cookies: list[str] = field(default_factory=list)
    user_agent: str = ""
    random_agent: bool = False
    quiet: bool = False
    output: str | None = None
    json: bool = False
    md: bool = False
    browser: str = "chromium"
    headless: bool = True
    storage_state: str | None = None
    request_guard: Callable[[str, bool], Awaitable[None]] | None = None

    def header_map(self) -> dict[str, str]:
        return parse_headers(self.headers)

    def ua(self) -> str:
        if self.random_agent:
            return random.choice(_RANDOM_UAS)
        # An empty value lets Playwright use the browser build's real User-Agent.
        # A frozen Chrome version makes scans easier to fingerprint and drifts out
        # of sync with the browser installed on the researcher's machine.
        return self.user_agent

    def timeout_ms(self) -> int:
        return max(1, self.timeout) * 1000

    def rate_delay(self) -> float:
        """Seconds between requests for engines that take a sleep, not an RPS cap."""
        if self.rate <= 0:
            return 0.0
        return max(0.0, self.concurrency / self.rate)


def parse_headers(raw: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for h in raw or []:
        if ":" in h:
            k, _, v = h.partition(":")
            out[k.strip()] = v.strip()
    return out


def cookies_for(raw: list[str] | None, url: str) -> list[dict]:
    extra: list[dict] = []
    for c in raw or []:
        if "=" in c:
            name, _, val = c.partition("=")
            extra.append({
                "name": name.strip(),
                "value": val,
                "domain": cookie_domain(url),
                "path": "/",
            })
    return extra


def cookie_map(raw: list[str] | None) -> dict[str, str]:
    """Convert repeated CLI name=value cookies for HTTP clients."""
    out: dict[str, str] = {}
    for item in raw or []:
        if "=" in item:
            name, _, value = item.partition("=")
            out[name.strip()] = value
    return out


def run_async(coro):
    """asyncio.run with a clean Ctrl+C."""
    try:
        return asyncio.run(coro)
    except KeyboardInterrupt:
        log.warn("interrupted")
        raise SystemExit(130) from None
