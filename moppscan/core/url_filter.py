"""
URL filter pipeline
-------------------
Turns a raw dump of URLs (gau / waymore / katana output, often tens of thousands
of lines) into a small, de-duplicated, live set worth spending a browser on.

Steps:
  1. Drop static assets by extension (.js/.css/.png/...).
  2. Collapse duplicates by (host, path, sorted-param-names) skeleton — so
     ?id=1 and ?id=2 count once (uro-style).
  3. Rank: URLs whose params/path match known PP-prone names first, then any
     parametrised URL, then param-less pages.
  4. Cap per host so one noisy host can't dominate the budget.
  5. (async) Liveness-validate survivors with cheap HTTP before browsing them.
"""
from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from urllib.parse import parse_qs, urlparse

import httpx

# Static/binary assets that can never carry a client-side PP sink.
_STATIC_EXT = frozenset({
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".avif", ".bmp", ".tiff", ".woff", ".woff2", ".ttf",
    ".eot", ".otf", ".mp4", ".webm", ".mp3", ".wav", ".ogg", ".avi", ".mov",
    ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z", ".doc", ".docx", ".xls",
    ".xlsx", ".ppt", ".pptx", ".swf", ".wasm",
})

# Parameter / path tokens commonly wired into deep-merge or config sinks.
_PP_PRONE = frozenset({
    "redirect", "redirect_uri", "redirecturl", "url", "next", "return",
    "returnurl", "callback", "cb", "jsonp", "config", "settings", "options",
    "opts", "data", "json", "params", "query", "q", "merge", "extend",
    "default", "defaults", "props", "state", "filter", "sort", "order",
    "template", "theme", "lang", "locale", "debug", "admin", "user", "proto",
})


@dataclass
class FilterStats:
    total_in:    int = 0
    after_static: int = 0
    after_dedup: int = 0
    after_cap:   int = 0
    live:        int | None = None  # set only if liveness validation ran

    def summary(self) -> str:
        s = (f"{self.total_in} in → {self.after_static} non-static → "
             f"{self.after_dedup} unique → {self.after_cap} after per-host cap")
        if self.live is not None:
            s += f" → {self.live} live"
        return s


def _skeleton(url: str) -> tuple[str, str, tuple[str, ...]]:
    p = urlparse(url)
    params = tuple(sorted(parse_qs(p.query, keep_blank_values=True).keys()))
    return (p.netloc, p.path.rstrip("/") or "/", params)


def _score(url: str) -> int:
    """Higher = more interesting. PP-prone params rank highest."""
    p = urlparse(url)
    params = set(parse_qs(p.query, keep_blank_values=True).keys())
    path_tokens = {t.lower() for t in p.path.split("/") if t}
    score = 0
    if params:
        score += 10
        if {pn.lower() for pn in params} & _PP_PRONE:
            score += 100
    if path_tokens & _PP_PRONE:
        score += 20
    if "#" in url:           # hash payloads are a prime PP vector
        score += 5
    return score


def filter_urls(
    urls: list[str],
    *,
    include_paramless: bool = True,
    max_per_host: int = 150,
) -> tuple[list[str], FilterStats]:
    """Static-filter, de-duplicate, rank and cap a URL list. No network I/O."""
    stats = FilterStats(total_in=len(urls))

    # 1) static filter
    non_static: list[str] = []
    for u in urls:
        ext = os.path.splitext(urlparse(u).path)[1].lower()
        if ext in _STATIC_EXT:
            continue
        non_static.append(u)
    stats.after_static = len(non_static)

    # 2) dedup by skeleton (keep first / highest-scoring representative)
    best: dict[tuple, str] = {}
    for u in non_static:
        skel = _skeleton(u)
        if not include_paramless and not skel[2]:
            continue
        if skel not in best or _score(u) > _score(best[skel]):
            best[skel] = u
    unique = list(best.values())
    stats.after_dedup = len(unique)

    # 3) rank by score (desc), stable on original order
    unique.sort(key=_score, reverse=True)

    # 4) per-host cap
    per_host: dict[str, int] = {}
    capped: list[str] = []
    for u in unique:
        host = urlparse(u).netloc
        if per_host.get(host, 0) >= max_per_host:
            continue
        per_host[host] = per_host.get(host, 0) + 1
        capped.append(u)
    stats.after_cap = len(capped)

    return capped, stats


async def validate_liveness(
    urls: list[str],
    *,
    concurrency: int = 20,
    timeout: float = 8.0,
    proxy: str | None = None,
    verify_ssl: bool = True,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    keep_statuses: tuple[int, ...] = tuple(range(200, 400)) + (401, 403),
) -> list[str]:
    """Keep only URLs that respond with an interesting status. Bounded concurrency."""
    sem = asyncio.Semaphore(concurrency)
    live: list[str] = []

    client_kwargs: dict = {
        "verify": verify_ssl,
        "follow_redirects": True,
        "timeout": timeout,
        "headers": headers or {},
        "cookies": cookies or {},
    }
    if proxy:
        client_kwargs["proxy"] = proxy

    async with httpx.AsyncClient(**client_kwargs) as client:
        async def check(u: str) -> None:
            async with sem:
                try:
                    r = await client.get(u)
                    if r.status_code in keep_statuses:
                        live.append(u)
                except Exception:
                    pass
        await asyncio.gather(*(check(u) for u in urls))

    # Preserve the ranked order from filter_urls
    order = {u: i for i, u in enumerate(urls)}
    live.sort(key=lambda u: order.get(u, 1 << 30))
    return live
