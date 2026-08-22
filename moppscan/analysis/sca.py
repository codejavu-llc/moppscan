"""
SCA — passive prototype-pollution gadget detection via JavaScript fingerprinting
--------------------------------------------------------------------------------
Identifies the libraries (and versions) a page loads, then cross-references them
against the known PP gadget DB (gadgets.json) and vulnerable-parser DB
(pp_sources.json). No payloads are sent — this works behind WAFs that block
active `__proto__` probing, because it only reads the page's own JavaScript.

Two entry points (both share `analyze_urls`):
  • page mode      — fetch a page, extract <script src>, fingerprint each
  • bulk JS mode   — given thousands of .js URLs, prefilter by filename against
                     the known-vuln list, confirm live, extract version, confirm vuln

Fingerprinting uses, strongest first:
  1. URL/filename  (cdnjs/unpkg/jsdelivr embed versions; `jquery-3.4.1.min.js`)
  2. file content  (embedded version constants: `jQuery.fn.jquery="3.4.1"`, …)
"""
from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable
from urllib.parse import urljoin, urlparse

import httpx

_DATA = Path(__file__).parent.parent / "payloads"


# ── Version parsing & range matching ────────────────────────────────────────────

def _parse_version(v: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", v or "")
    return tuple(int(p) for p in parts[:4]) or (0,)


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    la = max(len(a), len(b))
    a = a + (0,) * (la - len(a))
    b = b + (0,) * (la - len(b))
    return (a > b) - (a < b)


def version_in_range(version: str | None, range_str: str) -> bool | None:
    """
    Does `version` fall in the gadget's affected `range_str`?
      True  = affected, False = not affected, None = undeterminable (version unknown).

    Supported range forms: 'all', '2.x' / '3.x', '<=4.17.15', '<4.17.21',
    '>=2.0.0 <2.0.13', exact '4.17.15'.
    """
    rng = (range_str or "").strip().lower()
    if rng in ("all", "*", ""):
        return True
    if version is None:
        return None  # library matched but version unknown — caller decides

    ver = _parse_version(version)

    # "2.x" / "3.x" major-only
    m = re.fullmatch(r"(\d+)\.x", rng)
    if m:
        return ver[0] == int(m.group(1))

    # one or more comparator tokens, all must hold
    tokens = re.findall(r"(<=|>=|<|>|==|=)?\s*v?(\d+(?:\.\d+){0,3})", rng)
    if not tokens:
        return None
    for op, num in tokens:
        target = _parse_version(num)
        c = _cmp(ver, target)
        op = op or "=="
        ok = ((op in ("<=",) and c <= 0) or (op == "<" and c < 0) or
              (op in (">=",) and c >= 0) or (op == ">" and c > 0) or
              (op in ("==", "=") and c == 0))
        if not ok:
            return False
    return True


# ── Fingerprint table ───────────────────────────────────────────────────────────
# token       : substring(s) in the JS filename used for the cheap first-pass filter
# url_version : regex to pull a version out of the URL
# marker      : regex that must appear in file content to confirm the library
# ver_content : regex(es) to pull the version out of file content
@dataclass
class Fingerprint:
    lib_id: str
    tokens: tuple[str, ...]
    url_version: str | None = None
    marker: str | None = None
    ver_content: tuple[str, ...] = ()
    require_version: bool = False   # only emit a finding when a version is resolved


FINGERPRINTS: list[Fingerprint] = [
    # jQuery's version lives in its banner comment (`jQuery v3.4.1`) or the fn object.
    # We require a resolved version so plugin files (which only *reference* jQuery and
    # carry unrelated version strings) don't produce garbage findings.
    Fingerprint("jquery", ("jquery",),
                r"jquery[.\-](?:core[.\-]|slim[.\-])?v?(\d+\.\d+\.\d+)",
                r"jQuery",
                (r"jQuery(?: JavaScript Library)? v(\d+\.\d+\.\d+)",
                 r"\.fn\.jquery\s*=\s*[\"'](\d+\.\d+\.\d+)",
                 r"\bjquery\s*:\s*[\"'](\d+\.\d+\.\d+)[\"']"),
                require_version=True),
    Fingerprint("lodash", ("lodash",),
                r"lodash[@.\-]?v?(\d+\.\d+\.\d+)",
                r"lodash", (r"(?:VERSION|version)\s*[:=]\s*[\"'](\d+\.\d+\.\d+)[\"']",)),
    Fingerprint("vue", ("vue",),
                r"vue[@.\-]?v?(\d+\.\d+\.\d+)",
                r"Vue", (r"version\s*[:=]\s*[\"'](\d+\.\d+\.\d+)[\"']",)),
    Fingerprint("dompurify", ("dompurify", "purify"),
                r"(?:dom)?purify[@.\-]?v?(\d+\.\d+\.\d+)",
                r"DOMPurify", (r"version\s*[:=]\s*[\"'](\d+\.\d+\.\d+)[\"']",)),
    Fingerprint("sanitize-html", ("sanitize-html", "sanitize.html"),
                r"sanitize-html[@.\-]?v?(\d+\.\d+\.\d+)", r"sanitizeHtml", ()),
    Fingerprint("js-xss", ("xss",),
                r"xss[@.\-]?v?(\d+\.\d+\.\d+)", r"filterXSS", ()),
    Fingerprint("knockout", ("knockout", "knockout-"),
                r"knockout[@.\-]?v?(\d+\.\d+\.\d+)",
                r"ko\.version|knockout", (r"version\s*[:=]\s*[\"'](\d+\.\d+\.\d+)[\"']",)),
    Fingerprint("marionette-backbone", ("backbone", "marionette"),
                r"backbone[@.\-]?v?(\d+\.\d+\.\d+)",
                r"Backbone", (r"VERSION\s*[:=]\s*[\"'](\d+\.\d+\.\d+)[\"']",)),
    Fingerprint("zepto", ("zepto",),
                r"zepto[@.\-]?v?(\d+\.\d+\.\d+)", r"Zepto", ()),
    Fingerprint("popper", ("popper",),
                r"popper[@.\-]?v?(\d+\.\d+\.\d+)", r"Popper", ()),
    Fingerprint("i18next", ("i18next",),
                r"i18next[@.\-]?v?(\d+\.\d+\.\d+)", r"i18next", ()),
    Fingerprint("google-closure", ("closure", "base.js"),
                None, r"goog\.provide|CLOSURE_", ()),
    # ── Vulnerable PP *source* parsers (pp_sources.json) ──
    Fingerprint("jquery-bbq", ("ba-bbq", "jquery.bbq", "bbq"),
                r"bbq[@.\-]?v?(\d+\.\d+\.\d+)", r"deparam|jQuery\.bbq", ()),
    Fingerprint("jquery-deparam", ("deparam",),
                r"deparam[@.\-]?v?(\d+\.\d+\.\d+)", r"deparam", ()),
    Fingerprint("jquery-query-object", ("jquery.query", "query-object"),
                None, r"\$\.query", ()),
    Fingerprint("jquery-sparkle", ("sparkle",), None, r"sparkle", ()),
    Fingerprint("backbone-query-parameters", ("backbone.queryparams", "query-parameters"),
                None, r"queryParams", ()),
    Fingerprint("mootools-more", ("mootools-more", "mootools.more"),
                r"mootools[.\-]?more[.\-]?v?(\d+\.\d+\.\d+)", r"MooTools\.More", ()),
    Fingerprint("purl", ("purl",), r"purl[@.\-]?v?(\d+\.\d+\.\d+)", r"purl|\$\.url", ()),
]

_SOURCE_IDS = {"jquery-bbq", "jquery-deparam", "jquery-query-object", "jquery-sparkle",
               "backbone-query-parameters", "mootools-more", "purl"}

# Most-specific first: source parsers (e.g. jquery-bbq) outrank the generic jquery,
# and longer filename tokens outrank shorter ones, so `jquery.ba-bbq.js` resolves to
# the vulnerable parser rather than plain jQuery.
_TOKEN_INDEX = sorted(
    [(t, fp) for fp in FINGERPRINTS for t in fp.tokens],
    key=lambda tf: (tf[1].lib_id in _SOURCE_IDS, len(tf[0])),
    reverse=True,
)


# ── Findings ────────────────────────────────────────────────────────────────────

@dataclass
class SCAFinding:
    js_url:      str
    library:     str
    version:     str | None
    gadget:      str            # gadget name or "vulnerable parser (CVE)"
    payload_param: str
    versions_range: str
    confidence:  str            # confirmed | heuristic | speculative
    reference:   str
    cve:         str | None
    is_source:   bool           # True = vulnerable PP source parser; False = gadget
    live:        bool | None = None
    evidence:    str = ""

    @property
    def severity(self) -> str:
        if self.confidence == "speculative":
            return "INFO"
        if self.is_source:                       # a vulnerable parser is directly exploitable
            return "HIGH" if self.version is not None else "MEDIUM"
        if self.version is None:                 # gadget lib present, version unknown
            return "MEDIUM"
        return "HIGH" if self.confidence == "confirmed" else "MEDIUM"


# ── Engine ──────────────────────────────────────────────────────────────────────

class SCAEngine:
    def __init__(self, *, include_speculative: bool = False,
                 include_unknown_version: bool = True,
                 verify_ssl: bool = True,
                 extra_headers: dict[str, str] | None = None,
                 cookies: dict[str, str] | None = None,
                 request_guard: Callable[[str], Awaitable[None]] | None = None) -> None:
        self._gadgets = json.loads((_DATA / "gadgets.json").read_text())
        self._sources = json.loads((_DATA / "pp_sources.json").read_text())
        self._gadgets_by_id = {g["id"]: g for g in self._gadgets}
        self._sources_by_id = {s["id"]: s for s in self._sources}
        self._include_speculative = include_speculative
        self._include_unknown_version = include_unknown_version
        self._verify_ssl = verify_ssl
        self._extra_headers = extra_headers or {}
        self._cookies = cookies or {}
        self._request_guard = request_guard

    def _client_kwargs(self, timeout: float, proxy: str | None) -> dict:
        kwargs: dict = {
            "verify": self._verify_ssl,
            "follow_redirects": True,
            "timeout": timeout,
            "headers": self._extra_headers,
            "cookies": self._cookies,
        }
        if proxy:
            kwargs["proxy"] = proxy
        if self._request_guard is not None:
            async def validate(request: httpx.Request) -> None:
                await self._request_guard(str(request.url))
            kwargs["event_hooks"] = {"request": [validate]}
        return kwargs

    # ---- fingerprinting -------------------------------------------------------

    @staticmethod
    def _filename(url: str) -> str:
        return urlparse(url).path.rsplit("/", 1)[-1].lower()

    @staticmethod
    def _cdn_version(url: str) -> str | None:
        # cdnjs: /ajax/libs/<lib>/<ver>/  · unpkg/jsdelivr: /<lib>@<ver>/
        m = re.search(r"/(?:ajax/libs/[\w.\-]+|npm/[\w.\-]+|[\w.\-]+)[@/](\d+\.\d+\.\d+)", url)
        return m.group(1) if m else None

    # jQuery plugins/extensions that share the "jquery" filename token but are NOT
    # jQuery core — they carry unrelated version strings and must not be matched.
    _JQUERY_NOT_CORE = ("jquery-ui", "jquery.ui", "jqueryui", "jquery-migrate",
                        "jquery.migrate", "jquery.validate", "jquery.mobile",
                        "jquery-mobile", "jquery.dataTables", "jquery.fancybox")

    @staticmethod
    def _plausible(version: str | None) -> str | None:
        """Reject implausible extractions (build numbers, dates) — keep major <= 20."""
        if not version:
            return version
        major = _parse_version(version)[0]
        return version if major <= 20 else None

    def identify_url(self, url: str) -> tuple[Fingerprint, str | None] | None:
        """Cheap, no-network: match by filename token, pull version from URL if present."""
        fn = self._filename(url)
        low = url.lower()
        for token, fp in _TOKEN_INDEX:
            if token in fn or token in low:
                # Don't mistake jQuery plugins (ui/migrate/validate/…) for jQuery core.
                if fp.lib_id == "jquery" and any(x in fn for x in self._JQUERY_NOT_CORE):
                    continue
                ver = None
                if fp.url_version:
                    m = re.search(fp.url_version, url, re.I)
                    if m:
                        ver = m.group(1)
                if ver is None:
                    ver = self._cdn_version(url)
                return fp, self._plausible(ver)
        return None

    def identify_content(self, fp: Fingerprint, text: str) -> str | None:
        """Confirm the library marker is present and extract a version from content."""
        if fp.marker and not re.search(fp.marker, text):
            return None  # filename matched but content doesn't confirm the lib
        for pat in fp.ver_content:
            m = re.search(pat, text)
            if m:
                return self._plausible(m.group(1)) or ""
        return ""  # marker confirmed but no version found ("" != None)

    # ---- cross-reference ------------------------------------------------------

    def _findings_for(self, js_url: str, lib_id: str, version: str | None,
                      live: bool | None) -> list[SCAFinding]:
        out: list[SCAFinding] = []

        # Vulnerable PP *source* parser?
        src = self._sources_by_id.get(lib_id)
        if src and not src.get("fixed", False):
            out.append(SCAFinding(
                js_url=js_url, library=src["library"], version=version,
                gadget=f"vulnerable parser ({src.get('cve', 'no CVE')})",
                payload_param=(src.get("payloads") or [{}])[0].get("param", "__proto__[x]"),
                versions_range="all", confidence="confirmed",
                reference=src.get("reference", ""),
                cve=src.get("cve"), is_source=True, live=live,
                evidence=f"{src['library']} is a known PP-vulnerable query parser",
            ))

        # Gadget library?
        gad = self._gadgets_by_id.get(lib_id)
        if gad:
            lib_conf = gad.get("confidence", "confirmed")
            ref = gad.get("reference", "")
            for g in gad.get("gadgets", []):
                conf = g.get("confidence", lib_conf)
                if conf == "speculative" and not self._include_speculative:
                    continue
                rng = g.get("versions", "all")
                match = version_in_range(version, rng)
                if match is False:
                    continue
                if match is None and not self._include_unknown_version:
                    continue
                out.append(SCAFinding(
                    js_url=js_url, library=gad["library"], version=version,
                    gadget=g.get("name", "gadget"),
                    payload_param=g.get("payload_param", ""),
                    versions_range=rng, confidence=conf, reference=ref,
                    cve=None, is_source=False, live=live,
                    evidence=(f"{gad['library']} "
                              + (f"v{version}" if version else "(version unknown)")
                              + f" matches gadget range '{rng}'"
                              + ("" if version else " — confirm version to upgrade severity")),
                ))
        return out

    # ---- public API -----------------------------------------------------------

    async def analyze_urls(self, urls: list[str], *, fetch: bool = True,
                           concurrency: int = 20, timeout: float = 12.0,
                           proxy: str | None = None) -> list[SCAFinding]:
        """
        Core path shared by page mode and bulk-JS mode.
          1. Prefilter URLs by filename → only those matching a known library.
          2. (fetch) GET each candidate, confirm live + library marker, extract version.
          3. Cross-reference the gadget/source DBs.
        """
        # 1) cheap prefilter
        candidates: list[tuple[str, Fingerprint, str | None]] = []
        for u in urls:
            hit = self.identify_url(u)
            if hit:
                candidates.append((u, hit[0], hit[1]))

        findings: list[SCAFinding] = []

        if not fetch:
            for u, fp, ver in candidates:
                if fp.require_version and not ver:
                    continue  # can't resolve a version without fetching — skip noisy libs
                findings += self._findings_for(u, fp.lib_id, ver, live=None)
            return findings

        # 2) confirm live + version from content (bounded concurrency)
        sem = asyncio.Semaphore(concurrency)
        ckwargs = self._client_kwargs(timeout, proxy)

        async with httpx.AsyncClient(**ckwargs) as client:
            async def one(u: str, fp: Fingerprint, url_ver: str | None):
                async with sem:
                    live = None
                    version = url_ver
                    try:
                        r = await client.get(u)
                        live = r.status_code == 200
                        if not live:
                            return []  # not live — nothing to confirm
                        content_ver = self.identify_content(fp, r.text)
                        if content_ver is None:
                            return []  # marker not confirmed — likely a filename collision
                        # Prefer the authoritative content version over a filename-derived
                        # one (plugin filenames carry misleading versions).
                        version = (content_ver or None) or url_ver
                        if fp.require_version and not version:
                            return []  # e.g. a jQuery plugin with no resolvable core version
                    except Exception:
                        live = False
                    return self._findings_for(u, fp.lib_id, version, live=live)

            results = await asyncio.gather(*(one(u, fp, v) for u, fp, v in candidates))
        for r in results:
            findings += r
        return findings

    async def analyze_page(self, page_url: str, *, concurrency: int = 20,
                           timeout: float = 12.0, proxy: str | None = None) -> list[SCAFinding]:
        """Fetch a page (no browser), extract <script src>, then analyze those URLs."""
        ckwargs = self._client_kwargs(timeout, proxy)
        async with httpx.AsyncClient(**ckwargs) as client:
            resp = await client.get(page_url)
            html = resp.text
        srcs = re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", html, re.I)
        resolved = [urljoin(page_url, s) for s in srcs]
        # Also fingerprint inline scripts for embedded version constants.
        findings = await self.analyze_urls(resolved, fetch=True, concurrency=concurrency,
                                           timeout=timeout, proxy=proxy)
        return findings

    async def analyze_pages(self, page_urls: list[str], *, concurrency: int = 20,
                            timeout: float = 12.0, proxy: str | None = None,
                            page_timeout: float = 25.0) -> list[SCAFinding]:
        """Fingerprint many page URLs concurrently (fast/light bulk passive sweep)."""
        sem = asyncio.Semaphore(concurrency)
        all_findings: list[SCAFinding] = []

        async def one(u: str):
            async with sem:
                try:
                    return await asyncio.wait_for(
                        self.analyze_page(u, concurrency=4, timeout=timeout, proxy=proxy),
                        timeout=page_timeout)
                except Exception:
                    return []

        for batch in await asyncio.gather(*(one(u) for u in page_urls)):
            all_findings += batch
        return all_findings
