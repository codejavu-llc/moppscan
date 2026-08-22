"""
Heuristic Engine
----------------
Detects NOVEL and UNKNOWN prototype pollution patterns beyond the known database.

Techniques:
  1. Universal canary injection — fires ALL notation variants in ONE request and
     detects any unexpected key appearing on Object.prototype (catches unknown
     parsers) without the old 8-requests-per-URL cost.
  2. Taint-style analysis — tracks __proto__ / constructor.prototype appearances
     in JS source even when library names are unknown.
  3. Behaviour diffing — compares Object.prototype before and after page load to
     detect passive pollution (some sites pollute on load!).

Server-side PP is handled by the dedicated, safe SSPP engine (moppscan.core.sspp),
not by an unreliable response-timing oracle.
"""

from __future__ import annotations

import asyncio
import re
import urllib.parse
from dataclasses import dataclass, field

from playwright.async_api import BrowserContext

from moppscan.core.util import install_oracle
from moppscan.payloads.generator import new_canary

# Canonical notation variants probed together in a single navigation. Each maps a
# distinct landed key so a hit can be attributed back to the notation.
_UNIVERSAL_NOTATIONS = [
    "__proto__[{k}]",
    "__proto__.{k}",
    "constructor[prototype][{k}]",
    "constructor.prototype.{k}",
    "a[__proto__][{k}]",
    "__proto__[{k}]",  # numeric handled separately below
]


# ── Result dataclasses ────────────────────────────────────────────────────────

@dataclass
class HeuristicFinding:
    technique:    str
    description:  str
    severity:     str          # CRITICAL | HIGH | MEDIUM | INFO
    evidence:     str
    polluted_keys: list[str]   = field(default_factory=list)
    payload:      str          = ""
    novel:        bool         = False  # True = not in known database

@dataclass
class HeuristicResult:
    url:          str
    findings:     list[HeuristicFinding] = field(default_factory=list)
    passive_keys: list[str]              = field(default_factory=list)  # pre-existing pollution
    novel_sinks:  list[str]              = field(default_factory=list)  # unknown merge funcs found
    sspp_hint:    bool                   = False
    error:        str | None             = None

    @property
    def has_findings(self) -> bool:
        return bool(self.findings)

    @property
    def passive_pollution(self) -> bool:
        return bool(self.passive_keys)


# ── Heuristic engine ──────────────────────────────────────────────────────────

class HeuristicEngine:
    """
    Runs advanced heuristic checks to find PP patterns not in the database.
    """

    def __init__(
        self,
        context:      BrowserContext,
        timeout:      int   = 15_000,
        wait_after:   float = 1.5,
    ) -> None:
        self._ctx       = context
        self._timeout   = timeout
        self._wait      = wait_after

    # ── Public API ────────────────────────────────────────────────────────────

    async def analyse(self, base_url: str, sentinel: str) -> HeuristicResult:
        result = HeuristicResult(url=base_url)

        # Run all checks concurrently
        checks = await asyncio.gather(
            self._check_passive_pollution(base_url),
            self._universal_probe(base_url, sentinel),
            self._source_taint_scan(base_url),
            return_exceptions=True,
        )

        for check in checks:
            if isinstance(check, Exception):
                if result.error is None:
                    result.error = str(check)
                continue

            if isinstance(check, dict):
                tag = check.get("_tag")

                if tag == "passive":
                    result.passive_keys = check.get("keys", [])
                    if result.passive_keys:
                        result.findings.append(HeuristicFinding(
                            technique="passive_pollution",
                            description="Object.prototype already polluted on clean page load (no payload injected)",
                            severity="HIGH",
                            evidence=f"Pre-existing keys: {result.passive_keys}",
                            polluted_keys=result.passive_keys,
                            novel=True,
                        ))

                elif tag == "universal":
                    for notation, polluted_keys in check.get("hits", {}).items():
                        result.findings.append(HeuristicFinding(
                            technique="universal_probe",
                            description=f"Unknown PP source — notation '{notation}' polluted Object.prototype",
                            severity="HIGH",
                            evidence=f"Keys: {polluted_keys}",
                            polluted_keys=polluted_keys,
                            payload=notation,
                            novel=True,
                        ))

                elif tag == "source_taint":
                    for sink in check.get("novel_sinks", []):
                        result.novel_sinks.append(sink)
                        result.findings.append(HeuristicFinding(
                            technique="source_taint",
                            description=f"Novel potential PP sink found in inline script: {sink}",
                            severity="MEDIUM",
                            evidence=sink,
                            novel=True,
                        ))

        return result

    # ── Check 1: Passive pollution (clean load) ──────────────────────────────

    async def _check_passive_pollution(self, url: str) -> dict:
        page = await self._ctx.new_page()
        try:
            # Baseline: check proto keys BEFORE any injection
            baseline_script = """
                () => {
                    const SAFE_KEYS = new Set([
                        'constructor','hasOwnProperty','isPrototypeOf',
                        'propertyIsEnumerable','toString','toLocaleString',
                        'valueOf','__defineGetter__','__defineSetter__',
                        '__lookupGetter__','__lookupSetter__','__proto__'
                    ]);
                    return Object.getOwnPropertyNames(Object.prototype)
                        .filter(k => !SAFE_KEYS.has(k));
                }
            """
            await page.add_init_script(f"window.__baseline_check = {baseline_script.strip()}")
            await page.goto(url, timeout=self._timeout, wait_until="networkidle")
            await asyncio.sleep(self._wait)

            keys = await page.evaluate("window.__baseline_check ? window.__baseline_check() : []")
            return {"_tag": "passive", "keys": keys or []}

        except Exception as exc:
            return {"_tag": "passive", "keys": [], "error": str(exc)}
        finally:
            await page.close()

    # ── Check 2: Universal notation probe ────────────────────────────────────

    async def _universal_probe(self, base_url: str, sentinel: str) -> dict:
        """
        Fire ALL notation variants in a SINGLE navigation. Each notation uses a
        distinct landed key but a shared unique canary value, so one page load
        tells us (a) whether an unknown parser polluted Object.prototype and
        (b) which notation(s) succeeded — replacing the old 8-requests-per-URL.
        """
        ck_base, cv = new_canary()

        # Map each distinct landed key -> human-readable notation it came from.
        key_to_notation: dict[str, str] = {}
        params: list[str] = []
        for i, tpl in enumerate(_UNIVERSAL_NOTATIONS):
            key = f"{ck_base}{i}"
            key_to_notation[key] = tpl.format(k=key)
            params.append(urllib.parse.quote(tpl.format(k=key), safe="[].")
                          + "=" + urllib.parse.quote(cv))
        # Numeric Array.prototype index variant
        params.append(urllib.parse.quote("__proto__[7]", safe="[]") + "=" + urllib.parse.quote(cv))

        sep = "&" if "?" in base_url else "?"
        test_url = base_url + sep + "&".join(params)

        hits: dict[str, list[str]] = {}
        page = await self._ctx.new_page()
        try:
            # Value-scan canary (key unknown up front — multiple keys share the value)
            await install_oracle(page, "", cv)
            await page.goto(test_url, timeout=self._timeout, wait_until="networkidle")
            await asyncio.sleep(self._wait)
            oracle = await page.evaluate("() => window.__pp_check ? window.__pp_check() : {}")

            if oracle.get("confirmed"):
                landed = oracle.get("polluted_keys", [])
                for k in landed:
                    notation = key_to_notation.get(k, k)
                    hits.setdefault(notation, []).append(k)
                if not hits:  # confirmed but key set didn't map — still report
                    hits["(unknown notation)"] = landed
        except Exception:
            pass
        finally:
            await page.close()

        return {"_tag": "universal", "hits": hits}

    # ── Check 3: Source taint scan (inline scripts) ───────────────────────────

    async def _source_taint_scan(self, url: str) -> dict:
        """
        Fetch page, extract inline scripts, and look for novel merge/assign patterns
        not in the known sink database.
        """
        import httpx

        # Novel patterns NOT in the static analyser's database
        novel_patterns = [
            r"Object\.keys\s*\([^)]+\).*?forEach.*?=",
            r"Object\.entries\s*\([^)]+\).*?forEach",
            r"Reflect\.set\s*\(",
            r"Proxy\s*\(",
            r"__defineGetter__\s*\(",
            r"__defineSetter__\s*\(",
            r"Object\.create\s*\(null\)",   # PP-safe but worth noting
            r"hasOwnProperty\.call",        # Might indicate developer awareness
        ]

        novel_sinks: list[str] = []

        try:
            async with httpx.AsyncClient(verify=True, timeout=10.0) as client:
                resp = await client.get(url)
                html = resp.text

            # Extract inline scripts
            script_pattern = re.compile(r"<script[^>]*>(.*?)</script>", re.DOTALL | re.IGNORECASE)
            scripts = script_pattern.findall(html)

            for script in scripts:
                for pattern in novel_patterns:
                    matches = re.findall(pattern, script, re.IGNORECASE)
                    for m in matches[:3]:  # Limit to 3 per pattern per script
                        novel_sinks.append(f"{pattern[:40]}… → {m[:100]}")

        except Exception:
            pass

        return {"_tag": "source_taint", "novel_sinks": list(set(novel_sinks))}

    # ── Prototype chain depth probe ───────────────────────────────────────────

    async def probe_depth(self, base_url: str, sentinel: str, max_depth: int = 5) -> dict:
        """
        Probe how deep the pollution chain can go.
        Some parsers allow deeply nested keys: a[b][c][__proto__][key]=val
        """
        results: dict[int, bool] = {}

        for depth in range(1, max_depth + 1):
            ck, cv = new_canary()
            page = await self._ctx.new_page()
            try:
                await install_oracle(page, ck, cv)
                prefix  = "[x]" * depth
                param   = f"{prefix}[__proto__][{ck}]"
                test_url = (
                    base_url +
                    ("&" if "?" in base_url else "?") +
                    urllib.parse.quote(param, safe="[]") +
                    "=" + urllib.parse.quote(cv)
                )
                await page.goto(test_url, timeout=self._timeout, wait_until="networkidle")
                await asyncio.sleep(self._wait)
                oracle = await page.evaluate("() => window.__pp_check ? window.__pp_check() : {}")
                results[depth] = oracle.get("confirmed", False)
            finally:
                await page.close()

        return results
