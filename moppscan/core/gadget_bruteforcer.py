"""
Gadget Bruteforcer
------------------
DOM Invader-style automated gadget property discovery.

Instead of only testing known gadget payloads from the database, this module:
  1. Pollutes Object.prototype with HUNDREDS of property names simultaneously
     (each with a unique sentinel tag)
  2. Navigates to the target URL — page JS runs and may read polluted properties
  3. Checks DOM + intercepted JS sinks for sentinel tag appearances
  4. Reports which property name → which sink → what severity

This catches UNKNOWN gadgets in libraries not in our database.

Architecture mirrors DOM Invader's "Scan for gadgets" feature with:
  - Per-batch iframe isolation (prevents interference between batches)
  - Auto-scale: splits wordlist into chunks if page is slow
  - Nested property scanning (obj.nested.key style)
  - Deduplication of results
"""

from __future__ import annotations

import asyncio
import random
import string
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from playwright.async_api import BrowserContext

from moppscan.core.monitor import PageMonitor

_SCRIPTS_DIR   = Path(__file__).parent.parent / "browser_scripts"
_BRUTE_SCRIPT  = (_SCRIPTS_DIR / "gadget_brute.js").read_text()
_DETECT_SCRIPT = (_SCRIPTS_DIR / "detect_pollution.js").read_text()


# ── Result dataclasses ────────────────────────────────────────────────────────

@dataclass
class GadgetHit:
    """A single gadget property → sink match."""
    prop:       str           # Object.prototype property name that was hit
    sink:       str           # Which sink received the polluted value (innerHTML, eval, etc.)
    severity:   str           # CRITICAL | HIGH | MEDIUM
    element:    str = ""      # DOM element tag if applicable
    value:      str = ""      # The value that appeared in the sink
    context:    str = ""      # Surrounding HTML/code context

@dataclass
class BruteResult:
    url:            str
    sentinel:       str
    hits:           list[GadgetHit]   = field(default_factory=list)
    total_props:    int               = 0
    polluted_count: int               = 0
    batches_run:    int               = 0
    error:          str | None        = None

    @property
    def critical(self) -> list[GadgetHit]:
        return [h for h in self.hits if h.severity == "CRITICAL"]

    @property
    def high(self) -> list[GadgetHit]:
        return [h for h in self.hits if h.severity == "HIGH"]

    def summary(self) -> str:
        return (
            f"Gadget brute: {self.total_props} props tested, "
            f"{len(self.hits)} hits "
            f"({len(self.critical)} CRITICAL, {len(self.high)} HIGH)"
        )


# ── Bruteforcer ───────────────────────────────────────────────────────────────

class GadgetBruteforcer:
    """
    Automated gadget property discovery via mass Object.prototype pollution.
    """

    # Batch size: how many properties to test per page load
    # Matches DOM Invader's "auto-scale" default
    DEFAULT_BATCH_SIZE = 150

    def __init__(
        self,
        context:       BrowserContext,
        timeout:       int   = 20_000,
        wait_after:    float = 2.0,
        batch_size:    int   = 0,   # 0 = auto
        nested_scan:   bool  = True,
        max_props:     int   = 500,
    ) -> None:
        self._ctx         = context
        self._timeout     = timeout
        self._wait        = wait_after
        self._batch_size  = batch_size or self.DEFAULT_BATCH_SIZE
        self._nested      = nested_scan
        self._max_props   = max_props

    # ── Public API ─────────────────────────────────────────────────────────────

    async def brute(self, url: str) -> BruteResult:
        """
        Run full gadget brute force against a URL.
        Uses iframe isolation per batch (mirrors DOM Invader technique isolation).
        """
        sentinel = "ppbr_" + "".join(random.choices(string.ascii_lowercase, k=6))
        result   = BruteResult(url=url, sentinel=sentinel)
        all_hits: list[GadgetHit] = []

        try:
            # Run brute in batches to avoid overwhelming the page
            # Each batch uses a fresh page (iframe isolation effect)
            batches_run = 0
            props_offset = 0

            while props_offset < self._max_props:
                batch_hits = await self._run_batch(
                    url=url,
                    sentinel=sentinel,
                    props_offset=props_offset,
                    batch_size=self._batch_size,
                )
                all_hits.extend(batch_hits)
                batches_run += 1
                props_offset += self._batch_size

                # If first batch found critical hits, no need to continue
                if any(h.severity == "CRITICAL" for h in batch_hits):
                    break

            result.hits         = self._deduplicate(all_hits)
            result.total_props  = min(self._max_props, self._batch_size * batches_run)
            result.batches_run  = batches_run

        except Exception as exc:
            result.error = str(exc)

        return result

    async def brute_single_batch(self, url: str) -> BruteResult:
        """Quick single-batch brute. Useful for targeted follow-up after confirming PP."""
        sentinel = "ppbr_" + "".join(random.choices(string.ascii_lowercase, k=6))
        result   = BruteResult(url=url, sentinel=sentinel)

        try:
            hits = await self._run_batch(url, sentinel, props_offset=0, batch_size=self._batch_size)
            result.hits        = self._deduplicate(hits)
            result.total_props = self._batch_size
            result.batches_run = 1
        except Exception as exc:
            result.error = str(exc)

        return result

    # ── Internal ──────────────────────────────────────────────────────────────

    async def _run_batch(
        self,
        url:          str,
        sentinel:     str,
        props_offset: int,
        batch_size:   int,
    ) -> list[GadgetHit]:
        """Run one batch in an isolated page."""
        page    = await self._ctx.new_page()
        monitor = PageMonitor()
        monitor.attach(page)
        hits: list[GadgetHit] = []

        try:
            params_js = (
                f"window.__pp_brute_params = {{"
                f"  sentinel: '{sentinel}',"
                f"  maxProps: {batch_size},"
                f"  nestedScan: {'true' if self._nested else 'false'},"
                f"  perFrameScale: false,"
                f"  propsOffset: {props_offset}"
                f"}};"
            )

            await page.add_init_script(params_js)
            await page.add_init_script(_BRUTE_SCRIPT)

            response = await page.goto(url, timeout=self._timeout, wait_until="networkidle")

            if response and response.status in (403, 406, 429):
                return []

            await asyncio.sleep(self._wait)

            raw: dict[str, Any] = await page.evaluate(
                "() => window.__pp_brute_check ? window.__pp_brute_check() : {}"
            )

            if not isinstance(raw, dict):
                return []

            for g in raw.get("triggered_gadgets", []):
                hits.append(GadgetHit(
                    prop=g.get("prop", "unknown"),
                    sink=g.get("type", "unknown"),
                    severity=g.get("severity", "MEDIUM"),
                    element=g.get("element", ""),
                ))

            for ds in raw.get("dom_sinks", []):
                hits.append(GadgetHit(
                    prop=ds.get("prop", "unknown"),
                    sink=ds.get("sink", "unknown"),
                    severity="HIGH",
                    element=ds.get("tag", ""),
                    value=ds.get("value", "")[:200],
                    context=ds.get("context", "")[:300],
                ))

            for js in raw.get("js_sinks", []):
                hits.append(GadgetHit(
                    prop=js.get("prop", "unknown"),
                    sink=js.get("sink", "unknown"),
                    severity="CRITICAL",
                    value=js.get("code", js.get("init", ""))[:200],
                ))

            # Also capture any dialog-triggered gadgets the JS oracle missed
            snap = monitor.snapshot()
            for dialog_msg in snap.dialogs:
                hits.append(GadgetHit(
                    prop="dialog",
                    sink="alert/confirm/prompt",
                    severity="CRITICAL",
                    value=dialog_msg[:200],
                ))

        except Exception:
            pass
        finally:
            monitor.detach()
            await page.close()

        return hits

    @staticmethod
    def _deduplicate(hits: list[GadgetHit]) -> list[GadgetHit]:
        seen: set[str] = set()
        out:  list[GadgetHit] = []
        for h in hits:
            key = f"{h.prop}|{h.sink}"
            if key not in seen:
                seen.add(key)
                out.append(h)
        # Sort: CRITICAL first
        out.sort(key=lambda h: 0 if h.severity == "CRITICAL" else 1 if h.severity == "HIGH" else 2)
        return out
