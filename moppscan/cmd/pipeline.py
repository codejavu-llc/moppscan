"""
Shared scan pipeline used by `all`, `scan` and `exploit`.

Profiles
  fast     — canary detection only (BulkScanner)
  standard — fingerprint + source detection + candidate correlation (default)
  deep     — standard + crawl + static/heuristic analysis; active extras gated
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from moppscan.cmd.context import GlobalOpts, cookie_map, cookies_for, log
from moppscan.cmd.targets import expand_input, normalize_url
from moppscan.core.bulk_scanner import BulkConfig, BulkResult, BulkScanner
from moppscan.core.chain_builder import ChainBuilder
from moppscan.core.crawler import CrawlerConfig, PPCrawler
from moppscan.core.detector import LibraryDetector
from moppscan.core.injector import InjectionResult, PPInjector
from moppscan.core.url_filter import filter_urls, validate_liveness
from moppscan.payloads.generator import PayloadGenerator, new_sentinel
from moppscan.reporter.json_report import ScanReport


@dataclass
class ScanOpts:
    profile: str = "standard"
    depth: int = 2
    max_pages: int = 30
    max_urls: int = 300
    max_per_host: int = 150
    waf_bypass: str = "auto"
    gadgets: bool = False
    brute: bool = False
    dom_clobber: bool = False
    web_storage: bool = False
    postmessage: bool = False
    static: bool = False
    heuristic: bool = False
    validate: bool = True
    params_only: bool = False
    screenshots: str | None = None
    scan_id: str | None = None

    @classmethod
    def from_profile(cls, profile: str, **overrides: Any) -> "ScanOpts":
        profile = (profile or "standard").lower()
        opts = cls(profile=profile)
        if profile == "deep":
            opts.static = opts.heuristic = True
        elif profile == "fast":
            opts.gadgets = False
        opts.__dict__.update({k: v for k, v in overrides.items() if v is not None})
        # Direct prototype seeding, persistent browser storage, postMessage
        # fuzzing, and gadget driving belong behind the same explicit active
        # gate. `--deep` alone remains analysis-heavy but non-exploitative.
        if profile == "deep" and opts.gadgets:
            opts.brute = opts.dom_clobber = True
            opts.web_storage = opts.postmessage = True
        return opts


@dataclass
class AutopilotResult:
    targets: list[str] = field(default_factory=list)
    candidates: list[str] = field(default_factory=list)
    bulk: list[BulkResult] = field(default_factory=list)
    scans: list[ScanReport] = field(default_factory=list)
    sca: list = field(default_factory=list)
    sspp: list = field(default_factory=list)

    @property
    def vuln_urls(self) -> list[str]:
        out: list[str] = []
        for r in self.bulk:
            if r.status == "vuln":
                out.append(r.poc_urls[0] if r.poc_urls else r.url)
        return out

    def counts(self) -> dict[str, int]:
        from moppscan.analysis.sca import SCAFinding
        from moppscan.core.sspp import SSPPResult

        sca_high = sum(1 for f in self.sca if isinstance(f, SCAFinding) and f.severity == "HIGH")
        sspp_n = sum(1 for r in self.sspp if isinstance(r, SSPPResult) and r.vulnerable)
        proofs = sum(s.confirmed_impacts for s in self.scans)
        return {
            "candidates": len(self.candidates),
            "vuln": sum(1 for r in self.bulk if r.status == "vuln"),
            "maybe": sum(1 for r in self.bulk if r.status == "maybe"),
            "clean": sum(1 for r in self.bulk if r.status == "clean"),
            "error": sum(1 for r in self.bulk if r.status == "error"),
            "gadget_proofs": proofs,
            "sca_high": sca_high,
            "sspp": sspp_n,
        }


async def gather_candidates(
    raw_targets: list[str],
    g: GlobalOpts,
    s: ScanOpts,
) -> list[str]:
    """Turn mixed user input (domains, URLs, files) into a ranked URL list."""
    raw: list[str] = []
    for token in raw_targets:
        kind, urls = expand_input(token)
        if kind == "domain":
            seed = urls[0]
            log.info(f"discovering content on {seed} (depth {s.depth})")
            ccfg = CrawlerConfig(
                max_depth=s.depth,
                max_pages=s.max_urls,
                timeout=g.timeout_ms(),
                proxy=g.proxy,
                extra_headers=g.header_map(),
                cookies=cookies_for(g.cookies, seed),
                user_agent=g.ua(),
                storage_state=g.storage_state,
                browser_type=g.browser,
                headless=g.headless,
                ignore_ssl=g.insecure,
                request_guard=g.request_guard,
            )
            async with PPCrawler(ccfg) as crawler:
                crawled = await crawler.crawl(seed)
            for cr in crawled:
                raw.append(cr.url)
                raw.extend(cr.links)
        else:
            raw.extend(urls)

    candidates, stats = filter_urls(
        raw, include_paramless=not s.params_only, max_per_host=s.max_per_host
    )
    candidates = candidates[: s.max_urls]
    log.info(f"filter: {stats.summary()}")

    if s.validate and len(candidates) > 1:
        candidates = await validate_liveness(
            candidates,
            concurrency=max(g.concurrency, 10),
            proxy=g.proxy,
            verify_ssl=not g.insecure,
            headers=g.header_map(),
            cookies=cookie_map(g.cookies),
        )
        log.info(f"liveness: {len(candidates)} live URL(s)")
    return candidates


async def detect_urls(urls: list[str], g: GlobalOpts) -> list[BulkResult]:
    """Fast canary-oracle sweep. Streams nothing — caller prints."""
    cfg = BulkConfig(
        concurrency=g.concurrency,
        timeout=g.timeout_ms(),
        browser_type=g.browser,
        proxy=g.proxy,
        headless=g.headless,
        ignore_ssl=g.insecure,
        rate_limit=g.rate_delay(),
        user_agent=g.ua(),
        extra_headers=g.header_map(),
        cookies=g.cookies,
        storage_state=g.storage_state,
        request_guard=g.request_guard,
        strip_csp=False,
    )
    scanner = BulkScanner(cfg)
    out: list[BulkResult] = []
    total = len(urls)
    async for r in scanner.scan_urls(urls):
        out.append(r)
        if r.status == "vuln":
            extra = f"  libs: {', '.join(r.libraries)}" if r.libraries else ""
            poc = f"  poc: {r.poc_urls[0]}" if r.poc_urls else ""
            log.good(f"VULN  {r.url}{extra}{poc}")
        elif r.status == "maybe":
            log.warn(f"MAYBE {r.url}  {r.error or r.waf or ''}")
        log.progress(
            f"detecting {len(out)}/{total}  "
            f"{sum(1 for x in out if x.status == 'vuln')} vuln  "
            f"{sum(1 for x in out if x.status == 'error')} err"
        )
    log.progress_done()
    return out


async def scan_one(url: str, g: GlobalOpts, s: ScanOpts) -> ScanReport:
    """Deep-enough client-side scan of a single URL. Profile controls extra phases."""
    url = normalize_url(url)
    scan_id = s.scan_id or f"pp_{uuid.uuid4().hex[:8]}"
    started = datetime.now(timezone.utc).isoformat()
    import time as _time
    t0 = _time.monotonic()
    sentinel = new_sentinel()

    ccfg = CrawlerConfig(
        max_depth=s.depth if s.profile == "deep" else 0,
        max_pages=s.max_pages if s.profile == "deep" else 1,
        timeout=g.timeout_ms(),
        headless=g.headless,
        proxy=g.proxy,
        stealth=True,
        cookies=cookies_for(g.cookies, url),
        extra_headers=g.header_map(),
        browser_type=g.browser,
        user_agent=g.ua(),
        storage_state=g.storage_state,
        ignore_ssl=g.insecure,
        request_guard=g.request_guard,
        wait_until="domcontentloaded",
    )

    async with PPCrawler(ccfg) as crawler:
        if s.profile == "deep":
            log.info(f"crawling {url} (depth {s.depth}, max {s.max_pages})")
            crawl_results = await crawler.crawl(url)
        else:
            cr = await crawler.visit_single(url)
            crawl_results = [cr]
        log.info(f"pages: {len(crawl_results)}")

        # Fingerprint
        detector = LibraryDetector()
        pp_sources: list[str] = []
        gadgets: list[str] = []
        libraries: set[str] = set()
        for cr in crawl_results[: (5 if s.profile == "deep" else 1)]:
            page = await crawler.new_page()
            try:
                await page.goto(cr.url, timeout=g.timeout_ms(), wait_until="domcontentloaded")
                det = await detector.detect(page, cr.url)
            finally:
                await page.close()
            pp_sources.extend(det.pp_source_ids)
            gadgets.extend(det.gadget_ids)
            libraries.update(det.detected_libraries.keys())
        pp_sources = list(dict.fromkeys(pp_sources))
        gadgets = list(dict.fromkeys(gadgets))
        if libraries:
            log.info(f"libraries: {', '.join(sorted(libraries))}")
        if pp_sources:
            log.good(f"PP sources: {', '.join(pp_sources)}")
        if gadgets:
            log.info(f"gadget libs: {', '.join(gadgets)}")

        chains = ChainBuilder().build(
            pp_source_ids=pp_sources, gadget_ids=gadgets, base_url=url, sentinel=sentinel
        )
        if chains.total:
            log.info(
                f"chains: {chains.total}  "
                f"{len(chains.critical)} critical  {len(chains.high)} high"
            )

        gen = PayloadGenerator()
        pset = gen.generate(sentinel=sentinel)
        payloads = list(pset.detection)
        if s.profile == "deep":
            payloads += pset.novel
            if s.waf_bypass in ("auto", "all"):
                payloads += pset.waf_bypass
        if s.gadgets:
            payloads += pset.exploitation

        injector = PPInjector(
            context=crawler.context,
            timeout=g.timeout_ms(),
            test_gadgets=s.gadgets,
            concurrency=min(g.concurrency, 6),
            screenshot_dir=s.screenshots,
        )

        results: list[InjectionResult] = []
        total_work = max(1, len(payloads) * len(crawl_results))
        done = 0
        for cr in crawl_results:
            batch = await injector.inject_all(cr.url, payloads)
            results.extend(batch)
            done += len(payloads)
            log.progress(f"injecting {min(done, total_work)}/{total_work}")
        log.progress_done()

        # Hash routers need extra strategies
        hash_payloads = [p for p in payloads if p.vector in ("hash", "both")]
        hash_pages = [cr for cr in crawl_results if cr.hash_present or cr.params] or crawl_results[:3]
        if hash_payloads:
            seen = {(r.url, r.payload.param, r.payload.vector) for r in results}
            for cr in hash_pages:
                batch = await injector.inject_hash_all_strategies(cr.url, hash_payloads)
                for r in batch:
                    key = (r.url, r.payload.param, r.payload.vector)
                    if key not in seen:
                        results.append(r)
                        seen.add(key)

        if s.web_storage:
            for cr in crawl_results[:5]:
                results.append(await injector.inject_web_storage(cr.url, sentinel))

        if s.postmessage:
            for cr in crawl_results[:3]:
                results.extend(await injector.probe_postmessage_autofuzz(cr.url, sentinel))

        if pp_sources and s.gadgets:
            active = await injector.probe_library_direct(url, pp_sources, sentinel)
            results.extend(active)
            for r in active:
                if r.confirmed:
                    log.good(f"CONFIRMED  {r.payload.source_id} — {r.evidence[:100]}")

        confirmed = [r for r in results if r.confirmed]
        # The dedicated chain reproducer currently models a purl hash source
        # feeding jQuery. Never generalize a different confirmed source into
        # that chain; doing so creates a plausible-looking but invalid PoC.
        purl_confirmed = any(
            r.confirmed and r.attacker_reachable and r.payload.source_id == "purl"
            for r in confirmed
        )
        if purl_confirmed and "jquery" in gadgets and s.gadgets:
            xss = await injector.exploit_xss_chains(url, confirmed, sentinel)
            results.extend(xss)
            for r in xss:
                if r.xss_fired:
                    shot = f"  shot: {r.screenshot}" if r.screenshot else ""
                    log.good(f"XSS PROOF  {r.gadget_id}{shot}")

        static_results = []
        if s.static:
            from moppscan.analysis.static_analyzer import StaticAnalyzer
            analyzer = StaticAnalyzer(verify_ssl=not g.insecure)
            js_urls = list({u for cr in crawl_results for u in cr.js_files})[:20]
            static_results = await analyzer.analyse_many(js_urls)
            for cr in crawl_results:
                for script in cr.inline_scripts[:5]:
                    sr = analyzer.analyse_inline(script, cr.url)
                    if sr.sinks:
                        static_results.append(sr)

        brute_results = []
        if s.brute:
            from moppscan.core.gadget_bruteforcer import GadgetBruteforcer
            bruteforcer = GadgetBruteforcer(context=crawler.context, timeout=g.timeout_ms())
            targets = list({r.url.split("#")[0].split("?")[0] for r in confirmed}) or [
                cr.url for cr in crawl_results[:2]
            ]
            for target in targets[:3]:
                br = await bruteforcer.brute(target)
                brute_results.append(br)
                if br.hits:
                    log.warn(f"brute {target[:60]}: {br.summary()}")

        clobber_results = []
        if s.dom_clobber:
            from moppscan.core.dom_clobber import DOMClobberDetector
            det = DOMClobberDetector(context=crawler.context, timeout=g.timeout_ms())
            for cr in crawl_results[:5]:
                clobber_results.append(await det.detect(cr.url))

        heuristic_results = []
        if s.heuristic:
            from moppscan.analysis.heuristic import HeuristicEngine
            engine = HeuristicEngine(context=crawler.context, timeout=g.timeout_ms())
            for cr in crawl_results[:3]:
                heuristic_results.append(await engine.analyse(cr.url, sentinel))

    confirmed_n = sum(1 for r in results if r.confirmed and r.attacker_reachable)
    component_n = sum(1 for r in results if r.confirmed and not r.attacker_reachable)
    impact_n = sum(1 for r in results if r.xss_proof)
    if impact_n:
        log.good(
            f"injection: {len(results)} payloads  {confirmed_n} PP  "
            f"{impact_n} confirmed impact"
        )
    elif confirmed_n:
        log.good(f"injection: {len(results)} payloads  {confirmed_n} confirmed PP")
    elif component_n:
        log.info(
            f"injection: {len(results)} payloads  {component_n} component-only confirmation(s)"
        )
    else:
        log.info(f"injection: {len(results)} payloads  0 confirmed")

    report = ScanReport(
        target=url,
        scan_id=scan_id,
        started_at=started,
        finished_at=datetime.now(timezone.utc).isoformat(),
        duration_secs=_time.monotonic() - t0,
        injection_results=results,
        chains=chains,
        static_findings=static_results,
        heuristic_findings=heuristic_results,
        libraries_found=sorted(libraries),
        brute_results=brute_results,
        clobber_results=clobber_results,
    )
    report.compute_stats()
    return report


async def confirm_gadgets(url: str, g: GlobalOpts, s: ScanOpts) -> ScanReport:
    """Gadget-only confirmation (used by `exploit` and autopilot phase 3)."""
    s = ScanOpts(
        profile="standard",
        gadgets=True,
        screenshots=s.screenshots,
        scan_id=s.scan_id,
        depth=0,
        max_pages=1,
    )
    return await scan_one(url, g, s)


def write_scan_reports(report: ScanReport, output: str | None, fmt: str) -> list[Path]:
    """Write html / json / markdown. `fmt` is html|json|markdown|all."""
    from moppscan.reporter.html_report import HTMLReporter
    from moppscan.reporter.json_report import JSONReporter
    from moppscan.reporter.markdown_report import MarkdownReporter

    base = Path(output or f"moppscan_{report.scan_id}")
    written: list[Path] = []
    if fmt in ("html", "all"):
        p = base.with_suffix(".html")
        HTMLReporter().write(report, p)
        written.append(p)
        log.good(f"HTML report: {p}")
    if fmt in ("json", "all"):
        p = base.with_suffix(".json")
        JSONReporter().write(report, p)
        written.append(p)
        log.good(f"JSON report: {p}")
    if fmt in ("markdown", "md", "all"):
        p = base.with_suffix(".md")
        MarkdownReporter().write(report, p)
        written.append(p)
        log.good(f"Markdown report: {p}")
    return written


def print_scan_hits(report: ScanReport) -> None:
    """Emit one [+] line per confirmed finding."""
    for r in report.injection_results:
        if not (r.confirmed or r.xss_proof):
            continue
        sev = r.severity
        poc = r.poc_url or r.url
        extra = f"  {r.impact}" if r.impact else ""
        shot = f"  shot: {r.screenshot}" if r.screenshot else ""
        log.good(f"{sev:8} {poc}{extra}{shot}")
