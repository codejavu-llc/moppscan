"""`all` — autopilot. One command, every phase."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

import click

from moppscan.cmd.context import run_async
from moppscan.cmd.output import Sink
from moppscan.cmd.pipeline import (
    AutopilotResult,
    ScanOpts,
    detect_urls,
    gather_candidates,
    print_scan_hits,
    scan_one,
)
from moppscan.cmd.targets import read_targets


@click.command("all")
@click.argument("targets", nargs=-1)
@click.option("-l", "--list", "list_file", default=None,
              help="file of domains/URLs (one per line)")
@click.option("--profile", type=click.Choice(["fast", "standard", "deep"]),
              default="standard", show_default=True,
              help="fast = detect only · standard = + SCA · deep = + crawl and extra analysis")
@click.option("--depth", default=2, show_default=True,
              help="crawl depth when a target is a bare domain")
@click.option("--max-urls", default=300, show_default=True)
@click.option("--max-per-host", default=150, show_default=True)
@click.option("--params-only", is_flag=True, help="drop URLs with no query string")
@click.option("--no-validate", is_flag=True, help="skip liveness checks")
@click.option("--screenshots", default=None,
              help="directory for gadget-proof PNG evidence")
@click.option("--no-sca", is_flag=True, help="skip the passive SCA phase")
@click.option(
    "--confirm-gadgets",
    is_flag=True,
    help="actively drive gadget payloads on confirmed PP hits",
)
@click.pass_context
def all_cmd(
    ctx, targets, list_file, profile, depth, max_urls, max_per_host,
    params_only, no_validate, screenshots, no_sca, confirm_gadgets,
):
    """Discover URLs, confirm PP sources, and fingerprint JavaScript.

    TARGETS may be a domain, a URL, a file of URLs, or a mix. Stdin is read
    when piped. Gadget driving is disabled unless --confirm-gadgets is supplied.

    \b
      moppscan all acc.example.com
      moppscan all -l scope.txt --json -o report.json --screenshots ./evidence
      moppscan all gau.txt --profile fast -o hits.tsv
    """
    from moppscan.cmd.root import gopts, maybe_banner

    g = gopts(ctx)
    maybe_banner()
    found = read_targets(list_file, list(targets))
    if not found:
        raise click.UsageError(
            "no target provided (give a URL, domain, file, -l, or stdin)"
        )
    s = ScanOpts.from_profile(
        profile,
        depth=depth,
        max_urls=max_urls,
        max_per_host=max_per_host,
        params_only=params_only,
        validate=not no_validate,
        screenshots=screenshots,
        gadgets=confirm_gadgets,
    )
    run_async(_autopilot(found, g, s, skip_sca=no_sca))


async def _autopilot(raw_targets, g, s, *, skip_sca: bool) -> None:
    from moppscan.cmd.context import log

    result = AutopilotResult(targets=raw_targets)

    log.info(f"phase 1/3 — resolving {len(raw_targets)} target(s)")
    result.candidates = await gather_candidates(raw_targets, g, s)
    if not result.candidates:
        log.warn("no candidate URLs after filtering")
        return

    log.info(f"phase 2/3 — detecting client-side PP across {len(result.candidates)} URL(s)")
    result.bulk = await detect_urls(result.candidates, g)
    hits = result.vuln_urls

    log.info(
        f"phase 3/3 — analyzing {min(len(hits), 5)} confirmed hit(s)"
        + (" + gadget confirmation" if s.gadgets else "")
        + ("" if skip_sca else " + passive SCA")
    )

    if s.profile in ("standard", "deep") and hits:
        for hit in hits[:5]:
            log.info(f"gadget confirm: {hit}")
            report = await scan_one(hit, g, ScanOpts.from_profile(
                "standard" if s.profile != "deep" else "deep",
                screenshots=s.screenshots,
                gadgets=s.gadgets,
                depth=1 if s.profile == "deep" else 0,
                max_pages=5 if s.profile == "deep" else 1,
            ))
            result.scans.append(report)
            print_scan_hits(report)

    if not skip_sca:
        from moppscan.analysis.sca import SCAEngine
        from moppscan.cmd.context import cookie_map
        origins = _origins(result.candidates)
        engine = SCAEngine(
            verify_ssl=not g.insecure,
            extra_headers=g.header_map(),
            cookies=cookie_map(g.cookies),
        )
        for origin in origins[:10]:
            try:
                findings = await engine.analyze_page(origin, concurrency=g.concurrency, proxy=g.proxy)
            except Exception as exc:
                log.warn(f"sca {origin}: {exc}")
                continue
            result.sca.extend(findings)
            for f in findings:
                if f.severity == "HIGH":
                    log.good(
                        f"SCA HIGH  {f.library} {f.version or '?'}  {f.gadget}  {f.js_url}"
                    )

    _emit(result, g)
    c = result.counts()
    log.summary("autopilot summary", [
        f"confirmed PP: {c['vuln']}   gadget proofs: {c['gadget_proofs']}   "
        f"sca HIGH: {c['sca_high']}   sspp: {c['sspp']}",
        f"candidates: {c['candidates']}   maybe: {c['maybe']}   "
        f"clean: {c['clean']}   error: {c['error']}",
    ])


def _origins(urls: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        p = urlparse(u if "://" in u else "https://" + u)
        origin = f"{p.scheme}://{p.netloc}/"
        if origin not in seen:
            seen.add(origin)
            out.append(origin)
    return out


def _emit(result: AutopilotResult, g) -> None:
    from moppscan.cmd.context import log
    from moppscan.reporter.markdown_report import render_autopilot

    payload = _to_dict(result)
    if g.md:
        text = render_autopilot(payload)
        if g.output:
            Path(g.output).write_text(text, encoding="utf-8")
            log.good(f"markdown: {g.output}")
        else:
            click.echo(text)
        return

    sink = Sink(g.output, as_json=g.json)
    try:
        if g.json:
            sink.items.append(payload)
        else:
            for r in result.bulk:
                if r.status == "vuln" or r.status == "maybe":
                    sink.write_line(r.to_tsv())
            for report in result.scans:
                for ir in report.injection_results:
                    if ir.xss_proof:
                        sink.write_line(
                            "\t".join(["CRITICAL", ir.poc_url or ir.url,
                                       ir.gadget_id or "", ir.screenshot or ""])
                        )
            for f in result.sca:
                if getattr(f, "severity", "") == "HIGH":
                    sink.write_line("\t".join([
                        "SCA", f.severity, f.library, f.version or "",
                        f.gadget, f.js_url,
                    ]))
            for r in result.sspp:
                if r.vulnerable:
                    techs = ",".join(f.technique for f in r.findings if f.confirmed)
                    sink.write_line("\t".join(["SSPP", r.url, techs]))
    finally:
        sink.close()
    if g.output and not g.md:
        log.good(f"results: {g.output}")


def _to_dict(result: AutopilotResult) -> dict:
    from moppscan.reporter.json_report import JSONReporter

    return {
        "targets": result.targets,
        "candidates": result.candidates,
        "summary": result.counts(),
        "detection": [r.to_dict() for r in result.bulk],
        "scans": [JSONReporter().to_dict(s) for s in result.scans],
        "sca": [
            {
                "severity": f.severity, "library": f.library, "version": f.version,
                "gadget": f.gadget, "js_url": f.js_url, "cve": f.cve,
                "reference": f.reference, "confidence": f.confidence,
            }
            for f in result.sca
        ],
        "sspp": [
            {
                "url": r.url, "vulnerable": r.vulnerable, "error": r.error,
                "findings": [
                    {"technique": f.technique, "confirmed": f.confirmed,
                     "evidence": f.evidence, "reset_ok": f.reset_ok, "poc": f.poc}
                    for f in r.findings
                ],
            }
            for r in result.sspp
        ],
    }
