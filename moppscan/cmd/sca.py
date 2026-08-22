"""`sca` — passive gadget detection. No payloads sent."""

from __future__ import annotations

import click

from moppscan.cmd.context import run_async
from moppscan.cmd.output import Sink
from moppscan.cmd.targets import classify, normalize_url, read_targets
from moppscan.core.bulk_scanner import read_url_file


@click.command("sca")
@click.argument("targets", nargs=-1)
@click.option("-l", "--list", "list_file", default=None,
              help="file of page URLs or .js URLs")
@click.option("--no-fetch", is_flag=True,
              help="filename only — do not fetch JS to confirm the version")
@click.option("--speculative", is_flag=True, help="include speculative gadgets")
@click.option("--no-unknown-version", is_flag=True,
              help="only report when the version is confirmed in-range")
@click.option("--pages", is_flag=True,
              help="treat a file as PAGE urls (fingerprint each page's scripts)")
@click.pass_context
def sca_cmd(ctx, targets, list_file, no_fetch, speculative, no_unknown_version, pages):
    """Passive prototype-pollution gadget detection — no payloads sent.

    Fingerprints the JavaScript a target loads and cross-references the
    known PP gadget + vulnerable-parser databases. Works behind WAFs that
    block active `__proto__` probing.

    \b
      moppscan sca https://app.example.com
      moppscan sca https://cdn.example.com/lodash-4.17.10.min.js
      moppscan sca -l js_urls.txt -o gadgets.tsv
    """
    from moppscan.cmd.root import gopts, maybe_banner

    g = gopts(ctx)
    maybe_banner()
    found = read_targets(list_file, list(targets))
    if not found:
        raise click.UsageError("no target provided")
    run_async(_sca(found, g, no_fetch=no_fetch, speculative=speculative,
                   unknown=not no_unknown_version, pages=pages))


async def _sca(targets, g, *, no_fetch, speculative, unknown, pages) -> None:
    from moppscan.analysis.sca import SCAEngine
    from moppscan.cmd.context import cookie_map, log

    engine = SCAEngine(
        include_speculative=speculative,
        include_unknown_version=unknown,
        verify_ssl=not g.insecure,
        extra_headers=g.header_map(),
        cookies=cookie_map(g.cookies),
    )
    findings = []

    # A single file argument that wasn't expanded by read_targets (already expanded
    # if the path existed). Handle mixed: files of URLs vs one page vs one .js.
    expanded: list[str] = []
    file_mode = False
    for t in targets:
        if classify(t) == "file":
            expanded.extend(read_url_file(t))
            file_mode = True
        else:
            expanded.append(normalize_url(t))

    if file_mode and pages:
        log.info(f"fingerprinting scripts of {len(expanded)} pages (passive)")
        findings = await engine.analyze_pages(
            expanded, concurrency=g.concurrency, proxy=g.proxy
        )
    elif file_mode or (
        len(expanded) == 1 and expanded[0].split("?")[0].rstrip("/").lower().endswith(".js")
    ) or len(expanded) > 1:
        log.info(f"fingerprinting {len(expanded)} JS URL(s)")
        findings = await engine.analyze_urls(
            expanded, fetch=not no_fetch, concurrency=g.concurrency, proxy=g.proxy
        )
    else:
        url = expanded[0]
        log.info(f"reading {url} and fingerprinting its scripts")
        findings = await engine.analyze_page(
            url, concurrency=g.concurrency, proxy=g.proxy
        )

    if not findings:
        log.info("no known-vulnerable PP gadget libraries identified")
        if g.json:
            Sink(g.output, as_json=True).close()
        return

    order = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
    findings.sort(key=lambda f: (order.get(f.severity, 3), not f.is_source, f.library))

    sink = Sink(g.output, as_json=g.json)
    try:
        if g.json:
            for f in findings:
                sink.add({
                    "severity": f.severity, "evidence_level": "candidate",
                    "library": f.library, "version": f.version,
                    "gadget": f.gadget, "range": f.versions_range, "confidence": f.confidence,
                    "cve": f.cve, "reference": f.reference, "js_url": f.js_url, "live": f.live,
                })
        else:
            if g.output:
                sink.write_line("\t".join([
                    "severity", "library", "version", "finding", "range",
                    "confidence", "cve", "reference", "js_url", "live",
                ]))
            for f in findings:
                if f.severity == "HIGH":
                    log.good(
                        f"CANDIDATE HIGH  {f.library} {f.version or '?'}  {f.gadget}  {f.js_url}"
                    )
                elif f.severity == "MEDIUM":
                    log.warn(
                        f"CANDIDATE MEDIUM  {f.library} {f.version or '?'}  {f.gadget}  {f.js_url}"
                    )
                sink.write_line("\t".join(str(x) for x in [
                    f.severity, f.library, f.version or "", f.gadget, f.versions_range,
                    f.confidence, f.cve or "", f.reference, f.js_url,
                    "" if f.live is None else f.live,
                ]))
    finally:
        sink.close()

    highs = sum(1 for f in findings if f.severity == "HIGH")
    log.summary("sca", [
        f"{highs} high-priority candidate(s) of {len(findings)} finding(s) "
        f"across {len({f.js_url for f in findings})} JS file(s)"
    ])
    if g.output:
        log.good(f"findings: {g.output}")
