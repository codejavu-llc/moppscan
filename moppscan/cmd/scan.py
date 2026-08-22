"""`scan` — client-side prototype pollution (single URL or a list)."""

from __future__ import annotations

import json
from pathlib import Path

import click

from moppscan.cmd.context import run_async
from moppscan.cmd.output import Sink
from moppscan.cmd.pipeline import ScanOpts, detect_urls, scan_one, write_scan_reports
from moppscan.cmd.targets import classify, read_targets
from moppscan.core.bulk_scanner import read_url_file


@click.command("scan")
@click.argument("targets", nargs=-1)
@click.option("-l", "--list", "list_file", default=None,
              help="file of URLs (one per line)")
@click.option("--fast", is_flag=True, help="detection-only sweep (no gadget proof)")
@click.option(
    "--deep",
    is_flag=True,
    help="crawl and add static/heuristic analysis (active extras still need --gadgets)",
)
@click.option("--only-vuln", is_flag=True, help="print only VULN results (bulk mode)")
@click.option(
    "--fail-on",
    default="never",
    show_default=True,
    type=click.Choice(["never", "confirmed-source", "confirmed-impact"]),
    help="exit 3 when this evidence threshold is reached",
)
@click.option("--format", "-f", "fmt", default=None,
              type=click.Choice(["html", "json", "markdown", "all", "tsv"]),
              help="report format for a single-URL scan (default: html when -o is set)")
@click.option("--screenshots", default=None, help="directory for gadget-proof PNG evidence")
@click.option("--waf-bypass", default="auto", show_default=True,
              type=click.Choice(["none", "auto", "all"]))
@click.option(
    "--gadgets/--no-gadgets",
    default=False,
    show_default=True,
    help="actively drive gadget payloads (authorized targets only)",
)
@click.option("--depth", default=2, show_default=True, help="crawl depth (with --deep)")
@click.option("--max-pages", default=30, show_default=True)
@click.pass_context
def scan_cmd(
    ctx, targets, list_file, fast, deep, only_vuln, fail_on, fmt, screenshots,
    waf_bypass, gadgets, depth, max_pages,
):
    """Scan for client-side prototype pollution.

    One URL confirms client-side pollution sources without driving exploit
    gadgets. A file or list runs a fast canary sweep. `--deep` adds bounded
    crawling and analysis; `--gadgets` is the explicit active-research gate.

    \b
      moppscan scan https://app.example.com/page?id=1
      moppscan scan -l urls.txt -c 20 --only-vuln
      moppscan scan https://app.example.com --deep -f all -o finding
    """
    from moppscan.cmd.root import gopts, maybe_banner

    g = gopts(ctx)
    maybe_banner()
    found = read_targets(list_file, list(targets))
    if len(found) == 1 and classify(found[0]) == "file":
        found = read_url_file(found[0])
    if not found:
        raise click.UsageError("no target provided (give a URL, -l file, or stdin)")

    profile = "deep" if deep else "fast" if fast or len(found) > 1 else "standard"
    s = ScanOpts.from_profile(
        profile,
        depth=depth,
        max_pages=max_pages,
        waf_bypass=waf_bypass,
        gadgets=False if fast else gadgets,
        screenshots=screenshots,
    )
    run_async(_scan(found, g, s, only_vuln=only_vuln, fail_on=fail_on, fmt=fmt))


def _threshold_met(fail_on: str, confirmed_sources: int, confirmed_impacts: int) -> bool:
    if fail_on == "confirmed-impact":
        return confirmed_impacts > 0
    if fail_on == "confirmed-source":
        return confirmed_sources > 0
    return False


async def _scan(urls, g, s, *, only_vuln: bool, fail_on: str, fmt: str | None) -> None:
    from moppscan.cmd.context import log
    from moppscan.reporter.json_report import JSONReporter
    from moppscan.reporter.markdown_report import MarkdownReporter

    # Many URLs, or an explicit --fast: detection sweep.
    if s.profile == "fast" or len(urls) > 1:
        log.info(f"detection sweep — {len(urls)} URL(s)")
        results = await detect_urls(urls, g)
        vuln = sum(1 for r in results if r.status == "vuln")
        maybe = sum(1 for r in results if r.status == "maybe")
        clean = sum(1 for r in results if r.status == "clean")
        err = sum(1 for r in results if r.status == "error")

        sink = Sink(g.output, as_json=g.json or fmt == "json")
        try:
            for r in results:
                if only_vuln and r.status != "vuln":
                    continue
                if sink.json:
                    sink.add(r.to_dict())
                else:
                    sink.write_line(r.to_tsv())
        finally:
            sink.close()

        log.summary("scan complete", [
            f"{vuln} VULN   {maybe} MAYBE   {clean} CLEAN   {err} ERROR   of {len(urls)}"
        ])
        if g.output:
            log.good(f"results: {g.output}")
        if _threshold_met(fail_on, vuln, 0):
            raise click.exceptions.Exit(3)
        return

    # Single URL, standard/deep: full client scan + optional report files.
    url = urls[0]
    log.info(f"scanning {url}  ({s.profile})")
    report = await scan_one(url, g, s)

    if g.md or fmt in ("markdown", "md"):
        text = MarkdownReporter().render(report)
        if g.output:
            Path(g.output).write_text(text, encoding="utf-8")
            log.good(f"markdown: {g.output}")
        else:
            click.echo(text)
    elif g.json or fmt == "json":
        data = JSONReporter().to_dict(report)
        text = json.dumps(data, indent=2, default=str)
        if g.output:
            Path(g.output).write_text(text, encoding="utf-8")
            log.good(f"json: {g.output}")
        else:
            click.echo(text)
    elif fmt in ("html", "all") or (g.output and fmt != "tsv"):
        write_scan_reports(report, g.output, fmt or "html")
    else:
        from moppscan.cmd.pipeline import print_scan_hits
        print_scan_hits(report)
        if not any(r.confirmed for r in report.injection_results):
            log.info("no confirmed prototype pollution")

    log.summary("scan complete", [
        f"risk {JSONReporter()._risk_level(report)}   "
        f"PP {report.confirmed_pp}   impact {report.confirmed_impacts}   "
        f"{report.duration_secs:.1f}s"
    ])
    if _threshold_met(fail_on, report.confirmed_pp, report.confirmed_impacts):
        raise click.exceptions.Exit(3)
