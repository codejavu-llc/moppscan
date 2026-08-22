"""`sspp` — gated, no-DoS server-side prototype-pollution probes."""

from __future__ import annotations

import json

import click

from moppscan.cmd.context import run_async
from moppscan.cmd.output import Sink
from moppscan.cmd.targets import normalize_url, read_targets
from moppscan.core.bulk_scanner import read_url_file
from moppscan.cmd.targets import classify


@click.command("sspp")
@click.argument("targets", nargs=-1)
@click.option("-l", "--list", "list_file", default=None, help="file of API URLs")
@click.option("-X", "--method", default="POST", show_default=True,
              help="HTTP method for the merge endpoint")
@click.option("-d", "--body", default=None,
              help="base JSON body to merge the payload into")
@click.option("--json-url", default=None,
              help="JSON endpoint to observe for the 'json spaces' oracle")
@click.option(
    "--confirm",
    is_flag=True,
    help="required: authorize temporary prototype-property changes",
)
@click.pass_context
def sspp_cmd(ctx, targets, list_file, method, body, json_url, confirm):
    """Detect SERVER-SIDE prototype pollution with gated differential probes.

    PortSwigger techniques: __proto__.status, Express `json spaces`,
    CORS exposedHeaders. Each probe attempts mitigation and verifies the
    observable canary is gone before continuing.
    The irreversible immutable-prototype technique is not implemented.

    \b
      moppscan sspp https://api.example.com/profile --confirm
      moppscan sspp https://api.example.com/merge --confirm -X POST -d '{"name":"x"}'
      moppscan sspp -l api_endpoints.txt --confirm
    """
    from moppscan.cmd.root import gopts, maybe_banner

    if not confirm:
        raise click.UsageError(
            "sspp is gated — pass --confirm for an authorized target; "
            "the probes make temporary prototype-property changes"
        )

    g = gopts(ctx)
    maybe_banner()
    found = read_targets(list_file, list(targets))
    urls: list[str] = []
    for t in found:
        if classify(t) == "file":
            urls.extend(read_url_file(t))
        else:
            urls.append(normalize_url(t))
    if not urls:
        raise click.UsageError("no target provided")

    base_body = None
    if body:
        try:
            base_body = json.loads(body)
        except json.JSONDecodeError as exc:
            raise click.UsageError(f"invalid --body JSON: {exc}") from exc

    run_async(_sspp(urls, g, method=method, base_body=base_body, json_url=json_url))


async def _sspp(urls, g, *, method, base_body, json_url) -> None:
    from moppscan.cmd.context import log
    from moppscan.core.sspp import SSPPConfig, SSPPScanner

    cfg = SSPPConfig(
        proxy=g.proxy,
        extra_headers=g.header_map(),
        json_observe_url=json_url,
        verify_ssl=not g.insecure,
        timeout=float(g.timeout),
    )
    scanner = SSPPScanner(cfg)
    vuln_total = 0
    rows = []

    for url in urls:
        result = await scanner.scan(url, method=method, base_body=base_body)
        rows.append(result)
        if result.error:
            log.warn(f"{url} — {result.error}")
            continue
        if result.vulnerable:
            vuln_total += 1
            log.good(f"VULN  {url}")
            for f in result.findings:
                if f.confirmed:
                    reset = "reset OK" if f.reset_ok else "RESET FAILED"
                    log.good(f"  {f.technique} ({reset}): {f.evidence}")
                    if f.poc:
                        log.info(f"  PoC: {f.poc}")
        else:
            weak = [f for f in result.findings if not f.confirmed and f.technique == "reflection"]
            note = "  (reflection signal only)" if weak else ""
            log.info(f"clean {url}{note}")

    sink = Sink(g.output, as_json=g.json)
    try:
        for r in rows:
            if g.json:
                sink.add({
                    "url": r.url, "vulnerable": r.vulnerable, "error": r.error,
                    "findings": [
                        {"technique": f.technique, "confirmed": f.confirmed,
                         "evidence": f.evidence, "reset_ok": f.reset_ok, "poc": f.poc}
                        for f in r.findings
                    ],
                })
            elif r.vulnerable:
                techs = ",".join(f.technique for f in r.findings if f.confirmed)
                sink.write_line("\t".join(["SSPP", r.url, techs]))
    finally:
        sink.close()

    log.summary("sspp", [f"{vuln_total} VULN of {len(urls)} URL(s)"])
    if g.output:
        log.good(f"results: {g.output}")
