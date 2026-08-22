"""Hidden power-user commands: payload-list, chains."""

from __future__ import annotations

import json
from pathlib import Path

import click

from moppscan.cmd.context import log
from moppscan.payloads.generator import PayloadGenerator


@click.command("payload-list", hidden=True)
@click.option("--filter", "-f", "filter_type",
              type=click.Choice(["all", "sources", "gadgets", "vectors", "bypasses"]),
              default="all", show_default=True)
@click.option("--json-output", is_flag=True)
def payload_list_cmd(filter_type, json_output):
    """List payloads, gadgets, and bypass techniques (hidden)."""
    gen = PayloadGenerator()
    data_dir = Path(__file__).resolve().parent.parent / "payloads"

    if json_output:
        data: dict = {}
        if filter_type in ("all", "sources"):
            data["pp_sources"] = json.loads((data_dir / "pp_sources.json").read_text())
        if filter_type in ("all", "gadgets"):
            data["gadgets"] = json.loads((data_dir / "gadgets.json").read_text())
        if filter_type in ("all", "bypasses"):
            data["waf_bypasses"] = json.loads((data_dir / "waf_bypasses.json").read_text())
        click.echo(json.dumps(data, indent=2))
        return

    pset = gen.generate("SENTINEL")
    rows = []
    if filter_type in ("all", "sources"):
        rows.extend(pset.detection[:30])
    if filter_type in ("all", "gadgets"):
        rows.extend(pset.exploitation[:30])
    if filter_type in ("all", "bypasses"):
        rows.extend(pset.waf_bypass[:20])
    for p in rows:
        click.echo(f"{p.vector:12} {p.notation:22} {p.param[:48]:48} {(p.description or '')[:50]}")
    log.info(f"total payloads in database: {len(gen.flat('X'))}")


@click.command("chains", hidden=True)
@click.option("--pp-source", multiple=True, help="PP source library IDs")
@click.option("--gadget", multiple=True, help="gadget library IDs")
@click.option("--url", default="https://target.example.com/", help="base URL for PoCs")
@click.option("--all-chains", is_flag=True, help="show every known chain")
def chains_cmd(pp_source, gadget, url, all_chains):
    """Show source↔gadget exploit chains (hidden)."""
    from moppscan.core.chain_builder import ChainBuilder

    builder = ChainBuilder()
    if all_chains:
        known = builder.all_known_chains()
        for src, gad, impact in known:
            click.echo(f"{src:28} {gad:24} {impact}")
        log.info(f"{len(known)} known chains")
        return

    report = builder.build(
        list(pp_source) or ["jquery-bbq", "jquery-deparam"],
        list(gadget) or ["jquery", "vue", "lodash"],
        base_url=url,
    )
    for c in report.chains[:30]:
        click.echo(
            f"{c.severity:8} {c.source_library[:18]:18} → {c.gadget_library[:18]:18}  "
            f"{c.gadget_name}  {c.poc_url[:70]}"
        )
    if report.critical:
        log.good(f"CRITICAL chains: {len(report.critical)}")
    if report.high:
        log.warn(f"HIGH chains: {len(report.high)}")
