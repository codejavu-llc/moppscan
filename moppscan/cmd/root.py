"""Root command — global flags, banner, command registry."""

from __future__ import annotations

import sys

import click

from moppscan import __version__
from moppscan.cmd.context import GlobalOpts, log


_ALIASES = {
    "run": "all",
    "auto": "all",
    "autopilot": "all",
    "scan-bulk": "scan",
}

# Persistent flags that users naturally put after the subcommand
# (`moppscan scan URL --json`). Click only parses group options first,
# so we hoist these in front of the command name.
_GLOBAL_BOOL = {
    "-q", "--quiet", "--json", "--md", "--random-agent",
    "-k", "-K", "--insecure", "--secure",
    "--headless", "--no-headless",
}
_GLOBAL_VALUE = {
    "-c", "--concurrency", "--rate", "-t", "--timeout",
    "--proxy", "-H", "--header", "--cookie", "-A", "--user-agent",
    "-o", "--output", "-b", "--browser", "--storage-state",
}


def _hoist_globals(args: list[str], command_names: set[str]) -> list[str]:
    cmd_i = None
    i = 0
    while i < len(args):
        a = args[i]
        name = a.split("=", 1)[0]
        if a in command_names or (not a.startswith("-") and cmd_i is None):
            cmd_i = i
            break
        if name in _GLOBAL_VALUE and "=" not in a:
            i += 2
            continue
        i += 1
    if cmd_i is None:
        return args
    before, after = args[:cmd_i], args[cmd_i:]
    hoisted: list[str] = []
    kept = [after[0]]
    i = 1
    while i < len(after):
        a = after[i]
        name = a.split("=", 1)[0]
        if name in _GLOBAL_BOOL:
            hoisted.append(a)
            i += 1
        elif name in _GLOBAL_VALUE:
            if "=" in a:
                hoisted.append(a)
                i += 1
            elif i + 1 < len(after):
                hoisted.extend((a, after[i + 1]))
                i += 2
            else:
                hoisted.append(a)
                i += 1
        else:
            kept.append(a)
            i += 1
    return before + hoisted + kept


class MoppGroup(click.Group):
    """Bare targets (`moppscan example.com`) are forwarded to `scan`."""

    def parse_args(self, ctx, args):
        names = set(self.commands) | set(_ALIASES)
        args = _hoist_globals(list(args), names)
        return super().parse_args(ctx, args)

    def get_command(self, ctx, cmd_name):
        return super().get_command(ctx, _ALIASES.get(cmd_name, cmd_name))

    def resolve_command(self, ctx, args):
        if args:
            i = 0
            while i < len(args) and args[i].startswith("-"):
                i += 1
            if i < len(args) and args[i] not in self.commands and args[i] not in _ALIASES:
                args = ["scan", *args]
        return super().resolve_command(ctx, args)


@click.group(
    cls=MoppGroup,
    context_settings={"help_option_names": ["-h", "--help"]},
    invoke_without_command=True,
)
@click.version_option(__version__, prog_name="moppscan")
@click.option("-c", "--concurrency", default=10, show_default=True,
              help="parallel workers")
@click.option("--rate", default=0.0, show_default=True,
              help="max requests per second across workers (0 = unlimited)")
@click.option("-t", "--timeout", default=15, show_default=True,
              help="per-request timeout in seconds")
@click.option("-k/-K", "--insecure/--secure", default=False,
              help="skip TLS verification (default: off)")
@click.option("--proxy", default=None,
              help="HTTP proxy URL (e.g. http://127.0.0.1:8080)")
@click.option("-H", "--header", "headers", multiple=True,
              help="extra header 'Name: Value' (repeatable)")
@click.option("--cookie", "cookies", multiple=True,
              help="extra cookie 'name=value' (repeatable)")
@click.option(
    "--storage-state",
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help="Playwright storage-state JSON for authenticated scans",
)
@click.option("-A", "--user-agent", default="",
              help="User-Agent header")
@click.option("--random-agent", is_flag=True,
              help="randomize the User-Agent per run")
@click.option("-q", "--quiet", is_flag=True,
              help="suppress banner and status (stdout stays clean)")
@click.option("-o", "--output", default=None,
              help="write results to file instead of stdout")
@click.option("--json", "as_json", is_flag=True,
              help="output results as JSON")
@click.option("--md", "as_md", is_flag=True,
              help="output a paste-ready Markdown writeup")
@click.option("-b", "--browser", default="chromium", show_default=True,
              type=click.Choice(["chromium", "firefox", "webkit"]),
              help="browser engine")
@click.option("--headless/--no-headless", default=True, show_default=True)
@click.pass_context
def main(
    ctx, concurrency, rate, timeout, insecure, proxy, headers, cookies, storage_state,
    user_agent, random_agent, quiet, output, as_json, as_md, browser, headless,
):
    """MoppScan — prototype pollution scanner for authorized testing.

    The simple path is `moppscan <URL>`. Use `all` for explicitly bounded
    discovery, or `sca`, `sspp`, and `exploit` for focused research.

    For authorized security testing and bug-bounty use only. You are
    responsible for every target you supply.
    """
    log.quiet = quiet
    ctx.ensure_object(dict)
    ctx.obj["opts"] = GlobalOpts(
        concurrency=concurrency,
        rate=rate,
        timeout=timeout,
        insecure=insecure,
        proxy=proxy,
        headers=list(headers),
        cookies=list(cookies),
        user_agent=user_agent,
        random_agent=random_agent,
        quiet=quiet,
        output=output,
        json=as_json,
        md=as_md,
        browser=browser,
        headless=headless,
        storage_state=storage_state,
    )
    if ctx.invoked_subcommand is None and not ctx.resilient_parsing:
        click.echo(ctx.get_help())


def gopts(ctx) -> GlobalOpts:
    return ctx.obj["opts"]


def maybe_banner() -> None:
    log.banner(__version__)


# Register subcommands last to avoid circular imports at definition time.
from moppscan.cmd.all import all_cmd  # noqa: E402
from moppscan.cmd.scan import scan_cmd  # noqa: E402
from moppscan.cmd.sca import sca_cmd  # noqa: E402
from moppscan.cmd.sspp import sspp_cmd  # noqa: E402
from moppscan.cmd.exploit import exploit_cmd  # noqa: E402
from moppscan.cmd.install import install_cmd  # noqa: E402
from moppscan.cmd.doctor import doctor_cmd  # noqa: E402
from moppscan.cmd.helpers import chains_cmd, payload_list_cmd  # noqa: E402

main.add_command(all_cmd)
main.add_command(scan_cmd)
main.add_command(sca_cmd)
main.add_command(sspp_cmd)
main.add_command(exploit_cmd)
main.add_command(install_cmd)
main.add_command(doctor_cmd)
main.add_command(payload_list_cmd)
main.add_command(chains_cmd)


def run() -> None:
    """Entry used by `python -m moppscan` and the console script."""
    try:
        main(standalone_mode=True)
    except SystemExit:
        raise
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
