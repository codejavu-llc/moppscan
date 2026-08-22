"""Environment diagnostics for a predictable first run."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import platform
import subprocess
import sys
from dataclasses import asdict, dataclass

import click

from moppscan import __version__
from moppscan.cmd.context import run_async


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    fix: str = ""
    required: bool = True


async def _browser_check(browser_name: str) -> Check:
    try:
        from playwright.async_api import async_playwright

        async with async_playwright() as playwright:
            launcher = getattr(playwright, browser_name)
            args = ["--no-sandbox", "--disable-dev-shm-usage"] if browser_name == "chromium" else []
            browser = await launcher.launch(headless=True, args=args)
            try:
                page = await browser.new_page()
                await page.goto("data:text/html,<title>moppscan-doctor</title>")
                title = await page.title()
            finally:
                await browser.close()
        return Check("browser", title == "moppscan-doctor", f"{browser_name} launched successfully")
    except Exception as exc:
        detail = " ".join(str(exc).split())[:300]
        return Check(
            "browser",
            False,
            f"{browser_name} could not launch: {detail}",
            f"moppscan doctor --fix --browser {browser_name}",
        )


def _base_checks() -> list[Check]:
    py_ok = (3, 10) <= sys.version_info[:2] <= (3, 13)
    checks = [
        Check(
            "python",
            py_ok,
            f"Python {platform.python_version()}",
            "install Python 3.10–3.13" if not py_ok else "",
        ),
        Check("moppscan", True, f"MoppScan {__version__}"),
        Check(
            "playwright",
            (playwright_ok := importlib.util.find_spec("playwright") is not None),
            (
                "Playwright Python package is installed"
                if playwright_ok
                else "Playwright Python package is missing"
            ),
            '' if playwright_ok else 'python -m pip install "moppscan"',
        ),
    ]
    try:
        mcp_version = importlib.metadata.version("mcp")
        checks.append(Check("mcp", True, f"MCP SDK {mcp_version}", required=False))
    except importlib.metadata.PackageNotFoundError:
        checks.append(Check(
            "mcp",
            False,
            "optional MCP SDK is not installed",
            'python -m pip install "moppscan[mcp]"',
            required=False,
        ))
    return checks


async def _run_checks(browser_name: str) -> list[Check]:
    checks = _base_checks()
    if checks[2].ok:
        checks.append(await _browser_check(browser_name))
    else:
        checks.append(Check("browser", False, "not checked because Playwright is missing"))
    return checks


@click.command("doctor")
@click.option(
    "--fix",
    is_flag=True,
    help="install the selected Playwright browser when it is missing",
)
@click.pass_context
def doctor_cmd(ctx: click.Context, fix: bool) -> None:
    """Check that MoppScan and its browser are ready to scan."""
    from moppscan.cmd.root import gopts

    opts = gopts(ctx)
    checks = run_async(_run_checks(opts.browser))
    browser = next(check for check in checks if check.name == "browser")

    if fix and not browser.ok:
        subprocess.run(
            [sys.executable, "-m", "playwright", "install", opts.browser],
            check=True,
        )
        checks = run_async(_run_checks(opts.browser))

    required_ok = all(check.ok for check in checks if check.required)
    if opts.json:
        click.echo(json.dumps({
            "ready": required_ok,
            "checks": [asdict(check) for check in checks],
        }, indent=2))
    else:
        for check in checks:
            mark = "OK" if check.ok else ("OPTIONAL" if not check.required else "FAIL")
            click.echo(f"{mark:8} {check.name:12} {check.detail}")
            if check.fix and not check.ok:
                click.echo(f"         fix: {check.fix}")
        click.echo("\nReady to scan." if required_ok else "\nNot ready; apply the fixes above.")

    if not required_ok:
        raise click.exceptions.Exit(1)
