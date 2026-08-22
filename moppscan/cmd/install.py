"""`install` — one-shot Playwright browser bootstrap."""

from __future__ import annotations

import subprocess
import sys

import click

from moppscan.cmd.context import log


@click.command("install")
def install_cmd():
    """Install the Playwright Chromium browser (run once after pip install)."""
    log.info("installing Playwright Chromium…")
    subprocess.run(
        [sys.executable, "-m", "playwright", "install", "chromium"],
        check=True,
    )
    log.good("done. run  moppscan <target>  to start, or moppscan doctor to verify.")
