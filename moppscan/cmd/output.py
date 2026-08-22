"""
Console + file output, modelled on SwaggerVu's internal/output package.

Status goes to stderr (banner, progress, [+]/[*]/[!] lines). Structured
results go to a Sink (stdout, or -o file) so pipes stay clean.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, TextIO


def _is_tty(stream: TextIO) -> bool:
    try:
        return stream.isatty()
    except Exception:
        return False


_COLOR = _is_tty(sys.stderr) and not os.environ.get("NO_COLOR")

_RESET = "\033[0m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_RED = "\033[31m"
_CYAN = "\033[36m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_MAGENTA = "\033[35m"


def colorize(color: str, text: str) -> str:
    if not _COLOR:
        return text
    return f"{color}{text}{_RESET}"


class Logger:
    """Human-readable status on stderr. Quiet mode silences everything but errors."""

    def __init__(self) -> None:
        self.quiet = False
        self._progress_active = False

    def _line(self, prefix: str, color: str, msg: str) -> None:
        if self.quiet:
            return
        self._clear_progress()
        print(f"{colorize(color, prefix)} {msg}", file=sys.stderr)

    def _clear_progress(self) -> None:
        if self._progress_active:
            print("\r\033[K", end="", file=sys.stderr)
            self._progress_active = False

    def info(self, msg: str) -> None:
        self._line("[*]", _CYAN, msg)

    def good(self, msg: str) -> None:
        self._line("[+]", _GREEN, msg)

    def warn(self, msg: str) -> None:
        self._line("[!]", _YELLOW, msg)

    def error(self, msg: str) -> None:
        # Errors always print — even in quiet mode.
        if self._progress_active:
            print("\r\033[K", end="", file=sys.stderr)
            self._progress_active = False
        print(f"{colorize(_RED, '[-]')} {msg}", file=sys.stderr)

    def progress(self, msg: str) -> None:
        if self.quiet or not _COLOR:
            return
        print(f"\r\033[K{colorize(_CYAN, '[*]')} {msg}", end="", file=sys.stderr, flush=True)
        self._progress_active = True

    def progress_done(self) -> None:
        if self._progress_active:
            print(file=sys.stderr)
            self._progress_active = False

    def banner(self, version: str) -> None:
        if self.quiet:
            return
        name = colorize(_BOLD + _CYAN, "  MoppScan")
        rest = colorize(_CYAN, " — prototype pollution scanner ")
        ver = colorize(_RESET, f"v{version}")
        print(f"{name}{rest}{ver}", file=sys.stderr)
        print(
            colorize(_YELLOW, "  authorized testing only — you are responsible for your targets"),
            file=sys.stderr,
        )
        print(file=sys.stderr)

    def summary(self, title: str, lines: list[str]) -> None:
        if self.quiet:
            return
        self._clear_progress()
        bar = colorize(_DIM, "──────── " + title + " ────────")
        print(bar, file=sys.stderr)
        for line in lines:
            print(f"  {line}", file=sys.stderr)


class Sink:
    """Collects structured results and flushes them to stdout or a file."""

    def __init__(self, path: str | None = None, as_json: bool = False) -> None:
        self.json = as_json
        self.items: list[Any] = []
        self._close = None
        if path:
            fh = open(path, "w", encoding="utf-8")
            self.w: TextIO = fh
            self._close = fh.close
        else:
            self.w = sys.stdout

    def write_line(self, line: str) -> None:
        if self.json:
            return
        print(line, file=self.w, flush=True)

    def add(self, item: Any) -> None:
        self.items.append(item)
        if not self.json:
            return

    def close(self) -> None:
        if self.json:
            json.dump(self.items, self.w, indent=2, default=str)
            print(file=self.w)
        if self._close:
            self._close()


def severity_color(sev: str) -> str:
    return {
        "CRITICAL": _RED,
        "HIGH": _YELLOW,
        "MEDIUM": _CYAN,
        "LOW": _GREEN,
        "INFO": _DIM,
        "VULN": _RED,
        "MAYBE": _YELLOW,
        "CLEAN": _GREEN,
        "ERROR": _DIM,
    }.get(sev.upper(), _CYAN)
