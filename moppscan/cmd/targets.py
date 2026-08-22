"""Resolve targets from args, -l files, and piped stdin — SwaggerVu-style."""

from __future__ import annotations

import sys
from pathlib import Path
from urllib.parse import urlparse

from moppscan.core.bulk_scanner import read_url_file


def classify(target: str) -> str:
    """Return 'file' | 'url' | 'domain'."""
    if Path(target).is_file():
        return "file"
    parsed = urlparse(target if "://" in target else "https://" + target)
    if parsed.query or (parsed.path and parsed.path not in ("", "/")):
        return "url"
    return "domain"


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return raw
    if "://" not in raw:
        return "https://" + raw
    return raw


def read_targets(list_file: str | None, args: list[str], *, read_stdin: bool = True) -> list[str]:
    """
    Gather unique targets from positional args, an optional -l file, and
    stdin when it is piped (not a TTY). Blank lines and # comments are skipped.
    """
    seen: set[str] = set()
    out: list[str] = []

    def add(s: str) -> None:
        s = s.strip()
        if not s or s.startswith("#") or s in seen:
            return
        seen.add(s)
        out.append(s)

    for a in args:
        add(a)

    if list_file:
        if Path(list_file).is_file():
            for u in read_url_file(list_file):
                add(u)
        else:
            add(list_file)

    if read_stdin:
        try:
            if not sys.stdin.isatty():
                for line in sys.stdin:
                    add(line)
        except Exception:
            pass

    return out


def expand_input(target: str) -> tuple[str, list[str]]:
    """
    Classify a single user token and, if it is a file, expand it to URLs.
    Returns (kind, urls_or_seed).
    """
    kind = classify(target)
    if kind == "file":
        return kind, read_url_file(target)
    return kind, [normalize_url(target)]
