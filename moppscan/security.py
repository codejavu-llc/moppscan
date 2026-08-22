"""Network-scope controls shared by AI-facing integrations.

The command-line scanner remains suitable for explicitly supplied targets.  MCP
adds a stronger boundary because tool arguments can originate from untrusted
model output: every network target must be allowlisted by the operator and
non-public addresses are rejected unless the operator opts in.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


class TargetPolicyError(ValueError):
    """Raised when a URL is outside the operator-defined network scope."""


def _normalise_host(host: str) -> str:
    return host.rstrip(".").encode("idna").decode("ascii").lower()


def _resolve_host(host: str, port: int) -> tuple[str, ...]:
    records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return tuple(dict.fromkeys(record[4][0] for record in records))


def _is_non_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return not ip.is_global


@dataclass(frozen=True)
class NetworkPolicy:
    """Validate MCP targets and browser subrequests against a fixed scope."""

    allowed_hosts: tuple[str, ...]
    allow_private: bool = False

    def __post_init__(self) -> None:
        cleaned = tuple(_normalise_host(host) for host in self.allowed_hosts if host.strip())
        object.__setattr__(self, "allowed_hosts", cleaned)

    def _parse(self, url: str):
        try:
            parsed = urlsplit(url.strip())
            port = parsed.port
        except ValueError as exc:
            raise TargetPolicyError(f"invalid URL: {exc}") from exc
        if parsed.scheme.lower() not in {"http", "https"}:
            raise TargetPolicyError("only http:// and https:// targets are supported")
        if parsed.username or parsed.password:
            raise TargetPolicyError("URLs containing credentials are not accepted")
        if not parsed.hostname:
            raise TargetPolicyError("target URL must include a hostname")
        host = _normalise_host(parsed.hostname)
        return parsed, host, port or (443 if parsed.scheme.lower() == "https" else 80)

    def _host_is_allowed(self, host: str) -> bool:
        for allowed in self.allowed_hosts:
            if allowed.startswith("*."):
                suffix = allowed[1:]
                if host.endswith(suffix) and host != suffix[1:]:
                    return True
            elif host == allowed:
                return True
        return False

    def _require_allowed_host(self, host: str) -> None:
        if not self._host_is_allowed(host):
            raise TargetPolicyError(f"target host {host!r} is outside the MCP allowlist")

    async def _validate_address(self, host: str, port: int) -> None:
        try:
            ipaddress.ip_address(host)
            addresses = (host,)
        except ValueError:
            try:
                addresses = await asyncio.to_thread(_resolve_host, host, port)
            except OSError as exc:
                raise TargetPolicyError(f"could not resolve target host {host!r}") from exc
        if not addresses:
            raise TargetPolicyError(f"could not resolve target host {host!r}")
        if not self.allow_private and any(_is_non_public(address) for address in addresses):
            raise TargetPolicyError(
                f"target host {host!r} resolves to a non-public address; "
                "start the MCP server with --allow-private to opt in"
            )

    async def validate_target(self, url: str) -> str:
        """Validate an operator-scoped top-level target and return it unchanged."""
        parsed, host, port = self._parse(url)
        if not self.allowed_hosts:
            raise TargetPolicyError(
                "network tools are disabled until the MCP server is started with --allow-host"
            )
        self._require_allowed_host(host)
        await self._validate_address(host, port)
        return urlunsplit(parsed)

    async def guard_request(self, url: str, is_navigation: bool = False) -> None:
        """Playwright route hook: keep every network request in operator scope."""
        if urlsplit(url).scheme.lower() in {"about", "blob", "data"}:
            return
        _, host, port = self._parse(url)
        self._require_allowed_host(host)
        await self._validate_address(host, port)

    async def guard_outbound(self, url: str) -> None:
        """HTTP hook that keeps redirects and fetched assets in operator scope."""
        _, host, port = self._parse(url)
        self._require_allowed_host(host)
        await self._validate_address(host, port)


def redact_url(url: str) -> str:
    """Remove credentials and query values before a target URL reaches an AI model."""
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        if parsed.port:
            host = f"{host}:{parsed.port}"
        query = urlencode([(key, "<redacted>") for key, _ in parse_qsl(parsed.query)])
        return urlunsplit((parsed.scheme, host, parsed.path, query, parsed.fragment))
    except ValueError:
        return "<invalid-url>"
