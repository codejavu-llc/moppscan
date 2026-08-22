"""Local-first Model Context Protocol server for MoppScan."""

from __future__ import annotations

import argparse
import json
from typing import Any

from moppscan import __version__
from moppscan.security import NetworkPolicy
from moppscan.services import (
    CatalogResult,
    ClientScanResult,
    MoppScanService,
    SCAResult,
    SSPPScanResult,
)


def create_server(
    *,
    allowed_hosts: tuple[str, ...] = (),
    allow_private: bool = False,
    allow_active: bool = False,
    allow_sspp: bool = False,
):
    """Build an in-memory MCP server; transport startup stays in :func:`main`."""
    try:
        from mcp.server import MCPServer
        from mcp.types import ToolAnnotations
    except ImportError as exc:  # pragma: no cover - exercised by packaging smoke tests
        raise RuntimeError(
            'MCP support is optional; install it with pip install "moppscan[mcp]"'
        ) from exc

    policy = NetworkPolicy(allowed_hosts=allowed_hosts, allow_private=allow_private)
    service = MoppScanService(
        policy,
        allow_active=allow_active,
        allow_sspp=allow_sspp,
    )
    server = MCPServer(
        name="moppscan",
        title="MoppScan",
        description="Policy-gated prototype-pollution scanning for authorized targets",
        instructions=(
            "Use catalog tools freely. Network tools only work for hosts allowlisted by "
            "the human who started this server. Never claim authorization on the user's behalf."
        ),
        website_url="https://github.com/codejavu-llc/moppscan",
        version=__version__,
    )

    @server.tool(
        name="moppscan_catalog_search",
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
        structured_output=True,
    )
    def catalog_search(query: str = "", limit: int = 20) -> CatalogResult:
        """Search MoppScan's local gadget and vulnerable-parser catalogs."""
        return service.catalog_search(query=query, limit=limit)

    @server.tool(
        name="moppscan_sca",
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        structured_output=True,
    )
    async def sca(
        target: str,
        include_unknown_version: bool = False,
    ) -> SCAResult:
        """Passively fetch an allowlisted page or JS file and identify known PP risks."""
        return await service.sca(
            target,
            include_unknown_version=include_unknown_version,
        )

    @server.tool(
        name="moppscan_client_scan",
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        structured_output=True,
    )
    async def client_scan(
        target: str,
        authorization_confirmed: bool = False,
        timeout_seconds: int = 15,
    ) -> ClientScanResult:
        """Send canary query/hash probes to one allowlisted, explicitly authorized target."""
        return await service.client_scan(
            target,
            authorization_confirmed=authorization_confirmed,
            timeout_seconds=timeout_seconds,
        )

    @server.tool(
        name="moppscan_sspp_scan",
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        ),
        structured_output=True,
    )
    async def sspp_scan(
        target: str,
        authorization_confirmed: bool = False,
        method: str = "POST",
        base_body: dict[str, Any] | None = None,
    ) -> SSPPScanResult:
        """Run gated SSPP differential probes with cleanup verification."""
        return await service.sspp_scan(
            target,
            authorization_confirmed=authorization_confirmed,
            method=method,
            base_body=base_body,
        )

    @server.resource(
        "moppscan://catalog/summary",
        name="MoppScan catalog summary",
        description="Local metadata for known PP gadgets and vulnerable parsers",
        mime_type="application/json",
    )
    def catalog_resource() -> str:
        return json.dumps(service.catalog_search(limit=50).model_dump(), indent=2)

    @server.resource(
        "moppscan://docs/safety",
        name="MoppScan MCP safety model",
        mime_type="text/markdown",
    )
    def safety_resource() -> str:
        return (
            "# MoppScan MCP safety\n\n"
            "Network tools require an operator allowlist. Active tools additionally require "
            "startup flags and per-call authorization confirmation. Private networks are blocked "
            "unless the operator explicitly enables them. The server only uses local stdio.\n"
        )

    @server.prompt(
        name="authorized_prototype_pollution_assessment",
        title="Authorized prototype-pollution assessment",
    )
    def assessment_prompt(target: str) -> str:
        """Plan a scoped assessment without assuming authorization."""
        return (
            f"Help assess {target} for prototype pollution. First verify that the user is "
            "authorized and that the host is within the operator allowlist. Start with passive "
            "SCA; use active tools only when the server and user have explicitly enabled them."
        )

    return server


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="moppscan-mcp",
        description="Run MoppScan's local stdio MCP server.",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="HOST",
        help="exact hostname or *.example.com scope (repeatable)",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="permit private/loopback targets that are also allowlisted",
    )
    parser.add_argument(
        "--allow-active",
        action="store_true",
        help="enable canary-based client scanning",
    )
    parser.add_argument(
        "--allow-sspp",
        action="store_true",
        help="enable SSPP probes (also requires --allow-active)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main() -> None:
    args = _parser().parse_args()
    if args.allow_sspp and not args.allow_active:
        _parser().error("--allow-sspp also requires --allow-active")
    try:
        server = create_server(
            allowed_hosts=tuple(args.allow_host),
            allow_private=args.allow_private,
            allow_active=args.allow_active,
            allow_sspp=args.allow_sspp,
        )
    except RuntimeError as exc:
        raise SystemExit(f"error: {exc}") from exc
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
