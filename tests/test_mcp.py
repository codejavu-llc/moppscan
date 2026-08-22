from __future__ import annotations

import functools
import http.server
import threading
from pathlib import Path

import pytest

mcp = pytest.importorskip("mcp")

from mcp import Client

from moppscan.core.bulk_scanner import BulkResult
from moppscan.mcp_server import create_server

FIXTURES = str((Path(__file__).parent / "fixtures").resolve())


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args, **kwargs):
        pass


@pytest.fixture
def fixture_server():
    handler = functools.partial(_QuietHandler, directory=FIXTURES)
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.socket.getsockname()[1]}"
    finally:
        server.shutdown()


@pytest.mark.asyncio
async def test_mcp_discovery_and_catalog_contract():
    async with Client(create_server(), raise_exceptions=False) as client:
        discovered = await client.list_tools()
        tools = {tool.name: tool for tool in discovered.tools}
        assert set(tools) == {
            "moppscan_catalog_search",
            "moppscan_sca",
            "moppscan_client_scan",
            "moppscan_sspp_scan",
        }
        assert tools["moppscan_catalog_search"].annotations.read_only_hint is True
        assert tools["moppscan_sspp_scan"].annotations.destructive_hint is True

        result = await client.call_tool(
            "moppscan_catalog_search",
            {"query": "jquery", "limit": 2},
        )
        assert not result.is_error
        assert result.structured_content["entries"]
        assert len(result.structured_content["entries"]) <= 2


@pytest.mark.asyncio
async def test_mcp_active_tools_are_operator_gated():
    async with Client(create_server(), raise_exceptions=False) as client:
        result = await client.call_tool(
            "moppscan_client_scan",
            {"target": "https://example.com", "authorization_confirmed": True},
        )
        assert result.is_error
        assert "disabled by the server operator" in result.content[0].text


@pytest.mark.asyncio
async def test_mcp_passive_sca_on_allowlisted_private_fixture(fixture_server):
    server = create_server(
        allowed_hosts=("127.0.0.1",),
        allow_private=True,
    )
    async with Client(server, raise_exceptions=False) as client:
        result = await client.call_tool(
            "moppscan_sca",
            {"target": f"{fixture_server}/sca_page.html"},
        )
        assert not result.is_error
        assert result.structured_content["high_priority_candidates"] >= 1
        libraries = {
            finding["library"]
            for finding in result.structured_content["findings"]
        }
        assert "Lodash" in libraries


@pytest.mark.asyncio
async def test_mcp_client_result_declares_evidence_level(fixture_server, monkeypatch):
    async def fake_detect(urls, options):
        return [BulkResult(
            url=urls[0],
            status="vuln",
            confirmed_pp=True,
            polluted=True,
            polluted_keys=["mpp_test"],
        )]

    # This is a protocol/evidence contract test, so keep it browser-independent.
    # The real Chromium path is covered by the dedicated browser truth-set job.
    monkeypatch.setattr("moppscan.services.detect_urls", fake_detect)
    server = create_server(
        allowed_hosts=("127.0.0.1",),
        allow_private=True,
        allow_active=True,
    )
    async with Client(server, raise_exceptions=False) as client:
        result = await client.call_tool(
            "moppscan_client_scan",
            {
                "target": f"{fixture_server}/vuln_query.html",
                "authorization_confirmed": True,
            },
        )
        assert not result.is_error
        assert result.structured_content["confirmed_pp"] is True
        assert result.structured_content["evidence_level"] == "confirmed_source"
