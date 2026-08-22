from __future__ import annotations

import pytest

import moppscan.security as security
from moppscan.security import NetworkPolicy, TargetPolicyError, redact_url


@pytest.mark.asyncio
async def test_network_policy_requires_allowlist():
    with pytest.raises(TargetPolicyError, match="allow-host"):
        await NetworkPolicy(()).validate_target("https://example.com/")


@pytest.mark.asyncio
async def test_network_policy_allows_scoped_public_host(monkeypatch):
    monkeypatch.setattr(security, "_resolve_host", lambda host, port: ("93.184.216.34",))
    policy = NetworkPolicy(("example.com",))
    assert await policy.validate_target("https://example.com/path") == "https://example.com/path"
    with pytest.raises(TargetPolicyError, match="outside"):
        await policy.validate_target("https://other.example/path")
    with pytest.raises(TargetPolicyError, match="outside"):
        await policy.guard_outbound("https://public-but-unscoped.example/script.js")
    with pytest.raises(TargetPolicyError, match="outside"):
        await policy.guard_request("https://public-but-unscoped.example/image.png")
    await policy.guard_request("data:text/plain,local-browser-resource")


@pytest.mark.asyncio
async def test_network_policy_blocks_private_by_default():
    policy = NetworkPolicy(("127.0.0.1",))
    with pytest.raises(TargetPolicyError, match="non-public"):
        await policy.validate_target("http://127.0.0.1:8080/")
    private_policy = NetworkPolicy(("127.0.0.1",), allow_private=True)
    assert await private_policy.validate_target("http://127.0.0.1:8080/")


@pytest.mark.asyncio
async def test_network_policy_rejects_credentials_and_non_http():
    policy = NetworkPolicy(("example.com",))
    with pytest.raises(TargetPolicyError, match="credentials"):
        await policy.validate_target("https://user:pass@example.com/")
    with pytest.raises(TargetPolicyError, match="only http"):
        await policy.validate_target("file:///etc/passwd")


def test_redact_url_removes_credentials_and_query_values():
    redacted = redact_url("https://user:pass@example.com/p?token=secret&id=42#part")
    assert "user" not in redacted
    assert "secret" not in redacted
    assert "42" not in redacted
    assert "token=" in redacted and "id=" in redacted
