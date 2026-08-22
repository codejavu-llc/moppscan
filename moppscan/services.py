"""Typed application services shared by integrations such as MCP."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from moppscan.analysis.sca import SCAEngine
from moppscan.cmd.context import GlobalOpts
from moppscan.cmd.pipeline import detect_urls
from moppscan.core.sspp import SSPPConfig, SSPPScanner
from moppscan.security import NetworkPolicy, TargetPolicyError, redact_url

_DATA = Path(__file__).parent / "payloads"


class CatalogEntry(BaseModel):
    kind: Literal["gadget", "source"]
    id: str
    library: str
    confidence: str = ""
    reference: str = ""
    findings: list[str] = Field(default_factory=list)


class CatalogResult(BaseModel):
    query: str
    entries: list[CatalogEntry]
    truncated: bool = False


class SCAFindingOutput(BaseModel):
    severity: str
    evidence_level: Literal["candidate"] = "candidate"
    library: str
    version: str | None
    finding: str
    affected_range: str
    confidence: str
    cve: str | None
    reference: str
    js_url: str


class SCAResult(BaseModel):
    target: str
    findings: list[SCAFindingOutput]
    high_priority_candidates: int
    truncated: bool = False


class ClientScanResult(BaseModel):
    target: str
    status: str
    evidence_level: Literal["none", "candidate", "confirmed_source"]
    confirmed_pp: bool
    polluted_keys: list[str] = Field(default_factory=list)
    libraries: list[str] = Field(default_factory=list)
    waf: str | None = None
    error: str | None = None
    poc_urls: list[str] = Field(default_factory=list)


class SSPPFindingOutput(BaseModel):
    technique: str
    evidence_level: Literal["candidate", "confirmed_source"]
    confirmed: bool
    reset_ok: bool
    evidence: str


class SSPPScanResult(BaseModel):
    target: str
    vulnerable: bool
    findings: list[SSPPFindingOutput] = Field(default_factory=list)
    error: str | None = None


class MoppScanService:
    """A bounded, policy-enforced interface for non-CLI callers."""

    def __init__(
        self,
        policy: NetworkPolicy,
        *,
        allow_active: bool = False,
        allow_sspp: bool = False,
    ) -> None:
        self.policy = policy
        self.allow_active = allow_active
        self.allow_sspp = allow_sspp

    @staticmethod
    def _load_catalog(name: str) -> list[dict[str, Any]]:
        return json.loads((_DATA / name).read_text(encoding="utf-8"))

    def catalog_search(self, query: str = "", limit: int = 20) -> CatalogResult:
        limit = min(max(limit, 1), 50)
        needle = query.casefold().strip()
        entries: list[CatalogEntry] = []

        for item in self._load_catalog("gadgets.json"):
            entry = CatalogEntry(
                kind="gadget",
                id=item.get("id", ""),
                library=item.get("library", item.get("id", "")),
                confidence=item.get("confidence", ""),
                reference=item.get("reference", ""),
                findings=[g.get("name", "gadget") for g in item.get("gadgets", [])],
            )
            if not needle or needle in entry.model_dump_json().casefold():
                entries.append(entry)

        for item in self._load_catalog("pp_sources.json"):
            entry = CatalogEntry(
                kind="source",
                id=item.get("id", ""),
                library=item.get("library", item.get("id", "")),
                confidence="confirmed" if not item.get("fixed", False) else "fixed",
                reference=item.get("reference", ""),
                findings=[item.get("cve") or "known parser source"],
            )
            if not needle or needle in entry.model_dump_json().casefold():
                entries.append(entry)

        return CatalogResult(
            query=query,
            entries=entries[:limit],
            truncated=len(entries) > limit,
        )

    async def sca(
        self,
        target: str,
        *,
        include_unknown_version: bool = False,
    ) -> SCAResult:
        target = await self.policy.validate_target(target)
        engine = SCAEngine(
            include_unknown_version=include_unknown_version,
            verify_ssl=True,
            request_guard=self.policy.guard_outbound,
        )
        if target.split("?", 1)[0].lower().endswith((".js", ".mjs")):
            findings = await engine.analyze_urls([target], fetch=True, concurrency=2)
        else:
            findings = await engine.analyze_page(target, concurrency=4)

        ordered = sorted(
            findings,
            key=lambda finding: ({"HIGH": 0, "MEDIUM": 1, "INFO": 2}.get(finding.severity, 3),
                                 finding.library),
        )
        output = [
            SCAFindingOutput(
                severity=finding.severity,
                library=finding.library,
                version=finding.version,
                finding=finding.gadget,
                affected_range=finding.versions_range,
                confidence=finding.confidence,
                cve=finding.cve,
                reference=finding.reference,
                js_url=redact_url(finding.js_url),
            )
            for finding in ordered[:100]
        ]
        return SCAResult(
            target=redact_url(target),
            findings=output,
            high_priority_candidates=sum(
                1 for finding in findings if finding.severity == "HIGH"
            ),
            truncated=len(ordered) > 100,
        )

    async def client_scan(
        self,
        target: str,
        *,
        authorization_confirmed: bool,
        timeout_seconds: int = 15,
    ) -> ClientScanResult:
        if not self.allow_active:
            raise PermissionError("active MCP scans are disabled by the server operator")
        if not authorization_confirmed:
            raise PermissionError("the caller must confirm authorization for this target")
        target = await self.policy.validate_target(target)
        options = GlobalOpts(
            concurrency=1,
            rate=2.0,
            timeout=min(max(timeout_seconds, 3), 30),
            insecure=False,
            quiet=True,
            request_guard=self.policy.guard_request,
        )
        result = (await detect_urls([target], options))[0]
        return ClientScanResult(
            target=redact_url(result.url),
            status=result.status,
            evidence_level=(
                "confirmed_source"
                if result.confirmed_pp
                else "candidate" if result.status == "maybe" else "none"
            ),
            confirmed_pp=result.confirmed_pp,
            polluted_keys=result.polluted_keys[:20],
            libraries=result.libraries[:20],
            waf=result.waf,
            error=(result.error or "")[:300] or None,
            poc_urls=[redact_url(url) for url in result.poc_urls[:4]],
        )

    async def sspp_scan(
        self,
        target: str,
        *,
        authorization_confirmed: bool,
        method: str = "POST",
        base_body: dict[str, Any] | None = None,
    ) -> SSPPScanResult:
        if not self.allow_active or not self.allow_sspp:
            raise PermissionError("SSPP MCP scans are disabled by the server operator")
        if not authorization_confirmed:
            raise PermissionError("the caller must confirm authorization for this target")
        method = method.upper()
        if method not in {"POST", "PUT", "PATCH"}:
            raise TargetPolicyError("SSPP MCP scans only allow POST, PUT, or PATCH")
        target = await self.policy.validate_target(target)
        scanner = SSPPScanner(SSPPConfig(
            timeout=15.0,
            verify_ssl=True,
            request_guard=self.policy.guard_outbound,
        ))
        result = await scanner.scan(target, method=method, base_body=base_body or {})
        return SSPPScanResult(
            target=redact_url(result.url),
            vulnerable=result.vulnerable,
            error=(result.error or "")[:300] or None,
            findings=[
                SSPPFindingOutput(
                    technique=finding.technique,
                    evidence_level=(
                        "confirmed_source" if finding.confirmed else "candidate"
                    ),
                    confirmed=finding.confirmed,
                    reset_ok=finding.reset_ok,
                    evidence=finding.evidence[:500],
                )
                for finding in result.findings[:10]
            ],
        )
