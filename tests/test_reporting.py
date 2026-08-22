"""Evidence grading must stay conservative across every reporter."""

from __future__ import annotations

import json

from jsonschema import Draft202012Validator

from moppscan.cmd.pipeline import ScanOpts
from moppscan.core.bulk_scanner import BulkConfig
from moppscan.core.chain_builder import ChainBuilder, ChainReport
from moppscan.core.crawler import CrawlerConfig
from moppscan.core.injector import InjectionResult
from moppscan.payloads.generator import Payload
from moppscan.reporter.json_report import JSONReporter, ScanReport
from moppscan.schemas import report_schema_path


def _payload() -> Payload:
    return Payload(
        param="__proto__[mpp_test]",
        value="mpv_test",
        vector="query",
        notation="bracket_proto",
        canary_key="mpp_test",
        canary_value="mpv_test",
    )


def _report(result: InjectionResult, chains: ChainReport | None = None) -> ScanReport:
    return ScanReport(
        target="https://example.com/",
        scan_id="pp_test",
        started_at="2026-01-01T00:00:00+00:00",
        finished_at="2026-01-01T00:00:01+00:00",
        duration_secs=1.0,
        injection_results=[result],
        chains=chains or ChainReport(),
        static_findings=[],
        heuristic_findings=[],
    )


def test_unrelated_page_signal_and_catalog_chain_are_not_impact():
    signal = InjectionResult(
        url="https://example.com/",
        payload=_payload(),
        xss_fired=True,
    )
    candidates = ChainBuilder().build(
        ["jquery-bbq"], ["jquery"], base_url="https://example.com/"
    )
    report = _report(signal, candidates)
    data = JSONReporter().to_dict(report)

    assert report.confirmed_impacts == 0
    assert data["summary"]["risk"] == "LOW"
    assert data["summary"]["candidate_chains"] > 0
    assert data["injection_results"][0]["evidence_level"] == "signal"


def test_only_tagged_execution_is_critical():
    source = InjectionResult(
        url="https://example.com/",
        payload=_payload(),
        polluted=True,
        confirmed=True,
    )
    assert source.evidence_level == "confirmed_source"
    assert source.severity == "MEDIUM"
    assert JSONReporter().to_dict(_report(source))["summary"]["risk"] == "MEDIUM"

    impact = InjectionResult(
        url="https://example.com/",
        payload=_payload(),
        polluted=True,
        confirmed=True,
        xss_fired=True,
        xss_proof=True,
    )
    assert impact.evidence_level == "confirmed_impact"
    assert impact.severity == "CRITICAL"
    assert JSONReporter().to_dict(_report(impact))["summary"]["risk"] == "CRITICAL"


def test_direct_component_confirmation_is_not_a_target_vulnerability():
    component = InjectionResult(
        url="https://example.com/",
        payload=_payload(),
        polluted=True,
        confirmed=True,
        xss_fired=True,
        xss_proof=True,
        attacker_reachable=False,
        reproduction="direct_component",
    )
    report = _report(component)
    data = JSONReporter().to_dict(report)
    assert component.evidence_level == "component_impact"
    assert component.severity == "INFO"
    assert report.confirmed_pp == 0
    assert report.confirmed_impacts == 0
    assert report.component_confirmations == 1
    assert data["summary"]["risk"] == "LOW"


def test_deep_profile_keeps_active_research_gated():
    safe = ScanOpts.from_profile("deep")
    assert safe.static and safe.heuristic
    assert not safe.brute and not safe.dom_clobber
    assert not safe.web_storage and not safe.postmessage

    active = ScanOpts.from_profile("deep", gadgets=True)
    assert active.brute and active.dom_clobber
    assert active.web_storage and active.postmessage


def test_browser_security_policy_is_preserved_by_default():
    assert CrawlerConfig().strip_csp is False
    assert CrawlerConfig().strip_xfo is False
    assert BulkConfig().strip_csp is False


def test_json_report_matches_the_shipped_versioned_schema():
    impact = InjectionResult(
        url="https://example.com/",
        payload=_payload(),
        polluted=True,
        confirmed=True,
        xss_fired=True,
        xss_proof=True,
    )
    data = JSONReporter().to_dict(_report(impact))
    with report_schema_path().open(encoding="utf-8") as handle:
        schema = json.load(handle)
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(data)
