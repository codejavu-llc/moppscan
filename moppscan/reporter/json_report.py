"""JSON reporter — machine-readable output."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from moppscan import __version__

from moppscan.core.injector import InjectionResult
from moppscan.core.chain_builder import ChainReport
from moppscan.core.gadget_bruteforcer import BruteResult
from moppscan.core.dom_clobber import ClobberResult
from moppscan.analysis.static_analyzer import StaticAnalysisResult
from moppscan.analysis.heuristic import HeuristicResult


REPORT_SCHEMA_VERSION = "1.0.0"
REPORT_SCHEMA_URL = (
    "https://raw.githubusercontent.com/codejavu-llc/moppscan/main/"
    "moppscan/schemas/report-v1.schema.json"
)


@dataclass
class ScanReport:
    target:          str
    scan_id:         str
    started_at:      str
    finished_at:     str
    duration_secs:   float

    injection_results:   list[InjectionResult]
    chains:              ChainReport
    static_findings:     list[StaticAnalysisResult]
    heuristic_findings:  list[HeuristicResult]

    total_payloads:   int = 0
    confirmed_pp:     int = 0
    xss_fired:        int = 0
    confirmed_impacts:int = 0
    component_confirmations: int = 0
    waf_detections:   list[str] = field(default_factory=list)
    libraries_found:  list[str] = field(default_factory=list)
    brute_results:    list[BruteResult]   = field(default_factory=list)
    clobber_results:  list[ClobberResult] = field(default_factory=list)

    def compute_stats(self) -> None:
        self.total_payloads = len(self.injection_results)
        self.confirmed_pp   = sum(
            1 for r in self.injection_results if r.confirmed and r.attacker_reachable
        )
        self.xss_fired      = sum(1 for r in self.injection_results if r.xss_fired)
        self.confirmed_impacts = sum(
            1 for r in self.injection_results if r.xss_proof and r.attacker_reachable
        )
        self.component_confirmations = sum(
            1 for r in self.injection_results if r.confirmed and not r.attacker_reachable
        )
        self.waf_detections = list({r.waf_name for r in self.injection_results if r.waf_name})


class JSONReporter:
    def write(self, report: ScanReport, output_path: Path) -> None:
        report.compute_stats()
        data = self._serialise(report)
        output_path.write_text(json.dumps(data, indent=2, default=str))

    def to_dict(self, report: ScanReport) -> dict[str, Any]:
        report.compute_stats()
        return self._serialise(report)

    def _serialise(self, report: ScanReport) -> dict[str, Any]:
        return {
            "schema_version": REPORT_SCHEMA_VERSION,
            "schema_url": REPORT_SCHEMA_URL,
            "meta": {
                "tool":        "MoppScan",
                "version":     __version__,
                "target":      report.target,
                "scan_id":     report.scan_id,
                "started_at":  report.started_at,
                "finished_at": report.finished_at,
                "duration_s":  round(report.duration_secs, 2),
            },
            "summary": {
                "total_payloads":  report.total_payloads,
                "confirmed_pp":    report.confirmed_pp,
                "impact_signals":  report.xss_fired,
                "confirmed_impacts": report.confirmed_impacts,
                "component_confirmations": report.component_confirmations,
                "candidate_chains": len(report.chains.chains),
                "waf_detected":    report.waf_detections,
                "libraries":       report.libraries_found,
                "risk":            self._risk_level(report),
            },
            "injection_results": [
                {
                    "url":             r.url,
                    "param":           r.payload.param,
                    "value":           r.payload.value,
                    "vector":          r.payload.vector,
                    "notation":        r.payload.notation,
                    "source_id":       r.payload.source_id,
                    "gadget_id":       r.payload.gadget_id,
                    "bypass":          r.payload.bypass,
                    "polluted":        r.polluted,
                    "confirmed":       r.confirmed,
                    "xss_fired":       r.xss_fired,
                    "xss_proof":       r.xss_proof,
                    "screenshot":      r.screenshot,
                    "xss_payloads":    r.xss_payloads,
                    "script_injected": r.script_injected,
                    "polluted_keys":   r.polluted_keys,
                    "gadget_triggered":r.gadget_triggered,
                    "waf_blocked":     r.waf_blocked,
                    "waf_name":        r.waf_name,
                    "severity":        r.severity,
                    "evidence_level":  r.evidence_level,
                    "attacker_reachable": r.attacker_reachable,
                    "reproduction":    r.reproduction,
                    "impact":          r.impact,
                    "evidence":        r.evidence,
                    "poc_url":         r.poc_url,
                }
                for r in report.injection_results
                if r.polluted or r.xss_fired or r.waf_blocked
            ],
            "chains": [
                {
                    "chain_id":       c.chain_id,
                    "source_library": c.source_library,
                    "gadget_library": c.gadget_library,
                    "gadget_name":    c.gadget_name,
                    "impact":         c.impact,
                    "severity":       "INFO",
                    "catalog_priority": c.severity,
                    "cve":            c.cve,
                    "poc_url":        c.poc_url,
                    "poc_curl":       c.poc_curl,
                    "description":    c.description,
                    "evidence_level": "candidate",
                }
                for c in report.chains.chains
            ],
            "static_analysis": [
                {
                    "url":        r.url,
                    "sinks":      [
                        {"sink": f.sink, "severity": f.severity, "line": f.line_no,
                         "text": f.line_text, "category": f.category}
                        for f in r.sinks
                    ],
                    "libraries": r.libraries,
                }
                for r in report.static_findings
                if r.sinks
            ],
            "heuristic": [
                {
                    "url":          r.url,
                    "findings":     [
                        {"technique": f.technique, "description": f.description,
                         "severity": f.severity, "evidence": f.evidence, "novel": f.novel}
                        for f in r.findings
                    ],
                    "passive_keys": r.passive_keys,
                    "sspp_hint":    r.sspp_hint,
                }
                for r in report.heuristic_findings
                if r.has_findings
            ],
            "gadget_brute": [
                {
                    "url":         r.url,
                    "total_props": r.total_props,
                    "batches_run": r.batches_run,
                    "hits": [
                        {
                            "prop":     h.prop,
                            "sink":     h.sink,
                            "severity": h.severity,
                            "element":  h.element,
                            "value":    h.value,
                            "context":  h.context,
                        }
                        for h in r.hits
                    ],
                    "error": r.error,
                }
                for r in report.brute_results
                if r.hits or r.error
            ],
            "dom_clobber": [
                {
                    "url": r.url,
                    "findings": [
                        {
                            "type":        f.type,
                            "description": f.description,
                            "severity":    f.severity,
                            "evidence":    f.evidence,
                            "poc_html":    f.poc_html,
                        }
                        for f in r.findings
                    ],
                    "combined_chains": r.combined_chains,
                }
                for r in report.clobber_results
                if r.has_findings
            ],
        }

    @staticmethod
    def _risk_level(report: ScanReport) -> str:
        if report.confirmed_impacts:
            return "CRITICAL"
        if report.confirmed_pp:
            return "MEDIUM"
        if (any(r.hits for r in report.brute_results)
                or any(r.has_findings for r in report.clobber_results)
                or report.chains.chains
                or any(r.polluted or r.xss_fired for r in report.injection_results)):
            return "LOW"
        return "LOW"
