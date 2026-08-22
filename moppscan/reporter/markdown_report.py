"""
Paste-ready Markdown writeups for bug-bounty submissions.

Kept short on purpose: confirmed findings, PoCs, evidence, remediation.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from moppscan.reporter.json_report import JSONReporter, ScanReport


class MarkdownReporter:

    def write(self, report: ScanReport, output_path: Path) -> None:
        output_path.write_text(self.render(report), encoding="utf-8")

    def render(self, report: ScanReport) -> str:
        report.compute_stats()
        risk = JSONReporter._risk_level(report)
        confirmed = [r for r in report.injection_results if r.confirmed or r.xss_proof]
        parts = [
            f"# Prototype Pollution — `{report.target}`",
            "",
            f"**Severity:** {risk}  ",
            f"**Scan ID:** `{report.scan_id}`  ",
            f"**Date:** {report.started_at[:10]}  ",
            f"**Duration:** {report.duration_secs:.1f}s  ",
            "**Tool:** MoppScan 2.0",
            "",
            "## Summary",
            "",
            "| Metric | Value |",
            "|--------|-------|",
            f"| Confirmed PP | **{report.confirmed_pp}** |",
            f"| Confirmed impact proofs | **{report.confirmed_impacts}** |",
            f"| Direct component confirmations | {report.component_confirmations} |",
            f"| Candidate library chains | {len(report.chains.chains)} |",
            f"| Libraries | {', '.join(report.libraries_found) or '—'} |",
            f"| WAF | {', '.join(report.waf_detections) or 'none'} |",
            "",
        ]

        parts += _findings_md(confirmed)
        parts += _chains_md(report)
        parts += _evidence_md(confirmed)
        parts += _remediation_md()
        parts += _references_md()
        return "\n".join(parts)


def render_autopilot(payload: dict[str, Any]) -> str:
    """Markdown for an `all` run (detection + optional gadget/SCA/SSPP)."""
    s = payload.get("summary") or {}
    lines = [
        "# MoppScan autopilot report",
        "",
        f"**Targets:** {', '.join(f'`{t}`' for t in payload.get('targets') or []) or '—'}  ",
        f"**Confirmed PP:** {s.get('vuln', 0)}  ",
        f"**Gadget proofs:** {s.get('gadget_proofs', 0)}  ",
        f"**SCA HIGH:** {s.get('sca_high', 0)}  ",
        f"**SSPP:** {s.get('sspp', 0)}",
        "",
        "## Confirmed client-side PP",
        "",
    ]
    vulns = [r for r in payload.get("detection") or [] if r.get("status") == "vuln"]
    if not vulns:
        lines.append("*None.*")
    else:
        lines += ["| URL | PoC | Libraries |", "|-----|-----|-----------|"]
        for r in vulns:
            poc = (r.get("poc_urls") or [""])[0]
            libs = ", ".join(r.get("libraries") or [])
            lines.append(f"| `{r.get('url')}` | `{poc}` | {libs or '—'} |")

    sca = [f for f in payload.get("sca") or [] if f.get("severity") == "HIGH"]
    if sca:
        lines += ["", "## Passive gadget hits (SCA)", "",
                  "| Library | Version | Finding | JS |",
                  "|---------|---------|---------|----|"]
        for f in sca:
            lines.append(
                f"| {f.get('library')} | {f.get('version') or '?'} | "
                f"{f.get('gadget')} | `{f.get('js_url')}` |"
            )

    sspp = [r for r in payload.get("sspp") or [] if r.get("vulnerable")]
    if sspp:
        lines += ["", "## Server-side PP", ""]
        for r in sspp:
            techs = ", ".join(
                f["technique"] for f in r.get("findings") or [] if f.get("confirmed")
            )
            lines.append(f"- `{r.get('url')}` — {techs}")

    lines += ["", *_remediation_md(), "", *_references_md()]
    return "\n".join(lines)


def _findings_md(confirmed) -> list[str]:
    lines = ["## Findings", ""]
    if not confirmed:
        lines.append("*No confirmed prototype pollution.*")
        lines.append("")
        return lines
    for i, res in enumerate(confirmed[:25], 1):
        lines += [
            f"### {i}. {res.severity} — `{res.payload.param}`",
            "",
            f"**Vector:** `{res.payload.vector}` · **Notation:** `{res.payload.notation}`  ",
            f"**Evidence level:** `{res.evidence_level}` · "
            f"**Attacker reachable:** {'yes' if res.attacker_reachable else 'no (direct component experiment)'}  ",
            f"**Impact:** {res.impact or 'Prototype pollution'}  ",
            f"**Evidence:** {res.evidence or 'canary confirmed on Object.prototype'}",
            "",
            "**PoC**",
            "",
            "```",
            res.poc_url or res.url,
            "```",
            "",
        ]
        if res.screenshot:
            lines += [f"**Evidence screenshot:** `{res.screenshot}`", ""]
        if res.xss_proof:
            lines += ["Gadget proof fired (tagged canary). This is CRITICAL.", ""]
    return lines


def _chains_md(report: ScanReport) -> list[str]:
    top = [c for c in report.chains.chains if c.severity in ("CRITICAL", "HIGH")][:8]
    if not top:
        return []
    lines = [
        "## Candidate chains",
        "",
        "> Library correlation only. Manually verify the full source-to-impact path.",
        "",
    ]
    for c in top:
        lines += [
            f"### {c.source_library} → {c.gadget_library} ({c.gadget_name})",
            "",
            f"**Evidence:** candidate · **Catalog priority:** {c.severity}  ",
            f"**CVE:** {c.cve or 'n/a'}  ",
            f"**Impact:** {c.impact}",
            "",
            "```",
            c.poc_url,
            "```",
            "",
        ]
    return lines


def _evidence_md(confirmed) -> list[str]:
    shots = [r.screenshot for r in confirmed if r.screenshot]
    if not shots:
        return []
    lines = ["## Evidence", ""]
    for p in shots:
        lines.append(f"- `{p}`")
    lines.append("")
    return lines


def _remediation_md() -> list[str]:
    return [
        "## Remediation",
        "",
        "1. Never merge user-controlled keys into objects that inherit `Object.prototype`.",
        "2. Use `Object.create(null)` (or `Map`) for dictionaries that hold untrusted keys.",
        "3. Block `__proto__`, `constructor`, and `prototype` in every parser / deep-merge.",
        "4. Prefer `structuredClone()` or explicit field allow-lists over `_.merge` / `$.extend(true, …)`.",
        "5. Replace known-vulnerable parsers (`jquery-bbq`, `jquery-deparam`, `purl`, …) with `URLSearchParams`.",
        "6. Freeze the prototype at startup if the runtime allows it: `Object.freeze(Object.prototype)`.",
        "7. Add a CSP that blocks inline/script gadgets so a confirmed PP cannot become XSS.",
        "",
    ]


def _references_md() -> list[str]:
    return [
        "## References",
        "",
        "- [PortSwigger — prototype pollution](https://portswigger.net/web-security/prototype-pollution)",
        "- [PortSwigger — server-side prototype pollution](https://portswigger.net/research/server-side-prototype-pollution)",
        "- [BlackFan — client-side prototype pollution](https://github.com/BlackFan/client-side-prototype-pollution)",
        "- [OWASP — Prototype Pollution](https://owasp.org/www-community/attacks/Prototype_Pollution)",
        "",
    ]
