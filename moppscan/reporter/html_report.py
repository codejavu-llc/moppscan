"""Self-contained dark HTML report — dashboard, PoCs, embedded evidence."""

from __future__ import annotations

import base64
import html
from pathlib import Path

from moppscan.reporter.json_report import JSONReporter, ScanReport

_CSS = """
:root{--bg:#070b10;--panel:#0e141c;--card:#121a24;--line:#1e2a38;
  --ink:#e7eef7;--muted:#8b9bb0;--crit:#ff4d5a;--high:#ffb020;
  --med:#3d9eff;--low:#3dd68c;--acc:#6ee7ff}
*{box-sizing:border-box;margin:0;padding:0}
body{font:15px/1.55 ui-sans-serif,system-ui,Inter,Segoe UI,sans-serif;
  background:radial-gradient(1200px 600px at 10% -10%,#122033 0%,transparent 50%),var(--bg);
  color:var(--ink)}
header{padding:2.4rem 2.5rem 1.8rem;border-bottom:1px solid var(--line);
  background:linear-gradient(180deg,#101826,transparent)}
header .brand{font:600 12px/1 ui-monospace,SFMono-Regular,Menlo,monospace;
  letter-spacing:.18em;text-transform:uppercase;color:var(--acc)}
header h1{font-size:1.85rem;font-weight:720;letter-spacing:-.03em;margin:.45rem 0 .35rem}
header .meta{color:var(--muted);font-size:.92rem}
.wrap{max-width:1120px;margin:0 auto;padding:1.6rem 2rem 3rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.8rem;margin:1.2rem 0 1.8rem}
.stat{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:1rem 1.05rem}
.stat b{display:block;font-size:1.85rem;font-weight:760;letter-spacing:-.03em}
.stat span{color:var(--muted);font-size:.72rem;letter-spacing:.08em;text-transform:uppercase}
.crit{color:var(--crit)}.high{color:var(--high)}.med{color:var(--med)}.low{color:var(--low)}
.badge{display:inline-block;padding:.12rem .55rem;border-radius:999px;font-size:.7rem;
  font-weight:700;letter-spacing:.04em;text-transform:uppercase}
.badge.CRITICAL{background:#3a1216;color:var(--crit);border:1px solid #6b1c24}
.badge.HIGH{background:#3a2a0c;color:var(--high);border:1px solid #6b4e14}
.badge.MEDIUM{background:#0d2238;color:var(--med);border:1px solid #1b4a78}
.badge.LOW,.badge.INFO{background:#10261c;color:var(--low);border:1px solid #1d4d35}
h2{font-size:1.05rem;font-weight:700;margin:1.8rem 0 .8rem;color:var(--acc);
  letter-spacing:.04em;text-transform:uppercase}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:.65rem 0;overflow:hidden}
.card head,.hd{padding:.85rem 1rem;display:flex;gap:.7rem;align-items:center;cursor:pointer}
.hd:hover{background:#17202b}
.hd .title{flex:1;font-weight:600;word-break:break-all}
.body{display:none;padding:0 1rem 1rem;border-top:1px solid var(--line)}
.body.open{display:block}
pre{background:#05080c;color:#d7e3f0;border-radius:8px;padding:.85rem 1rem;overflow:auto;
  font:12.5px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;margin:.7rem 0}
.copy{float:right;background:var(--acc);color:#041018;border:0;border-radius:6px;
  padding:.25rem .65rem;font-weight:700;cursor:pointer;font-size:.75rem}
table{width:100%;border-collapse:collapse;font-size:.88rem}
th,td{padding:.5rem .65rem;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--muted);font-size:.72rem;letter-spacing:.06em;text-transform:uppercase}
code{font-family:ui-monospace,Menlo,monospace;font-size:.86em;color:#c5e4ff}
.shot{width:100%;border-radius:10px;border:1px solid var(--line);margin:.6rem 0}
footer{color:var(--muted);text-align:center;padding:2rem;font-size:.8rem}
.risk{font-weight:800}
"""

_JS = """
<script>
function tog(el){const b=el.nextElementSibling;b.classList.toggle('open');
  el.querySelector('.ch').textContent=b.classList.contains('open')?'▲':'▼'}
function cp(btn,t){navigator.clipboard.writeText(t).then(()=>{btn.textContent='copied';
  setTimeout(()=>btn.textContent='copy',1200)})}
</script>
"""


def _esc(s: object) -> str:
    return html.escape("" if s is None else str(s), quote=True)


def _embed(path: str) -> str:
    p = Path(path)
    if not path or not p.is_file():
        return ""
    try:
        b64 = base64.b64encode(p.read_bytes()).decode("ascii")
    except Exception:
        return f"<p class='muted'>screenshot: {_esc(path)}</p>"
    return f"<img class='shot' alt='evidence' src='data:image/png;base64,{b64}'>"


class HTMLReporter:
    def write(self, report: ScanReport, output_path: Path) -> None:
        output_path.write_text(self.render(report), encoding="utf-8")

    def render(self, report: ScanReport) -> str:
        report.compute_stats()
        data = JSONReporter().to_dict(report)
        risk = data["summary"]["risk"]
        risk_cls = {"CRITICAL": "crit", "HIGH": "high", "MEDIUM": "med"}.get(risk, "low")
        body = "".join([
            self._header(report, risk, risk_cls),
            "<div class='wrap'>",
            self._stats(report, data),
            self._findings(report),
            self._chains(report),
            self._static(report),
            self._heuristic(report),
            self._waf(report),
            "</div>",
            "<footer>MoppScan 2.0 · authorized testing only · canary-confirmed findings</footer>",
        ])
        return (
            "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>MoppScan — {_esc(report.target)}</title>"
            f"<style>{_CSS}</style></head><body>{body}{_JS}</body></html>"
        )

    def _header(self, r: ScanReport, risk: str, cls: str) -> str:
        return (
            "<header><div class='brand'>MoppScan</div>"
            f"<h1>Prototype pollution report</h1>"
            f"<div class='meta'>{_esc(r.target)} · {r.started_at[:10]} · "
            f"{r.duration_secs:.1f}s · scan {_esc(r.scan_id)} · "
            f"risk <span class='risk {cls}'>{_esc(risk)}</span></div></header>"
        )

    def _stats(self, r: ScanReport, data: dict) -> str:
        s = data["summary"]
        cards = [
            (r.confirmed_pp, "confirmed sources", "med" if r.confirmed_pp else ""),
            (r.confirmed_impacts, "confirmed impacts", "crit" if r.confirmed_impacts else ""),
            (r.component_confirmations, "component only", "low" if r.component_confirmations else ""),
            (s["candidate_chains"], "candidate chains", "low" if s["candidate_chains"] else ""),
            (r.total_payloads, "payloads", ""),
            (", ".join(r.waf_detections) or "none", "WAF", ""),
        ]
        inner = "".join(
            f"<div class='stat'><b class='{cls}'>{_esc(val)}</b><span>{_esc(lbl)}</span></div>"
            for val, lbl, cls in cards
        )
        return f"<div class='grid'>{inner}</div>"

    def _findings(self, r: ScanReport) -> str:
        hits = [x for x in r.injection_results if x.confirmed or x.xss_proof]
        if not hits:
            return "<h2>Findings</h2><p>No confirmed prototype pollution.</p>"
        cards = []
        for res in hits[:50]:
            poc = res.poc_url or res.url
            js_poc = poc.replace("\\", "\\\\").replace("'", "\\'")
            shot = _embed(res.screenshot) if res.screenshot else ""
            cards.append(
                "<div class='card'>"
                f"<div class='hd' onclick='tog(this)'>"
                f"<span class='badge {res.severity}'>{res.severity}</span>"
                f"<span class='title'>{_esc(res.payload.param)}</span>"
                f"<span class='ch'>▼</span></div>"
                f"<div class='body'><table>"
                f"<tr><th>vector</th><td><code>{_esc(res.payload.vector)}</code></td></tr>"
                f"<tr><th>notation</th><td><code>{_esc(res.payload.notation)}</code></td></tr>"
                f"<tr><th>impact</th><td>{_esc(res.impact)}</td></tr>"
                f"<tr><th>evidence</th><td>{_esc(res.evidence)}</td></tr>"
                f"<tr><th>evidence level</th><td><code>{_esc(res.evidence_level)}</code></td></tr>"
                f"<tr><th>attacker reachable</th><td>{'yes' if res.attacker_reachable else 'no — direct component experiment'}</td></tr>"
                f"<tr><th>impact proof</th><td>{'yes' if res.xss_proof else 'no'}</td></tr>"
                f"<tr><th>gadget</th><td>{_esc(res.gadget_id) if res.gadget_triggered or res.gadget_id else '—'}</td></tr>"
                f"</table><p style='margin-top:.8rem'><strong>PoC</strong>"
                f"<button class='copy' onclick=\"cp(this,'{js_poc}')\">copy</button></p>"
                f"<pre>{_esc(poc)}</pre>{shot}</div></div>"
            )
        return f"<h2>Findings ({len(hits)})</h2>{''.join(cards)}"

    def _chains(self, r: ScanReport) -> str:
        if not r.chains.chains:
            return ""
        rows = []
        for c in r.chains.chains[:30]:
            poc = c.poc_url.replace("\\", "\\\\").replace("'", "\\'")
            rows.append(
                f"<tr><td><span class='badge INFO'>candidate</span> "
                f"<small>{_esc(c.severity.lower())} priority</small></td>"
                f"<td>{_esc(c.source_library)}</td><td>{_esc(c.gadget_library)}</td>"
                f"<td>{_esc(c.gadget_name)}</td><td>{_esc(c.impact)}</td>"
                f"<td>{_esc(c.cve or '—')}</td>"
                f"<td><button class='copy' onclick=\"cp(this,'{poc}')\">copy</button></td></tr>"
            )
        return (
            f"<h2>Candidate chains ({len(r.chains.chains)})</h2>"
            "<p>Library correlation only. These rows are not confirmed impact.</p>"
            "<table><thead><tr><th>evidence</th><th>source</th><th>gadget</th>"
            "<th>name</th><th>impact</th><th>cve</th><th></th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )

    def _static(self, r: ScanReport) -> str:
        sus = [sr for sr in r.static_findings if sr.sinks]
        if not sus:
            return ""
        items = []
        for sr in sus[:10]:
            sinks = "".join(
                f"<li><span class='badge {f.severity}'>{f.severity}</span> "
                f"<code>{_esc(f.sink)}</code> L{f.line_no}: <code>{_esc(f.line_text[:80])}</code></li>"
                for f in sr.sinks[:10]
            )
            items.append(
                f"<details><summary>{_esc(sr.url)} ({len(sr.sinks)} sinks)</summary>"
                f"<ul style='margin:1rem 0 0 1.2rem'>{sinks}</ul></details>"
            )
        return f"<h2>Static analysis</h2>{''.join(items)}"

    def _heuristic(self, r: ScanReport) -> str:
        hits = [hr for hr in r.heuristic_findings if hr.has_findings]
        if not hits:
            return ""
        items = []
        for hr in hits[:10]:
            fl = "".join(
                f"<li><span class='badge {f.severity}'>{f.severity}</span> "
                f"{_esc(f.description)} — <em>{_esc(f.evidence[:150])}</em></li>"
                for f in hr.findings
            )
            items.append(
                f"<details><summary>{_esc(hr.url)}</summary>"
                f"<ul style='margin:1rem 0 0 1.2rem'>{fl}</ul></details>"
            )
        return f"<h2>Heuristic</h2>{''.join(items)}"

    def _waf(self, r: ScanReport) -> str:
        if not r.waf_detections:
            return ""
        bypassed = [x for x in r.injection_results if x.payload.bypass and x.confirmed]
        tags = " ".join(f"<span class='badge HIGH'>{_esc(w)}</span>" for w in r.waf_detections)
        rows = "".join(
            f"<tr><td><code>{_esc(x.payload.bypass)}</code></td>"
            f"<td><code>{_esc(x.payload.param)}</code></td>"
            f"<td><span class='badge {x.severity}'>{x.severity}</span></td></tr>"
            for x in bypassed[:10]
        )
        table = (
            f"<table><thead><tr><th>technique</th><th>payload</th><th></th></tr></thead>"
            f"<tbody>{rows}</tbody></table>" if rows else "<p>WAF seen, no confirmed bypass.</p>"
        )
        return f"<h2>WAF</h2><p>{tags}</p>{table}"
