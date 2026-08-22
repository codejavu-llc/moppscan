# Architecture

MoppScan keeps transport and presentation code outside its scanning engines.

```text
CLI (Click) ─────────┐
                    ├── application services / scan pipeline
MCP (local stdio) ──┘               │
                                    ├── Playwright client-side engines
                                    ├── HTTPX SCA and SSPP engines
                                    ├── payload and gadget catalogs
                                    └── JSON / Markdown / HTML reporters
```

## Packages

- `moppscan/cmd`: CLI parsing, target collection, output routing, and pipelines.
- `moppscan/core`: browser crawler/injector, bulk detection, SSPP, clobbering,
  gadget brute forcing, and URL filtering.
- `moppscan/analysis`: passive SCA, static analysis, and heuristics.
- `moppscan/payloads`: packaged JSON corpora and payload generation.
- `moppscan/reporter`: output schemas and human-readable reports.
- `moppscan/services.py`: typed, bounded integration API.
- `moppscan/security.py`: MCP scope, address, and redaction policy.
- `moppscan/mcp_server.py`: thin MCP tool/resource registration and stdio entry point.

## Evidence levels

1. `candidate`: passive component correlation or an unconfirmed runtime signal.
2. `component_source` / `component_impact`: a loaded component behaved unsafely
   when directly invoked, without proof that a target input reaches it.
3. `confirmed_source`: a unique key/value pair reached the prototype through an
   attacker-reachable target input.
4. `confirmed_impact`: the attacker-reachable path executed the scanner's
   unique tagged proof under the target's real browser policy.
5. SSPP is confirmed through a differential response. Cleanup is reported
   independently; a cleanup failure stops subsequent probes.

Severity represents validated consequence. Evidence level represents what the
scanner proved. Candidate catalog chains keep their potential-impact priority
but remain informational findings.

The JSON output remains the stable integration boundary. Human-oriented reports
are derived from the same result objects. The complete evidence contract and
future `confirmed_flow` level are described in
[the research roadmap](ROADMAP.md).
