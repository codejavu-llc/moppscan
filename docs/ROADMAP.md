# Research roadmap

This document turns “make the best prototype-pollution tool” into falsifiable
engineering goals. It reflects a research and product audit performed on
2026-08-22. It is a living plan, not a promise that unfinished capabilities
already exist.

## Product thesis

MoppScan should be the easiest trustworthy way to move from a target to a
reproducible prototype-pollution finding.

That requires five qualities at the same time:

1. **Obvious:** one target, one first command, useful defaults.
2. **Truthful:** candidates, component experiments, reachable sources, gadget
   flows, and executed impact are never conflated.
3. **Research-grade:** complete requests, target state, provenance, and replay
   steps survive beyond terminal output.
4. **Composable:** stdin/stdout, stable JSON, exit codes, CI formats, proxy and
   authentication support, and a bounded application API.
5. **Extensible:** researchers can add a technique with a reference and truth
   fixture without modifying the scanning engine.

“More payloads” is not a product strategy. Every new technique must improve a
measured workflow or a documented coverage gap.

## What the field already does well

| Project / research | Strength to learn from | Gap MoppScan can address |
|---|---|---|
| [DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader/prototype-pollution) | Excellent interactive source discovery, gadget scanning, callbacks, and exploit construction. | Tied to Burp's built-in browser; not an open standalone pipeline or library. |
| [ppfuzz](https://github.com/dwisiswant0/ppfuzz) | Fast Rust binary, stdin-first bulk workflow, very small CLI. | Narrow client workflow; browser setup and aging dependencies appear repeatedly in its issue history. |
| [ppmap](https://github.com/kleiton0x00/ppmap) | Memorable source→known gadget→payload workflow and prebuilt binaries. | Known gadgets only, limited analysis, and little recent development. |
| [pphack](https://github.com/edoardottt/pphack) | Current Go CLI with proxy, headers, rate limiting, JSON, custom JavaScript, and explicit exploitation. | Primarily client scanning; evidence semantics and research artifacts can go deeper. |
| [csppscan](https://github.com/sparklair/csppscan) | Conservative source versus verified-alert output and script-derived gadget keys. | New/narrow project with manual source installation and client-only scope. |
| [PortSwigger SSPP research](https://portswigger.net/research/server-side-prototype-pollution) | Non-DoS differential oracles and explicit analysis of persistence/cleanup risk. | Burp extension workflow; safe standalone automation remains valuable. |
| [Silent Spring](https://www.usenix.org/conference/usenixsecurity23/presentation/shcherbakov) | Multi-stage CodeQL analysis, universal Node.js gadgets, and a 100-package benchmark. | Heavy white-box research stack rather than a first-run web-research CLI. |
| [Dasty](https://arxiv.org/abs/2311.03919) | Dynamic taint analysis of server-side dependency gadgets and end-to-end validation. | Semi-automated Node.js analysis, not black-box client workflow. |
| [GHunter](https://www.usenix.org/conference/usenixsecurity24/presentation/cornelissen) | Systematic gadget discovery in V8 runtimes with lightweight dynamic tainting. | Runtime research pipeline rather than target triage and reporting. |
| [ProbeTheProto](https://www.ndss-symposium.org/ndss-paper/auto-draft-207/) | Large-scale client-side measurement and instrumented-browser source detection. | Research-scale instrumentation is difficult to install and use interactively. |
| [GALA / Follow My Flow](https://yinzhicao.org/ProbetheProto/FollowMyFlow.pdf) | Finds direct and chained client gadgets by locating undefined properties and borrowing execution-guiding values; validates non-XSS consequences too. | Modified-runtime, large-corpus research pipeline; its key ideas need an accessible workflow and careful reproducibility. |
| [Nuclei](https://docs.projectdiscovery.io/opensource/nuclei/running) | Successful security CLI conventions: simple target/list input, rate controls, structured streaming output, replayable request/response artifacts, and community templates. | General scanner, not a specialized prototype-pollution evidence engine. |

The standard testing model is also explicit in
[OWASP WSTG-INPV-22](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/22-Testing_for_Prototype_Pollution):
pollution is a primitive; impact depends on a gadget. MoppScan's result model
must preserve that distinction.

## The evidence contract

Every result moves through a monotonic ladder. Later levels require all earlier
claims to remain reproducible.

| Level | Required proof | What MoppScan may say |
|---|---|---|
| 0 — inventory | A component, parser, or sink pattern was observed. | `candidate` |
| 1 — component | A loaded component behaved unsafely when directly exercised, without proven attacker reachability. | `component_source` or `component_impact` |
| 2 — reachable source | A unique per-payload value landed on the intended prototype through the target input. | `confirmed_source` |
| 3 — controlled flow | The unique value reached a security-sensitive sink under the target's real browser policy. | `confirmed_flow` (planned) |
| 4 — executed impact | A target-input path executed the tagged proof or produced an equally strong consequence oracle. | `confirmed_impact` |

Rules:

- Filename or version matches never confirm a target vulnerability.
- A source/gadget catalog join is a research candidate, not an exploit chain.
- Directly seeding `Object.prototype` can discover a gadget but cannot prove an
  attacker-reachable target path.
- CSP or same-origin bypasses used for analysis must be marked as modified
  environment and cannot confirm real-world execution.
- Dialogs, requests, and DOM changes need the scan's unique tag; ambient page
  behavior is only a signal.
- Severity describes validated consequence. Confidence/evidence describes how
  the scanner knows. They are separate fields.

## The simple interface

The first-run contract is intentionally small:

```text
moppscan <URL>                         focused client source confirmation
cat urls.txt | moppscan scan           fast list sweep
moppscan exploit <URL> --confirm       explicit gadget research
moppscan sca <URL>                     passive component candidates
moppscan sspp <URL> --confirm          separately gated server-side probes
moppscan doctor [--fix]                installation diagnosis
```

Advanced controls should appear only where they matter. Global controls cover
transport (proxy, headers, cookies, storage state, TLS, timeout, concurrency,
rate, output); command options cover the technique. Help examples must work as
written and receive automated tests.

## Roadmap

### P0 — Trustworthy public foundation

Status: implemented in the release-candidate working tree; final hosted CI and
GitHub settings remain.

- Preserve real browser security defaults.
- Require explicit gates for gadget driving and SSPP.
- Distinguish tagged execution, ambient signals, direct component experiments,
  passive candidates, and attacker-reachable sources in every reporter.
- Make bare targets select the focused scan, not broad crawling.
- Add `doctor`, authentication state, headers/cookies, clean package metadata,
  local MCP policy, CI, security automation, and project governance.
- Keep private research material out of the public tree and run secret scanning
  before publication.

### P1 — Community preview quality gate

Target: a public repository people can install, evaluate, and improve without
being misled.

- Replace the small truth set with a versioned public benchmark containing:
  query, fragment, constructor, sanitizer-bypass, router, postMessage, storage,
  clean-polyfill, ambient-dialog, CSP-blocked, direct-component-only, and
  server-side positive/negative/cleanup cases.
- Test every engine and output format against the same expected evidence level.
- Publish benchmark precision/recall, wall time, request count, and peak memory
  for quick and research modes on a pinned machine image.
- Add comparative runs against maintained open tools where licenses and command
  automation permit it. Report misses and false positives, not a vanity score.
- Complete a catalog provenance audit. Each entry needs an affected range,
  primary reference, last verification date, expected consequence, and a local
  fixture. Replace or remove entries whose redistribution/provenance is unclear.
- Ship `pipx`/`uv tool` instructions after the signed PyPI release and a pinned
  GHCR image with Chromium for researchers who prefer a self-contained runtime.
- JSON Schema v1 and opt-in evidence-threshold exit codes are shipped and
  validated in CI.

Release gate:

- zero critical/high output on the complete negative corpus;
- 100% correct evidence-level classification on shipped fixtures;
- no active technique outside its documented gate;
- fresh install and first scan verified on Linux, macOS, and Windows;
- package, container, checksums, SBOM, and attestations generated from one tag.

### P2 — The daily researcher workflow

Target: reduce the distance from recon output or an authenticated Burp session
to a clean, replayable report.

- Add `moppscan session` to open a visible browser, let the researcher log in,
  and save encrypted-or-clearly-secret storage state outside the repository.
- Import HAR and Burp XML requests; preserve method, body, headers, cookies, and
  content type. Add explicit per-request mutation points for JSON/form APIs.
- Add a scope policy file: allowed hosts, excluded paths, max requests, rate,
  active techniques, and private-network policy. Print the resolved policy
  before a long run.
- Stream JSONL with stable finding fingerprints; add resume/checkpoint support
  and deterministic deduplication.
- Export a self-contained evidence bundle: manifest, request, response metadata,
  browser/runtime versions, screenshot, console/sink trace, PoC, cleanup result,
  and redacted Markdown. Secrets are excluded by schema, not best effort.
- Add SARIF 2.1.0 for source-code findings only. Runtime URL findings should not
  be forced into fake file locations merely to appear in GitHub code scanning.
- Add replay commands that revalidate one finding without rerunning discovery.
- Model stateful user actions (click, route change, message, form submission)
  as explicit, bounded workflows.

### P3 — Novel gadget research without usability collapse

Target: bring ideas from current research into an installable tool while
keeping candidate generation separate from proof.

- Record undefined property reads with stack/script provenance using the least
  invasive feasible instrumentation; evaluate CDP/runtime approaches before
  requiring a custom Chromium build.
- Mine candidate keys and usable value shapes from the target's own scripts and
  observed executions rather than relying only on a static wordlist.
- Explore GALA-style value guidance and multi-property gadget chains on a local
  research corpus. Ship only after an independent benchmark demonstrates value
  over simpler sink tagging.
- Extend consequence oracles beyond XSS: URL/request manipulation, cookie
  mutation, sanitizer/config bypass, and security-sensitive feature control.
  Each consequence needs a non-destructive tagged oracle.
- Integrate optional white-box adapters for CodeQL/Silent Spring, Dasty, and
  runtime gadget catalogs instead of reimplementing mature research poorly.
- Track JavaScript realm/prototype targets beyond `Object.prototype` and make
  array/function-specific claims explicit.

No research candidate becomes a normal finding until a stable reproducer and a
negative control exist.

### P4 — Community research platform

Target: make extension safer and easier than maintaining private forks.

- Versioned declarative schemas for source vectors, component fingerprints,
  gadget candidates, consequence oracles, and remediation references.
- A contribution command that validates schema, provenance, fixture coverage,
  unique IDs, version ranges, and expected evidence level.
- Signed catalog releases with review ownership and transparent change history.
- Small plugin API only for techniques that cannot be expressed declaratively;
  plugins declare network, mutation, persistence, and cleanup behavior.
- Maintainer handbook, good-first-issue fixtures, reproducible bug templates,
  and a predictable release cadence.
- Compatibility policy: stable JSON fields and finding fingerprints within a
  major version; deprecations appear in machine output before removal.

## MCP and AI policy

AI should shorten triage and reporting, not weaken scope or evidence.

The server remains local `stdio` by default, consistent with the
[MCP security guidance](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/docs/2026-07-28/tutorials/security/security_best_practices.mdx).
Operator startup policy controls hosts, private networks, and active techniques.

Planned MCP progression:

1. Catalog search and passive SCA.
2. Bounded canary checks with structured results.
3. Local finding search, compare, explain, and redacted report drafting.
4. Explicit replay of a finding ID under the original scope policy.
5. No general shell, arbitrary JavaScript, unrestricted URL fetch, cookie dump,
   or model-chosen scope expansion.

Every tool will declare whether it reads the network, mutates target/browser
state, persists data, needs cleanup, and is safe to repeat. Model prose never
upgrades evidence; only scanner result fields can.

## Measures that matter

The dashboard for each release should include:

- fresh-install success rate and median time to first scan;
- benchmark precision, recall, and evidence-level confusion matrix;
- confirmed-impact false positives (target: zero);
- median/P95 target time, requests, bandwidth, and memory by mode;
- percentage of findings with a one-command replay;
- catalog entries with primary reference + fixture + recent verification;
- issue response time, regression-test turnaround, contributor count, and
  percentage of community PRs merged or given an actionable review.

Stars and payload count are welcome outcomes, not quality metrics.

## Explicit non-goals

- Autonomous exploitation or scope expansion by an AI agent.
- Destructive or persistent SSPP probes on shared production systems.
- Claiming a library candidate is a vulnerable application.
- Weakening browser protections and presenting the result as real-world impact.
- Adding a generic template language before the evidence model and benchmark are
  stable.
- Marketing “AI-powered” detection without an evaluation showing it improves
  accuracy or researcher time.

## Publication sequence

1. Publish the clean repository under `codejavu-llc/moppscan` as a community
   preview, with no fabricated historical tags.
2. Enable branch protection, required CI/security checks, Discussions, private
   vulnerability reporting, and signed releases.
3. Run hosted CI from the public commit and fix environment-only failures.
4. Finish the P1 provenance and benchmark gate.
5. Tag the first release candidate, generate attestations/checksums, then publish
   the matching PyPI and GHCR artifacts.
6. Collect real first-run feedback before calling the interface stable.
