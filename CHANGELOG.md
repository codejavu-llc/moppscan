# Changelog

All notable changes to MoppScan are documented here. The project follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

This is the initial public release candidate. No public release or historical
tag is claimed until the release workflow completes successfully.

### Added

- One-command client scan: `moppscan <URL>`.
- `moppscan doctor` with machine-readable output and `--fix` browser setup.
- Authenticated browser scans through Playwright `--storage-state`, headers, and
  cookies.
- Canary-confirmed client-side source detection, opt-in gadget research,
  passive JavaScript fingerprinting, and explicitly gated SSPP probes.
- Local `stdio` MCP 2.x server with structured catalog, SCA, client scan, and
  separately gated SSPP tools.
- Operator-controlled MCP host allowlists, private-address blocking, redirect
  and request guards, output bounds, and URL redaction.
- Python 3.10–3.13 CI, browser truth tests, package smoke tests, CodeQL,
  dependency auditing, Dependabot, artifact attestations, and checksums.
- Architecture, MCP, threat-model, research roadmap, contribution, support,
  citation, and security documentation.

### Security

- TLS certificate verification is enabled by default.
- Browser scans preserve CSP, X-Frame-Options, same-origin policy, and site
  isolation by default.
- Direct component experiments, candidate chains, sink signals, and unrelated
  page dialogs cannot be promoted to confirmed target impact.
- Only attacker-reachable, tagged payload execution earns
  `confirmed_impact` / critical status.
- Deep-mode direct prototype seeding, storage mutation, postMessage fuzzing,
  and gadget driving require the explicit active gate.
- SSPP requires confirmation, attempts cleanup, verifies cleanup, and stops
  remaining probes when cleanup cannot be verified.
- Private research material and local AI/MCP configuration are excluded from
  the public repository.

### Changed

- Bare targets now select the focused `scan` command; broad discovery remains
  explicit through `all` with URL and per-host bounds.
- Reports use a conservative evidence ladder: candidate, component-only,
  confirmed attacker-reachable source, and confirmed impact.
- Library source/gadget correlations are labeled as candidates rather than
  exploit proofs.
- Project ownership and release links target the CodeJavu organization.

[Unreleased]: https://github.com/codejavu-llc/moppscan/commits/main
