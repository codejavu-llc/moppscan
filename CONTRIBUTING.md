# Contributing to MoppScan

Thanks for helping make MoppScan better. Contributions of all sizes are welcome
— a gadget, a parser fingerprint, a WAF bypass, a bug fix, or docs.

## Build & test

```bash
pip install -e ".[dev,mcp,security]"
moppscan doctor --fix
pytest tests/
ruff check moppscan tests
python -m moppscan.payloads.validate
```

Browser tests need Playwright Chromium (`moppscan doctor --fix`). Unit tests for
the CLI, URL filter, and semver matcher do not.

## Project layout

```
moppscan/
  cmd/              click commands (one file per command) + shared pipeline
  core/             engines: crawler, injector, bulk scanner, SSPP, …
  analysis/         SCA, static, heuristic
  payloads/         gadget / source / vector / bypass corpora (JSON)
  browser_scripts/  canary oracle + gadget triggers (JS)
  reporter/         html / json / markdown
tests/              truth set + CLI tests
docs/               architecture, MCP integration, threat model
```

## Easy, high-value contributions

- **Gadgets** — add to `moppscan/payloads/gadgets.json` only entries you have
  verified against a primary source (paper, vendor advisory/patch, or original
  research publication). Community catalogs are useful leads but are not a
  substitute for independent verification. Wire a
  real trigger into `browser_scripts/gadget_trigger.js` when the library needs
  an explicit call. Mark confidence honestly (`confirmed` / `heuristic` /
  `speculative`). Speculative entries are hidden unless `--speculative`.
- **PP sources** — vulnerable query parsers go in `pp_sources.json` with a CVE
  when one exists, plus a filename fingerprint in `analysis/sca.py`.
- **WAF bypasses** — `waf_bypasses.json`. Prefer techniques that still land a
  canary, not encoding noise.
- **Tests** — every new oracle or matcher needs a positive fixture, a negative
  control, and an expected evidence level in the truth set.
- **Catalog validation** — every source or gadget needs a stable ID, an HTTPS
  research reference, an honest confidence level, and valid payload metadata.
  Run `python -m moppscan.payloads.validate` before opening a PR.
- **MCP** — keep tools bounded and typed. Any new network capability must use
  `NetworkPolicy`; active behavior needs an operator-controlled startup gate.

## Pull requests

- Keep changes focused. Run `pytest tests/` + `ruff check` before opening.
- Match the surrounding code style and comment density.
- New active capabilities must be opt-in (`--gadgets`, `--confirm`, or a
  technique-specific gate). `--deep` by itself is not an exploitation gate.
- Do not commit real target data, captured JavaScript, credentials, screenshots,
  local MCP configuration, or AI-client permission files.

## Scope & safety

MoppScan stays **simple, light, and non-destructive by default**. Please don't
add daemons, evasion/anti-detection features, or mass-targeting helpers. Do not
implement irreversible server-side techniques. Real-target casework belongs in
a separate private workspace, never in this repository.
