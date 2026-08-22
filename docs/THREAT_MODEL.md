# Threat model

## Assets

- The operator's network and any private services reachable from it.
- Credentials and target data supplied to the CLI.
- Authorized targets that may process scanner payloads.
- Scan evidence that may contain private application details.

## Trust boundaries

CLI arguments are controlled by the operator. MCP tool arguments may originate
from model output or untrusted page content and receive stricter validation.
Remote target content is always untrusted.

## Main risks and controls

### Unauthorized scanning

MCP network tools require a process-level hostname allowlist. Active tools need
additional process flags and a per-call confirmation. The CLI keeps active
gadget and SSPP operations behind explicit options.

### SSRF and private-network access

MCP validates schemes, rejects URL credentials, resolves DNS, blocks non-public
addresses, rechecks HTTP redirects through request hooks, and scopes browser
navigations. Private targets require an explicit operator override.

DNS rebinding cannot be eliminated solely in application code. Run the MCP
server in a container or network namespace with egress controls when scanning
untrusted public applications.

### Prompt injection

Target pages and tool annotations may contain instructions. They are evidence,
not authority. Tools never change their configured scope based on fetched
content or model arguments.

### Sensitive output

MCP redacts URL credentials and query values and bounds output. CLI reports can
still contain PoCs and application data; keep them out of source control and
redact them before sharing.

Playwright storage-state files and CLI cookies/headers may contain reusable
credentials. MoppScan reads them locally and does not intentionally include
them in reports, but operators must store them outside the repository with
restrictive permissions.

### Target mutation

Canary scans add query/hash data that application code may log or process.
Gadget confirmation may execute tagged sink payloads in the browser. SSPP probes
temporarily change prototype-derived response properties and cannot guarantee
restoration of an application's original absent/default property. MoppScan
attempts mitigation, verifies the observable canary is gone, and stops after a
failed cleanup. Use SSPP only in a controlled, explicitly authorized window.

Normal browser scans preserve CSP, X-Frame-Options, same-origin policy, site
isolation, and TLS verification. Direct prototype seeding, storage changes,
postMessage fuzzing, and gadget driving require the active research gate. A
result from a direct component experiment is labeled component-only and cannot
be promoted to attacker-reachable impact.

### Supply chain

CI uses dependency auditing, CodeQL, minimal workflow permissions, Dependabot,
release checksums, and GitHub artifact attestations. Operators should install
tagged releases and verify release assets.

## Out of scope

MoppScan does not provide multi-user remote MCP hosting, OAuth, a sandbox for
hostile browsers, irreversible SSPP techniques, denial-of-service payloads, or
authorization to test any system.
