"""
Server-Side Prototype Pollution (SSPP) engine
---------------------------------------------
Black-box detection of server-side prototype pollution in Node.js back-ends using
PortSwigger's *safe* differential techniques — no DoS, no irreversible pollution.

Implemented oracles (each pollutes a benign Object.prototype property via a JSON
body, observes a response difference, then attempts and verifies mitigation):

  - status         : pollute __proto__.status=510, trigger a JSON parse error,
                     observe HTTP 510, reset to 500.       (most reliable)
  - json spaces    : pollute __proto__["json spaces"]=10, observe extra
                     indentation in any JSON response, reset to 0.   (Express)
  - exposedHeaders : pollute __proto__.exposedHeaders=["X-Pp-..."], observe it in
                     Access-Control-Expose-Headers, reset to [].     (cors module)
The deliberately *irreversible* immutable-prototype technique is NOT implemented:
it cannot be cleaned up without restarting the target process.

Reference: https://portswigger.net/research/server-side-prototype-pollution
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Awaitable, Callable

import httpx


@dataclass
class SSPPFinding:
    technique:   str
    confirmed:   bool
    evidence:    str
    reset_ok:    bool = False
    poc:         str = ""

    @property
    def severity(self) -> str:
        return "HIGH" if self.confirmed else "INFO"


@dataclass
class SSPPResult:
    url:       str
    method:    str = "POST"
    findings:  list[SSPPFinding] = field(default_factory=list)
    error:     str | None = None

    @property
    def vulnerable(self) -> bool:
        return any(f.confirmed for f in self.findings)


@dataclass
class SSPPConfig:
    timeout:     float = 12.0
    proxy:       str | None = None
    verify_ssl:  bool = True
    extra_headers: dict[str, str] = field(default_factory=dict)
    # Endpoint that returns JSON for the "json spaces" oracle. Defaults to the
    # target URL (GET). App-wide Express settings make any JSON response usable.
    json_observe_url: str | None = None
    request_guard: Callable[[str], Awaitable[None]] | None = None


_INVALID_JSON = '{"x":}'   # forces a JSON body-parser error (status gadget trigger)


class SSPPScanner:
    """
    Drive the safe SSPP oracles against one endpoint.

    The target URL is treated as both the pollution sink (accepts a JSON body that
    is deep-merged) and, for the json-spaces oracle, a JSON observable. Because
    prototype pollution is process-global, polluting via any merge endpoint affects
    every JSON response, so a separate observe URL can be supplied.
    """

    def __init__(self, config: SSPPConfig | None = None) -> None:
        self.cfg = config or SSPPConfig()

    def _client(self) -> httpx.AsyncClient:
        kwargs: dict = {
            "verify": self.cfg.verify_ssl,
            "follow_redirects": True,
            "timeout": self.cfg.timeout,
            "headers": {"Content-Type": "application/json", **self.cfg.extra_headers},
        }
        if self.cfg.proxy:
            kwargs["proxy"] = self.cfg.proxy
        if self.cfg.request_guard is not None:
            async def validate(request: httpx.Request) -> None:
                await self.cfg.request_guard(str(request.url))
            kwargs["event_hooks"] = {"request": [validate]}
        return httpx.AsyncClient(**kwargs)

    async def scan(
        self, url: str, method: str = "POST", base_body: dict | None = None
    ) -> SSPPResult:
        result = SSPPResult(url=url, method=method.upper())
        try:
            async with self._client() as client:
                for fn in (
                    self._oracle_status,
                    self._oracle_json_spaces,
                    self._oracle_exposed_headers,
                ):
                    try:
                        finding = await fn(client, url, method.upper(), base_body or {})
                        if finding:
                            result.findings.append(finding)
                            if finding.confirmed and not finding.reset_ok:
                                result.error = (
                                    f"cleanup verification failed after {finding.technique}; "
                                    "stopped remaining probes"
                                )
                                break
                            # status is decisive — stop early on a confirmed hit
                            if finding.confirmed and finding.technique == "status":
                                break
                    except Exception as exc:  # one oracle failing must not abort the rest
                        result.findings.append(SSPPFinding(
                            technique=fn.__name__, confirmed=False,
                            evidence=f"oracle error: {exc}"))
        except Exception as exc:
            result.error = str(exc)
        return result

    # ── helpers ────────────────────────────────────────────────────────────────

    @staticmethod
    def _pollute_body(base_body: dict, proto: dict) -> dict:
        body = dict(base_body)
        body["__proto__"] = proto
        return body

    async def _send(self, client, method, url, content=None, json_body=None, headers=None):
        return await client.request(
            method, url,
            content=content,
            json=json_body if content is None else None,
            headers=headers,
        )

    # ── Oracle 1: status code (most reliable) ──────────────────────────────────

    async def _oracle_status(self, client, url, method, base_body) -> SSPPFinding | None:
        # Baseline: invalid JSON → parser error status (e.g. 400)
        base = await self._send(client, method, url, content=_INVALID_JSON)
        baseline_status = base.status_code

        # Pollute status = 510 (obscure but valid; reset to 500 after)
        await self._send(client, method, url,
                         json_body=self._pollute_body(base_body, {"status": 510}))

        # Trigger: invalid JSON again → polluted status surfaces as HTTP 510
        test = await self._send(client, method, url, content=_INVALID_JSON)
        confirmed = (test.status_code == 510 or '"statusCode":510' in test.text
                     or '"status":510' in test.text)

        # Reset to a safe default and verify it changed back
        await self._send(client, method, url,
                         json_body=self._pollute_body(base_body, {"status": 500}))
        verify = await self._send(client, method, url, content=_INVALID_JSON)
        reset_ok = verify.status_code != 510

        if confirmed:
            return SSPPFinding(
                technique="status", confirmed=True, reset_ok=reset_ok,
                evidence=(f"Polluting __proto__.status=510 changed the JSON-error "
                          f"response status {baseline_status}→510 "
                          f"(reset {'OK' if reset_ok else 'FAILED'})."),
                poc=(f"{method} {url}  body: "
                     f'{json.dumps(self._pollute_body(base_body, {"status": 510}))}'),
            )
        return None

    # ── Oracle 2: Express "json spaces" ────────────────────────────────────────

    async def _oracle_json_spaces(self, client, url, method, base_body) -> SSPPFinding | None:
        observe = self.cfg.json_observe_url or url

        def ws_score(text: str) -> int:
            # Count indentation whitespace that Express adds with json spaces.
            return len(re.findall(r"\n[ \t]+", text))

        before = await client.get(observe)
        if "application/json" not in before.headers.get("content-type", ""):
            return None  # nothing JSON to observe
        before_score = ws_score(before.text)

        await self._send(client, method, url,
                         json_body=self._pollute_body(base_body, {"json spaces": 10}))
        after = await client.get(observe)
        after_score = ws_score(after.text)

        # Reset spacing
        await self._send(client, method, url,
                         json_body=self._pollute_body(base_body, {"json spaces": 0}))
        verify = await client.get(observe)
        reset_ok = ws_score(verify.text) <= before_score

        if after_score > before_score:
            return SSPPFinding(
                technique="json spaces", confirmed=True, reset_ok=reset_ok,
                evidence=(f"Polluting __proto__['json spaces']=10 added indentation to "
                          f"the JSON response at {observe} "
                          f"(whitespace lines {before_score}→{after_score}; "
                          f"reset {'OK' if reset_ok else 'FAILED'})."),
                poc=(f"{method} {url}  body: "
                     f'{json.dumps(self._pollute_body(base_body, {"json spaces": 10}))}'),
            )
        return None

    # ── Oracle 3: CORS exposedHeaders ──────────────────────────────────────────

    async def _oracle_exposed_headers(self, client, url, method, base_body) -> SSPPFinding | None:
        probe = f"X-Pp-{uuid.uuid4().hex[:8]}"
        origin = {"Origin": "https://moppscan.test"}

        await self._send(client, method, url,
                         json_body=self._pollute_body(base_body, {"exposedHeaders": [probe]}))
        resp = await client.get(url, headers=origin)
        exposed = resp.headers.get("access-control-expose-headers", "")
        confirmed = probe.lower() in exposed.lower()

        # Reset to empty
        await self._send(client, method, url,
                         json_body=self._pollute_body(base_body, {"exposedHeaders": []}))
        verify = await client.get(url, headers=origin)
        reset_ok = probe.lower() not in verify.headers.get(
            "access-control-expose-headers", ""
        ).lower()

        if confirmed:
            return SSPPFinding(
                technique="exposedHeaders", confirmed=True, reset_ok=reset_ok,
                evidence=(f"Polluting __proto__.exposedHeaders surfaced '{probe}' in "
                          f"Access-Control-Expose-Headers — confirms SSPP via the cors module."),
                poc=(f"{method} {url}  body: "
                     f'{json.dumps(self._pollute_body(base_body, {"exposedHeaders": [probe]}))}'),
            )
        return None
