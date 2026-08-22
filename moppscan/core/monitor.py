"""
Monitor
-------
Real-time browser-side monitoring during injection:
  - Console message capture (errors, warnings, custom PP logs)
  - Network request/response interception (WAF detection, data exfil)
  - DOM mutation tracking
  - Page crash / dialog detection
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from playwright.async_api import ConsoleMessage, Page, Dialog, Request, Response


# ── Event records ─────────────────────────────────────────────────────────────

@dataclass
class ConsoleEvent:
    type:    str
    text:    str
    url:     str = ""
    line_no: int = 0

@dataclass
class NetworkEvent:
    url:         str
    method:      str
    status:      int       = 0
    request_type: str      = ""
    headers:     dict      = field(default_factory=dict)
    body:        str       = ""
    flagged:     bool      = False
    reason:      str       = ""

@dataclass
class MonitorResult:
    console_events:  list[ConsoleEvent]  = field(default_factory=list)
    network_events:  list[NetworkEvent]  = field(default_factory=list)
    dialogs:         list[str]           = field(default_factory=list)
    crashes:         int                 = 0
    pp_indicators:   list[str]           = field(default_factory=list)  # suspicious console msgs

    @property
    def xss_via_dialog(self) -> bool:
        return bool(self.dialogs)

    @property
    def suspicious_network(self) -> list[NetworkEvent]:
        return [e for e in self.network_events if e.flagged]


# ── Monitor class ─────────────────────────────────────────────────────────────

class PageMonitor:
    """
    Attaches event listeners to a Playwright Page and collects all browser events.
    Use as a context manager or call attach()/detach() manually.
    """

    # Patterns that suggest PP-triggered behaviour in console output
    _PP_CONSOLE_PATTERNS = [
        "[PP-SCANNER]",
        "prototype pollution",
        "Cannot read propert",
        "is not a function",
        "undefined is not",
        "pptest",
    ]

    # Domains / patterns in network requests that suggest data exfil or gadget fire
    _SUSPICIOUS_URLS = [
        "attacker",
        "evil",
        "xss",
        "oast.",         # OAST / Burp Collaborator
        ".burpcollaborator",
        "interact.sh",
        "canarytokens",
        "requestbin",
        "ngrok",
    ]

    def __init__(self) -> None:
        self.result = MonitorResult()
        self._page:    Page | None  = None
        self._attached = False

    # ── Context manager ───────────────────────────────────────────────────────

    async def __aenter__(self) -> "PageMonitor":
        return self

    async def __aexit__(self, *_) -> None:
        if self._attached and self._page:
            self.detach()

    # ── Attach / detach ───────────────────────────────────────────────────────

    def attach(self, page: Page) -> None:
        self._page = page
        self._attached = True

        page.on("console",      self._on_console)
        page.on("dialog",       self._on_dialog)
        page.on("crash",        self._on_crash)
        page.on("request",      self._on_request)
        page.on("response",     self._on_response)
        page.on("pageerror",    self._on_page_error)

    def detach(self) -> None:
        if self._page and self._attached:
            self._page.remove_listener("console",   self._on_console)
            self._page.remove_listener("dialog",    self._on_dialog)
            self._page.remove_listener("crash",     self._on_crash)
            self._page.remove_listener("request",   self._on_request)
            self._page.remove_listener("response",  self._on_response)
            self._page.remove_listener("pageerror", self._on_page_error)
        self._attached = False

    # ── Event handlers ────────────────────────────────────────────────────────

    def _on_console(self, msg: ConsoleMessage) -> None:
        text = msg.text or ""
        ev = ConsoleEvent(type=msg.type, text=text[:500])

        if any(p.lower() in text.lower() for p in self._PP_CONSOLE_PATTERNS):
            self.result.pp_indicators.append(f"[{msg.type.upper()}] {text[:200]}")

        self.result.console_events.append(ev)

    def _on_dialog(self, dialog: Dialog) -> None:
        self.result.dialogs.append(dialog.message or "")
        asyncio.get_event_loop().create_task(dialog.dismiss())

    def _on_crash(self, _) -> None:
        self.result.crashes += 1

    def _on_request(self, req: Request) -> None:
        url   = req.url
        flagged = any(s in url.lower() for s in self._SUSPICIOUS_URLS)
        ev = NetworkEvent(
            url=url,
            method=req.method,
            request_type=req.resource_type,
            flagged=flagged,
            reason="suspicious URL pattern" if flagged else "",
        )
        self.result.network_events.append(ev)

    def _on_response(self, resp: Response) -> None:
        # Update status on the matching network event
        url = resp.url
        for ev in reversed(self.result.network_events):
            if ev.url == url and ev.status == 0:
                ev.status = resp.status
                break

    def _on_page_error(self, exc: Exception) -> None:
        msg = str(exc)
        self.result.console_events.append(
            ConsoleEvent(type="pageerror", text=msg[:500])
        )
        if any(p.lower() in msg.lower() for p in self._PP_CONSOLE_PATTERNS):
            self.result.pp_indicators.append(f"[PAGEERROR] {msg[:200]}")

    # ── Snapshot ──────────────────────────────────────────────────────────────

    def snapshot(self) -> MonitorResult:
        """Return a copy of collected results."""
        return MonitorResult(
            console_events  = list(self.result.console_events),
            network_events  = list(self.result.network_events),
            dialogs         = list(self.result.dialogs),
            crashes         = self.result.crashes,
            pp_indicators   = list(self.result.pp_indicators),
        )

    def reset(self) -> None:
        self.result = MonitorResult()
