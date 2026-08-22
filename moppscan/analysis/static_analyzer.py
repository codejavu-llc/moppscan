"""
Static Analyzer
---------------
Downloads JavaScript files and analyzes them for prototype pollution sinks.

Two-pass approach:
  Pass 1 — Regex: fast initial scan for known dangerous patterns
  Pass 2 — AST:   deeper analysis using esprima for structural patterns

Detects:
  - PP sinks: Object.assign, _.merge, $.extend, deepmerge, lodash defaultsDeep
  - PP sources: key-value parsers that use bracket notation without sanitisation
  - Direct __proto__ / constructor.prototype assignments
  - Dynamic property writes with unsanitised keys
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

# Optional AST parser — graceful fallback if not installed
try:
    import esprima
    _HAS_ESPRIMA = True
except ImportError:
    _HAS_ESPRIMA = False


# ── Regex patterns ────────────────────────────────────────────────────────────

# Patterns that indicate a PP sink (places where user input can pollute Object.prototype)
_SINK_PATTERNS: list[tuple[str, str, str]] = [
    # (pattern, sink_name, severity)
    (r"Object\.assign\s*\([^)]*\)", "Object.assign",              "HIGH"),
    (r"_\.merge\s*\(",               "lodash.merge",               "HIGH"),
    (r"_\.defaultsDeep\s*\(",        "lodash.defaultsDeep",        "HIGH"),
    (r"\$\.extend\s*\(\s*true",      "jQuery.extend(deep)",        "HIGH"),
    (r"deepmerge\s*\(",              "deepmerge",                  "HIGH"),
    (r"merge\s*\([^)]*,\s*[^)]*\)", "generic merge",              "MEDIUM"),
    (r"Object\.setPrototypeOf\s*\(", "Object.setPrototypeOf",      "MEDIUM"),
    (r"\.__proto__\s*=",             "Direct __proto__ assignment", "CRITICAL"),
    (r'constructor\s*\[\s*["\']prototype["\']\s*\]', "constructor prototype access", "HIGH"),
    (r"Object\.defineProperty\s*\(Object\.prototype", "Object.prototype defineProperty", "HIGH"),
    (r"\.prototype\s*\[",            "Dynamic prototype bracket write", "HIGH"),
    (r"for\s*\(\s*(?:var|let|const)\s+\w+\s+in\b", "for..in iteration (potential spread)", "LOW"),
    # Code execution sinks (DOM Invader research)
    (r"setTimeout\s*\(\s*(?:['\"`]|[a-zA-Z_$][\w$]*\s*[+])", "setTimeout(string/var) — code execution sink", "CRITICAL"),
    (r"setInterval\s*\(\s*(?:['\"`]|[a-zA-Z_$][\w$]*\s*[+])", "setInterval(string/var) — code execution sink", "CRITICAL"),
    (r"new\s+Function\s*\(", "new Function() constructor — code execution sink", "CRITICAL"),
    (r"Function\s*\(\s*['\"`]",  "Function(string) constructor — code execution sink", "CRITICAL"),
    # Google Analytics / GTM gadget sinks
    (r"hitCallback",             "GA hitCallback — setTimeout chain gadget", "HIGH"),
    (r"event_callback",          "GTM event_callback — setTimeout chain gadget", "HIGH"),
    (r"['\"]sequence['\"]\s*:",  "GTM sequence — eval chain gadget", "HIGH"),
    (r"jsm\s*:",                 "GTM jsm — Function() call gadget", "HIGH"),
    # Adobe DTM / Launch gadget sinks
    (r"cspNonce",                "Adobe DTM cspNonce — innerHTML gadget", "HIGH"),
    (r"bodyHiddenStyle",         "Adobe DTM bodyHiddenStyle — innerHTML gadget", "HIGH"),
    (r"trackingServerSecure",    "Adobe DTM trackingServerSecure — script.src gadget", "HIGH"),
    # Fetch API body hijack
    (r"fetch\s*\([^)]*(?:,\s*\{[^}]*\bmethod\b|\bheaders\b|\bbody\b)",
     "fetch() with mutable options — potential body/method/header hijack", "MEDIUM"),
    # Generic event/callback gadgets
    (r"\b(?:onload|onerror|oncomplete|onsuccess)\s*\(",
     "Event callback — potential gadget sink", "MEDIUM"),
    (r"\bcallback\s*\(",         "callback() invocation — potential gadget sink", "MEDIUM"),
    # innerHTML/outerHTML assignments with variables
    (r"\.innerHTML\s*=\s*(?!['\"` ]|\"\")",
     "innerHTML assignment from variable — XSS sink", "CRITICAL"),
    (r"\.outerHTML\s*=\s*(?!['\"` ]|\"\")",
     "outerHTML assignment from variable — XSS sink", "CRITICAL"),
    # document.write with variables
    (r"document\.write\s*\(",    "document.write() — XSS sink", "HIGH"),
    (r"document\.writeln\s*\(",  "document.writeln() — XSS sink", "HIGH"),
    # eval-like patterns
    (r"\beval\s*\(",             "eval() — code execution sink", "CRITICAL"),
    (r"execScript\s*\(",         "execScript() — code execution sink", "CRITICAL"),
]

# Patterns that indicate a PP source (places where user input flows into object keys)
_SOURCE_PATTERNS: list[tuple[str, str]] = [
    # (pattern, source_name)
    (r'decodeURIComponent\s*\([^)]+\)',             "decodeURIComponent — URL input"),
    (r'(?:location\.search|location\.hash)',         "location.search / hash — URL param read"),
    (r'URLSearchParams\s*\(',                        "URLSearchParams — URL param read"),
    (r'document\.cookie',                            "document.cookie — cookie read"),
    (r'window\.name',                                "window.name — inter-window input"),
    (r'postMessage\s*\(',                            "postMessage — cross-origin message"),
    (r'localStorage\.getItem\s*\(',                  "localStorage.getItem — stored input"),
    (r'sessionStorage\.getItem\s*\(',                "sessionStorage.getItem — stored input"),
    (r'JSON\.parse\s*\(',                            "JSON.parse — deserialized input"),
    (r'(?:req|request)\.(?:body|query|params)',       "HTTP request body/query — server input"),
]

# Known vulnerable library patterns in source
_LIBRARY_PATTERNS: list[tuple[str, str]] = [
    (r'jquery-bbq|jQuery\.bbq',               "jQuery BBQ"),
    (r'jquery\.deparam|jQuery\.deparam',       "jQuery Deparam"),
    (r'backbone-query-parameters',             "Backbone Query Parameters"),
    (r'purl\.js|jQuery\.url',                  "Purl / jQuery URL"),
    (r'arg\.js',                               "arg.js"),
    (r'can-deparam|can\.deparam',              "CanJS deparam"),
    (r'mootools.*URI',                         "MooTools URI"),
    (r'aurelia-path',                          "Aurelia Path"),
    (r'analytics-utils',                       "analytics-utils"),
]


# ── Result dataclass ──────────────────────────────────────────────────────────

@dataclass
class StaticFinding:
    url:         str
    sink:        str
    severity:    str
    line_no:     int
    line_text:   str
    context:     str       = ""   # surrounding lines
    category:    str       = "sink"   # sink | source | library

@dataclass
class StaticAnalysisResult:
    url:          str
    findings:     list[StaticFinding]   = field(default_factory=list)
    sinks:        list[StaticFinding]   = field(default_factory=list)
    sources:      list[StaticFinding]   = field(default_factory=list)
    libraries:    list[str]             = field(default_factory=list)
    size_bytes:   int                   = 0
    error:        str | None            = None

    @property
    def is_suspicious(self) -> bool:
        return bool(self.sinks) or bool(self.libraries)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.sinks if f.severity == "CRITICAL")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.sinks if f.severity == "HIGH")


# ── Analyser ──────────────────────────────────────────────────────────────────

class StaticAnalyzer:
    """
    Downloads and statically analyses JavaScript files for PP sinks and sources.
    """

    def __init__(
        self,
        timeout:    float = 15.0,
        max_size:   int   = 2 * 1024 * 1024,  # 2 MB max per file
        use_ast:    bool  = True,
        verify_ssl: bool  = True,
    ) -> None:
        self._timeout  = timeout
        self._max_size = max_size
        self._use_ast  = use_ast and _HAS_ESPRIMA
        self._verify_ssl = verify_ssl

    # ── Public API ─────────────────────────────────────────────────────────────

    async def analyse_url(self, js_url: str) -> StaticAnalysisResult:
        """Download a JS file and analyse it."""
        result = StaticAnalysisResult(url=js_url)

        try:
            source = await self._fetch(js_url)
        except Exception as exc:
            result.error = f"Fetch failed: {exc}"
            return result

        result.size_bytes = len(source.encode("utf-8"))
        self._run_regex_pass(source, result)

        if self._use_ast and len(source) < 500_000:
            self._run_ast_pass(source, result)

        return result

    async def analyse_many(self, urls: list[str]) -> list[StaticAnalysisResult]:
        """Analyse multiple JS URLs concurrently."""
        tasks = [self.analyse_url(u) for u in urls]
        return await asyncio.gather(*tasks, return_exceptions=False)

    def analyse_inline(self, script_text: str, url: str = "<inline>") -> StaticAnalysisResult:
        """Analyse inline script text (no HTTP fetch needed)."""
        result = StaticAnalysisResult(url=url)
        result.size_bytes = len(script_text.encode("utf-8"))
        self._run_regex_pass(script_text, result)

        if self._use_ast and len(script_text) < 500_000:
            self._run_ast_pass(script_text, result)

        return result

    # ── Regex pass ────────────────────────────────────────────────────────────

    def _run_regex_pass(self, source: str, result: StaticAnalysisResult) -> None:
        lines = source.splitlines()

        # Sink detection
        for pattern, sink_name, severity in _SINK_PATTERNS:
            rx = re.compile(pattern, re.IGNORECASE)
            for i, line in enumerate(lines, 1):
                if rx.search(line):
                    ctx = "\n".join(lines[max(0, i - 3) : i + 2])
                    finding = StaticFinding(
                        url=result.url,
                        sink=sink_name,
                        severity=severity,
                        line_no=i,
                        line_text=line.strip()[:200],
                        context=ctx,
                        category="sink",
                    )
                    result.sinks.append(finding)
                    result.findings.append(finding)

        # Source detection
        for pattern, source_name in _SOURCE_PATTERNS:
            rx = re.compile(pattern, re.IGNORECASE)
            for i, line in enumerate(lines, 1):
                if rx.search(line):
                    ctx = "\n".join(lines[max(0, i - 3) : i + 2])
                    finding = StaticFinding(
                        url=result.url,
                        sink=source_name,
                        severity="INFO",
                        line_no=i,
                        line_text=line.strip()[:200],
                        context=ctx,
                        category="source",
                    )
                    result.sources.append(finding)
                    result.findings.append(finding)

        # Known library detection
        for pattern, lib_name in _LIBRARY_PATTERNS:
            if re.search(pattern, source, re.IGNORECASE):
                if lib_name not in result.libraries:
                    result.libraries.append(lib_name)

    # ── AST pass ──────────────────────────────────────────────────────────────

    def _run_ast_pass(self, source: str, result: StaticAnalysisResult) -> None:
        """
        Walk the AST looking for structural PP patterns that regex misses.
        """
        try:
            tree = esprima.parseScript(source, tolerant=True, loc=True)
        except Exception:
            try:
                tree = esprima.parseModule(source, tolerant=True, loc=True)
            except Exception:
                return  # Unparseable — regex pass is sufficient

        self._walk_ast(tree, source.splitlines(), result)

    def _walk_ast(self, node: Any, lines: list[str], result: StaticAnalysisResult) -> None:
        if node is None:
            return

        node_type = getattr(node, "type", None)

        # ── Pattern: obj[userKey] = value where userKey could be __proto__ ────
        if node_type == "AssignmentExpression":
            left = getattr(node, "left", None)
            if left and getattr(left, "type", None) == "MemberExpression":
                if getattr(left, "computed", False):
                    # Dynamic property write: obj[expr] = val
                    line_no  = getattr(getattr(node, "loc", None), "start", {})
                    line_num = line_no.line if hasattr(line_no, "line") else 0
                    self._add_ast_finding(
                        result, "Dynamic property write (potential PP sink)",
                        "HIGH", line_num, lines
                    )

        # ── Pattern: for (key in userInput) { target[key] = source[key] } ─────
        if node_type == "ForInStatement":
            body = getattr(node, "body", None)
            if body and self._body_contains_assignment(body):
                line_no  = getattr(getattr(node, "loc", None), "start", {})
                line_num = line_no.line if hasattr(line_no, "line") else 0
                self._add_ast_finding(
                    result, "for..in with property copy (PP via merge pattern)",
                    "HIGH", line_num, lines
                )

        # ── Recurse ───────────────────────────────────────────────────────────
        for attr in vars(node) if hasattr(node, "__dict__") else []:
            child = getattr(node, attr)
            if hasattr(child, "type"):
                self._walk_ast(child, lines, result)
            elif isinstance(child, list):
                for item in child:
                    if hasattr(item, "type"):
                        self._walk_ast(item, lines, result)

    def _body_contains_assignment(self, body: Any) -> bool:
        """Check if a loop body contains an assignment statement."""
        body_type = getattr(body, "type", "")
        if body_type == "ExpressionStatement":
            expr = getattr(body, "expression", None)
            return expr and getattr(expr, "type", "") == "AssignmentExpression"
        if body_type == "BlockStatement":
            for stmt in getattr(body, "body", []):
                if self._body_contains_assignment(stmt):
                    return True
        return False

    def _add_ast_finding(
        self,
        result:   StaticAnalysisResult,
        sink:     str,
        severity: str,
        line_no:  int,
        lines:    list[str],
    ) -> None:
        line_text = lines[line_no - 1].strip()[:200] if 0 < line_no <= len(lines) else ""
        ctx = "\n".join(lines[max(0, line_no - 3) : line_no + 2])
        finding = StaticFinding(
            url=result.url,
            sink=f"[AST] {sink}",
            severity=severity,
            line_no=line_no,
            line_text=line_text,
            context=ctx,
            category="sink",
        )
        result.sinks.append(finding)
        result.findings.append(finding)

    # ── HTTP fetch ────────────────────────────────────────────────────────────

    async def _fetch(self, url: str) -> str:
        headers = {
            "Accept": "application/javascript, text/javascript, */*",
            "User-Agent": "Mozilla/5.0 (compatible; MoppScan/1.0)",
        }
        async with httpx.AsyncClient(
            verify=self._verify_ssl,
            follow_redirects=True,
            timeout=self._timeout,
            headers=headers,
        ) as client:
            resp = await client.get(url)
            resp.raise_for_status()

            content = resp.content
            if len(content) > self._max_size:
                content = content[:self._max_size]

            # Decode with chardet fallback
            try:
                return content.decode("utf-8")
            except UnicodeDecodeError:
                return content.decode("latin-1", errors="replace")
