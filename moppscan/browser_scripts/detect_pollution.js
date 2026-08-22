/**
 * detect_pollution.js
 * Injected into every page via Playwright page.add_init_script(), AFTER a tiny
 * prelude that sets `window.__pp_canary = { key, value }`. Runs before any page
 * script, so the oracle is installed on a clean realm.
 *
 * Detection model (DOM Invader / PortSwigger style — unique canary):
 *   The injected payload pollutes Object.prototype with a UNIQUE random key and a
 *   UNIQUE random value owned by this single page load. Confirmation is therefore
 *   unambiguous and attributable to *our* payload — no baseline diffing, no
 *   hardcoded key, no value-type guessing:
 *
 *     1. Direct:     ({})[canary.key] === canary.value         (strongest)
 *     2. Value-scan: some Object.prototype prop === canary.value
 *                    (catches sanitizers that rename the key but keep the value)
 *     3. Symbol-scan: same value-scan over Symbol keys
 *
 *   A secondary "new key appeared" baseline diff is kept ONLY as a soft signal
 *   (polluted=true, confirmed=false) — it never confirms on its own.
 *
 * Execution proof (gadgets):
 *   window.__pp_proof(token) is the tagged sink. A gadget is *confirmed* exploit
 *   only when the proof fires with our canary token — never on the page's own
 *   alert()/eval(), which are recorded as signals only.
 */

(function () {
  'use strict';

  // ── Canary (provided by injector prelude) ─────────────────────────────────
  var CANARY = (window.__pp_canary && typeof window.__pp_canary === 'object')
    ? window.__pp_canary
    : { key: '', value: 'pp_placeholder' };
  var CANARY_KEY   = CANARY.key || '';
  var CANARY_VALUE = CANARY.value;

  // ── Clean baseline (soft signal only) ─────────────────────────────────────
  var CLEAN_PROTO_KEYS = new Set(Object.getOwnPropertyNames(Object.prototype));

  // ── Result accumulator ────────────────────────────────────────────────────
  window.__pp_results = {
    polluted:          false,   // canary-confirmed pollution (authoritative)
    confirmed:         false,   // canary proven on Object.prototype
    canary_hit:        false,   // direct key match (strongest)
    proto_changed:     false,   // ENV signal: prototype gained non-baseline keys
    proto_new_keys:    [],      // those keys (often legit polyfills — NOT a finding)
    polluted_keys:     [],      // keys proven to carry OUR canary
    xss_fired:         false,   // any alert/eval/proof — a SIGNAL
    xss_proof:         false,   // proof sink fired with OUR canary token
    xss_payloads:      [],
    script_injected:   false,
    injected_scripts:  [],
    eval_called:       false,
    eval_payloads:     [],
    errors:            [],
    gadgets_triggered: [],
    timestamp:         Date.now(),
  };

  function recordGadget(name, detail) {
    window.__pp_results.gadgets_triggered.push({ name: name, detail: detail, ts: Date.now() });
  }

  function tokenMatches(s) {
    return CANARY_VALUE && String(s).indexOf(String(CANARY_VALUE)) !== -1;
  }

  // ── Tagged proof sink — the ONLY thing that confirms gadget execution ──────
  // Gadget payloads call __pp_proof('<canary>'). Page code never knows the token,
  // so a matching call is unambiguous attributable execution.
  window.__pp_proof = function (token) {
    window.__pp_results.xss_fired = true;
    window.__pp_results.xss_payloads.push(String(token));
    if (tokenMatches(token)) {
      window.__pp_results.xss_proof = true;
    }
    recordGadget('proof', String(token));
  };

  // ── alert / confirm / prompt — SIGNALS (confirm only if token matches) ─────
  function hookDialog(name) {
    window[name] = function (msg) {
      window.__pp_results.xss_fired = true;
      window.__pp_results.xss_payloads.push(String(msg));
      if (tokenMatches(msg)) window.__pp_results.xss_proof = true;
      recordGadget(name, String(msg));
      return name === 'confirm' ? true : (name === 'prompt' ? '1' : undefined);
    };
  }
  hookDialog('alert');
  hookDialog('confirm');
  hookDialog('prompt');

  // ── eval / Function — signal; proof if the code carries our token ──────────
  var _eval = window.eval;
  window.eval = function (code) {
    if (typeof code === 'string' && (tokenMatches(code) ||
        code.indexOf('alert') !== -1 || code.indexOf('fetch') !== -1)) {
      window.__pp_results.eval_called = true;
      window.__pp_results.eval_payloads.push(code.slice(0, 200));
      if (tokenMatches(code)) window.__pp_results.xss_proof = true;
      recordGadget('eval', code.slice(0, 200));
    }
    return _eval.call(window, code);
  };

  // ── DOM mutation observer — dynamic <script>/<iframe> injection ────────────
  // Only flags entries that carry OUR canary token or use data:/javascript:
  // schemes. The old "src not on this host" rule flagged every CDN — removed.
  var observer = new MutationObserver(function (mutations) {
    for (var m = 0; m < mutations.length; m++) {
      var added = mutations[m].addedNodes;
      for (var n = 0; n < added.length; n++) {
        var node = added[n];
        if (node.nodeName === 'SCRIPT') {
          var src = node.src || node.getAttribute('src') || '';
          var inline = node.textContent || '';
          if (src.indexOf('data:') === 0 || src.indexOf('javascript:') === 0 ||
              tokenMatches(src) || tokenMatches(inline)) {
            window.__pp_results.script_injected = true;
            window.__pp_results.injected_scripts.push(src || inline.slice(0, 200));
            recordGadget('script_inject', src || inline.slice(0, 200));
          }
        } else if (node.nodeName === 'IFRAME') {
          var isrc = node.src || '';
          var idoc = node.srcdoc || '';
          if (isrc.indexOf('data:') === 0 || isrc.indexOf('javascript:') === 0 ||
              tokenMatches(isrc) || tokenMatches(idoc)) {
            window.__pp_results.script_injected = true;
            window.__pp_results.injected_scripts.push('iframe:' + (isrc || idoc.slice(0, 200)));
            recordGadget('iframe_inject', isrc || idoc.slice(0, 200));
          }
        }
      }
    }
  });

  function startObserving() {
    var target = document.documentElement || document.body;
    if (target) {
      try { observer.observe(target, { childList: true, subtree: true }); } catch (e) {}
    }
  }
  if (document.documentElement) startObserving();
  else document.addEventListener('DOMContentLoaded', startObserving);

  // ── Error capture ──────────────────────────────────────────────────────────
  window.addEventListener('error', function (e) {
    window.__pp_results.errors.push({
      message: e.message, filename: e.filename, lineno: e.lineno, colno: e.colno,
    });
  });

  function confirmKey(k) {
    var r = window.__pp_results;
    r.polluted = r.confirmed = true;
    if (r.polluted_keys.indexOf(k) === -1) r.polluted_keys.push(k);
  }

  // ── Authoritative pollution checker ────────────────────────────────────────
  window.__pp_check = function () {
    var r = window.__pp_results;
    var probe = {};

    // (1) Direct canary key match — strongest, fully attributable.
    if (CANARY_KEY) {
      try {
        if (probe[CANARY_KEY] === CANARY_VALUE) {
          r.canary_hit = true;
          confirmKey(CANARY_KEY);
        }
      } catch (e) {}
    }

    // (2) Value-scan over string keys — catches key renaming by a sanitizer.
    //     Value is a unique random token, so a value match is itself proof.
    //     A non-matching NEW key is only an environmental signal (e.g. polyfill),
    //     never a confirmed finding.
    try {
      var names = Object.getOwnPropertyNames(Object.prototype);
      for (var i = 0; i < names.length; i++) {
        var k = names[i];
        try {
          if (probe[k] === CANARY_VALUE) {
            confirmKey(k);
          } else if (!CLEAN_PROTO_KEYS.has(k)) {
            r.proto_changed = true;
            if (r.proto_new_keys.indexOf(k) === -1) r.proto_new_keys.push(k);
          }
        } catch (e) {}
      }
    } catch (e) {}

    // (3) Symbol-key value-scan.
    try {
      var syms = Object.getOwnPropertySymbols(Object.prototype);
      for (var s = 0; s < syms.length; s++) {
        try {
          if (probe[syms[s]] === CANARY_VALUE) confirmKey(String(syms[s]));
        } catch (e) {}
      }
    } catch (e) {}

    return r;
  };

})();
