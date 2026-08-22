/**
 * library_probe.js
 * Fingerprints JavaScript libraries loaded on the page.
 * Called via page.evaluate() AFTER page load.
 * Returns a structured JSON-serialisable object.
 */

(function () {
  'use strict';

  function safe(fn) {
    try { return fn(); } catch (e) { return null; }
  }

  function detectScriptTags() {
    return Array.from(document.querySelectorAll('script[src]'))
      .map(s => s.src)
      .filter(Boolean);
  }

  const scripts = detectScriptTags();

  function scriptMatches(pattern) {
    return scripts.some(s => s.toLowerCase().includes(pattern.toLowerCase()));
  }

  const libraries = {};

  // ── jQuery ─────────────────────────────────────────────────────────────────
  libraries.jquery = safe(() => {
    if (typeof window.jQuery === 'undefined' && typeof window.$ === 'undefined') return null;
    const jq = window.jQuery || window.$;
    return {
      detected: true,
      version: safe(() => jq.fn.jquery || jq.jquery) || 'unknown',
      has_bbq: safe(() => typeof jq.bbq !== 'undefined'),
      has_deparam: safe(() => typeof jq.deparam !== 'undefined'),
      has_query: safe(() => typeof jq.query !== 'undefined'),
      has_parseparam: safe(() => typeof jq.parseParams !== 'undefined'),
    };
  });

  // ── Vue.js ─────────────────────────────────────────────────────────────────
  libraries.vue = safe(() => {
    if (typeof window.Vue === 'undefined') return null;
    return {
      detected: true,
      version: safe(() => window.Vue.version) || 'unknown',
      is_v2: safe(() => window.Vue.version && window.Vue.version.startsWith('2')),
      is_v3: safe(() => window.Vue.version && window.Vue.version.startsWith('3')),
    };
  });

  // ── Lodash ─────────────────────────────────────────────────────────────────
  libraries.lodash = safe(() => {
    if (typeof window._ === 'undefined') return null;
    return {
      detected: true,
      version: safe(() => window._.VERSION || window._.version) || 'unknown',
      has_template: safe(() => typeof window._.template === 'function'),
      has_merge: safe(() => typeof window._.merge === 'function'),
      has_defaultsDeep: safe(() => typeof window._.defaultsDeep === 'function'),
    };
  });

  // ── Backbone / Marionette ─────────────────────────────────────────────────
  libraries.backbone = safe(() => {
    if (typeof window.Backbone === 'undefined') return null;
    return {
      detected: true,
      version: safe(() => window.Backbone.VERSION) || 'unknown',
      has_marionette: safe(() => typeof window.Marionette !== 'undefined' || typeof window.Backbone.Marionette !== 'undefined'),
      has_query_params: safe(() => typeof window.Backbone.Router.prototype.queryParameters !== 'undefined'),
    };
  });

  // ── DOMPurify ─────────────────────────────────────────────────────────────
  libraries.dompurify = safe(() => {
    if (typeof window.DOMPurify === 'undefined') return null;
    return {
      detected: true,
      version: safe(() => window.DOMPurify.version) || 'unknown',
    };
  });

  // ── sanitize-html ─────────────────────────────────────────────────────────
  libraries.sanitize_html = safe(() => {
    if (typeof window.sanitizeHtml === 'undefined') return null;
    return { detected: true };
  });

  // ── js-xss ────────────────────────────────────────────────────────────────
  libraries.js_xss = safe(() => {
    if (typeof window.filterXSS === 'undefined' && typeof window.xss === 'undefined') return null;
    return { detected: true };
  });

  // ── Knockout.js ───────────────────────────────────────────────────────────
  libraries.knockout = safe(() => {
    if (typeof window.ko === 'undefined') return null;
    return {
      detected: true,
      version: safe(() => window.ko.version) || 'unknown',
    };
  });

  // ── Zepto ─────────────────────────────────────────────────────────────────
  libraries.zepto = safe(() => {
    const z = window.Zepto || (window.$ && window.$.zepto ? window.$ : null);
    if (!z) return null;
    return {
      detected: true,
      version: safe(() => z.zepto && z.zepto.version) || 'unknown',
    };
  });

  // ── Aurelia ───────────────────────────────────────────────────────────────
  libraries.aurelia = safe(() => {
    if (typeof window.aurelia === 'undefined') return null;
    return { detected: true };
  });

  // ── MooTools ──────────────────────────────────────────────────────────────
  libraries.mootools = safe(() => {
    if (typeof window.MooTools === 'undefined') return null;
    return {
      detected: true,
      version: safe(() => window.MooTools.version) || 'unknown',
    };
  });

  // ── YUI ───────────────────────────────────────────────────────────────────
  libraries.yui = safe(() => {
    if (typeof window.YUI === 'undefined') return null;
    return {
      detected: true,
      version: safe(() => window.YUI().version) || 'unknown',
    };
  });

  // ── CanJS ─────────────────────────────────────────────────────────────────
  libraries.canjs = safe(() => {
    if (typeof window.can === 'undefined') return null;
    return {
      detected: true,
      version: safe(() => window.can.version) || 'unknown',
    };
  });

  // ── Google Analytics ──────────────────────────────────────────────────────
  libraries.google_analytics = safe(() => {
    if (typeof window.ga === 'undefined' && typeof window.gtag === 'undefined') return null;
    return {
      detected: true,
      type: typeof window.gtag !== 'undefined' ? 'gtag' : 'ga',
      dataLayer: typeof window.dataLayer !== 'undefined',
    };
  });

  // ── Google Tag Manager ────────────────────────────────────────────────────
  libraries.google_tag_manager = safe(() => {
    if (typeof window.google_tag_manager === 'undefined' && !scriptMatches('gtm.js')) return null;
    return {
      detected: true,
      dataLayer: typeof window.dataLayer !== 'undefined',
    };
  });

  // ── Segment Analytics ────────────────────────────────────────────────────
  libraries.segment = safe(() => {
    if (typeof window.analytics === 'undefined') return null;
    return {
      detected: true,
      has_track: typeof window.analytics.track === 'function',
    };
  });

  // ── Pendo ─────────────────────────────────────────────────────────────────
  libraries.pendo = safe(() => {
    if (typeof window.pendo === 'undefined') return null;
    return { detected: true };
  });

  // ── HubSpot ───────────────────────────────────────────────────────────────
  libraries.hubspot = safe(() => {
    if (typeof window._hsq === 'undefined' && !scriptMatches('hs-scripts')) return null;
    return { detected: true };
  });

  // ── Akamai Boomerang ──────────────────────────────────────────────────────
  libraries.boomerang = safe(() => {
    if (typeof window.BOOMR === 'undefined') return null;
    return {
      detected: true,
      version: safe(() => window.BOOMR.version) || 'unknown',
    };
  });

  // ── Tealium ───────────────────────────────────────────────────────────────
  libraries.tealium = safe(() => {
    if (typeof window.utag === 'undefined') return null;
    return { detected: true };
  });

  // ── Adobe DTM / Launch ───────────────────────────────────────────────────
  libraries.adobe_dtm = safe(() => {
    if (typeof window._satellite === 'undefined') return null;
    return {
      detected: true,
      version: safe(() => window._satellite.buildInfo && window._satellite.buildInfo.buildDate) || 'unknown',
    };
  });

  // ── reCAPTCHA ─────────────────────────────────────────────────────────────
  libraries.recaptcha = safe(() => {
    if (typeof window.grecaptcha === 'undefined' && !scriptMatches('recaptcha')) return null;
    return { detected: true };
  });

  // ── hCaptcha ─────────────────────────────────────────────────────────────
  libraries.hcaptcha = safe(() => {
    if (typeof window.hcaptcha === 'undefined' && !scriptMatches('hcaptcha')) return null;
    return { detected: true };
  });

  // ── Wistia ────────────────────────────────────────────────────────────────
  libraries.wistia = safe(() => {
    if (typeof window.Wistia === 'undefined' && typeof window._wq === 'undefined') return null;
    return { detected: true };
  });

  // ── Embedly ───────────────────────────────────────────────────────────────
  libraries.embedly = safe(() => {
    if (!scriptMatches('cdn.embedly')) return null;
    return { detected: true };
  });

  // ── Popper.js ─────────────────────────────────────────────────────────────
  libraries.popper = safe(() => {
    if (typeof window.Popper === 'undefined') return null;
    return {
      detected: true,
      version: safe(() => window.Popper.VERSION) || 'unknown',
    };
  });

  // ── i18next ───────────────────────────────────────────────────────────────
  libraries.i18next = safe(() => {
    if (typeof window.i18next === 'undefined') return null;
    return { detected: true };
  });

  // ── Purl (jQuery URL Parser — CVE-2021-20089) ────────────────────────────
  libraries.purl = safe(() => {
    const hasPurl   = typeof window.purl   !== 'undefined';
    const hasJqUrl  = typeof window.$      !== 'undefined' && typeof window.$.url !== 'undefined';
    if (!hasPurl && !hasJqUrl && !scriptMatches('purl')) return null;
    return {
      detected:      true,
      has_purl_fn:   hasPurl,
      has_jqurl_fn:  hasJqUrl,
      via_script:    scriptMatches('purl'),
    };
  });

  // ── arg.js ────────────────────────────────────────────────────────────────
  libraries.arg_js = safe(() => {
    if (typeof window.Arg === 'undefined' && !scriptMatches('arg.js')) return null;
    return { detected: true };
  });

  // ── Davis.js ─────────────────────────────────────────────────────────────
  libraries.davis = safe(() => {
    if (typeof window.Davis === 'undefined') return null;
    return { detected: true };
  });

  // ── Swiftype ─────────────────────────────────────────────────────────────
  libraries.swiftype = safe(() => {
    if (typeof window.SwiftypeObject === 'undefined' && !scriptMatches('swiftype')) return null;
    return { detected: true };
  });

  // ── Twitter UWT ──────────────────────────────────────────────────────────
  libraries.twitter_uwt = safe(() => {
    if (typeof window.twq === 'undefined' && !scriptMatches('static.ads-twitter')) return null;
    return { detected: true };
  });

  // ── Script.aculo.us ───────────────────────────────────────────────────────
  libraries.scriptaculous = safe(() => {
    if (typeof window.Scriptaculous === 'undefined' && typeof window.Effect === 'undefined') return null;
    return { detected: true };
  });

  // ── Google Closure ────────────────────────────────────────────────────────
  libraries.closure = safe(() => {
    if (typeof window.goog === 'undefined') return null;
    return { detected: true };
  });

  // ── Demandbase ────────────────────────────────────────────────────────────
  libraries.demandbase = safe(() => {
    if (typeof window.Demandbase === 'undefined' && !scriptMatches('demandbase')) return null;
    return { detected: true };
  });

  // ── Filter out nulls and return ───────────────────────────────────────────
  const detected = {};
  for (const [key, val] of Object.entries(libraries)) {
    if (val && val.detected) {
      detected[key] = val;
    }
  }

  return {
    detected_libraries: detected,
    all_scripts: scripts,
    library_count: Object.keys(detected).length,
  };
})();
