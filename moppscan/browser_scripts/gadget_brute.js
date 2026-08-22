/**
 * gadget_brute.js
 * DOM Invader-style automated gadget property bruteforcer.
 *
 * Strategy (mirrors DOM Invader's gadget scan approach):
 *  1. Pollute Object.prototype with HUNDREDS of property names simultaneously,
 *     each assigned a unique tag: "<SINK_NAME>_<PROP>_<sentinel>"
 *  2. After page scripts execute, scan DOM and JS context for these tags
 *     appearing in dangerous sink positions.
 *  3. Also intercept eval(), setTimeout(), setInterval(), innerHTML writes,
 *     script.src assignments, and fetch() calls to detect triggered gadgets.
 *  4. Report back which property → which sink, with full context.
 *
 * Called via: page.evaluate(gadgetBruteScript, { sentinel, maxProps, nestedScan })
 */

(function (params) {
  'use strict';

  const sentinel      = (params && params.sentinel)   || 'ppbrute';
  const maxProps      = (params && params.maxProps)    || 300;
  const nestedScan    = (params && params.nestedScan)  !== false; // default true
  const perFrameScale = (params && params.perFrameScale) !== false; // auto-scale

  // ── Property wordlist ──────────────────────────────────────────────────────
  // Curated from: DOM Invader defaults, portswigger research, BlackFan gadget list,
  // known library internals, and common config property names.

  const PROPERTY_WORDLIST = [
    // DOM sinks
    'html','innerHTML','outerHTML','body','content','text','value','defaultValue',
    'nodeValue','textContent','innerText','outerText','data','src','href','action',
    'srcdoc','srcset','formAction','codebase','cite','background','poster','longDesc',
    'lowsrc','dynsrc','useMap','classid','classname','id','name','type','rel',
    // Script execution sinks
    'callback','onload','onerror','onclick','onmouseover','ontransitionend',
    'onreadystatechange','onmessage','onfocus','onblur','onchange','oninput',
    'onsubmit','onkeydown','onkeypress','onkeyup','onresize','onscroll',
    'onanimationend','onanimationstart','ontouchstart','ontouchend',
    // Library/framework config
    'url','baseUrl','apiUrl','endpoint','path','route','template','partial',
    'view','layout','controller','component','module','plugin','adapter',
    'format','locale','lang','language','region','timezone','currency',
    // jQuery specific
    'context','dataType','jsonp','jsonpCallback','crossDomain','global',
    'processData','async','cache','timeout','scriptCharset','mimeType',
    // Vue specific
    'v-if','v-html','v-bind','v-on','template','render','mounted','created',
    'beforeMount','updated','destroyed','watch','computed','methods','attrs',
    // Lodash/underscore
    'sourceURL','variable','interpolate','escape','evaluate','imports',
    // GTM/Analytics
    'hitCallback','event_callback','sequence','customScriptSrc','jsm',
    // Adobe DTM
    'cspNonce','bodyHiddenStyle','trackingServerSecure','trackingServer',
    // Fetch API
    'method','headers','mode','credentials','redirect','referrer','integrity',
    // Generic callbacks
    'success','error','complete','done','fail','always','then','catch',
    'resolve','reject','notify','progress','beforeSend','dataFilter',
    // Config properties
    'debug','verbose','strict','safe','secure','prefix','suffix',
    'key','secret','token','auth','authToken','apiKey','accessToken',
    'host','port','domain','origin','scheme','protocol',
    'timeout','interval','delay','limit','maxRetries','retryDelay',
    // Tag managers
    'tagName','tagType','tagId','containerId','accountId','propertyId',
    // Script loading
    'scriptSrc','scriptUrl','assetHost','assetPath','assetUrl','cdnUrl',
    // DOM structure
    'wrapper','container','parent','children','next','prev','sibling',
    'root','element','el','node','target','selector','className','class',
    'style','styles','css','attr','attribute','prop','property',
    // Array indices (knockout, component-querystring gadgets)
    '0','1','2','3','4','5','6','7','8','9','10',
    // Object descriptor gadgets
    'get','set','enumerable','configurable','writable',
    // iframe gadgets
    'sandbox','allow','allowfullscreen','frameborder','scrolling',
    // XHR specific
    'withCredentials','responseType','overrideMimeType','upload',
    // Event delegation (Backbone/Marionette)
    'events','delegateEvents','undelegateEvents',
    // Constructor chain
    'constructor','__proto__','prototype',
    // Misc high-value
    'open','close','send','eval','exec','spawn','run','call','apply','bind',
    'toString','valueOf','toJSON','toLocaleString',
    // Nested (dot-accessible from common patterns)
    'options.url','options.data','config.url','settings.url',
    'ajax.url','request.url','xhr.url',
  ];

  const propsToTest = PROPERTY_WORDLIST.slice(0, maxProps);

  // ── Result accumulator ─────────────────────────────────────────────────────
  const results = {
    sentinel,
    triggered_gadgets: [],
    dom_sinks:         [],
    js_sinks:          [],
    total_props:       propsToTest.length,
  };

  // ── Tag format: unique per property ───────────────────────────────────────
  function tag(prop) {
    return `${sentinel}_${prop.replace(/[^a-zA-Z0-9]/g, '_')}`;
  }

  // ── Intercept dangerous sinks ─────────────────────────────────────────────

  // innerHTML/outerHTML setter interception
  const _innerHTMLDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
  if (_innerHTMLDesc && _innerHTMLDesc.set) {
    Object.defineProperty(Element.prototype, 'innerHTML', {
      set: function (val) {
        if (typeof val === 'string' && val.includes(sentinel)) {
          const match = val.match(new RegExp(`${sentinel}_([^"'<> ]+)`));
          const prop  = match ? match[1] : 'unknown';
          results.dom_sinks.push({ sink: 'innerHTML', prop, value: val.slice(0, 200) });
          results.triggered_gadgets.push({ type: 'innerHTML', prop, severity: 'CRITICAL' });
        }
        return _innerHTMLDesc.set.call(this, val);
      },
      get: _innerHTMLDesc.get,
      configurable: true,
    });
  }

  // script.src interception via setAttribute
  const _setAttribute = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (name, val) {
    if ((name === 'src' || name === 'href' || name === 'action') &&
        typeof val === 'string' && val.includes(sentinel)) {
      const match = val.match(new RegExp(`${sentinel}_([^"'<> ]+)`));
      const prop  = match ? match[1] : 'unknown';
      results.dom_sinks.push({ sink: `setAttribute(${name})`, prop, value: val.slice(0, 200) });
      results.triggered_gadgets.push({ type: `setAttribute_${name}`, prop, severity: 'HIGH' });
    }
    return _setAttribute.call(this, name, val);
  };

  // eval interception
  const _eval = window.eval;
  window.eval = function (code) {
    if (typeof code === 'string' && code.includes(sentinel)) {
      const match = code.match(new RegExp(`${sentinel}_([^"'<>; ]+)`));
      const prop  = match ? match[1] : 'unknown';
      results.js_sinks.push({ sink: 'eval', prop, code: code.slice(0, 200) });
      results.triggered_gadgets.push({ type: 'eval', prop, severity: 'CRITICAL' });
    }
    return _eval.call(window, code);
  };

  // setTimeout/setInterval interception
  const _setTimeout   = window.setTimeout;
  const _setInterval  = window.setInterval;

  window.setTimeout = function (fn, delay, ...args) {
    if (typeof fn === 'string' && fn.includes(sentinel)) {
      const match = fn.match(new RegExp(`${sentinel}_([^"'<>; ]+)`));
      const prop  = match ? match[1] : 'unknown';
      results.js_sinks.push({ sink: 'setTimeout', prop, code: fn.slice(0, 200) });
      results.triggered_gadgets.push({ type: 'setTimeout', prop, severity: 'CRITICAL' });
    }
    return _setTimeout.call(window, fn, delay, ...args);
  };

  window.setInterval = function (fn, delay, ...args) {
    if (typeof fn === 'string' && fn.includes(sentinel)) {
      const match = fn.match(new RegExp(`${sentinel}_([^"'<>; ]+)`));
      const prop  = match ? match[1] : 'unknown';
      results.js_sinks.push({ sink: 'setInterval', prop, code: fn.slice(0, 200) });
      results.triggered_gadgets.push({ type: 'setInterval', prop, severity: 'CRITICAL' });
    }
    return _setInterval.call(window, fn, delay, ...args);
  };

  // Function constructor interception
  const _Function = window.Function;
  window.Function = function (...args) {
    const code = args.join('\n');
    if (code.includes(sentinel)) {
      const match = code.match(new RegExp(`${sentinel}_([^"'<>; ]+)`));
      const prop  = match ? match[1] : 'unknown';
      results.js_sinks.push({ sink: 'Function()', prop, code: code.slice(0, 200) });
      results.triggered_gadgets.push({ type: 'Function', prop, severity: 'CRITICAL' });
    }
    return new _Function(...args);
  };
  Object.setPrototypeOf(window.Function, _Function);

  // fetch interception
  const _fetch = window.fetch;
  if (_fetch) {
    window.fetch = function (input, init) {
      const initStr = JSON.stringify(init || {});
      if (initStr.includes(sentinel)) {
        const match = initStr.match(new RegExp(`${sentinel}_([^"'<>; ]+)`));
        const prop  = match ? match[1] : 'unknown';
        results.js_sinks.push({ sink: 'fetch', prop, init: initStr.slice(0, 200) });
        results.triggered_gadgets.push({ type: 'fetch_init', prop, severity: 'HIGH' });
      }
      return _fetch.call(window, input, init);
    };
  }

  // ── Mass prototype pollution ───────────────────────────────────────────────
  // Inject ALL properties at once before page scripts run.
  // Each gets a unique tag value so we can trace back which prop triggered which sink.

  const polluted = [];
  for (const prop of propsToTest) {
    try {
      if (prop.includes('.')) {
        // Nested: split and set on nested object if safe
        const [first, ...rest] = prop.split('.');
        if (!(first in Object.prototype)) {
          Object.prototype[first] = Object.prototype[first] || {};
          Object.prototype[first][rest.join('.')] = tag(prop);
          polluted.push(prop);
        }
      } else {
        // Only set if not already a native property
        const SAFE_SKIP = new Set([
          'constructor','hasOwnProperty','isPrototypeOf','propertyIsEnumerable',
          'toString','toLocaleString','valueOf','__defineGetter__','__defineSetter__',
          '__lookupGetter__','__lookupSetter__','__proto__'
        ]);
        if (!SAFE_SKIP.has(prop)) {
          Object.prototype[prop] = tag(prop);
          polluted.push(prop);
        }
      }
    } catch (e) {
      // Some props may be non-configurable — skip
    }
  }

  results.polluted_count = polluted.length;

  // ── DOM scan after page load ───────────────────────────────────────────────
  // window.__pp_brute_check() is called by Python after navigation + wait
  window.__pp_brute_check = function () {
    // Scan full DOM text for any sentinel tags in dangerous HTML attribute positions
    const allElements = document.querySelectorAll('*');
    const dangerousAttrs = ['src', 'href', 'action', 'srcdoc', 'data', 'formaction',
                            'background', 'poster', 'onload', 'onerror', 'onclick',
                            'onmouseover', 'style'];

    for (const el of allElements) {
      for (const attr of dangerousAttrs) {
        const val = el.getAttribute(attr);
        if (val && val.includes(sentinel)) {
          const match = val.match(new RegExp(`${sentinel}_([^"'<> ]+)`));
          const prop  = match ? match[1] : 'unknown';
          results.dom_sinks.push({
            sink:    `attr:${attr}`,
            prop,
            tag:     el.tagName,
            value:   val.slice(0, 200),
          });
          results.triggered_gadgets.push({
            type:     `DOM_attr_${attr}`,
            prop,
            severity: ['src','href','action','srcdoc'].includes(attr) ? 'HIGH' : 'MEDIUM',
            element:  el.tagName,
          });
        }
      }

      // Check innerHTML for injected sentinel
      const html = el.innerHTML || '';
      if (html.includes(sentinel) && !el.querySelector('script')) {
        const matches = html.matchAll(new RegExp(`${sentinel}_([^"'<> ]+)`, 'g'));
        for (const m of matches) {
          results.dom_sinks.push({ sink: 'innerHTML_passive', prop: m[1], context: html.slice(0, 300) });
        }
      }
    }

    // Nested property scan (optional — mirrors DOM Invader "scan nested properties")
    if (nestedScan) {
      const obj = {};
      for (const prop of polluted) {
        const inherited = obj[prop];
        if (inherited && typeof inherited === 'string' && inherited.includes(sentinel)) {
          // Still on prototype — not triggered
        } else if (inherited && typeof inherited === 'object') {
          // Nested object — scan its values
          for (const [k, v] of Object.entries(inherited)) {
            if (typeof v === 'string' && v.includes(sentinel)) {
              results.triggered_gadgets.push({
                type: 'nested_property',
                prop: `${prop}.${k}`,
                severity: 'MEDIUM',
              });
            }
          }
        }
      }
    }

    // Deduplicate
    const seen = new Set();
    results.triggered_gadgets = results.triggered_gadgets.filter(g => {
      const k = `${g.type}|${g.prop}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });

    return results;
  };

  return { injected: true, polluted_count: polluted.length, sentinel };

})(window.__pp_brute_params || {});
