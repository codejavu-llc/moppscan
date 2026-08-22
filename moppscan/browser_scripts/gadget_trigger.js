/**
 * gadget_trigger.js
 * Called via page.evaluate(script) after window.__pp_gadget_params = {gadgetId, sentinelValue}
 * has been set, once a gadget property has been polluted on Object.prototype.
 *
 * gadgetId is the LIBRARY id (e.g. 'jquery', 'lodash', 'vue'). We dispatch to a
 * per-library trigger that actively invokes the library so it reads the polluted
 * property. Confirmation is the oracle's xss_proof (tagged) or script_injected —
 * never the page's own alert(). Returns { triggered, gadget_id, xss_proof, evidence }.
 */
(function (params) {
  'use strict';

  var libId = (params && params.gadgetId) || 'generic';

  function safe(fn) { try { return fn(); } catch (e) { return null; } }
  function proof() { return !!(window.__pp_results && window.__pp_results.xss_proof); }
  function injected() { return !!(window.__pp_results && window.__pp_results.script_injected); }
  function jq() { return window.jQuery || window.$; }

  // Each trigger invokes the library's real code paths that read inherited
  // (polluted) properties. The polluting payload has already landed by now.
  var TRIGGERS = {
    jquery: function () {
      var $ = jq(); if (!$) return;
      safe(function () { $('<div/>'); });
      safe(function () { $('<img/>'); });
      safe(function () { $('<p>x</p>'); });
      safe(function () { $('body').append('<span/>'); });
      safe(function () { $.ajax({ url: '/pp_probe_' + Date.now() }); });
    },
    lodash: function () {
      if (!window._ || !window._.template) return;
      safe(function () { window._.template('x<%= y %>')({ y: 1 }); });
      safe(function () { window._.template('<%= a %>', {})({}); });
    },
    vue: function () {
      if (!window.Vue) return;
      safe(function () {
        var el = document.createElement('div');
        el.id = 'pp_vue_' + Date.now();
        document.body.appendChild(el);
        try { new window.Vue({ el: '#' + el.id }); } finally {
          if (el.parentNode) el.parentNode.removeChild(el);
        }
      });
    },
    dompurify: function () {
      if (!window.DOMPurify) return;
      safe(function () { window.DOMPurify.sanitize('<img src=x><a href=#>x</a>'); });
    },
    knockout: function () {
      if (!window.ko) return;
      safe(function () {
        var el = document.createElement('div');
        el.setAttribute('data-bind', 'text: name');
        document.body.appendChild(el);
        try { window.ko.applyBindings({ name: 'x' }, el); } finally {
          if (el.parentNode) el.parentNode.removeChild(el);
        }
      });
    },
    'marionette-backbone': function () {
      if (!window.Backbone) return;
      safe(function () { new (window.Backbone.View.extend({}))().render(); });
    },
    i18next: function () {
      if (!window.i18next) return;
      safe(function () { window.i18next.t('pp.probe'); });
    },
    // Page-driven gadgets (innerHTML on load, etc.) need no active call.
    generic: function () {}
  };

  // Aliases — libraries that share jQuery's API surface.
  TRIGGERS.zepto = TRIGGERS.jquery;
  TRIGGERS.sprint = TRIGGERS.jquery;
  TRIGGERS['sanitize-html'] = function () {
    if (window.sanitizeHtml) safe(function () { window.sanitizeHtml('<p>x</p>'); });
  };
  TRIGGERS['js-xss'] = function () {
    if (window.filterXSS) safe(function () { window.filterXSS('<img src=x>'); });
  };

  var fn = TRIGGERS[libId] || TRIGGERS.generic;
  safe(fn);

  return {
    triggered: proof() || injected(),
    gadget_id: libId,
    xss_proof: proof(),
    evidence: 'ran library triggers for ' + libId,
  };

})(window.__pp_gadget_params || { gadgetId: 'generic', sentinelValue: '' });
