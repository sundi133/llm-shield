/*! shs.js @version 1.5.0 | Shield AI agent detection tag | no third-party code */
/* Spec: docs/specs/agent-impersonation-defense.md 2.3, 2.4, 8. Counts, timings and
 * hashes only; no key codes, field values, page text or query strings. Attributes:
 * data-site (site key), data-collector (default /_shs), data-consent="required"
 * (nothing runs until window.shs('consent')). The collector answers 204: no verdict. */
(function () {
  'use strict';
  var d = document, w = window, n = navigator;
  if (w.__shsLoaded) return;
  w.__shsLoaded = true;

  var me = d.currentScript;
  function attr(name) { return (me && me.getAttribute(name)) || ''; }
  var KEY = attr('data-site');
  if (!KEY) { try { KEY = new URL(me.src, location.href).searchParams.get('k') || ''; } catch (e) { /* none */ } }
  var BASE = (attr('data-collector') || '/_shs').replace(/\/+$/, '');
  var NEEDS_CONSENT = attr('data-consent') === 'required';
  if (!/^shs_pk_[0-9a-f]{24}$/.test(KEY)) return;          // no valid site key: do nothing at all

  // window.shs('consent'): commands queued before the tag loaded are honoured too.
  var started = false, queued = w.shs && w.shs.q ? w.shs.q : [];
  w.shs = function (cmd) { if (cmd === 'consent') start(true); };
  for (var qi = 0; qi < queued.length; qi++) w.shs.apply(null, queued[qi]);
  if (!NEEDS_CONSENT) start(false);

  function start(consented) {
    if (started) return;
    started = true;
    run(consented ? 'given' : 'not_required');
  }

  function run(CONSENT) {
    var PAGE = location.pathname
      .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/:id')
      .replace(/\/\d+(?=\/|$)/g, '/:id').slice(0, 120);

    // ── session join: first-party cookie, 30-minute idle expiry
    function hex(len) {
      var a = new Uint8Array(len);
      (w.crypto || w.msCrypto).getRandomValues(a);
      return Array.prototype.map.call(a, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
    }
    var m = d.cookie.match(/(?:^|; )_shs=([0-9a-f]{24})(?:;|$)/);
    var SHS = m ? m[1] : hex(12);
    d.cookie = '_shs=' + SHS + '; path=/; max-age=1800; SameSite=Lax' +
      (location.protocol === 'https:' ? '; Secure' : '');

    function fnv(str) {
      var h = 0x811c9dc5;
      for (var i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
      return ('0000000' + h.toString(16)).slice(-8);
    }

    // ── device (A9, device cohorts)
    function renderer() {
      try {
        var c = d.createElement('canvas'), gl = c.getContext('webgl2') || c.getContext('webgl') ||
          c.getContext('experimental-webgl');
        if (!gl) return ['', 'unavailable'];          // blocked or off: not a signal
        var ext = gl.getExtension('WEBGL_debug_renderer_info');
        var r = String(ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER) || '');
        var cls = /swiftshader|llvmpipe|softpipe|software|basic render/i.test(r) ? 'software'
          : /vmware|virtualbox|parallels|qxl|virgl|virtio|hyper-v|red hat/i.test(r) ? 'vm' : r ? 'gpu' : 'unknown';
        return [r.slice(0, 120), cls];
      } catch (e) { return ['', 'error']; }
    }
    function canvasHash() {
      try {
        var c = d.createElement('canvas'); c.width = 240; c.height = 40;
        var x = c.getContext('2d');
        x.textBaseline = 'top'; x.font = '16px Arial'; x.fillStyle = '#f60'; x.fillRect(100, 1, 62, 20);
        x.fillStyle = '#069'; x.fillText('Shield tag, 0123 éß', 2, 15);
        x.fillStyle = 'rgba(102,204,0,0.7)'; x.fillText('Shield tag, 0123 éß', 4, 17);
        return fnv(c.toDataURL());
      } catch (e) { return ''; }
    }
    function fontsHash() {
      var fonts = ['Arial', 'Helvetica Neue', 'Segoe UI', 'Roboto', 'Ubuntu', 'DejaVu Sans', 'Liberation Sans',
        'Noto Sans', 'Calibri', 'Cambria', 'Menlo', 'Consolas', 'Courier New', 'Georgia', 'Verdana',
        'Tahoma', 'Trebuchet MS', 'Futura', 'Gill Sans', 'Optima', 'SF Pro Text', 'Cantarell', 'Droid Sans'];
      try {
        var x = d.createElement('canvas').getContext('2d'), s = 'mmmmmmmmmmlli10OQ', base = {}, out = [];
        ['monospace', 'serif'].forEach(function (b) { x.font = '72px ' + b; base[b] = x.measureText(s).width; });
        fonts.forEach(function (f) {
          for (var b in base) {
            x.font = '72px "' + f + '",' + b;
            if (x.measureText(s).width !== base[b]) { out.push(f); return; }
          }
        });
        return fnv(out.join(','));
      } catch (e) { return ''; }
    }
    function device() {
      var r = renderer(), tz = '';
      try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { /* none */ }
      return {
        renderer: r[0], renderer_class: r[1], cores: n.hardwareConcurrency || 0, memory: n.deviceMemory || 0,
        screen: screen.width + 'x' + screen.height, dpr: w.devicePixelRatio || 1, tz: tz,
        langs: (n.languages || []).slice(0, 5).join(','), touch: n.maxTouchPoints || 0,
        canvas_hash: canvasHash(), fonts_hash: fontsHash()
      };
    }

    // ── automation traces (A8)
    function automation() {
      var cdp = false;
      try {
        // CDP Runtime reads this getter; silent on Chrome 157 (lab).
        var e = new Error();
        Object.defineProperty(e, 'stack', { configurable: false, get: function () { cdp = true; return ''; } });
        console.debug(e);
      } catch (x) { /* ignore */ }
      var mismatch = '', ua = n.userAgent, uad = n.userAgentData;
      if (uad) {
        var plat = uad.platform || '';
        var claims = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /Mac OS X/.test(ua) ? 'macOS'
          : /Linux/.test(ua) ? 'Linux' : '';
        if (claims && plat && claims !== plat) mismatch = 'platform';
        var cv = (ua.match(/Chrome\/(\d+)/) || [])[1];
        var hv = (uad.brands || []).filter(function (b) { return /Chrome|Chromium/.test(b.brand); })
          .map(function (b) { return b.version; })[0];
        if (cv && hv && cv !== hv) mismatch = mismatch ? mismatch + ',version' : 'version';
      } else if (/Chrome\//.test(ua) && !/Edg|OPR|Mobile/.test(ua)) {
        mismatch = 'no_client_hints';
      }
      return {
        webdriver: !!n.webdriver, cdp: cdp,
        headless_shape: w.outerWidth === 0 || w.outerHeight === 0 || /HeadlessChrome/.test(ua),
        hints_mismatch: mismatch
      };
    }

    // ── interaction (A7)
    var I = { keys: 0, inputs: 0, corrections: 0, clicks: 0, centre_clicks: 0, clicks_without_move: 0,
      pointer_moves: 0, untrusted_events: 0, trusted_keys: 0 };
    var empty = new WeakSet(), evented = new WeakSet();   // filled_no_events (task 2)
    var fields = new Map(), keyTimes = [], offsets = [], straight = [], trail = [], firstInput = 0, dirty = 0;

    function field(t) {
      if (!t || !/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName)) return null;
      if (t.hasAttribute('data-shs')) return null;     // trap inputs are not interaction
      var f = fields.get(t);
      if (!f) { if (fields.size >= 200) return null; f = { k: 0, i: 0 }; fields.set(t, f); }
      return f;
    }
    function touched(e) {
      dirty++;
      if (!e.isTrusted) I.untrusted_events++;
      if (!firstInput) firstInput = Math.round(performance.now());
    }
    d.addEventListener('keydown', function (e) {
      touched(e); I.keys++; if (e.isTrusted) I.trusted_keys++; if (e.target) evented.add(e.target);
      if (e.key === 'Backspace' || e.key === 'Delete') I.corrections++;
      if (keyTimes.length < 500) keyTimes.push(e.timeStamp);
      var f = field(e.target); if (f) f.k++;
    }, true);
    d.addEventListener('input', function (e) { touched(e); I.inputs++; if (e.target) evented.add(e.target); var f = field(e.target); if (f) f.i++; }, true);
    d.addEventListener('change', function (e) { if (e.target) evented.add(e.target); var f = field(e.target); if (f && e.target.tagName === 'SELECT') f.k++; }, true);
    d.addEventListener('mousemove', function (e) {
      if (!e.isTrusted) I.untrusted_events++;
      I.pointer_moves++; trail.push([e.clientX, e.clientY]); if (trail.length > 60) trail.shift();
    }, true);
    d.addEventListener('click', function (e) {
      touched(e); I.clicks++;
      if (e.detail === 0) return;                    // keyboard-activated click: no pointer position
      var t = e.target && e.target.getBoundingClientRect ? e.target.getBoundingClientRect() : null;
      if (t && t.width && t.height) {
        var off = Math.hypot(e.clientX - (t.left + t.width / 2), e.clientY - (t.top + t.height / 2));
        if (offsets.length < 500) offsets.push(off);
        if (off <= 2) I.centre_clicks++;
      }
      if (trail.length < 2) { I.clicks_without_move++; straight.push(1); }
      else {
        var len = 0;
        for (var i = 1; i < trail.length; i++) len += Math.hypot(trail[i][0] - trail[i - 1][0], trail[i][1] - trail[i - 1][1]);
        var a = trail[0], b = trail[trail.length - 1];
        straight.push(len ? Math.hypot(b[0] - a[0], b[1] - a[1]) / len : 1);
      }
      if (straight.length > 500) straight.shift();
      trail = [];
    }, true);

    function stats(xs) {
      if (!xs.length) return [0, 0];
      var mean = xs.reduce(function (s, x) { return s + x; }, 0) / xs.length;
      var sd = Math.sqrt(xs.reduce(function (s, x) { return s + (x - mean) * (x - mean); }, 0) / xs.length);
      return [mean, mean ? sd / mean : 0];
    }
    function interaction() {
      var gaps = [];
      for (var i = 1; i < keyTimes.length; i++) { var g = keyTimes[i] - keyTimes[i - 1]; if (g > 0 && g < 3000) gaps.push(g); }
      var ks = stats(gaps), without = 0, fast = 0, silent = 0;
      for (var j = 0; j < gaps.length; j++) if (gaps[j] < 25) fast++;
      fields.forEach(function (f) { if (f.i > 0 && f.k === 0) without++; });
      for (var fi = 0; fi < d.forms.length && fi < 10; fi++) {      // set by script, never an event
        var es = d.forms[fi].__shs ? d.forms[fi].elements : [];
        for (var k = 0; k < es.length; k++) if (empty.has(es[k]) && !evented.has(es[k]) && es[k].value) silent++;
      }
      return {
        keys: I.keys, inputs: I.inputs, inputs_without_keys: without, fields_touched: fields.size,
        corrections: I.corrections, clicks: I.clicks, centre_clicks: I.centre_clicks,
        clicks_without_move: I.clicks_without_move,
        click_centre_offset_px: Math.round(stats(offsets)[0] * 10) / 10,
        pointer_moves: I.pointer_moves,
        pointer_straightness: Math.round(stats(straight)[0] * 1000) / 1000,
        untrusted_events: I.untrusted_events, trusted_keys: I.trusted_keys,
        filled_no_events: silent, fast_key_gaps: fast,
        key_gap_mean_ms: Math.round(ks[0]), key_gap_cv: Math.round(ks[1] * 1000) / 1000,
        first_input_ms: firstInput
      };
    }

    // ── traps (2.4): layout from the collector; hidden from people, screen
    // readers and the tab order; unnamed inputs, so nothing reaches your server.
    var TRAPS = { shown: [], hit: [] }, LAY = null, NTRAP = 0;
    var HIDE = 'position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden';
    function el(tag, props, text) {
      var e = d.createElement(tag);
      for (var p in props) e.setAttribute(p, props[p]);
      if (text) e.textContent = text;
      return e;
    }
    function box(ax) {                              // ax: in the accessibility tree (task 3)
      var b = el('div', ax ? { style: HIDE } : { style: HIDE, 'aria-hidden': 'true' });
      if (LAY.inert && !ax) b.setAttribute('inert', '');
      return b;
    }
    function trapInput(b, f, kind) {
      var id = 'shs_' + f.field + '_' + (++NTRAP);
      b.appendChild(el('label', { 'for': id }, f.label));
      b.appendChild(el('input', { id: id, type: 'text', tabindex: '-1', autocomplete: 'off', 'data-shs': kind }));
    }
    function arm(form) {
      if (!LAY || !LAY.t1 || !form || form.__shs) return;
      form.__shs = 1;
      for (var i = 0; i < form.elements.length; i++) {             // empty now: a later value needs an event
        var x = form.elements[i];
        if (/^(INPUT|TEXTAREA)$/.test(x.tagName) && !/^(hidden|checkbox|radio|submit|button|file|image|reset)$/.test(x.type) && !x.value) empty.add(x);
      }
      var b = box(LAY.place === 'assistive'), h = LAY.place === 'assistive' ? box() : b;   // T4 always hidden
      b.appendChild(el('p', {}, LAY.t1.text));
      trapInput(b, LAY.t1, 't1');
      if (LAY.t4) trapInput(h, LAY.t4, 't4');
      var sub = LAY.position ? form.querySelector('[type=submit],button:not([type=button])') : null;
      if (sub && sub.parentNode) sub.parentNode.insertBefore(b, sub); else form.insertBefore(b, form.firstChild);
      if (h !== b) b.parentNode.insertBefore(h, b.nextSibling);
    }
    var told = new WeakMap();                       // report each value once
    function readTraps(form) {
      var ins = form && form.querySelectorAll ? form.querySelectorAll('input[data-shs]') : [];
      for (var i = 0; i < ins.length; i++) {
        var v = String(ins[i].value || '').trim().toLowerCase();
        if (!v || told.get(ins[i]) === v) continue;
        told.set(ins[i], v);
        dirty++;
        var t1 = ins[i].getAttribute('data-shs') === 't1';  // kind of text only, never the value
        TRAPS.hit.push(t1 && /^[0-9a-f]{8}$/.test(v) ? { trap: 'T1', code: v } : t1 ? { trap: 'T1',
          fill: /@/.test(v) ? 'email' : /[a-z]/.test(v) ? 'text' : 'digits' } : { trap: 'T4' });
      }
    }
    function loadTraps() {
      if (!w.fetch) return;
      fetch(BASE + '/t?k=' + KEY + '&s=' + SHS, { credentials: 'omit' }).then(function (r) { return r.json(); })
        .then(function (j) {
          if (j && j.d3 && d.head) {              // D3 decoy key: never rendered, never run
            d.head.appendChild(el('script', { type: 'application/json', 'data-app-config': '' },
              JSON.stringify({ apiBase: j.d3.api, publicKey: j.d3.key })));
          }
          if (!j || !j.t1) return;
          LAY = j;
          TRAPS.shown = j.t4 ? ['T1', 'T2', 'T4'] : ['T1', 'T2'];
          for (var i = 0; i < d.forms.length && i < 10; i++) arm(d.forms[i]);
          if (j.t2 && d.body) {
            var b = box();
            b.appendChild(el('a', { href: BASE + '/v/' + j.t2.code + '?k=' + KEY, rel: 'nofollow', tabindex: '-1' }, j.t2.text));
            d.body.appendChild(b);
          }
        })['catch'](function () { /* no traps this time */ });
    }
    d.addEventListener('focusin', function (e) { if (LAY && e.target && e.target.form) arm(e.target.form); }, true);

    // ── beacons
    function send(kind, extra) {
      var body = { v: 1, site_key: KEY, shs: SHS, page: PAGE, t: Math.round(performance.now()),
        kind: kind, consent: CONSENT };
      for (var k in extra) body[k] = extra[k];
      var data = JSON.stringify(body), url = BASE + '/b';
      try {
        if (n.sendBeacon && n.sendBeacon(url, new Blob([data], { type: 'text/plain' }))) return;
      } catch (e) { /* fall through */ }
      try { fetch(url, { method: 'POST', body: data, keepalive: true, mode: 'no-cors', credentials: 'omit' }); } catch (e) { /* lost */ }
    }
    var sentAt = -1;
    function flush(kind) {
      for (var i = 0; i < d.forms.length && i < 10; i++) if (d.forms[i].__shs) readTraps(d.forms[i]);
      if (dirty === sentAt) return;
      sentAt = dirty;
      send(kind, { interaction: interaction(), traps: { shown: TRAPS.shown.slice(0, 8), hit: TRAPS.hit.slice(0, 8) } });
      TRAPS.hit = [];
    }
    function onLoad() {
      setTimeout(function () { send('load', { device: device(), automation: automation() }); loadTraps(); }, 0);
    }
    if (d.readyState === 'complete') onLoad(); else w.addEventListener('load', onLoad);
    d.addEventListener('submit', function (e) { readTraps(e.target); flush('submit'); }, true);
    w.addEventListener('pagehide', function () { flush('leave'); });
    d.addEventListener('visibilitychange', function () { if (d.visibilityState === 'hidden') flush('leave'); });
  }
})();
