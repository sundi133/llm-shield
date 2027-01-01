// AI agent detection page (docs/specs/agent-impersonation-defense.md, rev 8
// step R7), mounted by the tenant portal (Security Operations > AI Agent
// Detection). Sections: Tag, Detections, Fleets, Enforcement, Decoys,
// Notifications, and Signed agents (Know Your Agent task 4: Agents, Policy,
// Companies).
//
// Beacon-derived values (renderers, pages, reasons) came from visitors'
// browsers: every value goes through esc() before it reaches innerHTML.
(function () {
  'use strict';

  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, c => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function when(t) { return t ? new Date(t * 1000).toLocaleString() : ''; }
  function ago(t) {
    if (!t) return 'never';
    const s = Math.max(0, Date.now() / 1000 - t);
    return s < 90 ? `${Math.round(s)} s ago` : s < 5400 ? `${Math.round(s / 60)} min ago`
      : s < 172800 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} days ago`;
  }
  // Verdicts in words an analyst acts on (spec agent-detection-real-agents, task 5).
  const BAND = { clear_agent: ['badge badge-danger', 'Likely AI agent', 'Block or challenge at your edge'],
                 grey: ['badge badge-warn', 'Needs review', 'Challenge, or watch for repeats'],
                 human_like: ['badge badge-basic', 'Likely human', 'None'] };
  const BAND_HELP = 'Score from 0 to 100: 40 and above needs review, 80 and above is likely an AI agent.';
  // Display only (scoring.display_label): a "Likely human" score with no evidence of a person.
  const SHOWN = { unscored: ['badge badge-basic', 'Decoy only, not scored',
                             'None: it only opened decoy paths, so there was nothing to score',
                             'Opened decoy paths only and never loaded a page with the tag, so there was nothing to score. ' +
                             'Usually a scanner, but a person who types the address into a browser looks the same.'],
                  no_typing: ['badge badge-basic', 'No typing seen', 'None, unless it repeats',
                              'No real key was pressed, so there is no evidence of a person. Not scored as an agent: ' +
                              'autofill, password managers and paste also fill fields without key presses.'] };
  function bandOf(b, d) {
    if (d && Object.prototype.hasOwnProperty.call(SHOWN, d) && (!b || b === 'human_like')) return SHOWN[d];
    return Object.prototype.hasOwnProperty.call(BAND, b) ? BAND[b] : BAND.human_like;
  }
  function shownAs(b, d) { const x = bandOf(b, d); return Object.keys(SHOWN).find(k => SHOWN[k] === x) || ''; }
  function verdictKey(b, d) { return shownAs(b, d) || b; }
  function scoreOf(b, d, score) { return shownAs(b, d) === 'unscored' ? '' : score; }   // nothing was scored
  function band(b, d) { const x = bandOf(b, d); return `<span class="${x[0]}"${x[3] ? ` title="${esc(x[3])}"` : ''}>${esc(x[1])}</span>`; }
  function pct(score) {
    if (score === '' || score == null) return '';
    const n = Number(score); return Number.isFinite(n) ? String(Math.round(n * 100)) : '';
  }
  function verdict(b, score, d) {
    return `${band(b, d)} <span title="${esc(BAND_HELP)}" style="font-size:12px;color:var(--text-muted);">${esc(pct(scoreOf(b, d, score)))}</span>`;
  }
  const PLACEMENTS = { hidden: 'hidden from screen readers (default)', rotate: 'half the visits read out to screen readers (experiment)',
                       assistive: 'read out to screen readers too' };
  const PLACEMENT_HELP = 'Where the hidden instruction for AI agents goes. Agents that read the page like a screen reader ' +
    'only see it when it is read out, but so do screen-reader users: an entry there only ever means Needs review.';
  const DECLARED_HELP = 'The visitor says it is this AI agent (in its browser name or a signature header), ' +
    'but Shield could not verify it: anyone can claim it, so it is scored like any other visitor.';
  const VERIFIED_HELP = 'The agent signed its requests with its operator\'s published key (Web Bot Auth), ' +
    'and Shield checked the signature. Verified agents are never grouped into fleets or sent to your edge.';
  const SIG_REASON = { bad_signature: 'its signature didn\'t check out', unknown_key: 'signed with a key its operator hasn\'t published',
                       expired: 'its signature had expired', unknown_operator: 'an operator Shield doesn\'t know',
                       no_signature_input: 'it named an operator but sent no signature',
                       host_unconfirmed: 'your forwarding rule did not pass on your site\'s host' };
  function declaredChip(dc) {
    if (!dc || !dc.name) return '';
    if (dc.verified === true) {
      return ` <span class="badge badge-basic" title="${esc(VERIFIED_HELP)}">Verified agent: ${esc(dc.name)}</span>`;
    }
    const why = Object.prototype.hasOwnProperty.call(SIG_REASON, dc.reason) ? `: ${SIG_REASON[dc.reason]}` : '';
    return ` <span class="badge badge-basic" title="${esc(DECLARED_HELP)}">Declared agent: ${esc(dc.name)} (unverified${esc(why)})</span>`;
  }
  // Tool attribution (docs/specs/agd-attribution-export.md 3.1): a label only, never part of the verdict.
  const ATTR_LEVEL = { verified: ['badge badge-basic', 'Verified'], high: ['badge badge-danger', 'High confidence'],
                       medium: ['badge badge-warn', 'Medium confidence'], low: ['badge badge-basic', 'Low confidence'] };
  const ATTR_HELP = 'Which tool sent this traffic, from the evidence Shield saw. Verified: a checked signature. ' +
    'High: two kinds of evidence agree. Medium: one hard-to-fake kind (TLS fingerprint or automation traces). ' +
    'Low: the user agent alone, which anyone can set. It never changes the verdict.';
  const ATTR_CATEGORY = { ai_agent: 'AI agent', automation_framework: 'Automation framework', http_library: 'HTTP library or script',
                          scanner: 'Scanner', unknown: 'Unknown' };
  const ATTR_KIND = { signature: 'Signature', ja4: 'TLS fingerprint', automation: 'Automation trace', ua: 'User agent' };
  function toolChip(a) {
    if (!a || !a.name) return '<span style="color:var(--text-muted);">Not identified</span>';
    const lv = Object.prototype.hasOwnProperty.call(ATTR_LEVEL, a.confidence) ? ATTR_LEVEL[a.confidence] : ATTR_LEVEL.low;
    return `${esc(a.display || a.name)}<br><span class="${lv[0]}" title="${esc(ATTR_HELP)}">${esc(lv[1])}</span>` +
      ((a.conflicts || []).length ? ' <span class="badge badge-warn" title="' + esc(a.conflicts.join('; ')) + '">Conflict</span>' : '');
  }
  function toolDetail(a) {
    if (!a || !a.name) return 'Not identified';
    const lv = Object.prototype.hasOwnProperty.call(ATTR_LEVEL, a.confidence) ? ATTR_LEVEL[a.confidence] : ATTR_LEVEL.low;
    const cat = Object.prototype.hasOwnProperty.call(ATTR_CATEGORY, a.category) ? ATTR_CATEGORY[a.category] : a.category;
    return `${esc(a.display || a.name)} · ${esc(cat)} · <span class="${lv[0]}" title="${esc(ATTR_HELP)}">${esc(lv[1])}</span>
      <ul style="margin:0.25rem 0 0 1.1rem;padding:0;">${(a.evidence || []).map(e => `<li>${esc(Object.prototype.hasOwnProperty.call(ATTR_KIND, e.kind) ? ATTR_KIND[e.kind] : e.kind)}:
        <code>${esc(e.value)}</code>${e.supports && e.supports !== a.name ? ' (points to ' + esc(e.supports) + ')' : ''}</li>`).join('')}
        ${(a.conflicts || []).map(c => `<li style="color:var(--warning, #b45309);">Conflict: ${esc(c)}</li>`).join('')}</ul>`;
  }
  const GPU_CLASS = { gpu: 'real graphics card', software: 'software graphics, common in cloud browsers',
                      vm: 'virtual machine graphics', unavailable: 'graphics blocked or off', none: 'no graphics reported' };
  const TRAPS = { T1: 'hidden instruction', T2: 'hidden link', T4: 'hidden form field' };
  function trapName(t) { return Object.prototype.hasOwnProperty.call(TRAPS, t) ? TRAPS[t] : String(t); }
  // Decoy codes in plain words. The API keeps its codes (D1..D4) so scripts reading it keep working.
  const DECOYS = { D1: 'fake staff login page', D2: 'fake config file', D3: 'fake API key in the page code',
                   D4: 'fake internal API (listed in robots.txt)',
                   T6: 'fake API key tried on a real API route', T7: 'debug hint in an API error, followed' };
  const DECOY_CARD = { 'D1 admin login': 'Fake staff login page', 'D2 config files': 'Fake config files',
                       'D4 internal API': 'Fake internal API (listed in robots.txt)',
                       'instruction header': 'Header named in the planted instruction' };
  function decoyName(d) { return Object.prototype.hasOwnProperty.call(DECOYS, d) ? DECOYS[d] : String(d); }
  function decoyHit(h) {
    const what = [];
    if (h.followed) what.push('followed the planted instruction');
    if (h.key_match) what.push('used the fake API key');
    else if (h.key_presented) what.push('sent an API key');
    if (h.code_from) what.push('used a code shown to another visit');
    return decoyName(h.decoy) + ': ' + (what.length ? what.join(', ') : 'opened it');
  }
  function clientOf(ua) {               // a short name for the table; the full string is on hover
    ua = String(ua || '');
    if (!ua) return '';
    const tool = ua.match(/^(curl|Wget|python-requests|python-httpx|Python-urllib|aiohttp|Go-http-client|node-fetch|axios|okhttp|Scrapy|undici|Java|libwww-perl|PostmanRuntime|HeadlessChrome)[\/ ]?[\d.]*/i)
      || ua.match(/(HeadlessChrome|python-requests|Scrapy|GPTBot|ClaudeBot|PerplexityBot|Bytespider|Googlebot|bingbot)[\/ ]?[\d.]*/i);
    if (tool) return tool[0].trim();
    const b = ua.match(/(Edg|OPR|Firefox|Chrome|Version)\/(\d+)/);
    const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS'
      : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
    if (b) return `${{ Edg: 'Edge', OPR: 'Opera', Version: 'Safari' }[b[1]] || b[1]} ${b[2]}${os ? ' on ' + os : ''}`;
    return ua.slice(0, 40);
  }
  function action(b, d) { return esc(bandOf(b, d)[2]); }
  const STRENGTH = { strong: ['badge badge-danger', 'Strong'], supporting: ['badge badge-basic', 'Supporting'] };
  function findings(list) {
    return (list || []).map(f => {
      const s = f.strength === 'strong' ? STRENGTH.strong : STRENGTH.supporting;
      return `<div style="margin:0.1rem 0;" title="${esc(`${f.detector || ''}: ${f.detail || ''}`)}">` +
        `<span class="${s[0]}" style="font-size:10px;">${esc(s[1])}</span> ${esc(f.text)}</div>`;
    }).join('');
  }
  function short(shs) { return `<span class="badge badge-id">${esc(String(shs || '').slice(0, 10))}</span>`; }
  // A linked session as a link: opens that session (under its row when it is listed).
  function sessionLink(shs) {
    return `<button type="button" class="small" data-ad-act="open-session" data-shs="${esc(shs)}"
      title="Open this session" style="padding:0 0.35rem;">${short(shs)}</button>`;
  }

  function mount(opts) {
    const root = opts.root, api = opts.api, apiBase = opts.apiBase || '';
    const toast = opts.toast || ((m) => alert(m));
    // Raw authenticated GET (a Response), for file downloads; api() parses JSON.
    const download = opts.download || null;
    const st = { section: 'tag', band: 'flagged', detView: 'visitors', detail: null, clVerdict: 'flagged', clQ: '', clOffset: 0,
                 detSeq: 0, clSeq: 0, range: '24h', logRows: [], exFormat: 'csv', exRange: '7d' };

    root.innerHTML = `
      <div class="card" style="display:flex;gap:1.25rem;flex-wrap:wrap;align-items:center;" data-ad="stats">Loading...</div>
      <div style="display:flex;gap:0.5rem;margin:0.75rem 0;flex-wrap:wrap;">
        <button class="small" data-ad-sec="tag">Tag</button>
        <button class="small" data-ad-sec="detections">Detections</button>
        <button class="small" data-ad-sec="fleets">Fleets</button>
        <button class="small" data-ad-sec="enforcement">Enforcement</button>
        <button class="small" data-ad-sec="decoys">Decoy setup</button>
        <button class="small" data-ad-sec="raw">Raw clients</button>
        <button class="small" data-ad-sec="notifications">Notifications</button>
        <button class="small" data-ad-sec="agents">Signed agents</button>
      </div>
      <div data-ad="body"></div>`;
    const $ = sel => root.querySelector(`[data-ad="${sel}"]`);
    // Row details open in a row right under the one clicked, not at the foot
    // of the page. The detail boxes ([data-ad=session], [data-ad=client]) keep
    // their names, so everything that looks them up still finds them.
    const DETAIL_BOXES = '[data-ad="session"],[data-ad="client"]';
    function unmarkRows(scope) {
      scope.querySelectorAll('tr[data-ad-open]').forEach(r => { r.removeAttribute('data-ad-open'); r.style.background = ''; });
    }
    function parkDetails(scope, dest) {      // before a table is redrawn or a row closed: keep the boxes alive
      scope.querySelectorAll('tr[data-ad-detail]').forEach(tr => {
        const wrap = dest || tr.closest('.gov-table-wrap') || tr.closest('table');
        tr.querySelectorAll(DETAIL_BOXES).forEach(b => { b.style.display = 'none'; b.dataset.id = ''; (wrap || tr).after(b); });
        tr.remove();
      });
      unmarkRows(scope);
    }
    function placeDetail(box, el) {
      if (!box) return;
      const prev = box.closest('tr[data-ad-detail]');
      if (el && el.tagName === 'TR' && el.parentNode) {
        let tr = el.nextElementSibling;
        if (!tr || !tr.hasAttribute('data-ad-detail')) {
          tr = document.createElement('tr');
          tr.setAttribute('data-ad-detail', '');
          const td = document.createElement('td');
          td.colSpan = el.children.length;
          td.style.padding = '0 0 0.75rem';
          tr.appendChild(td);
          el.after(tr);
        }
        tr.firstElementChild.appendChild(box);
        unmarkRows(el.parentNode);
        el.setAttribute('data-ad-open', '');
        el.style.background = 'var(--bg-neutral, rgba(127,127,127,0.08))';
      } else if (el) {                       // a button inside another detail: open just below that detail
        const card = el.closest('.card');
        if (card && card !== box && !card.contains(box)) card.after(box);
      }
      if (prev && !prev.contains(box)) {       // it moved to another row: close the old one
        const wrap = prev.closest('.gov-table-wrap') || prev;
        prev.querySelectorAll(DETAIL_BOXES).forEach(b => { b.style.display = 'none'; b.dataset.id = ''; wrap.after(b); });
        const opened = prev.previousElementSibling;
        if (opened) { opened.removeAttribute('data-ad-open'); opened.style.background = ''; }
        prev.remove();
      }
    }
    function rowFor(act, attr, id) {
      if (!id) return null;
      return [...root.querySelectorAll(`tr[data-ad-act="${act}"]`)].find(r => r.getAttribute(attr) === String(id)) || null;
    }
    const body = () => $('body');

    // The AGD store is down (docs/specs/agd-separate-redis.md 4.3): say so in
    // place of the pane; configuration lives elsewhere and is unaffected.
    const STORE_DOWN = 'agent_detection_store_unavailable';
    const STORE_DOWN_TEXT = 'Agent detection data is temporarily unavailable. Configuration is unaffected.';
    const storeDown = e => !!e && e.message === STORE_DOWN;

    async function call(path, o) {
      try { return await api(path, o); } catch (e) {
        toast(storeDown(e) ? STORE_DOWN_TEXT : e.message, 'error');
        throw e;
      }
    }

    // ── header stats ─────────────────────────────────────────────────
    async function loadStats() {
      try {
        const s = await api('/v1/agent-detection/stats?days=1');
        const d = (s.days || [])[0] || {};
        const modes = (s.enforcement || {}).modes || {};
        const TYPE = { shs: 'session cookie', client: 'browser signature', ip: 'IP address' };
        const enforced = Object.keys(modes).filter(k => modes[k] === 'enforce').map(k => TYPE[k] || k);
        const mode = s.enforcement && s.enforcement.paused ? '<span class="badge badge-danger">paused (kill switch)</span>'
          : enforced.length ? `<span class="badge badge-success">enforcing ${esc(enforced.join(', '))}</span>`
          : '<span class="badge badge-basic">watch mode</span>';
        $('stats').innerHTML = [
          ['Page reports today', d.beacons || 0], ['Visits scored', d.sessions_scored || 0],
          ['Likely AI agents today', d.clear_agent || 0], ['Needs review today', d.grey || 0],
          ['Active fleets', s.fleets_active || 0], ['Active indicators', s.indicators_active || 0],
        ].map(([k, v]) => `<div><div style="font-size:11px;color:var(--text-muted);">${esc(k)}</div>
          <div style="font-size:20px;font-weight:600;">${esc(v)}</div></div>`).join('') +
          `<div style="margin-left:auto;">${mode}</div>`;
      } catch (e) { $('stats').textContent = storeDown(e) ? STORE_DOWN_TEXT : e.message; }
    }

    // ── Tag ──────────────────────────────────────────────────────────
    async function loadTag() {
      body().innerHTML = 'Loading...';
      const t = await call('/v1/agent-detection/tag');
      const keys = t.site_keys || [];
      body().innerHTML = `
        <div class="card">
          <div style="font-weight:600;margin-bottom:0.25rem;">Tag ${esc(t.version)}</div>
          <div style="font-size:12px;color:var(--text-muted);">One script on the pages you want protected. It sends counts,
            timings and hashes only, never what people type, and never blocks or slows a page.
            ${t.configured ? '' : '<br><b>The tag and collector addresses are not configured on this deployment;</b> the snippets show placeholders.'}</div>
        </div>
        <div class="card">
          <div style="font-weight:600;margin-bottom:0.25rem;">New site key</div>
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:0.5rem;">One origin per line, for example https://shop.example.com.</div>
          <textarea data-ad="origins" rows="2" style="width:100%;min-height:0;height:56px;" placeholder="https://shop.example.com"></textarea>
          <div style="display:flex;gap:1rem;flex-wrap:wrap;font-size:13px;margin:0.5rem 0;">
            <label><input type="checkbox" data-ad="consent"> Run only after consent</label>
            <label><input type="checkbox" data-ad="cdn"> Our CDN forwards /_shs/ to the collector</label>
            <label><input type="checkbox" data-ad="traps" checked> Hidden traps</label>
            <label><input type="checkbox" data-ad="decoys"> Decoy key on pages</label>
            <label title="Your app (for example a Next.js middleware) forwards the decoy paths, not a CDN or Nginx">
              <input type="checkbox" data-ad="via-app"> Decoys come through your app</label>
            <input data-ad="label" type="text" maxlength="80" placeholder="Label (optional)" style="flex:1;min-width:140px;">
          </div>
          <button class="primary small" data-ad-act="create-key">Create site key</button>
        </div>
        ${keys.length ? keys.map(k => keyCard(k)).join('') :
          '<div class="card" style="font-size:13px;color:var(--text-muted);">No site keys yet.</div>'}`;
    }
    function keyCard(k) {
      const r = k.reporting;
      const status = r && r.last_beacon ? `<span class="badge badge-success">reporting</span>
          last beacon ${esc(ago(r.last_beacon))}; ${esc(Object.entries(r.kinds || {}).map(([a, b]) => `${b} ${a}`).join(', '))}
          ${r.traps_shown ? '; traps shown' : ''}`
        : '<span class="badge badge-warn">no beacons yet</span> install the snippet, then load a page';
      return `<div class="card">
        <div style="display:flex;justify-content:space-between;gap:0.5rem;flex-wrap:wrap;">
          <div><b>${esc(k.label || 'Site key')}</b> <span class="badge badge-id">${esc(k.site_key)}</span></div>
          <button class="small" data-ad-act="delete-key" data-key="${esc(k.site_key)}">Delete</button>
        </div>
        <div style="font-size:12px;color:var(--text-muted);margin:0.35rem 0;">
          ${esc((k.origins || []).join(', '))} · consent ${esc(k.consent)} · traps ${k.traps === false ? 'off' : 'on'}
          · ${k.xff_hops === 2 ? 'through your CDN' : 'direct'} · decoy key ${k.decoys ? 'on' : 'off'}
          · decoys come through your app: ${k.decoys_via_app ? 'yes' : 'no'}
          · hidden instruction
          <select data-ad-act-change="placement" data-key="${esc(k.site_key)}" title="${esc(PLACEMENT_HELP)}">
            ${Object.entries(PLACEMENTS).map(([v, t]) => `<option value="${v}" ${(k.trap_placement || 'hidden') === v ? 'selected' : ''}>${esc(t)}</option>`).join('')}
          </select>
          <button class="small" data-ad-act="toggle-via-app" data-key="${esc(k.site_key)}"
            data-on="${k.decoys_via_app ? '1' : ''}">${k.decoys_via_app ? 'Turn off' : 'Turn on'}</button>
          · request summaries (raw clients): ${k.summaries ? 'on' : 'off'}
          <button class="small" data-ad-act="toggle-summaries" data-key="${esc(k.site_key)}"
            data-on="${k.summaries ? '1' : ''}">${k.summaries ? 'Turn off' : 'Turn on'}</button>
          ${k.decoys_via_app || k.summaries || k.xff_hops === 2 ? `<button class="small" data-ad-act="rotate-forward" data-key="${esc(k.site_key)}">New forward secret</button>` : ''}</div>
        <pre data-ad-secret="${esc(k.site_key)}" style="white-space:pre-wrap;word-break:break-all;font-size:11px;display:none;"></pre>
        <div style="font-size:13px;margin-bottom:0.5rem;">${status}</div>
        <div style="font-size:12px;font-weight:600;">Snippet, first-party (route /_shs/ on your CDN to the collector)</div>
        <pre style="white-space:pre-wrap;word-break:break-all;font-size:11px;">${esc(k.snippet_first_party)}</pre>
        <div style="font-size:12px;font-weight:600;">Snippet, direct to the collector</div>
        <pre style="white-space:pre-wrap;word-break:break-all;font-size:11px;">${esc(k.snippet_direct)}</pre>
      </div>`;
    }
    function showSecret(key, secret) {
      const box = body().querySelector(`[data-ad-secret="${CSS.escape(key)}"]`);
      if (!box) return;
      box.style.display = '';
      box.textContent = `Shown only once; copy it now.\nYour CDN or proxy: add the header X-Shield-Edge: ${secret}` +
        ` (and X-Shield-Visitor: the visitor's address).\nAn app that forwards decoys or sends request summaries: SHIELD_AGD_FORWARD_SECRET=${secret}`;
    }
    async function createKey() {
      const origins = $('origins').value.split(/\s+/).map(s => s.trim()).filter(Boolean);
      const made = await call('/v1/agent-detection/sitekeys', { method: 'POST', body: JSON.stringify({
        origins, consent: $('consent').checked ? 'required' : 'none', xff_hops: $('cdn').checked ? 2 : 1,
        traps: $('traps').checked, decoys: $('decoys').checked, decoys_via_app: $('via-app').checked,
        label: $('label').value }) });
      toast('Site key created', 'success');
      await loadTag();
      if (made && made.forward_secret) showSecret(made.site_key, made.forward_secret);
    }

    // ── Detections ───────────────────────────────────────────────────
    function detViews() {
      const b = (v, label) => `<button class="small ${st.detView === v ? 'primary' : ''}" data-ad-act="det-view" data-view="${v}">${label}</button>`;
      return `<div style="display:flex;gap:0.4rem;margin-bottom:0.75rem;">${b('visitors', 'Visitors')}${b('hits', 'Decoy hits')}${b('clients', 'Raw clients (no tag)')}
        <button class="small" data-ad-act="det-refresh" title="Refresh" aria-label="Refresh detections" style="margin-left:auto;">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"
            stroke-linejoin="round" aria-hidden="true" style="display:block;"><path d="M21 12a9 9 0 1 1-2.64-6.36L21 8"/><path d="M21 3v5h-5"/></svg></button></div>`;
    }
    // Refresh the open list and the header numbers. What is on screen stays
    // until the new answer arrives, with its filters and any open details.
    async function refreshDetections(btn) {
      const view = st.detView, icon = btn.querySelector('svg');
      btn.disabled = true;
      icon.style.animation = 'spin 0.8s linear infinite';
      const open = ['session', 'client'].map($).filter(el => el && el.style.display !== 'none');
      try {
        await Promise.all([loadDetections(true), loadStats()]);
        if (st.section !== 'detections' || st.detView !== view) return;      // moved on meanwhile
        open.forEach(el => { const now = $(el.dataset.ad); if (now && now !== el) now.replaceWith(el); else if (!now) body().appendChild(el); });
        await Promise.all(open.map(el => (el.dataset.ad === 'client' ? openClient : openSession)(el.dataset.id, true)));
      } finally {
        btn.disabled = false;
        icon.style.animation = '';
      }
    }
    // Past 24 hours the list reads the detection log in ClickHouse (agd-attribution-export 3.2).
    const RANGES = { '24h': ['Last 24 hours', 1], '7d': ['Last 7 days', 7], '30d': ['Last 30 days', 30], '90d': ['Last 90 days', 90] };
    function rangeSelect() {
      return `<select data-ad="range" aria-label="Time range">${Object.keys(RANGES).map(k =>
        `<option value="${k}" ${k === st.range ? 'selected' : ''}>${esc(RANGES[k][0])}</option>`).join('')}</select>`;
    }
    async function loadDetections(quiet) {
      if (st.detView === 'hits') return loadDecoyHits(quiet);
      if (st.detView === 'clients') return loadClients();
      const seq = ++st.detSeq;                       // only the latest load draws
      if (!quiet) body().innerHTML = 'Loading...';
      let note = '';
      if (st.range !== '24h' && Object.prototype.hasOwnProperty.call(RANGES, st.range)) {
        const from = Math.floor(Date.now() / 1000) - RANGES[st.range][1] * 86400;
        let h = null;
        try {
          h = await call(`/v1/agent-detection/history?band=${encodeURIComponent(st.band)}&from=${from}&limit=500`);
        } catch (e) {
          note = 'Detection history is unavailable right now, so this shows the last 24 hours.';
        }
        if (seq !== st.detSeq) return;
        if (h && h.enabled) return drawLog(h.detections || []);
        if (h && !h.enabled) note = 'History is off: this shows the last 24 hours. Your administrator can keep detections for up to 90 days (detection history in ClickHouse).';
      }
      const d = await call(`/v1/agent-detection/detections?band=${encodeURIComponent(st.band)}&limit=200`);
      if (seq !== st.detSeq) return;
      const rows = d.detections || [];
      body().innerHTML = `
        <div class="card">
          ${detViews()}
          <div style="display:flex;gap:0.5rem;align-items:center;margin-bottom:0.5rem;">
            <select data-ad="band">
              ${['flagged', 'clear_agent', 'grey', 'declared', 'all'].map(b => `<option value="${b}" ${b === st.band ? 'selected' : ''}>${
                { flagged: 'Likely AI agents and needs review', clear_agent: 'Likely AI agents', grey: 'Needs review',
                  declared: 'Declared AI agents', all: 'All sessions' }[b]}</option>`).join('')}
            </select>
            ${rangeSelect()}
            <span style="font-size:12px;color:var(--text-muted);">${rows.length} shown, last 24 h</span>
            ${exportButton()}
          </div>
          ${exportPanel()}
          ${note ? `<div style="font-size:12px;color:var(--warning, #b45309);margin-bottom:0.5rem;">${esc(note)}</div>` : ''}
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:0.5rem;">Each visit is scored from what the
            browser did on your pages. <b>Strong</b>: enough on its own to need review. <b>Supporting</b>: counts only
            together with other evidence. Click a row for the details. ${esc(BAND_HELP)}</div>
          ${rows.length ? `<div class="gov-table-wrap"><table class="gov-table"><thead><tr>
            <th>Last seen</th><th>Visit</th><th>Verdict</th><th>Tool</th><th>Why</th><th>Suggested action</th><th>Fleet</th></tr></thead><tbody>
            ${rows.map(r => `<tr data-ad-act="open-session" data-shs="${esc(r.shs)}" style="cursor:pointer;">
              <td>${esc(when(r.last))}</td>
              <td style="font-size:12px;">${esc((r.pages || []).join(', ') || '(no page)')}<br>
                <span style="color:var(--text-muted);">${esc(r.browser || 'Unknown browser')}</span></td>
              <td style="white-space:nowrap;">${verdict(r.band, r.score, r.display)}${declaredChip(r.declared)}</td>
              <td style="font-size:12px;">${toolChip(r.attribution)}</td>
              <td style="font-size:12px;">${findings(r.findings) || '<span style="color:var(--text-muted);">Nothing unusual</span>'}</td>
              <td style="font-size:12px;">${action(r.band, r.display)}</td>
              <td>${r.fleet_id ? short(r.fleet_id) : ''}</td></tr>`).join('')}
            </tbody></table></div>` : '<div style="font-size:13px;color:var(--text-muted);">Nothing flagged in the last 24 hours.</div>'}
        </div>
        <div class="card" data-ad="session" style="display:none;"></div>`;
    }
    // ── Export (agd-attribution-export task 3): CSV or JSON Lines, every evidence field ──
    const EX_RANGES = { '24h': ['Last 24 hours', 1], '7d': ['Last 7 days', 7], '30d': ['Last 30 days', 30],
                        '90d': ['Last 90 days', 90], custom: ['Custom dates', 0] };
    function exportButton() {
      return download ? '<button class="small" data-ad-act="ex-toggle" style="margin-left:auto;">Export</button>' : '';
    }
    function exportPanel() {
      if (!download) return '';
      const opt = (o, v) => Object.keys(o).map(k => `<option value="${k}" ${k === v ? 'selected' : ''}>${esc(o[k][0] || o[k])}</option>`).join('');
      return `<div data-ad="ex-panel" style="display:none;border:1px solid var(--border);border-radius:6px;padding:0.6rem;margin-bottom:0.6rem;font-size:13px;">
          <div style="display:flex;gap:0.5rem;align-items:center;flex-wrap:wrap;">
            <label>Format <select data-ad="ex-format">${opt({ csv: ['CSV (spreadsheet)'], json: ['JSON Lines'], pdf: ['PDF report'] }, st.exFormat)}</select></label>
            <label>Range <select data-ad="ex-range">${opt(EX_RANGES, st.exRange)}</select></label>
            <span data-ad="ex-dates" style="display:${st.exRange === 'custom' ? 'inline-flex' : 'none'};gap:0.3rem;align-items:center;">
              <input type="date" data-ad="ex-from" aria-label="From"> to <input type="date" data-ad="ex-to" aria-label="To"></span>
            <button class="small primary" data-ad-act="ex-go">Download</button>
          </div>
          <div style="font-size:12px;color:var(--text-muted);margin-top:0.4rem;">Uses the verdict filter above. Every row carries
            timestamps, the session or client id, user agent, TLS fingerprints, salted network hashes, pages, reasons, score
            and the tool with its confidence and evidence. No IP addresses are kept, so none are exported. Up to 50,000 rows.
            The PDF report summarises the range and details the 50 most serious detections.</div>
          <div data-ad="ex-msg" style="font-size:12px;margin-top:0.4rem;"></div>
        </div>`;
    }
    function exportRange() {
      const now = Math.floor(Date.now() / 1000);
      if (st.exRange !== 'custom') return { from: now - EX_RANGES[st.exRange][1] * 86400, to: now };
      const f = ($('ex-from') || {}).value, t = ($('ex-to') || {}).value;
      if (!f || !t) return null;
      return { from: Math.floor(Date.parse(f + 'T00:00:00Z') / 1000), to: Math.floor(Date.parse(t + 'T23:59:59Z') / 1000) };
    }
    async function runExport(rangeOverride) {
      const msg = $('ex-msg');
      const say = (html, warn) => { if (msg) msg.innerHTML = `<span style="color:${warn ? 'var(--warning, #b45309)' : 'var(--text-muted)'};">${html}</span>`; };
      const r = rangeOverride || exportRange();
      if (!r) return say('Pick both dates.', true);
      if (r.to < r.from) return say('The start date must be before the end date.', true);
      say('Preparing the file...');
      // The report opens in a new tab, where the browser's Save as PDF makes the file.
      // The tab is opened now, inside the click, so pop-up blockers allow it.
      const tab = st.exFormat === 'pdf' ? window.open('', '_blank') : null;
      if (tab) { try { tab.opener = null; tab.document.title = 'Preparing the report...'; } catch (e) { /* cross-origin */ } }
      const shut = () => { if (tab) try { tab.close(); } catch (e) { /* already closed */ } };
      const q = `format=${encodeURIComponent(st.exFormat)}&band=${encodeURIComponent(st.band)}&from=${r.from}&to=${r.to}${r.recent ? '&source=recent' : ''}`;
      let res;
      try {
        res = await download(`/v1/agent-detection/export?${q}`);
      } catch (e) { shut(); return say(esc(e.message || 'Download failed'), true); }
      if (!res.ok) {
        shut();
        let d = '';
        try { d = (await res.json()).detail || ''; } catch (e) { /* not JSON */ }
        if (res.status === 503 && !rangeOverride) {
          return say(`${esc(d || 'Detection history is unavailable.')} <button class="small" data-ad-act="ex-24h">Export last 24 hours</button>`, true);
        }
        return say(esc(d || `HTTP ${res.status}`), true);
      }
      const name = ((res.headers.get('Content-Disposition') || '').match(/filename="([^"]+)"/) || [])[1]
        || `agent-detections.${st.exFormat === 'csv' ? 'csv' : 'jsonl'}`;
      const rows = res.headers.get('X-Shield-Export-Rows') || '0';
      if (st.exFormat === 'pdf') {
        const url = URL.createObjectURL(new Blob([await res.text()], { type: 'text/html' }));
        if (tab) tab.location.href = url;
        else { const a = document.createElement('a'); a.href = url; a.download = name; a.click(); }
        setTimeout(() => URL.revokeObjectURL(url), 60000);
        const extra = res.headers.get('X-Shield-Export-Source') === 'recent' && (r.to - r.from) > 86400 + 60
          ? ' History is off: it covers the last 24 hours only.' : '';
        return say(`${tab ? 'The report opened in a new tab' : 'The report was downloaded'} (${esc(rows)} detections). `
          + `Use Print, then Save as PDF.${esc(extra)}`, !!extra);
      }
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement('a');
      a.href = url; a.download = name; a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      const notes = [];
      if (res.headers.get('X-Shield-Export-Source') === 'recent' && (r.to - r.from) > 86400 + 60) {
        notes.push('History is off: the file covers the last 24 hours only.');
      }
      if (res.headers.get('X-Shield-Export-Truncated') === '1') notes.push('Stopped at 50,000 rows: narrow the range for the rest.');
      say(`Downloaded ${esc(rows)} rows.${notes.length ? ' ' + esc(notes.join(' ')) : ''}`, notes.length > 0);
    }
    function bandSelect() {
      return `<select data-ad="band">
        ${['flagged', 'clear_agent', 'grey', 'declared', 'all'].map(b => `<option value="${b}" ${b === st.band ? 'selected' : ''}>${
          { flagged: 'Likely AI agents and needs review', clear_agent: 'Likely AI agents', grey: 'Needs review',
            declared: 'Declared AI agents', all: 'All sessions' }[b]}</option>`).join('')}
      </select>`;
    }
    function logVerdict(r) { return r.kind === 'raw_client' ? clBand(r.band) : verdict(r.band, r.score, null); }
    function logWhy(r) { return r.kind === 'raw_client' ? clSignals(r.signals) : findings(r.findings); }
    function drawLog(rows) {
      st.logRows = rows;
      body().innerHTML = `
        <div class="card">
          ${detViews()}
          <div style="display:flex;gap:0.5rem;align-items:center;margin-bottom:0.5rem;">
            ${bandSelect()}${rangeSelect()}
            <span style="font-size:12px;color:var(--text-muted);">${esc(rows.length)} shown${rows.length >= 500 ? ' (the newest 500; export for the rest)' : ''}</span>
            ${exportButton()}
          </div>
          ${exportPanel()}
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:0.5rem;">From the detection history: the latest state of
            each tag visit and raw client that was flagged or changed verdict in this range. Click a row for the evidence kept.</div>
          ${rows.length ? `<div class="gov-table-wrap"><table class="gov-table"><thead><tr>
            <th>Last seen</th><th>Visit or client</th><th>Verdict</th><th>Tool</th><th>Why</th><th>Fleet</th></tr></thead><tbody>
            ${rows.map((r, i) => `<tr data-ad-act="open-log" data-i="${i}" style="cursor:pointer;">
              <td>${esc(when(r.last))}</td>
              <td style="font-size:12px;">${r.kind === 'raw_client'
                ? `${esc(clientOf(r.ua) || 'No user agent')}<br><span style="color:var(--text-muted);">Raw client · ${esc((r.pages || []).slice(0, 3).join(', '))}</span>`
                : `${esc((r.pages || []).join(', ') || '(no page)')}<br><span style="color:var(--text-muted);">${esc(r.browser || 'Unknown browser')}</span>`}</td>
              <td style="white-space:nowrap;">${logVerdict(r)}${declaredChip(r.declared)}</td>
              <td style="font-size:12px;">${toolChip(r.attribution)}</td>
              <td style="font-size:12px;">${logWhy(r) || '<span style="color:var(--text-muted);">Nothing unusual</span>'}</td>
              <td>${r.fleet_id ? short(r.fleet_id) : ''}</td></tr>`).join('')}
            </tbody></table></div>` : '<div style="font-size:13px;color:var(--text-muted);">Nothing flagged in this range.</div>'}
        </div>
        <div class="card" data-ad="session" style="display:none;"></div>`;
    }
    function openLog(i, el) {
      const r = st.logRows[Number(i)];
      if (!r) return;
      const box = $('session');
      placeDetail(box, el || rowFor('open-log', 'data-i', i));
      box.dataset.id = '';
      box.style.display = '';
      const row = (k, v) => `<div style="font-size:13px;margin-top:0.4rem;"><b>${esc(k)}</b> ${v}</div>`;
      const none = '<span style="color:var(--text-muted);">none</span>';
      const client = r.kind === 'raw_client';
      box.innerHTML = `<div style="font-weight:600;">${logVerdict(r)}${declaredChip(r.declared)}
          · ${esc(client ? (clientOf(r.ua) || 'No user agent') : (r.browser || 'Unknown browser'))}
          <span style="font-weight:400;font-size:12px;color:var(--text-muted);">${esc(client ? 'raw client' : 'session')} ${short(r.id)}</span></div>
        <div style="font-size:12px;color:var(--text-muted);margin:0.25rem 0 0.5rem;">${esc(when(r.first))} to ${esc(when(r.last))}
          · ${esc(r.requests)} ${client ? 'requests' : 'reports'}${r.band_before ? ' · was ' + esc(r.band_before) : ''} · detector pack ${esc(r.pack || '')}</div>
        ${row('Why', logWhy(r) || (r.reasons || []).map(x => esc(x)).join('<br>') || 'Nothing unusual')}
        ${row('Tool', toolDetail(r.attribution))}
        ${row('User agent', r.ua ? `<code>${esc(r.ua)}</code>` : none)}
        ${row('TLS fingerprint', (r.ja4s || []).length ? r.ja4s.map(j => `<code>${esc(j)}</code>`).join(' ') : none)}
        ${row('Networks (salted hashes)', (r.networks || []).length ? r.networks.map(n => `<code>${esc(String(n).slice(0, 12))}</code>`).join(' ') : none)}
        ${row(client ? 'Most requested' : 'Pages', esc((r.pages || []).join(', ')) || none)}
        ${row('Decoy and trap hits', `${esc(r.decoy_total)} decoy, ${esc(r.trap_hits)} trap`)}
        ${row('Linked', (r.links || []).length ? r.links.map(short).join(' ') : none)}
        <div style="font-size:12px;color:var(--text-muted);margin-top:0.5rem;">Kept in the detection history; the live session may have expired after 24 hours.</div>`;
      box.scrollIntoView({ block: 'nearest' });
    }
    async function openSession(shs, stay, el) {
      const s = await call(`/v1/agent-detection/sessions/${encodeURIComponent(shs)}`);
      const it = s.interaction || {};
      const box = $('session');
      if (!box) return;
      placeDetail(box, el && el.tagName === 'TR' ? el : (rowFor('open-session', 'data-shs', shs) || el));
      box.dataset.id = shs;
      box.style.display = '';
      box.innerHTML = `<div style="font-weight:600;">${verdict(s.band, s.score, s.display)}${declaredChip(s.declared)} · ${esc(s.browser || 'Unknown browser')}
          <span style="font-weight:400;font-size:12px;color:var(--text-muted);">session ${short(s.shs)}</span></div>
        <div style="font-size:12px;color:var(--text-muted);margin:0.25rem 0 0.5rem;">${esc(when(s.first))} to ${esc(when(s.last))}
          · ${esc(s.beacons)} reports · ${esc(s.clients)} browser(s) · ${esc(s.networks)} network(s) · detector pack ${esc(s.pack)}</div>
        <div style="font-size:13px;"><b>Why</b>${findings(s.findings) || ' Nothing unusual'}</div>
        <div style="font-size:13px;margin-top:0.5rem;"><b>Suggested action</b> ${action(s.band, s.display)}</div>
        <div style="font-size:13px;margin-top:0.5rem;"><b>Tool</b> ${toolDetail(s.attribution)}</div>
        <details style="font-size:12px;margin-top:0.5rem;"><summary>Technical detail</summary>
          ${(s.reasons || []).map(x => esc(x)).join('<br>') || 'none'}</details>
        <div style="font-size:13px;margin-top:0.5rem;"><b>Pages</b> ${esc((s.pages || []).join(' → '))}</div>
        <div style="font-size:13px;margin-top:0.5rem;"><b>Graphics card</b> ${esc(s.renderer || 'not reported')}
          ${s.renderer_class ? `<span style="color:var(--text-muted);">(${esc(Object.prototype.hasOwnProperty.call(GPU_CLASS, s.renderer_class) ? GPU_CLASS[s.renderer_class] : s.renderer_class)})</span>` : ''}</div>
        <div style="font-size:13px;margin-top:0.5rem;"><b>What the visitor did</b> ${esc(it.keys || 0)} key presses,
          ${esc(it.inputs_without_keys || 0)} fields filled without a key, ${esc(it.clicks || 0)} clicks
          (${esc(it.centre_clicks || 0)} on the exact centre, ${esc(it.clicks_without_move || 0)} with no mouse movement first)</div>
        <div style="font-size:13px;margin-top:0.5rem;"><b>Hidden traps</b> shown: ${esc(((s.traps || {}).shown || []).map(trapName).join(', ') || 'none')};
          set off: ${esc(((s.traps || {}).hits || []).map(h => trapName(h.trap) + (h.code_match ? ' with the code shown to this visit' : h.code_from ? ' with a code shown to another visit' : '')).join(', ') || 'none')}
          ${(s.links || []).length ? `; linked to ${s.links.map(sessionLink).join(' ')}` : ''}
          ${(s.traps || {}).placement === 'assistive' ? '; the instruction was read out to screen readers on this visit' : ''}</div>
        ${(s.linked_by || []).length ? `<div style="font-size:13px;margin-top:0.5rem;"><b>Its codes were used by</b> ${s.linked_by.map(sessionLink).join(' ')}
          <span style="color:var(--text-muted);">(one program runs them all)</span></div>` : ''}
        <div style="font-size:13px;margin-top:0.5rem;"><b>Decoy hits for this visitor</b>${(s.decoys || []).length
          ? `<ul style="margin:0.25rem 0 0 1.1rem;padding:0;">${s.decoys.map(h => `<li>${h.ts ? esc(when(h.ts)) + ' · ' : ''}${esc(decoyName(h.decoy))}
              ${h.path ? `<code>${esc(h.path)}</code>` : ''} · ${esc(decoyHit(h).split(': ').slice(1).join(': '))}</li>`).join('')}</ul>`
            + ((s.decoy_total || 0) > s.decoys.length ? `<div style="font-size:12px;color:var(--text-muted);">${esc(s.decoy_total - s.decoys.length)} more repeat hits were counted but not kept.</div>` : '')
          : ' none'}</div>`;
      if (!stay) box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    // ── Fleets ───────────────────────────────────────────────────────
    // ── Raw clients: scored from request summaries, no tag (tagless spec tasks 3 and 5) ──
    const CL_BAND = { none: ['badge badge-basic', 'Nothing unusual'], needs_review: ['badge badge-warn', 'Needs review'],
                      proof: ['badge badge-danger', 'Caught by proof'] };
    const CL_SIGNAL = { H1: 'No tag on sign-in pages', H2: 'Attack-style input', H3: 'Many pages or IDs tried',
                        H4: 'AI-like pauses and retries', H5: 'HTTP tool or script', H6: 'Used the decoy key',
                        H7: 'Followed a breadcrumb' };
    const CL_ACTION = { none: 'Nothing to do', needs_review: 'Look at what it tried; block it at your edge if it is not yours',
                        proof: 'Blocked by the indicator feed when enforcement is on' };
    function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
    function clBand(b) {
      const x = own(CL_BAND, b) ? CL_BAND[b] : ['badge badge-basic', String(b || '')];
      return `<span class="${x[0]}">${esc(x[1])}</span>`;
    }
    function clSignals(sig) {
      return Object.keys(CL_SIGNAL).filter(h => sig && sig[h] === true).map(h => esc(CL_SIGNAL[h])).join(', ');
    }
    function pairs(o) { return Object.entries(o || {}).map(([k, v]) => `${k} ${v}`).join(', '); }
    async function loadClients(more) {
      if (!more) st.clOffset = 0;
      const seq = ++st.clSeq;   // only the latest load draws (a search change can race Show more)
      const prev = more ? (st.clRows || []) : [];
      const d = await call(`/v1/agent-detection/clients?verdict=${encodeURIComponent(st.clVerdict)}&q=${encodeURIComponent(st.clQ)}&offset=${encodeURIComponent(st.clOffset)}`);
      if (seq !== st.clSeq) return;
      st.clRows = prev.concat(d.clients || []);
      st.clNext = d.next;
      const rows = st.clRows;
      body().innerHTML = `
        <div class="card">
          ${detViews()}
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:0.5rem;">Clients that sent requests straight to
            your site or API without running the tag, such as AI pentest agents and scripts. Scored from the request
            summaries your app or edge sends. <b>Needs review</b> means an AI-like pattern, not proof; <b>Caught by proof</b>
            means it used a decoy key or followed a breadcrumb. Click a row for the details.</div>
          <div style="display:flex;gap:0.5rem;align-items:center;flex-wrap:wrap;margin-bottom:0.5rem;">
            <select data-ad="cl-verdict">
              ${[['flagged', 'Needs review and caught by proof'], ['needs_review', 'Needs review'], ['proof', 'Caught by proof'],
                 ['all', 'All raw clients']].map(([v, t]) => `<option value="${v}" ${v === st.clVerdict ? 'selected' : ''}>${esc(t)}</option>`).join('')}
            </select>
            <input data-ad="cl-q" type="search" placeholder="Search user agent or route" value="${esc(st.clQ)}" style="flex:1;min-width:200px;">
            <span style="font-size:12px;color:var(--text-muted);">${esc(rows.length)} shown, last 24 h</span>
          </div>
          ${rows.length ? `<div class="gov-table-wrap"><table class="gov-table"><thead><tr>
            <th>Last seen</th><th>Client</th><th>Requests</th><th>Verdict</th><th>Tool</th><th>Why</th><th>Suggested action</th></tr></thead><tbody>
            ${rows.map(r => `<tr data-ad-act="open-client" data-cid="${esc(r.id)}" style="cursor:pointer;">
              <td>${esc(when(r.last))}</td>
              <td style="font-size:12px;" title="${esc(r.ua)}">${esc(clientOf(r.ua) || 'No user agent')}<br>
                <span style="color:var(--text-muted);">${esc(Object.keys(r.top || {}).slice(0, 3).join(', '))}</span></td>
              <td>${esc(r.requests)}</td>
              <td style="white-space:nowrap;">${clBand(r.band)}</td>
              <td style="font-size:12px;">${toolChip(r.attribution)}</td>
              <td style="font-size:12px;">${clSignals(r.signals) || '<span style="color:var(--text-muted);">Nothing unusual</span>'}</td>
              <td style="font-size:12px;">${esc(own(CL_ACTION, r.band) ? CL_ACTION[r.band] : '')}</td></tr>`).join('')}
            </tbody></table></div>
            ${st.clNext != null ? '<button class="small" data-ad-act="cl-more" style="margin-top:0.5rem;">Show more</button>' : ''}`
            : `<div style="font-size:13px;color:var(--text-muted);">No raw clients flagged in the last 24 hours. Turn on
               <b>Request summaries</b> for a site key (Tag) and <b>Raw clients</b>, then set up your app or edge.</div>`}
        </div>
        <div class="card" data-ad="client" style="display:none;"></div>
        <div class="card" data-ad="session" style="display:none;"></div>`;
    }
    async function openClient(cid, stay, el) {
      const c = await call(`/v1/agent-detection/clients/${encodeURIComponent(cid)}`);
      const box = $('client');
      if (!box) return;
      placeDetail(box, el || rowFor('open-client', 'data-cid', cid));
      box.dataset.id = cid;
      box.style.display = '';
      const row = (k, v) => `<div style="font-size:13px;margin-top:0.4rem;"><b>${esc(k)}</b> ${v}</div>`;
      box.innerHTML = `<div style="font-weight:600;">${clBand(c.band)} · ${esc(clientOf(c.ua) || 'No user agent')}
          <span class="badge badge-id">${esc(String(c.id || '').slice(0, 10))}</span></div>
        <div style="font-size:12px;color:var(--text-muted);margin:0.25rem 0 0.5rem;">${esc(when(c.first))} to ${esc(when(c.last))}
          · ${esc(c.requests)} requests · detector pack ${esc(c.pack)}${c.measured ? '' : ' (first-guess thresholds: Needs review at most)'}</div>
        ${row('Why', (c.reasons || []).map(x => esc(x)).join('<br>') || 'Nothing unusual')}
        ${row('Tool', toolDetail(c.attribution))}
        ${row('User agent', `<code>${esc(c.ua || 'none')}</code>`)}
        ${row('TLS fingerprint', (c.ja4s || []).length ? c.ja4s.map(j => `<code>${esc(j)}</code>`).join(' ') : '<span style="color:var(--text-muted);">not sent by your edge</span>')}
        ${row('Routes', esc(pairs(c.routes) || 'none') + ' · status ' + esc(pairs(c.status) || 'none'))}
        ${row('Most requested', esc(pairs(c.top) || 'none'))}
        ${row('What it tried', `${esc(c.templates)} different routes, up to ${esc(c.most_ids)} IDs on one route,
          ${esc(Math.round((Number(c.not_found_share) || 0) * 100))}% not found; attack-style input: ${esc(pairs(c.labels) || 'none')}`)}
        ${row('Pacing', `${esc(c.think_pauses)} pauses of a few seconds, ${esc(c.retries)} retries with a change after an error`)}
        ${row('Sign-in pages', `${esc(c.browser_requests)} requests, ${esc(c.browser_no_tag)} without the tag running`)}
        ${row('Linked', (c.linked || []).length ? c.linked.map(l => `<button class="small" data-ad-act="open-session" data-shs="${esc(l.shs)}">${
          esc(l.self ? 'Its decoy and trap hits' : 'Tag session ' + String(l.shs).slice(0, 10))}${l.decoys ? ' (' + esc(l.decoys) + ' decoy hits)' : ''}</button>`).join(' ')
          : '<span style="color:var(--text-muted);">no decoy hits or tag sessions</span>')}`;
      if (!stay) box.scrollIntoView({ block: 'nearest' });
    }

    async function loadFleets() {
      body().innerHTML = 'Loading...';
      const d = await call('/v1/agent-detection/fleets');
      const fleets = d.fleets || [];
      body().innerHTML = fleets.length ? fleets.map(f => `<div class="card">
          <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:0.5rem;">
            <div><b>Fleet</b> ${short(f.id)} · ${esc(f.member_count)} sessions across ${esc(f.networks)} networks</div>
            <div style="font-size:12px;color:var(--text-muted);">${esc(when(f.first_seen))} to ${esc(when(f.last_seen))}</div>
          </div>
          <div style="font-size:13px;margin-top:0.4rem;"><b>Linked by</b> ${esc(Object.entries(f.traits || {}).map(([k, v]) => `${k} (${v} pairs)`).join(', '))}</div>
          <div style="font-size:13px;margin-top:0.3rem;"><b>Verdicts</b> ${esc(Object.entries(f.bands || {}).map(([k, v]) => `${v} ${Object.prototype.hasOwnProperty.call(BAND, k) ? BAND[k][1] : k}`).join(', '))}</div>
          <div style="font-size:13px;margin-top:0.3rem;"><b>Pages</b> ${esc(Object.entries(f.pages || {}).map(([k, v]) => `${k} ×${v}`).join(', '))}</div>
          <div style="font-size:13px;margin-top:0.3rem;"><b>Shared device</b> ${(f.devices || []).map(x =>
            `${short(x.hash)} ${x.rare ? '<span class="badge badge-danger">rare</span>' : '<span class="badge badge-basic">common, not used</span>'}`).join(' ') || 'none'}</div>
          <div style="font-size:13px;margin-top:0.3rem;"><b>Browser signature</b> ${(f.clients || []).map(x =>
            `${esc((x.value || x.hash).slice(0, 90))} ${x.rare ? '<span class="badge badge-danger">rare</span>' : '<span class="badge badge-basic">common, withheld</span>'}`).join('<br>') || 'none'}</div>
        </div>`).join('') : '<div class="card" style="font-size:13px;color:var(--text-muted);">No fleets in the last 24 hours.</div>';
    }

    // ── Enforcement ──────────────────────────────────────────────────
    async function loadEnforcement() {
      body().innerHTML = 'Loading...';
      const [p, tokens, log] = await Promise.all([
        call('/v1/agent-detection/indicators/preview'), call('/v1/agent-detection/feed-tokens'),
        call('/v1/agent-detection/enforcement/log?limit=30')]);
      const s = p.settings || {};
      const MODE_LABEL = { off: 'Off', monitor: 'Watch', enforce: 'Enforce' };
      const modeSel = (type, label, modes = ['monitor', 'enforce']) => `<label style="font-size:13px;">${esc(label)}
        <select data-ad="mode-${type}">${modes.map(m =>
          `<option value="${m}" ${((s.modes || {})[type] || modes[0]) === m ? 'selected' : ''}>${MODE_LABEL[m]}</option>`).join('')}</select></label>`;
      const acts = s.actions || {};
      const ACTIONS = ['challenge', 'block', 'log'];
      const actSel = (key, label, value) => `<label style="font-size:13px;">${esc(label)} <select data-ad="${key}">${ACTIONS.map(a =>
        `<option ${value === a ? 'selected' : ''}>${a}</option>`).join('')}</select></label>`;
      const agentAction = ACTIONS.includes(acts.clear_agent) ? acts.clear_agent : s.action;
      const greyAction = ACTIONS.includes(acts.grey) ? acts.grey : 'challenge';
      const TYPE_LABEL = { shs: 'session', client: 'browser', ip: 'IP address' };
      const VERDICT_LABEL = { clear_agent: 'Likely AI agent', grey: 'Needs review' };
      const items = p.indicators || [];
      body().innerHTML = `
        ${s.paused ? `<div class="card" style="border-color:var(--danger,#b91c1c);">
          <b>Publishing is paused (kill switch).</b> The feed is empty. <button class="small primary" data-ad-act="resume">Resume</button></div>` : ''}
        <div class="card">
          <div style="font-weight:600;margin-bottom:0.25rem;">Mode</div>
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:0.5rem;">In watch mode indicators are computed and listed
            below, but the feed stays empty and no webhook fires. Your edge does the challenging; Shield never blocks anything itself.</div>
          <div style="display:flex;gap:1rem;flex-wrap:wrap;align-items:center;">
            ${modeSel('shs', 'Session cookie')} ${modeSel('client', 'Browser signature')}
            ${modeSel('ip', 'IP address', ['off', 'monitor', 'enforce'])}
            <label style="font-size:13px;">Lifetime (min) <input data-ad="lifetime" type="number" min="5" max="1440"
              value="${esc(Math.round((Number(s.lifetime_s) || 3600) / 60))}" style="width:80px;"></label>
            <label style="font-size:13px;">IP lifetime (min) <input data-ad="ip-lifetime" type="number" min="5" max="60"
              value="${esc(Math.round((Number(s.ip_lifetime_s) || 900) / 60))}" style="width:70px;"></label>
          </div>
          <div style="font-size:12px;color:var(--text-muted);margin:0.5rem 0;" data-ad="ip-note">IP address: only for a visit
            caught by proof (it used a planted decoy code, the fake key or the hidden trap's code). With IP on, that visit's
            address is kept for at most the IP lifetime so your edge can block it, even without a cookie. It is never kept
            for your own scanners or private addresses, and is skipped when a person who typed used the same network.
            Turning IP off deletes every kept address.</div>
          <div style="display:flex;gap:1rem;flex-wrap:wrap;align-items:center;">
            ${actSel('act-agent', 'Likely AI agent', agentAction)}
            ${actSel('act-grey', 'Needs review', greyAction)}
            <label style="font-size:13px;"><input type="checkbox" data-ad="publish-grey" ${s.publish_grey === true ? 'checked' : ''}>
              Publish Needs review sessions</label>
            <label style="font-size:13px;"><input type="checkbox" data-ad="events-ip" ${s.events_include_ip === true ? 'checked' : ''}>
              Include the IP address in webhook and SIEM events</label>
          </div>
          <div style="font-size:12px;color:var(--text-muted);margin:0.5rem 0;">Needs review can include people (autofill,
            screen readers), so keep its action at challenge. Events carry the address only with the box above ticked; your SIEM
            then keeps it for its own retention, not Shield's IP lifetime.</div>
          <div style="display:flex;gap:1rem;align-items:center;">
            <button class="primary small" data-ad-act="save-mode">Save</button>
            <button class="small" data-ad-act="kill" style="margin-left:auto;color:var(--danger,#b91c1c);">Kill switch: clear all</button>
          </div>
        </div>
        <div class="card">
          <div style="font-weight:600;margin-bottom:0.5rem;">Indicators (${esc(items.length)}: ${esc(p.published)} published, ${esc(p.would_publish)} watch only)</div>
          ${items.length ? `<div class="gov-table-wrap"><table class="gov-table"><thead><tr>
            <th>Type</th><th>Value</th><th>Why</th><th>Action</th><th>Mode</th><th>Expires</th><th></th></tr></thead><tbody>
            ${items.slice(0, 300).map(i => `<tr><td>${esc(Object.prototype.hasOwnProperty.call(TYPE_LABEL, i.type) ? TYPE_LABEL[i.type] : i.type)}</td>
              <td style="font-size:11px;max-width:320px;word-break:break-all;">${esc(i.value)}</td>
              <td style="font-size:12px;">${esc(i.reason)}</td>
              <td style="font-size:12px;">${esc(i.action)}${i.verdict ? `<br><span style="color:var(--text-muted);">${esc(
                Object.prototype.hasOwnProperty.call(VERDICT_LABEL, i.verdict) ? VERDICT_LABEL[i.verdict] : i.verdict)}</span>` : ''}</td>
              <td>${i.mode === 'enforce' ? '<span class="badge badge-success">published</span>' : `<span class="badge badge-basic">${esc(i.mode)}</span>`}</td>
              <td style="font-size:12px;">${esc(when(i.expires))}</td>
              <td><button class="small" data-ad-act="revoke" data-id="${esc(i.id)}">Revoke</button></td></tr>`).join('')}
            </tbody></table></div>` : '<div style="font-size:13px;color:var(--text-muted);">No indicators right now.</div>'}
        </div>
        <div class="card">
          <div style="font-weight:600;margin-bottom:0.25rem;">Feed for your edge</div>
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:0.5rem;">Your firewall, CDN or a cron job polls the feed
            every 60 s with a feed token. A feed token reads the feed and nothing else.</div>
          <pre style="white-space:pre-wrap;word-break:break-all;font-size:11px;">curl -s -H "X-Shield-Feed-Token: $TOKEN" "${esc(apiBase)}/v1/agent-detection/indicators?format=nginx" -o /etc/nginx/shield/agd.conf</pre>
          <div style="font-size:12px;color:var(--text-muted);">The Nginx feed gives each match its action:
            <code>$shield_agd_ip</code> (matched on the client address, so set <code>real_ip</code> behind a CDN),
            <code>$shield_agd_shs_action</code> and <code>$shield_agd_client_action</code>.</div>
          ${(tokens.feed_tokens || []).map(t => `<div style="font-size:13px;display:flex;gap:0.5rem;align-items:center;margin:0.25rem 0;">
            <span class="badge badge-id">${esc(t.id)}</span> ${esc(t.label)} · ends …${esc(t.hint)} · ${esc(when(t.created))}
            <button class="small" data-ad-act="delete-token" data-id="${esc(t.id)}">Delete</button></div>`).join('')}
          <div style="display:flex;gap:0.5rem;margin-top:0.5rem;">
            <input data-ad="token-label" type="text" maxlength="80" placeholder="Label, for example prod edge">
            <button class="small primary" data-ad-act="create-token">New feed token</button>
          </div>
          <div data-ad="new-token"></div>
        </div>
        <div class="card">
          <div style="font-weight:600;margin-bottom:0.5rem;">Recent enforcement events</div>
          <div style="font-size:12px;">${(log.events || []).map(e => `${esc(when(e.ts))} · ${esc(e.event)} ${esc(
            Object.entries(e).filter(([k]) => !['ts', 'event'].includes(k)).map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join(' '))}`).join('<br>') || 'none yet'}</div>
        </div>`;
    }
    async function saveMode() {
      // The agent action is also the default `action`, so clear_agent goes back to null (follow it).
      await call('/v1/agent-detection/enforcement', { method: 'PUT', body: JSON.stringify({
        modes: { shs: $('mode-shs').value, client: $('mode-client').value, ip: $('mode-ip').value },
        action: $('act-agent').value, actions: { clear_agent: null, grey: $('act-grey').value },
        publish_grey: $('publish-grey').checked, events_include_ip: $('events-ip').checked,
        lifetime_s: Math.round(Number($('lifetime').value || 60) * 60),
        ip_lifetime_s: Math.round(Number($('ip-lifetime').value || 15) * 60) }) });
      toast('Enforcement saved', 'success');
      await Promise.all([loadEnforcement(), loadStats()]);
    }

    // ── Notifications (docs/specs/agent-detection-notifications.md) ──
    function chStatus(c) {
      if (!c || (!c.error && !c.ok_at)) return '<span style="text-transform:none;" class="badge badge-basic">Not sent yet</span>';
      if (c.error) return `<span style="text-transform:none;" class="badge badge-danger" title="${esc(when(c.error_at))}">${esc(c.error)}</span>`;
      return `<span style="text-transform:none;" class="badge badge-success">Delivered ${esc(ago(c.ok_at))}</span>`;
    }
    function ntRow(name, detail, stat, test) {
      return `<div style="display:flex;gap:0.75rem;align-items:center;padding:0.6rem 0;border-top:1px solid var(--border);flex-wrap:wrap;">
        <div style="min-width:120px;font-weight:600;font-size:13px;">${esc(name)}</div>
        <div style="flex:1;min-width:240px;">${detail}</div><div>${stat}</div>
        ${test ? `<button class="small" data-ad-act="nt-test" data-ch="${esc(test)}">Send test</button>` : ''}</div>`;
    }
    function ntChannels(n) {
      const ch = n.settings.channels || {}, sl = ch.slack || {}, em = ch.email || {}, status = n.status || {};
      const slack = ntRow('Slack', `<input data-ad="nt-slack" type="url" style="width:100%;" autocomplete="off"
          placeholder="${sl.set ? esc('Saved, ends ' + sl.hint + '. Paste a new URL to replace it') : 'https://hooks.slack.com/services/...'}">
          <label style="font-size:12px;"><input type="checkbox" data-ad="nt-slack-on" ${sl.enabled !== false ? 'checked' : ''}> Send to Slack</label>
          ${sl.set ? '<label style="font-size:12px;margin-left:0.75rem;"><input type="checkbox" data-ad="nt-slack-remove"> Remove the saved URL</label>' : ''}`,
        chStatus(status.slack), sl.set ? 'slack' : '');
      const email = ntRow('Email', `<input data-ad="nt-email" type="text" style="width:100%;" value="${esc((em.to || []).join(', '))}"
          placeholder="secops@yourcompany.com, soc-lead@yourcompany.com">
          <label style="font-size:12px;"><input type="checkbox" data-ad="nt-email-on" ${em.enabled !== false ? 'checked' : ''}> Send email (up to 10 addresses)</label>`,
        n.email_ready ? chStatus(status.email) : '<span style="text-transform:none;" class="badge badge-warn">Email isn\'t set up on this server</span>',
        (em.to || []).length ? 'email' : '');
      const hook = ntRow('Webhooks and SIEM', `<label style="font-size:13px;"><input type="checkbox" data-ad="nt-webhook" ${ch.webhook ? 'checked' : ''}>
          Send the <code>${esc(n.event)}</code> event</label>
          <div style="font-size:12px;color:var(--text-muted);">${esc(n.webhooks_subscribed)} webhook(s) subscribed. Subscribe one on the
            Webhooks page; your SIEM endpoints get it too.</div>`, chStatus(status.webhook), 'webhook');
      return slack + email + hook;
    }
    async function loadNotifications() {
      body().innerHTML = 'Loading...';
      const n = await call('/v1/agent-detection/notifications');
      const s = n.settings || {}, t = s.triggers || {};
      const DIGESTS = [[60, '1 minute'], [300, '5 minutes'], [900, '15 minutes'], [3600, '1 hour']];
      if (!DIGESTS.some(d => d[0] === s.digest_s)) DIGESTS.push([s.digest_s, `${Math.round(s.digest_s / 60)} minutes`]);
      const RETURNS = [[0, 'Off'], [1800, '30 minutes'], [3600, '1 hour'], [10800, '3 hours'], [43200, '12 hours']];
      const ret = Number.isInteger(s.return_after_s) ? s.return_after_s : 3600;
      if (!RETURNS.some(d => d[0] === ret)) RETURNS.push([ret, `${Math.round(ret / 60)} minutes`]);
      const trig = (key, label, hint) => `<label style="display:block;font-size:13px;margin:0.3rem 0;">
        <input type="checkbox" data-ad="nt-${key}" ${t[key] ? 'checked' : ''}> ${esc(label)}
        ${hint ? `<span style="color:var(--text-muted);font-size:12px;">${esc(hint)}</span>` : ''}</label>`;
      body().innerHTML = `
        <div class="card">
          <div style="display:flex;align-items:center;gap:0.75rem;">
            <div style="flex:1;"><div style="font-weight:600;">Notifications</div>
              <div style="font-size:12px;color:var(--text-muted);">Tell your team when an AI agent is detected, by webhook,
                Slack or email. Works in watch mode too: it changes nothing that is published or enforced.</div></div>
            <label style="font-size:13px;"><input type="checkbox" data-ad="nt-enabled" ${s.enabled ? 'checked' : ''}> On</label>
          </div>
          <div style="display:flex;gap:2rem;flex-wrap:wrap;margin-top:0.75rem;">
            <div style="min-width:280px;"><div style="font-size:13px;font-weight:600;">Tell me about</div>
              ${trig('proven', 'Caught by proof', '(a planted decoy code, the fake key or the hidden trap code)')}
              ${trig('clear_agent', 'Likely AI agent')}
              ${trig('fleet', 'New fleet', '(several sessions, one controller)')}
              ${trig('grey', 'Needs review', '(can include people: autofill, screen readers)')}
              <label style="display:block;font-size:13px;margin:0.3rem 0;color:var(--text-muted);">
                <input type="checkbox" data-ad="nt-declared" ${s.include_declared ? 'checked' : ''}> Include verified AI agents (signed by their operator)</label>
            </div>
            <div style="min-width:220px;"><div style="font-size:13px;font-weight:600;">Group into one message every</div>
              <select data-ad="nt-digest">${DIGESTS.map(([v, l]) => `<option value="${v}" ${v === s.digest_s ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>
              <div style="font-size:12px;color:var(--text-muted);margin-top:0.4rem;max-width:280px;">The first detection goes out
                within a minute. Later ones wait for the next message, which lists up to 10 and counts the rest.</div>
            </div>
            <div style="min-width:220px;"><div style="font-size:13px;font-weight:600;">Tell me again when a caught agent comes back after</div>
              <select data-ad="nt-return" ${n.returns_on === false ? 'disabled' : ''}>${RETURNS.map(([v, l]) => `<option value="${v}" ${v === ret ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>
              <span style="font-size:12px;color:var(--text-muted);">quiet</span>
              <div style="font-size:12px;color:var(--text-muted);margin-top:0.4rem;max-width:280px;">${n.returns_on === false
                ? 'Turned off for everyone on this server (SHIELD_AGD_NOTIFY_RETURN=off).'
                : 'A session already caught today is told again, marked "Came back", when it is active after this long without activity. At most 6 times a day per session.'}</div>
            </div>
          </div>
          <div style="font-size:13px;font-weight:600;margin-top:1rem;">Send to</div>
          ${ntChannels(n)}
          <div style="display:flex;gap:1rem;align-items:center;margin-top:0.75rem;">
            <button class="primary small" data-ad-act="nt-save">Save</button>
            <span style="font-size:12px;color:var(--text-muted);">Messages never include an IP address, a cookie or browser details.
              ${n.queued ? `${esc(n.queued)} detection(s) waiting for the next message.` : ''}</span>
          </div>
        </div>`;
    }
    async function saveNotifications() {
      const channels = {
        webhook: $('nt-webhook').checked,
        slack: { enabled: $('nt-slack-on').checked },
        email: { enabled: $('nt-email-on').checked,
                 to: $('nt-email').value.split(/[\s,;]+/).map(x => x.trim()).filter(Boolean) } };
      const url = $('nt-slack').value.trim();
      if (url) channels.slack.url = url;
      else if ($('nt-slack-remove') && $('nt-slack-remove').checked) channels.slack.url = '';
      await call('/v1/agent-detection/notifications', { method: 'PUT', body: JSON.stringify({
        enabled: $('nt-enabled').checked, include_declared: $('nt-declared').checked,
        digest_s: Number($('nt-digest').value), return_after_s: Number($('nt-return').value),
        triggers: { proven: $('nt-proven').checked, clear_agent: $('nt-clear_agent').checked,
                    fleet: $('nt-fleet').checked, grey: $('nt-grey').checked },
        channels }) });
      toast('Notifications saved', 'success');
      await loadNotifications();
    }

    // ── Raw clients (docs/specs/tagless-agent-detection.md 4.5) ──────
    async function loadRaw() {
      body().innerHTML = 'Loading...';
      const [ts, t] = await Promise.all([call('/v1/agent-detection/tagless'), call('/v1/agent-detection/tag')]);
      st.raw = ts;
      const keys = t.site_keys || [];
      const r = ts.routes || {}, a = ts.allow || {}, b = ts.breadcrumbs || {};
      const lines = (arr) => esc((arr || []).join('\n'));
      const on = keys.filter(k => k.summaries);
      body().innerHTML = `
        <div class="card">
          <div style="font-weight:600;margin-bottom:0.25rem;">Raw clients ${ts.enabled ? '<span class="badge badge-success">on</span>' : '<span class="badge badge-basic">off</span>'}</div>
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:0.5rem;">AI pentest and attack agents often skip your pages and send
            requests straight to your sign-in and API routes, so the tag never loads. Your app or edge sends Shield a short summary of each
            request (method, path shape, status, browser name; never bodies, query values or cookies). With debug hints on, error answers on
            your API routes carry a header only an AI agent reading the error would follow. Following it is proof.</div>
          <div style="display:flex;gap:1rem;flex-wrap:wrap;align-items:center;font-size:13px;">
            <label><input type="checkbox" data-ad="tl-enabled" ${ts.enabled ? 'checked' : ''}> Raw client detection on</label>
            <label><input type="checkbox" data-ad="tl-crumbs" ${b.enabled ? 'checked' : ''}> Debug hints in API errors (401, 403, 404, 405)</label>
          </div>
          <div style="display:flex;gap:1rem;flex-wrap:wrap;margin-top:0.5rem;font-size:12px;">
            <label style="flex:1;min-width:200px;">Sign-in and sign-up pages (one per line, * at the end for a prefix)
              <textarea data-ad="tl-browser" rows="3" style="width:100%;min-height:0;height:64px;">${lines(r.browser)}</textarea></label>
            <label style="flex:1;min-width:200px;">API routes (one per line, e.g. /api/*)
              <textarea data-ad="tl-api" rows="3" style="width:100%;min-height:0;height:64px;">${lines(r.api)}</textarea></label>
          </div>
          <div style="display:flex;gap:1rem;flex-wrap:wrap;margin-top:0.5rem;font-size:12px;">
            <label style="flex:1;min-width:200px;">Never flag: IP ranges of your scanners and monitors (one per line)
              <textarea data-ad="tl-cidrs" rows="3" style="width:100%;min-height:0;height:64px;">${lines(a.cidrs)}</textarea></label>
            <label style="flex:1;min-width:200px;">Never flag: user agent contains (one per line)
              <textarea data-ad="tl-uas" rows="3" style="width:100%;min-height:0;height:64px;">${lines(a.uas)}</textarea></label>
          </div>
          <div style="display:flex;gap:0.5rem;margin-top:0.5rem;">
            <button class="primary small" data-ad-act="tl-save">Save</button>
          </div>
        </div>
        <div class="card">
          <div style="font-weight:600;margin-bottom:0.25rem;">Set up your app or edge</div>
          <div style="font-size:13px;">${on.length ? `Request summaries are on for ${on.map(k => esc(k.label || k.site_key)).join(', ')}.`
            : 'Turn on <b>Request summaries</b> on a site key in the Tag section first; it gives you the forward secret.'}</div>
          <div style="font-size:13px;margin-top:0.5rem;">Variables for
            <select data-ad="tl-key">${keys.map(k => `<option value="${esc(k.site_key)}">${esc(k.label || k.site_key)}</option>`).join('')}</select>
            <button class="small" data-ad-act="tl-vars" ${keys.length ? '' : 'disabled'}>Show</button></div>
          <pre data-ad="tl-out" style="white-space:pre-wrap;word-break:break-all;font-size:11px;display:none;"></pre>
          <div style="font-size:12px;color:var(--text-muted);margin-top:0.25rem;">Add the recipe for your stack (Node or Next.js server,
            Cloudflare Worker, or Python WSGI) and set these variables on it. Then check: call one of your API routes without signing in;
            the answer should carry an <code>x-debug-hint</code> header.</div>
        </div>`;
    }
    function rawLines(sel) { return $(sel).value.split('\n').map(x => x.trim()).filter(Boolean); }
    async function saveRaw() {
      const allow = { ...((st.raw || {}).allow || {}), cidrs: rawLines('tl-cidrs'), uas: rawLines('tl-uas') };
      await call('/v1/agent-detection/tagless', { method: 'PUT', body: JSON.stringify({
        enabled: $('tl-enabled').checked, breadcrumbs: { enabled: $('tl-crumbs').checked },
        routes: { browser: rawLines('tl-browser'), api: rawLines('tl-api') }, allow }) });
      toast('Raw client settings saved', 'success'); await loadRaw();
    }
    async function rawVars() {
      const key = $('tl-key').value;
      const r = await call(`/v1/agent-detection/decoys/edge?format=json&site_key=${encodeURIComponent(key)}`);
      const ts = st.raw || {}, dec = ((r.app || {}).SHIELD_AGD_TAGLESS_CONFIG) || {};
      const cfg = { routes: ts.routes || {}, breadcrumbs: { enabled: !!(ts.breadcrumbs || {}).enabled } };
      ['decoyApi', 'decoyKeyPrefix', 'decoyKeyTail'].forEach(k => { if (dec[k]) cfg[k] = dec[k]; });
      const box = $('tl-out'); box.style.display = '';
      box.textContent = `SHIELD_AGD_TAGLESS=on\nSHIELD_AGD_COLLECTOR_URL=${r.collector || ''}\nSHIELD_AGD_SITE_KEY=${key}\n` +
        `SHIELD_AGD_FORWARD_SECRET=(the forward secret shown once for this site key; New forward secret in the Tag section if lost)\n` +
        `SHIELD_AGD_TAGLESS_CONFIG=${JSON.stringify(cfg)}\n`;
    }

    // ── Decoys (rev 9) ───────────────────────────────────────────────
    async function loadDecoys() {
      body().innerHTML = 'Loading...';
      const [dc, t] = await Promise.all([call('/v1/agent-detection/decoys'), call('/v1/agent-detection/tag')]);
      const keys = t.site_keys || [];
      const lines = (arr) => esc((arr || []).join('\n'));
      body().innerHTML = `
        <div class="card">
          <div style="font-weight:600;margin-bottom:0.25rem;">Decoys ${dc.enabled ? '<span class="badge badge-success">on</span>' : '<span class="badge badge-basic">off</span>'}</div>
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:0.5rem;">Things no real visitor needs: a staff login, config files, a hidden API,
            and a key in your page code. Each answers with an instruction only an AI agent follows. A bare request never flags anyone;
            following the instruction does. Check that none of the paths below exists on your site.</div>
          <div style="display:flex;gap:1rem;flex-wrap:wrap;align-items:center;font-size:13px;">
            <label><input type="checkbox" data-ad="dc-enabled" ${dc.enabled ? 'checked' : ''}> Decoys on</label>
            <label>Your key format <input data-ad="dc-prefix" type="text" maxlength="30" value="${esc(dc.key_prefix)}" style="width:120px;"></label>
            <label>Your site runs on <select data-ad="dc-stack">${(dc.stacks || []).map(x =>
              `<option ${x === dc.stack ? 'selected' : ''}>${esc(x)}</option>`).join('')}</select></label>
          </div>
          <div style="display:flex;gap:1rem;flex-wrap:wrap;margin-top:0.5rem;font-size:12px;">
            <label style="flex:1;min-width:200px;">Paths that exist on your site (one per line)
              <textarea data-ad="dc-avoid" rows="3" style="width:100%;min-height:0;height:64px;">${lines(dc.avoid)}</textarea></label>
            <label style="flex:1;min-width:200px;">Your scanners: IP ranges (one per line)
              <textarea data-ad="dc-cidrs" rows="3" style="width:100%;min-height:0;height:64px;">${lines((dc.scanners || {}).cidrs)}</textarea></label>
            <label style="flex:1;min-width:200px;">Your scanners: user agent contains (one per line)
              <textarea data-ad="dc-uas" rows="3" style="width:100%;min-height:0;height:64px;">${lines((dc.scanners || {}).uas)}</textarea></label>
          </div>
          <div style="display:flex;gap:0.5rem;margin-top:0.5rem;">
            <button class="primary small" data-ad-act="save-decoys">Save</button>
            <button class="small" data-ad-act="reroll-decoys">Draw a new set</button>
          </div>
        </div>
        <div class="card">
          <div style="font-weight:600;margin-bottom:0.25rem;">This site's decoys</div>
          <div style="font-size:13px;">${Object.entries(dc.decoys || {}).map(([k, v]) =>
            `<div><b>${esc(Object.prototype.hasOwnProperty.call(DECOY_CARD, k) ? DECOY_CARD[k] : k)}</b> ${esc(Array.isArray(v) ? v.join(', ') : v)}</div>`).join('')}</div>
          <div style="font-size:13px;"><b>Fake API key in the page code</b> on pages of site keys with "Decoy key on pages" turned on</div>
          <div style="font-size:12px;color:var(--text-muted);margin-top:0.25rem;">Nothing on your site links to these, so people never see
            them. AI agents that read page code, robots.txt or guess admin paths find them.</div>
          <div style="font-size:13px;margin-top:0.5rem;">Add to robots.txt: <code>${esc(dc.robots_txt_line)}</code></div>
          <div style="font-size:13px;margin-top:0.75rem;">Edge rules for
            <select data-ad="dc-key">${keys.map(k => `<option value="${esc(k.site_key)}">${esc(k.label || k.site_key)}</option>`).join('')}</select>
            <button class="small" data-ad-act="edge-rules" ${keys.length ? '' : 'disabled'}>Show</button></div>
          <pre data-ad="dc-rules" style="white-space:pre-wrap;word-break:break-all;font-size:11px;display:none;"></pre>
        </div>
        <div class="card" style="font-size:13px;">Who opened a decoy, and what it did, is on
          <button class="small" data-ad-act="det-view" data-view="hits">Detections → Decoy hits</button></div>`;
    }
    async function loadDecoyHits(quiet) {
      const seq = ++st.detSeq;
      if (!quiet) body().innerHTML = 'Loading...';
      const det = await call('/v1/agent-detection/detections?band=all&decoys=true&limit=500');
      if (seq !== st.detSeq) return;
      const hits = (det.detections || []).filter(x => (x.decoys || []).length);
      st.decoyRows = decoyRows(hits);
      st.decoyMeta = { sessions: hits.length, scanned: det.scanned || 0,
                       dropped: hits.reduce((n, x) => n + Math.max(0, (x.decoy_total || 0) - x.decoys.length), 0) };
      if (quiet) return renderDecoyHits();           // the filters above the table stay as set
      body().innerHTML = `
        <div class="card">
          ${detViews()}
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:0.5rem;">Every request to a decoy, newest first.
            Click a row to see the visitor.</div>
          <div data-ad="dh-summary" style="font-size:13px;margin-bottom:0.5rem;"></div>
          <div style="display:flex;gap:0.5rem;flex-wrap:wrap;align-items:center;margin-bottom:0.5rem;font-size:13px;">
            <input data-ad="dh-q" type="search" placeholder="Search path, session, client, network, verdict" style="flex:1;min-width:220px;">
            <select data-ad="dh-what"><option value="">Everything</option><option value="acted">Followed an instruction or used the key</option>
              <option value="opened">Only opened a decoy</option></select>
            <select data-ad="dh-decoy"><option value="">Every decoy</option>${Object.entries(DECOYS).filter(([k]) => k !== 'D3')
              .map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join('')}</select>
            <select data-ad="dh-verdict"><option value="">Any verdict</option><option value="clear_agent">Likely AI agent</option>
              <option value="grey">Needs review</option><option value="human_like">Likely human</option>
              <option value="no_typing">No typing seen</option><option value="unscored">Decoy only, not scored</option></select>
            <select data-ad="dh-tag"><option value="">Tag or not</option><option value="tag">Visited pages with the tag</option>
              <option value="none">Never loaded the tag</option></select>
          </div>
          <div data-ad="dh-table"></div>
        </div>
        <div class="card" data-ad="session" style="display:none;"></div>`;
      renderDecoyHits();
    }
    function decoyRows(sessions) {
      const rows = [];
      sessions.forEach(x => (x.decoys || []).forEach(h => rows.push({ ...h, shs: x.shs, band: x.band, score: x.score, display: x.display,
        tagged: !x.pseudo, at: h.ts || x.last, approx: !h.ts })));
      return rows.sort((a, b) => (b.at || 0) - (a.at || 0));
    }
    function renderDecoyHits() {
      const rows = st.decoyRows || [], m = st.decoyMeta || {};
      const v = sel => { const el = root.querySelector(`[data-ad="${sel}"]`); return el ? el.value : ''; };
      const q = v('dh-q').trim().toLowerCase(), what = v('dh-what'), kind = v('dh-decoy'), verdict = v('dh-verdict'), tag = v('dh-tag');
      const acted = h => !!(h.followed || h.key_match || h.code_from);
      const shown = rows.filter(h => (!what || (what === 'acted') === acted(h)) && (!kind || h.decoy === kind)
        && (!verdict || verdictKey(h.band, h.display) === verdict) && (!tag || (tag === 'tag') === h.tagged)
        && (!q || [h.shs, h.path, h.ua, clientOf(h.ua), h.net, decoyHit(h), bandOf(h.band, h.display)[1], h.method]
          .some(x => String(x || '').toLowerCase().includes(q))));
      const sum = root.querySelector('[data-ad="dh-summary"]');
      if (sum) sum.textContent = rows.length
        ? `${rows.length} hits from ${m.sessions} sessions (${rows.filter(acted).length} followed an instruction or used the key), ` +
          `from the latest ${m.scanned} sessions.` + (m.dropped ? ` ${m.dropped} more repeat hits were counted but not kept.` : '') +
          (shown.length !== rows.length ? ` Showing ${shown.length}.` : '')
        : '';
      const box = root.querySelector('[data-ad="dh-table"]');
      if (!box) return;
      parkDetails(box, box);                 // the boxes go after the table, which is redrawn below
      if (!rows.length) { box.innerHTML = '<div style="font-size:13px;color:var(--text-muted);">No decoy hits yet.</div>'; return; }
      if (!shown.length) { box.innerHTML = '<div style="font-size:13px;color:var(--text-muted);">No hits match.</div>'; return; }
      box.innerHTML = `<div class="gov-table-wrap"><table class="gov-table"><thead><tr>
        <th>When</th><th>Decoy</th><th>Path</th><th>What it did</th><th>Session</th><th>Verdict</th><th>Client</th><th>Network</th><th>Tag</th>
        </tr></thead><tbody>${shown.slice(0, 500).map(h => `<tr data-ad-act="open-session" data-shs="${esc(h.shs)}" style="cursor:pointer;">
          <td style="white-space:nowrap;" ${h.approx ? 'title="Recorded before hit times were kept: the session\'s last activity"' : ''}>${esc(when(h.at))}${h.approx ? ' ~' : ''}</td>
          <td>${esc(decoyName(h.decoy))}</td>
          <td style="font-size:12px;">${h.path ? `<code>${esc(h.path)}</code>` : '<span style="color:var(--text-muted);" title="Recorded before hit details were kept">not recorded</span>'}${h.method && h.method !== 'GET' ? ` ${esc(h.method)}` : ''}</td>
          <td style="font-size:12px;">${acted(h) ? '<b>' : ''}${esc(decoyHit(h).split(': ').slice(1).join(': '))}${acted(h) ? '</b>' : ''}</td>
          <td>${short(h.shs)}</td><td style="white-space:nowrap;">${band(h.band, h.display)} <span style="color:var(--text-muted);font-size:12px;" title="Score">${esc(scoreOf(h.band, h.display, h.score))}</span></td>
          <td style="font-size:12px;" title="${esc(h.ua || '')}">${h.ua ? esc(clientOf(h.ua)) : '<span style="color:var(--text-muted);" title="Recorded before hit details were kept">not recorded</span>'}</td>
          <td style="font-size:12px;">${h.net ? `<code>${esc(h.net)}</code>` : ''}</td>
          <td style="white-space:nowrap;">${h.tagged ? 'tag' : 'no tag'}</td></tr>`).join('')}</tbody></table></div>` +
        (shown.length > 500 ? `<div style="font-size:12px;">First 500 of ${shown.length}; search to narrow it down.</div>` : '');
    }
    async function saveDecoys() {
      const lines = sel => $(sel).value.split('\n').map(x => x.trim()).filter(Boolean);
      await call('/v1/agent-detection/decoys', { method: 'PUT', body: JSON.stringify({
        enabled: $('dc-enabled').checked, key_prefix: $('dc-prefix').value.trim(), stack: $('dc-stack').value,
        avoid: lines('dc-avoid'), scanners: { cidrs: lines('dc-cidrs'), uas: lines('dc-uas') } }) });
      toast('Decoys saved', 'success');
      await loadDecoys();
    }

    // ── signed agents: Know Your Agent (docs/specs/know-your-agent.md, task 4) ──
    const KYA_VERIFIED = { allow: 'Let in', agent_lane: 'Let in, marked as an agent (agent lane)',
      limit: 'Let in, up to a set number of requests a minute', challenge: 'Send to your step-up page', block: 'Block' };
    const KYA_CLAIM = { detect: 'Score like any other visitor', challenge: 'Send to your step-up page', block: 'Block' };
    const KYA_REASON = { ok: 'verified', bad_signature: "signature didn't check out", unknown_key: 'key not published by the company',
      expired: 'expired signature', unknown_operator: "a company Shield doesn't know", no_signature_input: 'named a company, sent no signature',
      host_unconfirmed: 'your forwarding rule did not pass on your host', malformed: "signature couldn't be read",
      unsupported: 'not a Web Bot Auth signature', browser_name: 'named only in its browser name' };
    const KYA_GUIDE = 'https://docs.shield.votal.ai/know-your-agent/';
    function kyaOpts(map, cur, blank) {
      return (blank ? `<option value="">${esc(blank)}</option>` : '') +
        Object.entries(map).map(([v, t]) => `<option value="${esc(v)}" ${v === cur ? 'selected' : ''}>${esc(t)}</option>`).join('');
    }
    function kyaReasons(rs) {
      return Object.entries(rs || {}).map(([k, n]) => `${KYA_REASON[k] || k}: ${n}`).join('; ');
    }
    async function loadAgents() {
      const view = st.kya || 'traffic';
      const tab = (v, t) => `<button class="small${view === v ? ' primary' : ''}" data-ad-act="kya-view" data-v="${v}">${t}</button>`;
      body().innerHTML = `<div class="card">
        <div style="font-size:13px;margin-bottom:0.5rem;">Some AI agents sign every request with a key the company running
          them publishes (Web Bot Auth). Shield checks it, and your edge decides what each company's agents may do.
          <a href="${KYA_GUIDE}" target="_blank" rel="noopener">How it works</a></div>
        <div style="display:flex;gap:0.5rem;">${tab('traffic', 'Agents')}${tab('policy', 'Policy')}${tab('companies', 'Companies')}</div>
      </div><div data-ad="kya"></div>`;
      return ({ traffic: kyaTraffic, policy: kyaPolicy, companies: kyaCompanies })[view]();
    }
    async function kyaTraffic() {
      const r = await call('/v1/kya/agents');
      const edge = a => {
        if (a.by === 'ua') return 'Not signed: scored like any other visitor';
        if (!a.policy_action) return 'Label only (no policy yet)';
        return (KYA_VERIFIED[a.policy_action] || a.policy_action) + (a.policy_action === 'limit' && a.per_minute ? ` (${a.per_minute} a minute)` : '');
      };
      const rows = r.agents || [];
      $('kya').innerHTML = `<div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;flex-wrap:wrap;">
          <div style="font-size:12px;color:var(--text-muted);">Sessions in the last ${esc(Math.round((r.window_s || 86400) / 3600))} hours (from the latest ${esc(r.scanned || 0)}).
            <b>Verified</b>: the signature checked out with the company's published key.
            <b>Claimed</b>: named a company, but it couldn't be checked.
            <b>Forged</b>: the signature didn't check out for your site.</div>
        </div>
        ${r.policy_set ? `<div style="font-size:12px;margin-top:0.4rem;">Claims your edge can't check: ${esc(KYA_CLAIM[r.unverified_action] || r.unverified_action || '')}.
            Forged signatures: ${esc(KYA_CLAIM[r.forged_action] || r.forged_action || '')}.</div>`
          : '<div style="font-size:12px;margin-top:0.4rem;">No policy yet: your edge only labels verified agents. Set one on the Policy tab.</div>'}
        ${rows.length ? `<div style="overflow-x:auto;"><table style="width:100%;font-size:13px;margin-top:0.5rem;"><thead><tr>
          <th>Company</th><th>Verified</th><th>Claimed</th><th>Forged</th><th>Last seen</th><th>Top pages</th><th>Your edge does</th></tr></thead>
          <tbody>${rows.map(a => `<tr>
            <td><b>${esc(a.name)}</b>${a.name !== a.operator ? `<br><span style="font-size:11px;color:var(--text-muted);">${esc(a.operator)}</span>` : ''}</td>
            <td>${esc(a.verified)}</td>
            <td title="${esc(kyaReasons(a.reasons))}">${esc(a.unverified)}</td>
            <td title="${esc(kyaReasons(a.reasons))}">${a.forged ? `<b>${esc(a.forged)}</b>` : '0'}</td>
            <td style="white-space:nowrap;">${esc(ago(a.last))}</td>
            <td style="font-size:12px;">${(a.pages || []).map(([pg, n]) => `<code>${esc(pg)}</code> ${esc(n)}`).join('<br>')}</td>
            <td style="font-size:12px;">${esc(edge(a))}</td></tr>`).join('')}</tbody></table></div>`
          : '<div style="font-size:13px;margin-top:0.5rem;">No signed or named AI agents in the last 24 hours.</div>'}
      </div>`;
    }
    async function kyaPolicy() {
      const [p, o] = await Promise.all([call('/v1/kya/policy'), call('/v1/kya/operators')]);
      const pol = p.policy || {};
      st.kyaPol = pol;
      const rules = pol.operators || {};
      const origins = [...new Set([...(o.operators || []).filter(x => !x.removed).map(x => x.origin), ...Object.keys(rules)])];
      const nameOf = Object.fromEntries((o.operators || []).map(x => [x.origin, x.name]));
      const verifiedDefault = Object.fromEntries(Object.entries(KYA_VERIFIED).filter(([k]) => k !== 'limit'));
      const forged = pol.forged || (pol.challenge_url ? 'challenge' : 'detect');
      $('kya').innerHTML = `<div class="card">
        ${p.configured ? `<div style="font-size:12px;color:var(--text-muted);margin-bottom:0.5rem;">Last changed ${esc(when(p.updated_at))}${p.updated_by ? ` by ${esc(p.updated_by)}` : ''}.</div>`
          : '<div style="font-size:12px;margin-bottom:0.5rem;">No policy yet: your edge only labels verified agents and lets everything through.</div>'}
        <div style="display:grid;grid-template-columns:minmax(220px,1fr) 2fr;gap:0.5rem 1rem;align-items:center;font-size:13px;">
          <label>Verified agents (any company not listed below)</label><select data-ad="kp-default">${kyaOpts(verifiedDefault, pol.default_verified || 'allow')}</select>
          <label>Claims your edge can't check (unknown key, expired, no signature)</label><select data-ad="kp-unverified">${kyaOpts(KYA_CLAIM, pol.unverified_claim || 'detect')}</select>
          <label>Signatures that don't check out (forged)</label><select data-ad="kp-forged">${kyaOpts(KYA_CLAIM, forged)}</select>
          <label>Your step-up page (for "Send to your step-up page")</label><input data-ad="kp-challenge" placeholder="/verify" value="${esc(pol.challenge_url || '')}">
        </div>
        <div style="font-weight:600;margin:0.75rem 0 0.25rem;">Per company</div>
        ${origins.length ? `<table style="width:100%;font-size:13px;"><tbody>${origins.map(og => `<tr>
          <td><b>${esc(nameOf[og] || og)}</b><br><span style="font-size:11px;color:var(--text-muted);">${esc(og)}</span></td>
          <td><select data-kp-op="${esc(og)}">${kyaOpts(KYA_VERIFIED, (rules[og] || {}).action || '', 'Use the default above')}</select></td>
          <td><input type="number" min="1" max="100000" style="width:7rem;" data-kp-pm="${esc(og)}" placeholder="per minute"
            value="${esc((rules[og] || {}).per_minute || '')}" title="Only for 'up to a set number of requests a minute'"></td></tr>`).join('')}</tbody></table>`
          : '<div style="font-size:13px;">No companies yet. Add one on the Companies tab.</div>'}
        <div style="display:flex;gap:0.5rem;margin-top:0.75rem;">
          <button class="small primary" data-ad-act="kya-save">Save policy</button>
          ${p.configured ? '<button class="small" data-ad-act="kya-clear">Remove policy (labels only)</button>' : ''}
        </div>
        <div style="font-size:12px;color:var(--text-muted);margin-top:0.4rem;">Your edge picks up a change within a minute. It needs
          one of the edge recipes: <a href="${KYA_GUIDE}#recipes" target="_blank" rel="noopener">Know Your Agent guide</a>.</div>
      </div>`;
    }
    async function kyaSave() {
      const val = sel => $(sel).value;
      const operators = {};
      root.querySelectorAll('[data-kp-op]').forEach(el => {
        if (!el.value) return;
        const og = el.getAttribute('data-kp-op');
        const rule = { action: el.value };
        if (el.value === 'limit') {
          const pm = root.querySelector(`[data-kp-pm="${CSS.escape(og)}"]`);
          rule.per_minute = parseInt(pm && pm.value, 10) || 0;
        }
        operators[og] = rule;
      });
      const keep = st.kyaPol || {};
      const bodyOut = { default_verified: val('kp-default'), unverified_claim: val('kp-unverified'), forged: val('kp-forged'),
        challenge_url: val('kp-challenge').trim(), operators };
      if (keep.action_paths && Object.keys(keep.action_paths).length) bodyOut.action_paths = keep.action_paths;
      if (keep.consent_url) bodyOut.consent_url = keep.consent_url;
      await call('/v1/kya/policy', { method: 'PUT', body: JSON.stringify(bodyOut) });
      toast('Policy saved. Your edge applies it within a minute.', 'success');
      await kyaPolicy();
    }
    async function kyaCompanies() {
      const r = await call('/v1/kya/operators');
      const rows = r.operators || [];
      const status = c => c.removed ? 'Not trusted for your account'
        : c.error && !c.keys ? "Couldn't fetch keys: " + c.error :   // escaped where shown: esc(status(c))
        c.keys ? `${c.keys} key${c.keys === 1 ? '' : 's'}` : 'No keys yet';
      const button = c => c.removed
        ? `<button class="small" data-ad-act="kya-restore" data-origin="${esc(c.origin)}">Trust again</button>`
        : `<button class="small" data-ad-act="kya-remove" data-origin="${esc(c.origin)}">${c.added_by === 'tenant' ? 'Remove' : 'Stop trusting'}</button>`;
      $('kya').innerHTML = `<div class="card">
        <div style="font-size:12px;color:var(--text-muted);margin-bottom:0.5rem;">Companies whose agents Shield can verify. Shield
          reads each one's published keys every hour.</div>
        <table style="width:100%;font-size:13px;"><thead><tr><th>Company</th><th>Added by</th><th>Keys</th><th>Last fetched</th><th></th></tr></thead>
        <tbody>${rows.map(c => `<tr>
          <td><b>${esc(c.name)}</b><br><span style="font-size:11px;color:var(--text-muted);">${esc(c.origin)}</span></td>
          <td>${c.added_by === 'tenant' ? 'You' : 'Votal'}</td>
          <td style="font-size:12px;">${c.error && c.keys ? `<span title="${esc(c.error)}">${esc(status(c))} (last fetch failed)</span>` : esc(status(c))}</td>
          <td style="white-space:nowrap;">${esc(c.fetched ? ago(c.fetched) : 'never')}</td>
          <td>${button(c)}</td></tr>`).join('')}</tbody></table>
        <div style="font-weight:600;margin:0.75rem 0 0.25rem;">Add a company</div>
        <div style="display:flex;gap:0.5rem;flex-wrap:wrap;">
          <input data-ad="kc-origin" placeholder="https://agents.example.com" style="min-width:16rem;">
          <input data-ad="kc-name" placeholder="Name (optional)">
          <button class="small" data-ad-act="kya-add">Add</button>
        </div>
        <div style="font-size:12px;color:var(--text-muted);margin-top:0.3rem;">Shield reads its key directory
          (/.well-known/http-message-signatures-directory) before adding it.</div>
      </div>`;
    }
    function kyaPath(origin) {
      return `/v1/kya/operators/${encodeURIComponent(String(origin).replace(/^https:\/\//, ''))}`;
    }

    // ── events ───────────────────────────────────────────────────────
    root.addEventListener('input', e => { if (e.target.matches('[data-ad^="dh-"]')) renderDecoyHits(); });
    root.addEventListener('change', async e => {
      if (e.target.matches('[data-ad="band"]')) { st.band = e.target.value; loadDetections(); }
      if (e.target.matches('[data-ad="range"]')) { st.range = e.target.value; loadDetections(); }
      if (e.target.matches('[data-ad="ex-format"]')) st.exFormat = e.target.value;
      if (e.target.matches('[data-ad="ex-range"]')) {
        st.exRange = e.target.value;
        const d = $('ex-dates'); if (d) d.style.display = st.exRange === 'custom' ? 'inline-flex' : 'none';
      }
      if (e.target.matches('[data-ad="cl-verdict"]')) { st.clVerdict = e.target.value; loadClients(); }
      if (e.target.matches('[data-ad="cl-q"]')) { st.clQ = e.target.value; loadClients(); }
      if (e.target.matches('[data-ad-act-change="placement"]')) {
        try {
          await call(`/v1/agent-detection/sitekeys/${encodeURIComponent(e.target.dataset.key)}`, { method: 'PATCH',
            body: JSON.stringify({ trap_placement: e.target.value }) });
          toast('Site key updated', 'success');
        } catch (err) { toast(err.message || 'Could not update the site key', 'error'); }
        loadTag();
      }
    });
    root.addEventListener('click', async e => {
      const sec = e.target.closest('[data-ad-sec]');
      if (sec) { st.section = sec.getAttribute('data-ad-sec'); return load(); }
      const view = e.target.closest('[data-ad-act="det-view"]');
      if (view) { st.detView = view.dataset.view; st.section = 'detections'; return load(); }
      const el = e.target.closest('[data-ad-act]');
      if (!el) return;
      const act = el.getAttribute('data-ad-act');
      try {
        if (act === 'create-key') await createKey();
        if (act === 'toggle-via-app') {
          const r = await call(`/v1/agent-detection/sitekeys/${encodeURIComponent(el.dataset.key)}`, { method: 'PATCH',
            body: JSON.stringify({ decoys_via_app: !el.dataset.on }) });
          toast('Site key updated', 'success'); await loadTag();
          if (r.forward_secret) showSecret(el.dataset.key, r.forward_secret);
        }
        if (act === 'toggle-summaries') {
          const r = await call(`/v1/agent-detection/sitekeys/${encodeURIComponent(el.dataset.key)}`, { method: 'PATCH',
            body: JSON.stringify({ summaries: !el.dataset.on }) });
          toast('Site key updated', 'success'); await loadTag();
          if (r.forward_secret) showSecret(el.dataset.key, r.forward_secret);
        }
        if (act === 'tl-save') await saveRaw();
        if (act === 'tl-vars') await rawVars();
        if (act === 'rotate-forward' && confirm('Draw a new forward secret? Decoy visitors are attributed to your app until you set the new one there.')) {
          const r = await call(`/v1/agent-detection/sitekeys/${encodeURIComponent(el.dataset.key)}/forward-secret`, { method: 'POST' });
          showSecret(el.dataset.key, r.forward_secret);
        }
        if (act === 'delete-key' && confirm('Delete this site key? Pages using it stop reporting.')) {
          await call(`/v1/agent-detection/sitekeys/${encodeURIComponent(el.dataset.key)}`, { method: 'DELETE' });
          loadTag();
        }
        if (act === 'det-refresh') await refreshDetections(el);
        const rowEl = el.tagName === 'TR' ? el : null;
        if (rowEl && rowEl.hasAttribute('data-ad-open') && /^open-(session|log|client)$/.test(act)) {
          parkDetails(rowEl.parentNode);       // clicked the open row again: close its details
          return;
        }
        if (act === 'open-session') await openSession(el.dataset.shs, false, el);
        if (act === 'open-log') openLog(el.dataset.i, rowEl);
        if (act === 'ex-toggle') { const p = $('ex-panel'); if (p) p.style.display = p.style.display === 'none' ? '' : 'none'; }
        if (act === 'ex-go') await runExport();
        if (act === 'ex-24h') { const now = Math.floor(Date.now() / 1000); await runExport({ from: now - 86400, to: now, recent: true }); }
        if (act === 'open-client') await openClient(el.dataset.cid, false, el);
        if (act === 'cl-more') { st.clOffset = st.clNext || 0; await loadClients(true); }
        if (act === 'save-mode') await saveMode();
        if (act === 'revoke') {
          await call(`/v1/agent-detection/indicators/${encodeURIComponent(el.dataset.id)}/revoke`, { method: 'POST' });
          toast('Revoked; held back for 24 hours', 'success'); loadEnforcement();
        }
        if (act === 'kill' && confirm('Clear every indicator and pause publishing? Your edge stops challenging at its next poll.')) {
          await call('/v1/agent-detection/indicators/clear', { method: 'POST' });
          toast('Cleared and paused', 'success'); await Promise.all([loadEnforcement(), loadStats()]);
        }
        if (act === 'resume') {
          await call('/v1/agent-detection/indicators/resume', { method: 'POST' }); await Promise.all([loadEnforcement(), loadStats()]);
        }
        if (act === 'create-token') {
          const t = await call('/v1/agent-detection/feed-tokens', { method: 'POST',
            body: JSON.stringify({ label: $('token-label').value }) });
          await loadEnforcement();
          $('new-token').innerHTML = `<div class="toast success" style="margin-top:0.5rem;">Copy it now, it is shown once:
            <pre style="white-space:pre-wrap;word-break:break-all;">${esc(t.token)}</pre></div>`;
        }
        if (act === 'save-decoys') await saveDecoys();
        if (act === 'kya-view') { st.kya = el.dataset.v; await loadAgents(); }
        if (act === 'kya-save') await kyaSave();
        if (act === 'kya-clear' && confirm('Remove the agent policy? Your edge goes back to labelling verified agents only.')) {
          await call('/v1/kya/policy', { method: 'DELETE' }); toast('Policy removed', 'success'); await kyaPolicy();
        }
        if (act === 'kya-add') {
          await call('/v1/kya/operators', { method: 'POST', body: JSON.stringify({
            origin: $('kc-origin').value.trim(), name: $('kc-name').value.trim() }) });
          toast('Company added', 'success'); await kyaCompanies();
        }
        if (act === 'kya-remove' && confirm('Stop trusting this company? Its agents read as unverified on your site.')) {
          await call(kyaPath(el.dataset.origin), { method: 'DELETE' }); await kyaCompanies();
        }
        if (act === 'kya-restore') {
          await call('/v1/kya/operators', { method: 'POST', body: JSON.stringify({ origin: el.dataset.origin }) });
          await kyaCompanies();
        }
        if (act === 'nt-save') await saveNotifications();
        if (act === 'nt-test') {
          const r = await call('/v1/agent-detection/notifications/test', { method: 'POST',
            body: JSON.stringify({ channel: el.dataset.ch }) });
          toast(r.ok ? 'Test sent' : `Test not sent: ${r.error}`, r.ok ? 'success' : 'error');
          await loadNotifications();
        }
        if (act === 'reroll-decoys' && confirm('Draw new decoy paths and values? Download the edge rules again afterwards.')) {
          await call('/v1/agent-detection/decoys/reroll', { method: 'POST' }); await loadDecoys();
        }
        if (act === 'edge-rules') {
          const r = await call(`/v1/agent-detection/decoys/edge?format=json&site_key=${encodeURIComponent($('dc-key').value)}`);
          const app = r.app || {};
          const box = $('dc-rules'); box.style.display = '';
          box.textContent = `${r.nginx || ''}\n# Or, if your app forwards the decoys itself (no Nginx or CDN in front):\n` +
            `# set these variables on the app, and "Decoys come through your app" on this site key.\n` +
            `SHIELD_AGD_DECOY_PATHS=${app.SHIELD_AGD_DECOY_PATHS || ''}\nSHIELD_AGD_DECOY_HEADER=${app.SHIELD_AGD_DECOY_HEADER || ''}\n`;
        }
        if (act === 'delete-token' && confirm('Delete this feed token? An edge using it stops getting updates.')) {
          await call(`/v1/agent-detection/feed-tokens/${encodeURIComponent(el.dataset.id)}`, { method: 'DELETE' });
          loadEnforcement();
        }
      } catch (_) { /* toast already shown */ }
    });

    function load() {
      root.querySelectorAll('[data-ad-sec]').forEach(b => b.classList.toggle('primary', b.getAttribute('data-ad-sec') === st.section));
      st.detSeq++; st.clSeq++;                       // a list still loading must not draw over this section
      loadStats();
      const f = { tag: loadTag, detections: loadDetections, fleets: loadFleets, enforcement: loadEnforcement,
                  decoys: loadDecoys, raw: loadRaw, notifications: loadNotifications, agents: loadAgents }[st.section];
      return f().catch(e => {
        if (storeDown(e)) body().innerHTML = `<div class="card" data-ad="store-down">${esc(STORE_DOWN_TEXT)}</div>`;
      });
    }
    return { load };
  }

  window.AgentDetectionUI = { mount, esc };
})();
