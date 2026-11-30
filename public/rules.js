// Rules page: rule library (no-code on/off switches) and custom rules (builder, editor, upload, test).
(function () {
  'use strict';
  var D = JSON.parse(document.getElementById('rdata').textContent);
  var $ = function (s) { return document.querySelector(s); };
  var $$ = function (s) { return Array.prototype.slice.call(document.querySelectorAll(s)); };
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  function api(url, opt) {
    return fetch(url, opt).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok && !j.error) j.error = 'HTTP ' + r.status; return j; });
    }).catch(function (e) { return { error: e.message }; });
  }
  var post = function (u, b) { return api(u, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) }); };
  var ttimer;
  function toast(msg) { var t = $('#ftoast'); t.querySelector('span').textContent = msg; t.classList.add('show'); clearTimeout(ttimer); ttimer = setTimeout(function () { t.classList.remove('show'); }, 2200); }
  function busy(btn, on, label) { if (on) { btn.dataset.html = btn.innerHTML; btn.disabled = true; btn.textContent = label || 'Working…'; } else { btn.disabled = false; btn.innerHTML = btn.dataset.html; } }

  // ---------- tabs ----------
  function showTab(t) {
    $$('.tabbtn').forEach(function (b) { b.classList.toggle('on', b.dataset.tab === t); });
    $$('.tabpane').forEach(function (p) { p.hidden = p.id !== 'tab-' + t; });
    history.replaceState(null, '', location.pathname + location.search + '#' + t);
  }
  $$('.tabbtn').forEach(function (b) { b.onclick = function () { showTab(b.dataset.tab); }; });
  showTab(location.hash === '#custom' ? 'custom' : 'library');

  // ---------- rule library ----------
  var NOTES = {
    seen: 'Every rule that reported something in your scans, from any tool (Semgrep, OSV, Trivy, npm audit, ESLint, Gitleaks, SonarQube). Most frequent first.',
    semgrep: 'All rules of the Semgrep packs every scan runs (p/default and p/secrets), from the Semgrep registry.',
    gitleaks: 'Gitleaks built-in secret rules. Your own Gitleaks rules are added to these.',
    sonarqube: 'Rules of your SonarQube server (Settings → SonarQube). To add SonarQube rules, use its Quality Profiles; here you can ignore them.',
    custom: 'The rules in your custom rule sets (Custom rules tab).',
  };
  var st = { source: 'seen', q: '', severity: '', category: '', language: '', status: '', page: 1 };
  var last = null, qtimer = null;
  $$('.srcbtn').forEach(function (b) {
    b.onclick = function () {
      st.source = b.dataset.src; st.page = 1; st.language = '';
      $$('.srcbtn').forEach(function (x) { x.classList.toggle('on', x === b); });
      load();
    };
  });
  ['q', 'severity', 'category', 'language', 'status'].forEach(function (k) {
    var el = $('#f-' + k);
    el.addEventListener(k === 'q' ? 'input' : 'change', function () { st[k] = el.value; st.page = 1; clearTimeout(qtimer); qtimer = setTimeout(load, k === 'q' ? 250 : 0); });
  });
  $('#f-refresh').onclick = function () { load(true); };

  function row(r, i) {
    var langs = (r.languages || []).filter(Boolean);
    return '<tr class="' + (r.ignored ? 'off' : '') + '"><td><label class="switch" title="' + (r.ignored ? 'Ignored. Click to switch on' : 'On. Click to ignore') + '"><input type="checkbox" data-i="' + i + '"' + (r.ignored ? '' : ' checked') + '><span></span></label></td>' +
      '<td><div class="rid-main">' + esc(r.id) + '</div><div class="hint">' + esc(r.title || '') + (r.set ? ' <span class="tag">' + esc(r.set) + '</span>' : '') + (r.cwe ? ' <span class="tag">' + esc(r.cwe) + '</span>' : '') + '</div></td>' +
      '<td>' + (r.severity ? '<span class="sev s-' + esc(r.severity) + '">' + esc(r.severity) + '</span>' : '<span class="dim">—</span>') + '</td>' +
      '<td>' + (r.category ? '<span class="tag">' + esc(D.cat[r.category] || r.category) + '</span>' : '') + '</td>' +
      '<td>' + langs.slice(0, 4).map(function (l) { return '<span class="tag">' + esc(l) + '</span>'; }).join('') + (langs.length > 4 ? '<span class="dim">+' + (langs.length - 4) + '</span>' : '') + '</td>' +
      '<td class="num">' + (st.source === 'seen' ? '<b>' + r.hits + '</b> <span class="dim">' + esc(r.tool) + '</span>' : '<span class="dim">' + esc(r.tool) + '</span>') + '</td></tr>';
  }

  function load(refresh) {
    var body = $('#lib-body');
    body.innerHTML = '<tr><td colspan="6" class="dim" style="padding:28px;text-align:center">' + (st.source === 'semgrep' || st.source === 'gitleaks' || st.source === 'sonarqube' ? 'Loading the rule list (the first time can take a few seconds)…' : 'Loading…') + '</td></tr>';
    $('#src-note').textContent = (NOTES[st.source] || '') + ' A finding is hidden only when every rule that reported it is off.';
    $('#f-refresh').hidden = !(st.source === 'semgrep' || st.source === 'gitleaks' || st.source === 'sonarqube');
    $('#last-h').textContent = st.source === 'seen' ? 'Findings' : 'Tool';
    var p = new URLSearchParams(st); if (refresh === true) p.set('refresh', '1');
    api('/api/rules/catalog?' + p).then(function (j) {
      if (j.error) { body.innerHTML = '<tr><td colspan="6" style="padding:20px;color:var(--fail)">' + esc(j.error) + '</td></tr>'; $('#lib-sum').textContent = ''; $('#pager').innerHTML = ''; return; }
      last = j;
      var ls = $('#f-language'), cur = st.language;
      ls.innerHTML = '<option value="">All</option>' + j.languages.map(function (l) { return '<option' + (l === cur ? ' selected' : '') + '>' + esc(l) + '</option>'; }).join('');
      $('#lib-sum').innerHTML = '<b>' + j.matched + '</b> of ' + j.total + ' rules' + (j.ignoredCount ? ' · <span style="color:var(--fail)">' + j.ignoredCount + ' ignored</span>' : '');
      $('#bulk-off').disabled = $('#bulk-on').disabled = !j.allIds || !j.matched;
      body.innerHTML = j.rows.length ? j.rows.map(row).join('')
        : '<tr><td colspan="6" class="dim" style="padding:28px;text-align:center">' + (st.source === 'seen' && !j.total ? 'Nothing yet. Rules appear here after a scan reports them.' : st.source === 'custom' && !j.total ? 'No custom rules yet. Add one in the Custom rules tab.' : 'No rules match these filters.') + '</td></tr>';
      body.querySelectorAll('input[data-i]').forEach(function (cb) {
        cb.onchange = function () {
          var r = j.rows[cb.dataset.i], ignore = !cb.checked;
          post('/api/rules/ignore', { ignored: ignore, items: [{ rule: r.id, tool: String(r.tool).split(', ')[0], title: r.title }] }).then(function (res) {
            if (res.error) { alert(res.error); cb.checked = !cb.checked; return; }
            r.ignored = ignore; cb.closest('tr').classList.toggle('off', ignore); $('#st-ignored').textContent = res.ignored;
            toast((ignore ? 'Ignored ' : 'Switched on ') + r.id);
          });
        };
      });
      var pg = $('#pager');
      pg.innerHTML = j.pages > 1 ? '<button class="sec" type="button" id="pg-prev"' + (j.page <= 1 ? ' disabled' : '') + '>‹ Previous</button><span>Page ' + j.page + ' of ' + j.pages + '</span><button class="sec" type="button" id="pg-next"' + (j.page >= j.pages ? ' disabled' : '') + '>Next ›</button>' : '';
      if (j.pages > 1) { $('#pg-prev').onclick = function () { st.page--; load(); }; $('#pg-next').onclick = function () { st.page++; load(); }; }
    });
  }
  function bulk(ignore) {
    if (!last || !last.allIds) return;
    if (!confirm((ignore ? 'Ignore' : 'Switch on') + ' all ' + last.allIds.length + ' matching rules?')) return;
    post('/api/rules/ignore', { ignored: ignore, items: last.allIds }).then(function (res) {
      if (res.error) return alert(res.error);
      $('#st-ignored').textContent = res.ignored; toast((ignore ? 'Ignored ' : 'Switched on ') + last.allIds.length + ' rules'); load();
    });
  }
  $('#bulk-off').onclick = function () { bulk(true); };
  $('#bulk-on').onclick = function () { bulk(false); };
  load();

  // ---------- custom rules ----------
  var mode = 'builder', editing = null;
  var tool = function () { return $('#c-tool').value; };
  function setMode(m) {
    mode = m;
    $$('.modebtn').forEach(function (b) { b.classList.toggle('on', b.dataset.mode === m); });
    $('#m-builder').hidden = m !== 'builder'; $('#m-editor').hidden = m === 'builder'; $('#upload-row').hidden = m !== 'file';
    $('#c-preview').hidden = m !== 'builder';
  }
  function syncTool() {
    var t = tool();
    $$('[data-for]').forEach(function (el) { el.hidden = el.dataset.for !== t; });
    $('#t-lang').parentNode.hidden = t !== 'semgrep';
  }
  $$('.modebtn').forEach(function (b) { b.onclick = function () { setMode(b.dataset.mode); }; });
  $('#c-tool').onchange = syncTool;
  $('#c-template').onclick = function () { $('#c-content').value = D.templates[tool()]; };
  $('#c-file').onchange = function (e) {
    var f = e.target.files[0]; if (!f) return;
    if (f.size > 300000) { alert('The file is larger than 300 KB.'); return; }
    f.text().then(function (t) {
      $('#c-content').value = t;
      if (!$('#c-name').value) $('#c-name').value = f.name.replace(/\.(ya?ml|toml|txt)$/i, '');
      if (/\.toml$/i.test(f.name) || /^\s*\[\[rules\]\]/m.test(t)) $('#c-tool').value = 'gitleaks';
      else if (/\.ya?ml$/i.test(f.name) || /^rules:/m.test(t)) $('#c-tool').value = 'semgrep';
      syncTool();
    });
  };
  // Keep the snippet language in step with the first language picked in the builder
  $('#b-langs').addEventListener('change', function () { var c = $('#b-langs input:checked'); if (c) $('#t-lang').value = c.value; });

  function builder() {
    var v = function (id) { var e = $('#b-' + id); return e ? e.value : ''; };
    if (tool() === 'gitleaks') return { id: v('gid'), message: v('gdesc'), regex: v('gregex'), keywords: v('gkeywords'), entropy: v('gentropy'), path: v('gpath') };
    return { id: v('id'), message: v('message'), severity: v('severity'), category: v('category'),
      languages: $$('#b-langs input:checked').map(function (x) { return x.value; }), matchType: $('input[name=b-match]:checked').value,
      patterns: v('patterns'), notPatterns: v('nots'), include: v('include'), exclude: v('exclude'), fix: v('fix') };
  }
  function fillBuilder(t, b) {
    var set = function (id, val) { var e = $('#b-' + id); if (e) e.value = val == null ? '' : (Array.isArray(val) ? val.join('\n') : val); };
    if (t === 'gitleaks') { set('gid', b.id); set('gdesc', b.message); set('gregex', b.regex); set('gkeywords', b.keywords); set('gentropy', b.entropy); set('gpath', b.path); return; }
    set('id', b.id); set('message', b.message); set('severity', b.severity || 'medium'); set('category', b.category || 'code_smell');
    set('patterns', b.patterns); set('nots', b.notPatterns); set('include', b.include); set('exclude', b.exclude); set('fix', b.fix);
    var langs = [].concat(b.languages || []);
    $$('#b-langs input').forEach(function (x) { x.checked = langs.indexOf(x.value) >= 0; });
    $$('input[name=b-match]').forEach(function (x) { x.checked = x.value === (b.matchType || 'code'); });
  }
  function payload() { return { id: editing, tool: tool(), name: $('#c-name').value, source: mode, content: $('#c-content').value, builder: mode === 'builder' ? builder() : undefined }; }

  function out(html, cls) { $('#t-out').innerHTML = '<div class="result ' + (cls || '') + '">' + html + '</div>'; }
  $('#c-preview').onclick = function () {
    post('/api/rules/build', { tool: tool(), builder: builder() }).then(function (j) {
      if (j.error) return out(esc(j.error), 'bad');
      out('<b>Generated rule</b><pre>' + esc(j.content) + '</pre><div class="hint" style="margin-top:6px">Want to change it by hand? Switch to <b>Write rule</b>; it is copied there.</div>');
      $('#c-content').value = j.content;
    });
  };
  $('#c-test').onclick = function () {
    var btn = $('#c-test'); busy(btn, true, 'Running…');
    out('<span class="dim">Running the rule in ' + (tool() === 'gitleaks' ? 'Gitleaks' : 'Semgrep') + '…</span>');
    post('/api/rules/test', Object.assign(payload(), { sample: $('#t-sample').value, language: $('#t-lang').value })).then(function (j) {
      busy(btn, false);
      if (j.errors && j.errors.length) return out('<b>The rule has a problem</b>' + j.errors.map(function (e) { return '<div class="m">' + esc(e) + '</div>'; }).join(''), 'bad');
      if (!$('#t-sample').value.trim()) return out('<b style="color:var(--pass)">✓ The rule is valid.</b> <span class="dim">Paste a snippet above to see what it matches.</span>', 'ok');
      if (!j.matches.length) return out('<b>✓ The rule is valid, but it matched nothing</b> in this snippet' + (tool() === 'semgrep' ? ' (<span class="mono">' + esc(j.file) + '</span>). Check the language, and any path limits.' : '.'), 'ok');
      out('<b style="color:var(--pass)">✓ ' + j.matches.length + ' match' + (j.matches.length === 1 ? '' : 'es') + '</b>' + j.matches.map(function (m) {
        return '<div class="m"><span class="tag">line ' + esc(m.line) + '</span> <span class="mono" style="color:var(--accent)">' + esc(m.rule) + '</span><div>' + esc(m.message || '') + '</div>' + (m.code ? '<pre>' + esc(m.code) + '</pre>' : '') + '</div>';
      }).join(''), 'ok');
    });
  };
  $('#c-save').onclick = function () {
    var btn = $('#c-save'); busy(btn, true, 'Testing and saving…'); $('#c-msg').textContent = 'The rule is test-run in the tool first; this takes a few seconds.';
    post('/api/rules/custom', payload()).then(function (j) {
      busy(btn, false);
      if (j.error) { $('#c-msg').innerHTML = '<span style="color:var(--fail)">' + esc(j.error) + '</span>'; return; }
      location.href = '/rules?ok=' + encodeURIComponent((editing ? 'Saved ' : 'Added ') + j.name + ': ' + j.rule_ids.length + ' rule(s). It runs on the next scan.') + '#custom';
    });
  };
  function resetForm() {
    editing = null; $('#c-title').textContent = 'New custom rule'; $('#c-cancel').hidden = true; $('#c-name').value = ''; $('#c-content').value = '';
    $('#c-save').lastChild.textContent = 'Test and save'; $('#t-out').innerHTML = ''; $('#c-msg').textContent = ''; $('#c-tool').disabled = false;
  }
  $('#c-cancel').onclick = resetForm;
  $('#c-new').onclick = function () { resetForm(); $('#editor').scrollIntoView({ behavior: 'smooth' }); };

  $$('[data-edit]').forEach(function (b) {
    b.onclick = function () {
      api('/api/rules/custom/' + b.dataset.edit).then(function (r) {
        if (r.error) return alert(r.error);
        editing = r.id; $('#c-title').textContent = 'Edit: ' + r.name; $('#c-cancel').hidden = false;
        $('#c-tool').value = r.tool; syncTool(); $('#c-name').value = r.name; $('#c-content').value = r.content;
        if (r.source === 'builder' && r.builder) { fillBuilder(r.tool, r.builder); setMode('builder'); } else setMode('editor');
        $('#c-save').lastChild.textContent = 'Test and save changes'; $('#t-out').innerHTML = '';
        $('#editor').scrollIntoView({ behavior: 'smooth' });
      });
    };
  });
  $$('[data-del]').forEach(function (b) {
    b.onclick = function () {
      if (!confirm('Delete the rule set "' + b.dataset.name + '"?')) return;
      api('/api/rules/custom/' + b.dataset.del, { method: 'DELETE' }).then(function (j) {
        if (j.error) return alert(j.error);
        location.href = '/rules?ok=' + encodeURIComponent('Rule set deleted.') + '#custom';
      });
    };
  });
  $$('input[data-set]').forEach(function (cb) {
    cb.onchange = function () {
      cb.disabled = true;
      post('/api/rules/custom/' + cb.dataset.set + '/enabled', { enabled: cb.checked }).then(function (j) {
        cb.disabled = false;
        if (j.error) { alert(j.error); cb.checked = !cb.checked; return; }
        cb.closest('.ruleset').classList.toggle('disabled', !cb.checked); toast(cb.checked ? 'Rule set switched on' : 'Rule set switched off');
      });
    };
  });
  setMode('builder'); syncTool();
})();
