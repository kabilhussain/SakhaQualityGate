// Server-rendered pages. Plain template strings; every value from the database or GitHub goes through h().
// Look: a dark "security console" (light theme follows the OS), sidebar navigation, Chakra Petch for
// headings, IBM Plex Sans for text and IBM Plex Mono for code, commits and numbers.

import { ALL_TOOLS } from './scan.mjs';

export const h = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const iso = t => (t ? (String(t).includes('T') ? String(t) : String(t).replace(' ', 'T') + 'Z') : '');
const time = t => (t ? `<time datetime="${h(iso(t))}">${h(iso(t).slice(0, 16).replace('T', ' '))}</time>` : '<span class="dim">—</span>');
const ago = t => (t ? `<time class="ago" datetime="${h(iso(t))}">${h(iso(t).slice(0, 10))}</time>` : '<span class="dim">—</span>');
const short = sha => (sha ? `<code class="sha">${h(String(sha).slice(0, 7))}</code>` : '<span class="dim">—</span>');
const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const CATS = ['vulnerability', 'secret', 'dependency', 'bug', 'code_smell', 'misconfiguration'];
const CAT_LABEL = { vulnerability: 'Vulnerability', secret: 'Secret', dependency: 'Dependency', bug: 'Bug', code_smell: 'Code smell', misconfiguration: 'Misconfig' };

// ---------- icons (24px stroke icons, inline SVG) ----------
const P = {
  shield: '<path d="M12 2.5 4 5.5v6c0 5 3.4 8.7 8 10 4.6-1.3 8-5 8-10v-6z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
  grid: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>',
  sliders: '<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M21.5 20a6.5 6.5 0 0 0-4-6"/>',
  logout: '<path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l5-5-5-5M15 12H3"/>',
  ext: '<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
  branch: '<circle cx="6" cy="5" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="7" r="2"/><path d="M6 7v10M18 9c0 5-7 3-11 8"/>',
  pr: '<circle cx="6" cy="5" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="19" r="2"/><path d="M6 7v10M18 17V9a3 3 0 0 0-3-3h-4M13 3.5 10.5 6 13 8.5"/>',
  sync: '<path d="M20 11a8 8 0 0 0-14.3-4.9L4 8M4 4v4h4M4 13a8 8 0 0 0 14.3 4.9L20 16M20 20v-4h-4"/>',
  download: '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
  play: '<path d="M7 4.5v15l12-7.5z"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  alert: '<path d="M12 3 2 20h20zM12 10v4M12 17.5v.01"/>',
  plug: '<path d="M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4"/>',
  radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12 18.5 5.5"/>',
  gate: '<path d="M4 20V9l8-5.5L20 9v11"/><path d="M9 20v-6h6v6"/>',
  trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M17 6l3 3M14.5 8.5l2 2"/>',
  filter: '<path d="M3 5h18l-7 8v6l-4 2v-8z"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  repo: '<path d="M5 4.5A1.5 1.5 0 0 1 6.5 3H19v15H6.5A1.5 1.5 0 0 0 5 19.5zM5 19.5A1.5 1.5 0 0 0 6.5 21H19M9 7h6"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/>',
  spark: '<path d="M12 3v4M12 17v4M3 12h4M17 12h4M6 6l2.5 2.5M15.5 15.5 18 18M6 18l2.5-2.5M15.5 8.5 18 6"/>',
  rules: '<path d="M4 6h11M4 12h8M4 18h6"/><path d="m14 17 2.5 2.5L21 15"/>',
  upload: '<path d="M12 16V4M7 9l5-5 5 5M5 20h14"/>',
  code: '<path d="m8 7-5 5 5 5M16 7l5 5-5 5M14 4l-4 16"/>',
  wand: '<path d="m4 20 11-11M14 4v3M12.5 5.5h3M19 9v3M17.5 10.5h3M18 3v1.5M17.25 3.75h1.5"/><path d="m13 8 3 3"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16zM13.5 6.5l4 4"/>',
  beaker: '<path d="M9 3h6M10 3v6L4.5 18.5A1.7 1.7 0 0 0 6 21h12a1.7 1.7 0 0 0 1.5-2.5L14 9V3"/><path d="M7 15h10"/>',
  term: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
};
const icon = (name, cls = '') => `<svg class="i ${cls}" viewBox="0 0 24 24" aria-hidden="true">${P[name] || ''}</svg>`;

export function verdictBadge(scan) {
  if (!scan) return '<span class="pill ghost">never scanned</span>';
  if (scan.status === 'queued') return `<span class="pill ghost">${icon('clock')}queued</span>`;
  if (scan.status === 'running') return '<span class="pill run"><span class="pulse"></span>scanning</span>';
  if (scan.status === 'cancelled') return '<span class="pill ghost">cancelled</span>';
  const v = scan.verdict || 'incomplete';
  const ic = { pass: 'check', fail: 'x', incomplete: 'alert' }[v] || 'alert';
  return `<span class="pill ${h(v)}">${icon(ic)}${h(v)}${scan.informational ? '<em>info</em>' : ''}</span>`;
}

// Stacked bar of findings by severity
function sevBar(by = {}, { legend = false } = {}) {
  const total = SEVS.reduce((n, s) => n + (by[s] || 0), 0);
  if (!total) return `<div class="sevbar none"><span style="width:100%"></span></div>${legend ? '<div class="legend dim">No findings</div>' : ''}`;
  const seg = SEVS.filter(s => by[s]).map(s => `<span class="s-${s}" style="width:${(by[s] / total) * 100}%" title="${by[s]} ${s}"></span>`).join('');
  const leg = legend ? `<div class="legend">${SEVS.filter(s => by[s]).map(s => `<span><i class="dot s-${s}"></i>${by[s]} ${s}</span>`).join('')}</div>` : '';
  return `<div class="sevbar">${seg}</div>${leg}`;
}

const FONTS = '<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700&family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">';

const CSS = `
:root{
  --bg:#07090d;--bg2:#0b0f15;--panel:#0f141c;--panel2:#131a24;--raise:#18212d;--line:#1d2633;--line2:#283444;
  --text:#e6edf5;--soft:#a9b6c6;--dim:#6b7a8d;--accent:#36d6c3;--accent2:#5aa9ff;--accentink:#03241f;
  --pass:#34d399;--passbg:rgba(52,211,153,.12);--fail:#ff5d6c;--failbg:rgba(255,93,108,.12);--inc:#f6b73c;--incbg:rgba(246,183,60,.12);--runbg:rgba(90,169,255,.13);
  --s-critical:#ff3d5a;--s-high:#ff7a45;--s-medium:#f6b73c;--s-low:#5aa9ff;--s-info:#5b6b80;
  --shadow:0 1px 0 rgba(255,255,255,.03) inset,0 10px 30px -12px rgba(0,0,0,.6);
  --grid:rgba(120,150,190,.05);--glow:rgba(54,214,195,.10);
  --display:'Chakra Petch',ui-sans-serif,sans-serif;--sans:'IBM Plex Sans',ui-sans-serif,system-ui,sans-serif;--mono:'IBM Plex Mono',ui-monospace,monospace;
  color-scheme:dark;
}
@media (prefers-color-scheme:light){:root{
  --bg:#eef1f5;--bg2:#e7ebf1;--panel:#ffffff;--panel2:#f7f9fb;--raise:#eef2f6;--line:#dfe4eb;--line2:#cfd6df;
  --text:#0d1520;--soft:#3d4b5c;--dim:#738196;--accent:#0f9f8f;--accent2:#2f6fd6;--accentink:#ffffff;
  --pass:#0f8a5f;--passbg:#e2f5ec;--fail:#d42a3f;--failbg:#fde7ea;--inc:#a86a00;--incbg:#fdf0d6;--runbg:#e3edfc;
  --s-critical:#d4203f;--s-high:#e8622a;--s-medium:#d99a1c;--s-low:#3f82e0;--s-info:#9aa6b6;
  --shadow:0 1px 2px rgba(16,24,40,.05),0 8px 24px -14px rgba(16,24,40,.18);--grid:rgba(30,60,100,.045);--glow:rgba(15,159,143,.08);
  color-scheme:light;
}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--text);font:14.5px/1.55 var(--sans);-webkit-font-smoothing:antialiased;min-height:100vh}
body::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;
  background:radial-gradient(900px 500px at 85% -10%,var(--glow),transparent 60%),radial-gradient(700px 400px at -10% 110%,rgba(90,169,255,.06),transparent 60%),
  linear-gradient(var(--grid) 1px,transparent 1px) 0 0/32px 32px,linear-gradient(90deg,var(--grid) 1px,transparent 1px) 0 0/32px 32px}
a{color:var(--accent);text-decoration:none}a:hover{color:var(--text)}
.i{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none;vertical-align:-3px}
.dim{color:var(--dim)}.soft{color:var(--soft)}
code,.mono{font-family:var(--mono);font-size:12.5px}code{background:var(--raise);border:1px solid var(--line);padding:1px 6px;border-radius:5px;color:var(--soft)}
code.sha{color:var(--accent2);background:transparent;border-color:var(--line2)}

/* shell */
.app{position:relative;z-index:1;display:grid;grid-template-columns:248px 1fr;min-height:100vh}
.side{position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:6px;padding:20px 14px;border-right:1px solid var(--line);background:linear-gradient(180deg,var(--bg2),var(--bg));}
.brand{display:flex;gap:11px;align-items:center;padding:4px 8px 22px;color:var(--text)}
.brand .mark{width:36px;height:36px;border-radius:10px;display:grid;place-items:center;color:var(--accentink);background:linear-gradient(135deg,var(--accent),var(--accent2));box-shadow:0 0 0 1px rgba(255,255,255,.08) inset,0 8px 22px -8px var(--accent)}
.brand .mark .i{width:20px;height:20px;stroke-width:2.2}
.brand b{font:700 15px/1.1 var(--display);letter-spacing:.02em;display:block}.brand small{font:500 10.5px var(--mono);color:var(--dim);letter-spacing:.14em;text-transform:uppercase}
.navlabel{font:600 10.5px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--dim);padding:10px 10px 6px}
.nav a{display:flex;gap:11px;align-items:center;padding:9px 11px;border-radius:9px;color:var(--soft);font-weight:500;position:relative}
.nav a:hover{background:var(--panel2);color:var(--text)}
.nav a.on{background:var(--panel2);color:var(--text);box-shadow:0 0 0 1px var(--line) inset}
.nav a.on::before{content:"";position:absolute;left:-14px;top:9px;bottom:9px;width:3px;border-radius:0 3px 3px 0;background:var(--accent)}
.nav a.on .i{color:var(--accent)}
.side .foot{margin-top:auto;border-top:1px solid var(--line);padding-top:14px;display:flex;align-items:center;gap:10px}
.avatar{width:32px;height:32px;border-radius:50%;display:grid;place-items:center;font:700 13px var(--display);background:var(--raise);color:var(--accent);box-shadow:0 0 0 1px var(--line2) inset;text-transform:uppercase}
.side .who{flex:1;min-width:0}.side .who b{display:block;font-size:13px;overflow:hidden;text-overflow:ellipsis}.side .who span{font-size:11.5px;color:var(--dim)}
.iconbtn{background:transparent;border:1px solid var(--line);color:var(--soft);width:32px;height:32px;border-radius:8px;display:grid;place-items:center;cursor:pointer;padding:0}
.iconbtn:hover{color:var(--fail);border-color:var(--line2)}
.queue{margin:10px 4px 0;padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:var(--panel);font-size:12px;color:var(--soft);display:flex;gap:9px;align-items:center}
main{min-width:0;padding:34px 40px 80px;max-width:1320px;width:100%}

/* page head */
.head{display:flex;gap:20px;align-items:flex-end;justify-content:space-between;flex-wrap:wrap;margin-bottom:26px;animation:rise .45s ease both}
.eyebrow{font:600 11px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--accent);display:flex;gap:8px;align-items:center;margin-bottom:8px}
.eyebrow a{color:var(--accent);display:inline-flex;gap:8px;align-items:center}.eyebrow .sep{color:var(--dim)}
h1{font:700 30px/1.1 var(--display);letter-spacing:.005em;margin:0}
h2{font:600 17px/1.2 var(--display);letter-spacing:.02em;margin:0;display:flex;align-items:center;gap:10px}
h2 .count{font:500 12px var(--mono);color:var(--dim);background:var(--raise);padding:2px 8px;border-radius:99px}
.lede{color:var(--soft);margin:8px 0 0;max-width:720px}
.meta{display:flex;gap:16px;flex-wrap:wrap;color:var(--soft);font-size:13px;margin-top:10px}.meta span{display:inline-flex;gap:6px;align-items:center}
.actions{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.section{margin-top:34px;animation:rise .5s ease both}.section>.sechead{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:12px;flex-wrap:wrap}

/* panels */
.panel{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow);padding:22px;position:relative}
.panel+.panel{margin-top:16px}
.panel .ptitle{display:flex;gap:12px;align-items:center;margin-bottom:6px}
.panel .ptitle .pic{width:34px;height:34px;border-radius:9px;display:grid;place-items:center;background:var(--raise);color:var(--accent);box-shadow:0 0 0 1px var(--line2) inset}
.panel .ptitle .pic .i{width:18px;height:18px}
.panel .pdesc{color:var(--soft);margin:0 0 16px;font-size:13.5px}
.tokenbox{margin-top:14px;border-top:1px dashed var(--line2);padding-top:12px}
.tokenbox>summary{cursor:pointer;display:inline-flex;gap:8px;align-items:center;color:var(--soft);font-weight:600;font-size:13.5px;list-style:none}
.tokenbox>summary::-webkit-details-marker{display:none}.tokenbox>summary:hover{color:var(--text)}.tokenbox>summary .i{color:var(--accent)}
.addrepo{margin-bottom:22px;background:linear-gradient(120deg,color-mix(in srgb,var(--accent) 8%,var(--panel)),var(--panel) 60%)}
.statrow{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-bottom:26px}
.stat{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--line);border-radius:14px;padding:16px 18px;box-shadow:var(--shadow);position:relative;overflow:hidden;animation:rise .5s ease both}
.stat:nth-child(2){animation-delay:.05s}.stat:nth-child(3){animation-delay:.1s}.stat:nth-child(4){animation-delay:.15s}.stat:nth-child(5){animation-delay:.2s}.stat:nth-child(6){animation-delay:.25s}.stat:nth-child(7){animation-delay:.3s}
.stat .k{font:600 10.5px var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--dim)}
.stat .v{font:600 30px/1.1 var(--display);margin-top:6px;font-variant-numeric:tabular-nums}
.stat .n{font-size:12px;color:var(--soft);margin-top:2px}
.stat::after{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--tone,transparent)}
.tone-pass{--tone:var(--pass)}.tone-fail{--tone:var(--fail)}.tone-inc{--tone:var(--inc)}.tone-acc{--tone:var(--accent)}
.s-critical{--tone:var(--s-critical)}.s-high{--tone:var(--s-high)}.s-medium{--tone:var(--s-medium)}.s-low{--tone:var(--s-low)}.s-info{--tone:var(--s-info)}

/* tables */
.tablewrap{border:1px solid var(--line);border-radius:14px;overflow:auto;background:var(--panel);box-shadow:var(--shadow)}
table{width:100%;border-collapse:collapse}
th{font:600 10.5px var(--mono);letter-spacing:.13em;text-transform:uppercase;color:var(--dim);text-align:left;padding:12px 16px;background:var(--panel2);border-bottom:1px solid var(--line);white-space:nowrap;position:sticky;top:0}
td{padding:13px 16px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr{transition:background .15s}tbody tr:hover{background:var(--panel2)}tr:last-child td{border-bottom:0}
td.num{font-family:var(--mono);font-variant-numeric:tabular-nums;white-space:nowrap}
.repo{display:flex;gap:12px;align-items:center}.repo .ri{width:34px;height:34px;border-radius:9px;display:grid;place-items:center;background:var(--raise);color:var(--soft);box-shadow:0 0 0 1px var(--line) inset;flex:none}
.repo b{color:var(--text);font-weight:600}.repo small{display:block;color:var(--dim);font-size:12px}
a.rowlink{color:inherit}a.rowlink:hover b{color:var(--accent)}

/* pills, chips */
.pill{display:inline-flex;gap:6px;align-items:center;padding:3px 10px 3px 8px;border-radius:99px;font:600 11.5px var(--mono);letter-spacing:.04em;text-transform:uppercase;white-space:nowrap;border:1px solid transparent}
.pill .i{width:13px;height:13px;stroke-width:2.4}.pill em{font-style:normal;opacity:.7;text-transform:lowercase;margin-left:2px}
.pill.pass{background:var(--passbg);color:var(--pass);border-color:color-mix(in srgb,var(--pass) 25%,transparent)}
.pill.fail{background:var(--failbg);color:var(--fail);border-color:color-mix(in srgb,var(--fail) 25%,transparent)}
.pill.incomplete{background:var(--incbg);color:var(--inc);border-color:color-mix(in srgb,var(--inc) 25%,transparent)}
.pill.run{background:var(--runbg);color:var(--accent2);border-color:color-mix(in srgb,var(--accent2) 25%,transparent)}
.pill.ghost{background:var(--raise);color:var(--dim);border-color:var(--line)}
.pulse{width:7px;height:7px;border-radius:50%;background:currentColor;box-shadow:0 0 0 0 currentColor;animation:pulse 1.4s infinite}
.sev{display:inline-flex;align-items:center;gap:7px;font:600 11.5px var(--mono);text-transform:uppercase;letter-spacing:.05em;color:var(--tone)}
.sev::before{content:"";width:8px;height:8px;border-radius:2px;background:var(--tone);box-shadow:0 0 10px -1px var(--tone)}
.tag{display:inline-block;font:500 11px var(--mono);padding:2px 7px;border-radius:5px;background:var(--raise);color:var(--soft);border:1px solid var(--line);margin:0 4px 4px 0;white-space:nowrap}
.newtag{font:700 10px var(--mono);letter-spacing:.1em;color:var(--fail);background:var(--failbg);padding:2px 7px;border-radius:5px;text-transform:uppercase}
.sevbar{display:flex;height:6px;border-radius:99px;overflow:hidden;background:var(--raise);min-width:120px;gap:2px}
.sevbar span{display:block;background:var(--tone)}.sevbar.none span{background:var(--raise)}
.legend{display:flex;gap:12px;flex-wrap:wrap;font-size:11.5px;color:var(--soft);margin-top:7px;font-family:var(--mono)}.legend span{display:inline-flex;gap:5px;align-items:center}
.dot{width:7px;height:7px;border-radius:2px;background:var(--tone);display:inline-block}

/* buttons, forms */
.btn,button{display:inline-flex;gap:8px;align-items:center;justify-content:center;background:linear-gradient(135deg,var(--accent),color-mix(in srgb,var(--accent) 70%,var(--accent2)));color:var(--accentink);border:0;border-radius:9px;padding:9px 16px;font:600 13.5px var(--sans);cursor:pointer;white-space:nowrap;box-shadow:0 6px 18px -8px var(--accent);transition:transform .12s,filter .12s}
.btn:hover,button:hover{filter:brightness(1.08);color:var(--accentink);transform:translateY(-1px)}
.btn.sec,button.sec{background:var(--raise);color:var(--text);box-shadow:0 0 0 1px var(--line2) inset}.btn.sec:hover,button.sec:hover{color:var(--text);background:var(--panel2)}
button.danger{background:var(--failbg);color:var(--fail);box-shadow:0 0 0 1px color-mix(in srgb,var(--fail) 35%,transparent) inset}button.danger:hover{color:var(--fail)}
button:disabled{opacity:.45;cursor:not-allowed;transform:none}
input,select,textarea{font:14px var(--sans);color:var(--text);background:var(--bg2);border:1px solid var(--line2);border-radius:9px;padding:9px 12px;max-width:100%;transition:border-color .15s,box-shadow .15s}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px color-mix(in srgb,var(--accent) 20%,transparent)}
input[type=file]{padding:6px;font-size:12.5px;background:transparent;border-style:dashed}
input[type=checkbox]{accent-color:var(--accent);width:16px;height:16px;padding:0}
textarea{width:100%;font:12.5px/1.5 var(--mono);resize:vertical}
.field{margin-bottom:16px}.field>label{display:flex;gap:10px;align-items:center;font-weight:600;font-size:13px;margin-bottom:6px}
.field .hint{margin-top:6px}.w-md{width:440px}.w-sm{width:220px}
.hint{color:var(--dim);font-size:12.5px;margin:0}
.state{font:600 10.5px var(--mono);letter-spacing:.08em;text-transform:uppercase;padding:2px 7px;border-radius:5px}
.state.on{color:var(--pass);background:var(--passbg)}.state.off{color:var(--dim);background:var(--raise)}
.checks{display:flex;flex-wrap:wrap;gap:8px}
.check{display:inline-flex;gap:8px;align-items:center;padding:8px 12px;border:1px solid var(--line2);border-radius:9px;background:var(--bg2);cursor:pointer;font:500 13px var(--mono);user-select:none}
.check:has(input:checked){border-color:color-mix(in srgb,var(--accent) 55%,transparent);background:color-mix(in srgb,var(--accent) 9%,var(--bg2))}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end}.row>*{margin:0}
.filters{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;padding:14px;border:1px solid var(--line);border-radius:14px;background:var(--panel);margin-bottom:12px}
.filters label.l{display:block;font:600 10.5px var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--dim);margin-bottom:5px}
.filters select{min-width:150px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}

/* flash */
.toast{display:flex;gap:10px;align-items:flex-start;padding:12px 16px;border-radius:11px;margin-bottom:22px;border:1px solid;animation:rise .35s ease both;font-weight:500}
.toast.ok{background:var(--passbg);color:var(--pass);border-color:color-mix(in srgb,var(--pass) 30%,transparent)}
.toast.err{background:var(--failbg);color:var(--fail);border-color:color-mix(in srgb,var(--fail) 30%,transparent)}
.toast .i{margin-top:2px}

/* verdict hero */
.hero{display:grid;grid-template-columns:auto 1fr auto;gap:24px;align-items:center;padding:26px;border-radius:16px;border:1px solid var(--line);position:relative;overflow:hidden;
  background:linear-gradient(120deg,color-mix(in srgb,var(--tone) 14%,var(--panel)) 0%,var(--panel) 55%);box-shadow:var(--shadow);animation:rise .45s ease both}
.hero>*{position:relative;z-index:1}
.hero::before{content:"";position:absolute;left:-70px;top:-70px;width:240px;height:240px;z-index:0;border-radius:50%;border:1px solid color-mix(in srgb,var(--tone) 25%,transparent);box-shadow:0 0 0 40px color-mix(in srgb,var(--tone) 4%,transparent),0 0 0 80px color-mix(in srgb,var(--tone) 3%,transparent)}
.hero.v-pass{--tone:var(--pass)}.hero.v-fail{--tone:var(--fail)}.hero.v-incomplete{--tone:var(--inc)}.hero.v-run{--tone:var(--accent2)}
.hero .orb{width:72px;height:72px;border-radius:20px;display:grid;place-items:center;color:var(--tone);background:color-mix(in srgb,var(--tone) 14%,transparent);box-shadow:0 0 0 1px color-mix(in srgb,var(--tone) 35%,transparent) inset,0 0 40px -6px color-mix(in srgb,var(--tone) 50%,transparent)}
.hero .orb .i{width:34px;height:34px;stroke-width:2.2}
.hero .vk{font:600 11px var(--mono);letter-spacing:.18em;text-transform:uppercase;color:var(--tone)}
.hero .vt{font:700 24px/1.2 var(--display);margin-top:4px}
.hero .vs{color:var(--soft);margin-top:6px;font-size:13.5px}
.hero .side-stats{display:flex;gap:26px;position:relative}
.hero .side-stats div{text-align:right}.hero .side-stats b{display:block;font:600 26px/1 var(--display);font-variant-numeric:tabular-nums}.hero .side-stats span{font:600 10.5px var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--dim)}
.rules{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px;margin-top:16px}
.rule{display:flex;gap:12px;align-items:center;padding:14px 16px;border-radius:12px;border:1px solid var(--line);background:var(--panel);animation:rise .5s ease both}
.rule .ri{width:30px;height:30px;border-radius:8px;display:grid;place-items:center;flex:none}
.rule.ok .ri{background:var(--passbg);color:var(--pass)}.rule.bad .ri{background:var(--failbg);color:var(--fail)}.rule.bad{border-color:color-mix(in srgb,var(--fail) 35%,transparent)}
.rule b{font-weight:600;font-size:13.5px;display:block}.rule span{font:12px var(--mono);color:var(--dim)}
.rule.bad span{color:var(--fail)}

/* tool status */
.tstat{display:inline-flex;gap:7px;align-items:center;font:600 11.5px var(--mono);text-transform:uppercase;letter-spacing:.05em}
.tstat::before{content:"";width:8px;height:8px;border-radius:50%;background:currentColor;box-shadow:0 0 8px currentColor}
.tstat.ok{color:var(--pass)}.tstat.err{color:var(--fail)}
.finding .msg{color:var(--text)}.finding .fix{margin-top:8px;padding:8px 11px;border-left:2px solid var(--accent);background:color-mix(in srgb,var(--accent) 7%,transparent);border-radius:0 7px 7px 0;font-size:13px;color:var(--soft)}
.finding .fix b{color:var(--accent);font:600 10.5px var(--mono);letter-spacing:.12em;text-transform:uppercase;margin-right:6px}
.finding .rid{font:11.5px var(--mono);color:var(--dim);margin-top:6px;word-break:break-all}
.where{font:12.5px var(--mono);color:var(--soft);word-break:break-all}

/* progress */
.scanline{height:3px;border-radius:99px;background:var(--raise);overflow:hidden;margin:18px 0 0;position:relative}
.scanline::after{content:"";position:absolute;inset:0;width:35%;background:linear-gradient(90deg,transparent,var(--accent2),var(--accent),transparent);animation:sweep 1.6s ease-in-out infinite}
.toolchips{display:flex;flex-wrap:wrap;gap:8px;margin-top:18px}
.tchip{display:inline-flex;gap:8px;align-items:center;padding:7px 12px;border-radius:9px;border:1px solid var(--line2);background:var(--bg2);font:500 12.5px var(--mono);color:var(--dim)}
.tchip i{width:8px;height:8px;border-radius:50%;background:var(--line2)}
.tchip.run{color:var(--accent2);border-color:color-mix(in srgb,var(--accent2) 45%,transparent)}.tchip.run i{background:var(--accent2);animation:pulse 1.2s infinite}
.tchip.wait{opacity:.6}.tchip.done{color:var(--pass)}.tchip.done i{background:var(--pass)}.tchip.fail{color:var(--fail)}.tchip.fail i{background:var(--fail)}
.term{margin-top:18px;border:1px solid var(--line);border-radius:12px;overflow:hidden;background:#05070a}
.term .bar{display:flex;gap:7px;align-items:center;padding:9px 14px;border-bottom:1px solid #141b25;background:#0a0e14;font:600 10.5px var(--mono);letter-spacing:.14em;color:#6b7a8d;text-transform:uppercase}
.term .bar i{width:9px;height:9px;border-radius:50%;background:#1f2937}.term .bar i:nth-child(1){background:#ff5d6c}.term .bar i:nth-child(2){background:#f6b73c}.term .bar i:nth-child(3){background:#34d399}
.term .bar span{margin-left:8px}
.term pre{margin:0;padding:14px 16px;max-height:420px;overflow:auto;font:12px/1.65 var(--mono);color:#b9c6d6;white-space:pre-wrap;word-break:break-all}
details.log>summary{cursor:pointer;color:var(--soft);font-weight:500;display:inline-flex;gap:8px;align-items:center;list-style:none}
details.log>summary::-webkit-details-marker{display:none}

/* settings */
.settings{display:grid;grid-template-columns:200px 1fr;gap:28px;align-items:start}
.toc{position:sticky;top:24px;display:flex;flex-direction:column;gap:2px}
.toc a{color:var(--soft);padding:7px 12px;border-radius:8px;font-size:13.5px;display:flex;gap:9px;align-items:center}.toc a:hover{background:var(--panel2);color:var(--text)}
.panel[id]{scroll-margin-top:24px}
.connected{display:flex;gap:14px;align-items:center;padding:14px 16px;border-radius:12px;background:var(--passbg);border:1px solid color-mix(in srgb,var(--pass) 28%,transparent);margin-bottom:18px}
.connected .ci{width:36px;height:36px;border-radius:10px;display:grid;place-items:center;background:color-mix(in srgb,var(--pass) 18%,transparent);color:var(--pass)}
.connected b{display:block}.connected span{font-size:12.5px;color:var(--soft)}
.guide{border:1px solid var(--line);border-radius:12px;background:var(--bg2);margin:0 0 20px}
.guide>summary{cursor:pointer;padding:14px 16px;font-weight:600;display:flex;gap:10px;align-items:center;list-style:none}
.guide>summary::-webkit-details-marker{display:none}.guide>summary::after{content:"+";margin-left:auto;font:500 18px var(--mono);color:var(--dim)}.guide[open]>summary::after{content:"–"}
.steps{list-style:none;margin:0;padding:4px 18px 8px 18px;counter-reset:step}
.steps li{position:relative;padding:0 0 22px 46px;counter-increment:step}
.steps li::before{content:counter(step,decimal-leading-zero);position:absolute;left:0;top:-2px;width:30px;height:30px;border-radius:9px;display:grid;place-items:center;font:600 12px var(--mono);color:var(--accent);background:color-mix(in srgb,var(--accent) 11%,transparent);box-shadow:0 0 0 1px color-mix(in srgb,var(--accent) 30%,transparent) inset}
.steps li::after{content:"";position:absolute;left:15px;top:34px;bottom:4px;width:1px;background:var(--line2)}
.steps li:last-child::after{display:none}
.steps li>b:first-child{font-family:var(--display);font-size:15px;letter-spacing:.01em}
.steps p{margin:6px 0 0;color:var(--soft);font-size:13.5px}.steps .hint{margin-top:6px}
.secretbox{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px}
.secretbox code{padding:8px 12px;min-width:260px;font-size:12.5px;color:var(--accent);word-break:break-all}
.helpline{padding:12px 16px;border-top:1px solid var(--line);font-size:12.5px;color:var(--dim)}

/* auth */
.auth{position:relative;z-index:1;min-height:100vh;display:grid;grid-template-columns:1.1fr 1fr}
.auth .art{padding:56px;display:flex;flex-direction:column;justify-content:space-between;border-right:1px solid var(--line);background:radial-gradient(600px 400px at 30% 40%,var(--glow),transparent 70%);overflow:hidden;position:relative}
.auth .art h2{font:700 44px/1.05 var(--display);display:block;max-width:520px}.auth .art h2 em{font-style:normal;color:var(--accent)}
.auth .art p{color:var(--soft);max-width:460px;font-size:15px}
.auth .feat{display:grid;gap:12px;margin-top:28px}.auth .feat div{display:flex;gap:12px;align-items:center;color:var(--soft)}
.auth .feat .i{color:var(--accent);width:18px;height:18px}
.rings{position:absolute;right:-160px;bottom:-160px;width:520px;height:520px;border-radius:50%;border:1px solid var(--line2);box-shadow:0 0 0 60px rgba(54,214,195,.025),0 0 0 120px rgba(54,214,195,.02);opacity:.8}
.rings::after{content:"";position:absolute;inset:50% 50% auto auto;width:260px;height:1px;background:linear-gradient(90deg,var(--accent),transparent);transform-origin:right;animation:radar 6s linear infinite}
.auth .formside{display:grid;place-items:center;padding:40px}
.auth .card{width:100%;max-width:380px;animation:rise .5s ease both}
.auth .card h1{font-size:26px}.auth .card .lede{margin-bottom:26px}
.auth .card input{width:100%}.auth .card button{width:100%;padding:11px;margin-top:6px}

.empty{display:grid;place-items:center;text-align:center;padding:48px 20px;border:1px dashed var(--line2);border-radius:14px;color:var(--soft);background:var(--panel)}
.empty .ei{width:52px;height:52px;border-radius:14px;display:grid;place-items:center;background:var(--raise);color:var(--accent);margin-bottom:14px}.empty .ei .i{width:24px;height:24px}
.empty b{font:600 16px var(--display);color:var(--text);display:block;margin-bottom:4px}

/* rules page */
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin-bottom:22px}
.tabbtn{background:transparent;box-shadow:none;color:var(--soft);border-radius:0;padding:11px 16px;border-bottom:2px solid transparent;margin-bottom:-1px;font-weight:600}
.tabbtn:hover{color:var(--text);transform:none;filter:none;background:transparent}.tabbtn.on{color:var(--text);border-bottom-color:var(--accent)}.tabbtn.on .i{color:var(--accent)}
.tabbtn .count{font:500 11px var(--mono);background:var(--raise);color:var(--dim);padding:1px 7px;border-radius:99px;margin-left:2px}
.seg{display:inline-flex;gap:3px;padding:4px;border-radius:11px;background:var(--bg2);border:1px solid var(--line);flex-wrap:wrap}
.seg button{background:transparent;box-shadow:none;color:var(--soft);padding:7px 13px;border-radius:8px;font-weight:600;font-size:13px}
.seg button:hover{transform:none;filter:none;color:var(--text);background:var(--panel2)}
.seg button.on{background:var(--panel);color:var(--text);box-shadow:0 0 0 1px var(--line2) inset,0 2px 8px -4px rgba(0,0,0,.4)}
.seg button.on .i{color:var(--accent)}
.switch{position:relative;display:inline-block;width:38px;height:22px;flex:none;cursor:pointer}
.switch input{position:absolute;opacity:0;width:0;height:0}
.switch span{position:absolute;inset:0;border-radius:99px;background:var(--line2);transition:background .18s}
.switch span::after{content:"";position:absolute;left:3px;top:3px;width:16px;height:16px;border-radius:50%;background:#fff;transition:transform .18s;box-shadow:0 1px 3px rgba(0,0,0,.35)}
.switch input:checked+span{background:var(--accent)}.switch input:checked+span::after{transform:translateX(16px)}
.switch input:focus-visible+span{box-shadow:0 0 0 3px color-mix(in srgb,var(--accent) 30%,transparent)}
tr.off td{opacity:.5}tr.off td:first-child{opacity:1}tr.off .rid-main{text-decoration:line-through;text-decoration-color:var(--dim)}
.rid-main{font:500 12.5px var(--mono);color:var(--text);word-break:break-all}
.bulk{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:0 0 12px}.bulk .sum{color:var(--soft);font-size:13px;margin-right:auto}
.pager{display:flex;gap:8px;align-items:center;justify-content:flex-end;margin-top:12px;color:var(--soft);font-size:13px}
.floattoast{position:fixed;right:24px;bottom:24px;z-index:50;padding:11px 16px;border-radius:10px;background:var(--panel);border:1px solid var(--line2);box-shadow:var(--shadow);font-size:13px;display:flex;gap:8px;align-items:center;opacity:0;transform:translateY(8px);transition:.2s;pointer-events:none}
.floattoast.show{opacity:1;transform:none}.floattoast .i{color:var(--accent)}
.setlist{display:grid;gap:12px}
.ruleset{display:grid;grid-template-columns:auto 1fr auto;gap:16px;align-items:center;padding:16px 18px;border:1px solid var(--line);border-radius:13px;background:linear-gradient(180deg,var(--panel),var(--panel2));box-shadow:var(--shadow)}
.ruleset.disabled{opacity:.6}.ruleset b{font-weight:600}.ruleset .ids{margin-top:6px}
.builder{display:grid;grid-template-columns:1fr 1fr;gap:4px 18px}.builder .full{grid-column:1/-1}
.builder .field input:not([type=checkbox]):not([type=radio]),.builder .field select,.builder .field textarea{width:100%}
.langs{display:flex;flex-wrap:wrap;gap:6px;max-height:150px;overflow:auto;padding:2px}
.langs .check{padding:5px 10px;font-size:12px}
.radios{display:flex;gap:8px;flex-wrap:wrap}
.split{display:grid;grid-template-columns:1.15fr 1fr;gap:18px;align-items:start}
.result{margin-top:12px;border-radius:11px;border:1px solid var(--line);background:var(--bg2);padding:12px 14px;font-size:13px}
.result.ok{border-color:color-mix(in srgb,var(--pass) 35%,transparent)}.result.bad{border-color:color-mix(in srgb,var(--fail) 35%,transparent);color:var(--fail)}
.result .m{padding:8px 0;border-top:1px solid var(--line)}.result .m:first-of-type{border-top:0}
.result pre{margin:6px 0 0;padding:8px 10px;background:var(--raise);border-radius:7px;font:12px var(--mono);white-space:pre-wrap;color:var(--soft)}
.cheat{font-size:12.5px;color:var(--soft);border:1px solid var(--line);border-radius:11px;padding:12px 14px;background:var(--bg2);margin-top:12px}
.cheat code{font-size:11.5px}.cheat div{margin:3px 0}
@media (max-width:980px){.builder,.split{grid-template-columns:1fr}.ruleset{grid-template-columns:auto 1fr}.ruleset .acts{grid-column:1/-1}}
@keyframes rise{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
@keyframes pulse{0%{box-shadow:0 0 0 0 color-mix(in srgb,currentColor 60%,transparent)}70%{box-shadow:0 0 0 7px transparent}100%{box-shadow:0 0 0 0 transparent}}
@keyframes sweep{0%{transform:translateX(-100%)}100%{transform:translateX(300%)}}
@keyframes radar{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
@media (max-width:980px){.app{grid-template-columns:1fr}.side{position:static;height:auto;flex-direction:row;flex-wrap:wrap;align-items:center;padding:12px 16px}
  .brand{padding:0 8px 0 0}.navlabel,.queue{display:none}.nav{display:flex;gap:4px}.nav a.on::before{display:none}.side .foot{margin:0 0 0 auto;border:0;padding:0}
  main{padding:24px 16px 60px}.settings{grid-template-columns:1fr}.toc{display:none}.hero{grid-template-columns:auto 1fr}.hero .side-stats{grid-column:1/-1}
  .auth{grid-template-columns:1fr}.auth .art{display:none}.grid2{grid-template-columns:1fr}.w-md{width:100%}}
`;

const TIME_JS = `(()=>{const rtf=new Intl.RelativeTimeFormat(undefined,{numeric:'auto'});
document.querySelectorAll('time[datetime]').forEach(t=>{const d=new Date(t.getAttribute('datetime'));if(isNaN(d))return;
 t.title=d.toLocaleString();if(t.classList.contains('ago')){const s=(d-Date.now())/1000,a=Math.abs(s);
 t.textContent=a<60?rtf.format(Math.round(s),'second'):a<3600?rtf.format(Math.round(s/60),'minute'):a<86400?rtf.format(Math.round(s/3600),'hour'):a<2592000?rtf.format(Math.round(s/86400),'day'):d.toLocaleDateString()}
 else t.textContent=d.toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'})})})();`;

const doc = (title, inner) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${h(title)} · Sakha Quality Gate</title>${FONTS}<style>${CSS}</style>
<link rel="icon" href="data:image/svg+xml,${encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#36d6c3" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">' + P.shield + '</svg>')}">
</head><body>${inner}<script>${TIME_JS}</script></body></html>`;

const toast = flash => (flash && (flash.ok || flash.err)
  ? `<div class="toast ${flash.err ? 'err' : 'ok'}">${icon(flash.err ? 'alert' : 'check')}<span>${h(flash.err || flash.ok)}</span></div>` : '');

export function layout({ title, user, body, flash, active = '', queue }) {
  const link = (href, key, ic, label) => `<a href="${href}" class="${active === key ? 'on' : ''}">${icon(ic)}${label}</a>`;
  const q = queue ? `<div class="queue">${queue.running ? '<span class="pill run" style="padding:2px 8px"><span class="pulse"></span>live</span>' : icon('clock')}<span>${queue.running ? 'Scan running' : 'Runner idle'}${queue.queued ? ` · ${queue.queued} queued` : ''}</span></div>` : '';
  return doc(title, `<div class="app">
  <aside class="side">
    <a class="brand" href="/"><span class="mark">${icon('shield')}</span><span><b>Sakha Quality Gate</b><small>code security</small></span></a>
    <div class="navlabel">Workspace</div>
    <nav class="nav">${link('/', 'projects', 'grid', 'Projects')}${link('/rules', 'rules', 'rules', 'Rules')}${link('/settings', 'settings', 'sliders', 'Settings')}${user.isAdmin ? link('/users', 'users', 'users', 'Users') : ''}</nav>
    ${q}
    <div class="foot"><span class="avatar">${h(user.username.slice(0, 2))}</span><span class="who"><b>${h(user.username)}</b><span>${user.isAdmin ? 'Administrator' : 'Member'}</span></span>
      <form method="post" action="/logout" style="margin:0"><button class="iconbtn" type="submit" title="Sign out" aria-label="Sign out">${icon('logout')}</button></form></div>
  </aside>
  <main>${toast(flash)}${body}</main></div>`);
}

const head = ({ eyebrow = '', title, lede = '', meta = '', actions = '' }) => `<div class="head"><div>
  ${eyebrow ? `<div class="eyebrow">${eyebrow}</div>` : ''}<h1>${title}</h1>${lede ? `<p class="lede">${lede}</p>` : ''}${meta ? `<div class="meta">${meta}</div>` : ''}</div>
  ${actions ? `<div class="actions">${actions}</div>` : ''}</div>`;

const empty = (ic, title, text, action = '') => `<div class="empty"><div><div class="ei" style="margin:0 auto 14px">${icon(ic)}</div><b>${title}</b><p style="margin:0 0 ${action ? '16px' : '0'}">${text}</p>${action}</div></div>`;

// ---------- sign in ----------
const authShell = (title, card) => doc(title, `<div class="auth">
  <section class="art"><a class="brand" href="/"><span class="mark">${icon('shield')}</span><span><b>Sakha Quality Gate</b><small>code security</small></span></a>
    <div><h2>Every pull request, <em>checked</em> before it merges.</h2>
      <p>Semgrep, OSV, Trivy, Gitleaks, npm audit, ESLint and SonarQube run on each change. Only what the change adds decides the gate.</p>
      <div class="feat"><div>${icon('pr')}Quality Gate check and one comment on every PR</div><div>${icon('branch')}Analyse any branch on demand</div><div>${icon('key')}Your own GitHub App and tokens, stored encrypted</div></div></div>
    <span class="hint mono">GitHub → webhook → scan → gate → report</span><div class="rings"></div></section>
  <section class="formside"><div class="card">${card}</div></section></div>`);

export const setupPage = ({ err }) => authShell('Create admin', `<div class="eyebrow">${icon('spark')}First run</div><h1>Create the admin account</h1>
  <p class="lede">This account can add other users. Each user then connects their own GitHub App.</p>${toast({ err })}
  <form method="post" action="/setup"><div class="field"><label>User name</label><input name="username" required autocomplete="username" autofocus></div>
  <div class="field"><label>Password</label><input name="password" type="password" required minlength="10" autocomplete="new-password"><p class="hint">At least 10 characters.</p></div>
  <button type="submit">Create admin account</button></form>`);

export const loginPage = ({ err, next }) => authShell('Sign in', `<div class="eyebrow">${icon('shield')}Welcome back</div><h1>Sign in</h1>
  <p class="lede">Use the account your administrator created for you.</p>${toast({ err })}
  <form method="post" action="/login"><input type="hidden" name="next" value="${h(next || '/')}">
  <div class="field"><label>User name</label><input name="username" required autocomplete="username" autofocus></div>
  <div class="field"><label>Password</label><input name="password" type="password" required autocomplete="current-password"></div>
  <button type="submit">Sign in</button></form>`);

// ---------- projects ----------
export function projectsPage({ user, projects, settings, flash, queue }) {
  const ready = settings.appId && settings.hasPrivateKey && settings.hasWebhookSecret;
  const install = settings.appSlug ? `<a class="btn" href="https://github.com/apps/${encodeURIComponent(settings.appSlug)}/installations/new" target="_blank" rel="noopener">${icon('plug')}Connect GitHub</a>` : '';
  const actions = ready ? `<form method="post" action="/settings/github/sync" style="margin:0"><button class="sec" type="submit">${icon('sync')}Sync repositories</button></form>${install}`
    : `<a class="btn sec" href="/settings#github">${icon('plug')}Connect a GitHub App</a>`;
  const addPanel = `<section class="panel addrepo"><div class="ptitle"><span class="pic">${icon('repo')}</span><h2>Scan a repository by link</h2></div>
    <p class="pdesc">Paste the link of a repository on ${['github.com', 'gitlab.com'].map(x => `<code>${x}</code>`).join(' or ')}. Public repositories need nothing else; for a private one, add an access token below. A branch link (<code>…/tree/&lt;branch&gt;</code>) scans that branch.</p>
    <form method="post" action="/projects/add" class="addform" onsubmit="const b=this.querySelector('button[type=submit]');b.disabled=true;b.lastChild.textContent='Checking the repository…'">
      <div class="row">
      <div style="flex:1;min-width:280px"><label class="hint" style="display:block;margin-bottom:5px">Repository link</label><input name="url" required class="mono" style="width:100%" placeholder="https://github.com/owner/repository" autocomplete="off" spellcheck="false"></div>
      <div><label class="hint" style="display:block;margin-bottom:5px">Branch <span class="dim">(optional)</span></label><input name="branch" class="mono w-sm" placeholder="default branch"></div>
      <label class="check" style="font-family:var(--sans)"><input type="checkbox" name="scan" value="1" checked>Scan now</label>
      <button type="submit">${icon('play')}Add and scan</button></div>
      <details class="tokenbox"><summary>${icon('key')}Private repository? Add an access token <span class="dim">(optional)</span></summary>
        <div class="row" style="margin-top:12px;align-items:flex-start">
          <div style="flex:1;min-width:280px"><label class="hint" style="display:block;margin-bottom:5px">Access token</label>
            <input name="token" type="password" class="mono" style="width:100%" autocomplete="off" spellcheck="false" placeholder="github_pat_… / ghp_… / glpat-…"></div>
          <div class="hint" style="flex:1.3;min-width:280px;line-height:1.6">
            A token from someone who can read the repository.<br>
            <b>GitHub:</b> Settings → Developer settings → Personal access tokens → <i>Fine-grained</i>: pick the repository, <b>Contents: Read-only</b> (a classic token needs the <code>repo</code> scope).<br>
            <b>GitLab:</b> Preferences → Access tokens: <b>read_repository</b>.<br>
            It is checked against the repository, kept encrypted for this project only, used only by git to clone, and never shown again or given to the tool containers. If the repository turns out to be public, the token is not saved.</div></div>
      </details></form>
    <p class="hint" style="margin-top:12px">A branch other than the default is compared with the default branch; the default branch gets a full scan. Results stay here. Automatic pull request checks need ${ready ? 'the repository to be in your GitHub App' : 'a <a href="/settings#github">GitHub App</a>'}. Scans run the repository's ESLint config and Maven build inside a locked-down container; scan code you trust.</p></section>`;
  const active = projects.filter(p => p.active);
  const last = active.map(p => p.last).filter(l => l && l.status === 'done');
  const stats = `<div class="statrow">
    <div class="stat tone-acc"><div class="k">Repositories</div><div class="v">${active.length}</div><div class="n">${projects.length - active.length ? `${projects.length - active.length} removed` : 'protected by the gate'}</div></div>
    <div class="stat tone-pass"><div class="k">Passing</div><div class="v">${last.filter(l => l.verdict === 'pass').length}</div><div class="n">latest scan passed</div></div>
    <div class="stat tone-fail"><div class="k">Failing</div><div class="v">${last.filter(l => l.verdict === 'fail').length}</div><div class="n">blocking findings</div></div>
    <div class="stat tone-inc"><div class="k">Incomplete</div><div class="v">${last.filter(l => l.verdict === 'incomplete').length}</div><div class="n">a tool did not run</div></div>
    <div class="stat"><div class="k">Queue</div><div class="v">${queue.queued + (queue.running ? 1 : 0)}</div><div class="n">${queue.running ? 'scan running now' : 'runner idle'}</div></div></div>`;

  const rows = projects.map(p => {
    const l = p.last;
    return `<tr><td><a class="rowlink repo" href="/projects/${p.id}"><span class="ri">${icon('repo')}</span><span><b>${h(p.full_name)}</b><small>${p.source === 'url' ? (p.hasToken ? 'private · added by link with a token' : 'public · added by link') : p.active ? (p.private ? 'private' : 'public') + ' · GitHub App' : 'removed from the App'} · ${h(p.default_branch || 'main')}</small></span></a></td>
    <td>${verdictBadge(l)}</td>
    <td style="min-width:170px">${l && l.counts && l.counts.total !== undefined ? sevBar(l.counts.bySeverity) + `<div class="legend"><span>${l.counts.total} total</span>${l.compared ? `<span style="color:${l.counts.new ? 'var(--fail)' : 'var(--pass)'}">${l.counts.new} new</span>` : ''}</div>` : '<span class="dim">—</span>'}</td>
    <td>${l ? (l.type === 'pr' ? `<span class="soft">${icon('pr')} PR #${h(l.pr_number)}</span>` : `<span class="soft">${icon('branch')} ${h(l.branch)}</span>`) : '<span class="dim">—</span>'}</td>
    <td class="num">${l ? ago(l.finished_at || l.created_at) : '<span class="dim">—</span>'}</td></tr>`;
  }).join('');

  const body = projects.length ? `<div class="tablewrap"><table><thead><tr><th>Repository</th><th>Verdict</th><th>Findings</th><th>Last scan</th><th>When</th></tr></thead><tbody>${rows}</tbody></table></div>`
    : ready ? empty('repo', 'No repositories yet', 'Paste a public repository link above, or install your GitHub App on some repositories with Connect GitHub and click Sync repositories.', install)
      : empty('repo', 'Scan your first repository', 'Paste a public repository link above. For automatic checks on every pull request, connect a GitHub App in Settings.', '<a class="btn sec" href="/settings#github">Connect a GitHub App</a>');

  return layout({ title: 'Projects', user, flash, queue, active: 'projects', body:
    head({ eyebrow: `${icon('grid')}Workspace`, title: 'Projects', lede: 'Your repositories, added by link or through your GitHub App, with the verdict of their latest scan.', actions })
    + addPanel + (projects.length ? stats : '') + body });
}

// ---------- one project ----------
export function projectPage({ user, project, scans, flash }) {
  const main = project.default_branch || 'main';
  const rows = scans.map(s => `<tr>
    <td><a href="/scans/${s.id}" class="mono"><b>#${s.id}</b></a></td>
    <td>${s.type === 'pr' ? `<span class="soft">${icon('pr')}</span> <a href="${h(project.html_url)}/pull/${h(s.pr_number)}" target="_blank" rel="noopener">PR #${h(s.pr_number)}</a><div class="hint">${h(s.pr_title || '')}</div>` : `<span class="soft">${icon('branch')} Branch scan</span>`}</td>
    <td><code>${h(s.branch || '')}</code>${s.base_branch ? ` <span class="dim">→</span> <code>${h(s.base_branch)}</code>` : ''}</td>
    <td>${short(s.head_sha)}</td><td>${verdictBadge(s)}</td>
    <td class="num">${s.counts.total !== undefined ? (s.compared ? `<b style="color:${s.counts.new ? 'var(--fail)' : 'var(--pass)'}">${s.counts.new}</b> <span class="dim">/ ${s.counts.total}</span>` : `<span class="dim">— /</span> ${s.counts.total}`) : '<span class="dim">—</span>'}</td>
    <td class="num">${ago(s.created_at)}</td></tr>`).join('');
  return layout({ title: project.full_name, user, flash, active: 'projects', body:
    head({ eyebrow: `<a href="/">${icon('grid')}Projects</a><span class="sep">/</span>${h(project.owner)}`, title: h(project.name),
      meta: `<span>${icon('branch')}default <code>${h(main)}</code></span><span>${project.private ? icon('key') + 'private' : 'public'}</span><span>${project.source === 'url' ? icon('repo') + 'added by link' : icon('plug') + 'GitHub App'}</span><span>${scans.length} scan${scans.length === 1 ? '' : 's'}</span>`,
      actions: `<a class="btn sec" href="${h(project.html_url)}" target="_blank" rel="noopener">${icon('ext')}Open repository</a>${project.source === 'url' || !project.active
        ? `<form method="post" action="/projects/${project.id}/delete" style="margin:0" onsubmit="return confirm('Remove ${h(project.full_name)} and all its scans?')"><button class="danger" type="submit">${icon('trash')}Remove</button></form>` : ''}` })
  + (project.source === 'url' ? `<div class="panel" style="margin-bottom:16px"><div class="ptitle"><span class="pic">${icon('key')}</span><h2>Access token</h2>
      ${project.hasToken ? `<span class="state on">✓ set ${h(project.tokenHint)}</span>` : '<span class="state off">none · public</span>'}</div>
    <p class="pdesc">${project.hasToken
      ? 'This private repository is cloned with the saved access token. Replace it when it expires or is revoked; scans fail with an access error until then.'
      : 'This repository is read without a token. If it becomes private, or you add someone else\'s private repository, save an access token that can read it.'}</p>
    <form method="post" action="/projects/${project.id}/token" class="row" onsubmit="const b=this.querySelector('button[type=submit]');b.disabled=true;b.lastChild.textContent='Checking…'">
      <div style="flex:1;min-width:260px"><input name="token" type="password" class="mono" style="width:100%" required autocomplete="off" spellcheck="false" placeholder="${project.hasToken ? 'new token to replace the saved one' : 'github_pat_… / ghp_… / glpat-…'}"></div>
      <button type="submit">${icon('check')}${project.hasToken ? 'Replace token' : 'Save token'}</button></form>
    ${project.hasToken ? `<form method="post" action="/projects/${project.id}/token" style="margin-top:10px" onsubmit="return confirm('Remove the saved access token? Scans of a private repository fail without it.')"><input type="hidden" name="clear" value="1"><button class="danger" type="submit">${icon('trash')}Remove token</button></form>` : ''}
    <p class="hint" style="margin-top:10px">GitHub: fine-grained token with <b>Contents: Read-only</b> on this repository (or a classic token with <code>repo</code>). GitLab: <b>read_repository</b>. Stored encrypted; used only by git; never shown again or given to the tool containers.</p></div>` : '')
  + `<div class="panel"><div class="ptitle"><span class="pic">${icon('play')}</span><h2>Analyse a branch</h2></div>
    <p class="pdesc">Another branch is compared with <code>${h(main)}</code>, so you see what it adds and get a verdict. <code>${h(main)}</code> itself gets a full scan. Results stay here; nothing is posted to GitHub.${project.source === 'url' ? ' This repository was added by link, so pull requests are not checked automatically; that needs the GitHub App.' : ''}</p>
    <div class="row"><div><label class="hint" style="display:block;margin-bottom:5px">Branch</label><select id="branch" class="w-sm" disabled><option>Loading branches…</option></select></div>
    <button id="analyse" disabled>${icon('play')}Analyse</button><span id="msg" class="hint"></span></div></div>
  <div class="section"><div class="sechead"><h2>Scan history <span class="count">${scans.length}</span></h2></div>
  ${scans.length ? `<div class="tablewrap"><table><thead><tr><th>Scan</th><th>Source</th><th>Branch</th><th>Commit</th><th>Verdict</th><th>New / total</th><th>When</th></tr></thead><tbody>${rows}</tbody></table></div>`
    : empty('clock', 'No scans yet', 'Open a pull request in this repository, or analyse a branch above.')}</div>
  <script>
  const sel=document.getElementById('branch'),btn=document.getElementById('analyse'),msg=document.getElementById('msg');
  fetch('/api/projects/${project.id}/branches').then(r=>r.json()).then(j=>{
    if(j.error){sel.innerHTML='<option>—</option>';msg.textContent=j.error;msg.style.color='var(--fail)';return}
    sel.innerHTML='';for(const b of j.branches){const o=document.createElement('option');o.value=b.name;o.textContent=b.name+(b.default?'  (default)':'');if(b.default)o.selected=true;sel.appendChild(o)}
    sel.disabled=false;btn.disabled=false});
  btn.onclick=async()=>{btn.disabled=true;msg.textContent='Queuing scan…';
    const r=await fetch('/api/projects/${project.id}/scans',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({branch:sel.value})});
    const j=await r.json();if(j.id)location.href='/scans/'+j.id;else{msg.textContent=j.error||'Could not start';msg.style.color='var(--fail)';btn.disabled=false}};
  </script>` });
}

// ---------- scan: progress and report ----------
export function scanPage({ user, scan, project, findings, filters, total, flash }) {
  const src = scan.type === 'pr'
    ? `<span>${icon('pr')}<a href="${h(project.html_url)}/pull/${h(scan.pr_number)}" target="_blank" rel="noopener">PR #${h(scan.pr_number)}</a> ${h(scan.pr_title || '')}</span>`
    : `<span>${icon('branch')}branch <code>${h(scan.branch)}</code></span>`;
  const meta = `${src}<span>commit ${short(scan.head_sha)}${scan.base_sha ? ` <span class="dim">vs</span> <code>${h(scan.base_branch || 'base')}</code> ${short(scan.base_sha)}` : ''}</span>`;
  const eyebrow = `<a href="/">${icon('grid')}Projects</a><span class="sep">/</span><a href="/projects/${project.id}">${h(project.full_name)}</a>`;

  if (scan.status === 'queued' || scan.status === 'running') {
    return layout({ title: `Scan #${scan.id}`, user, flash, active: 'projects', body: head({ eyebrow, title: `Scan <span class="dim">#${scan.id}</span>`, meta })
      + `<div class="hero v-run"><div class="orb">${icon('radar')}</div><div><div class="vk">${scan.status === 'queued' ? 'Waiting in queue' : 'Scanning'}</div>
        <div class="vt" id="stage">${h(scan.stage || 'Starting')}</div><div class="vs">This page updates by itself. Scans usually take a few minutes; the first run downloads the tool images.</div></div>
        <div class="side-stats"><div><b id="elapsed">—</b><span>elapsed</span></div></div></div>
      <div class="scanline"></div>
      <div class="toolchips" id="chips"></div>
      <div class="term"><div class="bar"><i></i><i></i><i></i><span>scan log</span></div><pre id="log">${h(scan.log || '')}</pre></div>
      <script>
      const started=${JSON.stringify(iso(scan.started_at) || '')};
      const chips=log=>{const m=new Map();for(const line of String(log).split('\\n')){const t=line.replace(/^\\S+ /,'');let r;
        if((r=t.match(/^\\[(head|base)\\] /)))m.phase=r[1];
        if((r=t.match(/^\\[(?:head|base)\\] commit \\S+, tools: (.*)$/)))for(const x of r[1].split(', '))if(!m.has(x))m.set(x,'wait');
        if((r=t.match(/^\\s+(\\S+) \\.\\.\\.$/)))m.set(r[1],'run');else if((r=t.match(/^\\s+(\\S+) done/)))m.set(r[1],'done');else if((r=t.match(/^\\s+(\\S+) FAILED/)))m.set(r[1],'fail')}
        document.getElementById('chips').innerHTML=[...m].map(([k,v])=>'<span class="tchip '+v+'"><i></i>'+k.replace(/[<>&]/g,'')+(v==='run'&&m.phase==='base'?' · base':'')+'</span>').join('')};
      const tick=()=>{if(!started)return;const s=Math.max(0,Math.round((Date.now()-new Date(started))/1000));document.getElementById('elapsed').textContent=Math.floor(s/60)+':'+String(s%60).padStart(2,'0')};
      const l=document.getElementById('log');chips(l.textContent);l.scrollTop=l.scrollHeight;tick();setInterval(tick,1000);
      const poll=async()=>{try{const j=await (await fetch('/api/scans/${scan.id}?log=1')).json();
        if(!['queued','running'].includes(j.status)){location.reload();return}
        document.getElementById('stage').textContent=j.stage||'';l.textContent=j.log||'';chips(j.log||'');l.scrollTop=l.scrollHeight}catch(e){}
        setTimeout(poll,3000)};setTimeout(poll,3000);
      </script>` });
  }

  const c = scan.counts || {};
  const g = scan.gate || { rules: [], toolErrors: [] };
  const v = scan.status === 'cancelled' ? 'incomplete' : (scan.verdict || 'incomplete');
  const vIcon = { pass: 'check', fail: 'x', incomplete: 'alert' }[v];
  const vLabel = scan.status === 'cancelled' ? 'Cancelled' : { pass: 'Gate passed', fail: 'Gate failed', incomplete: 'Gate incomplete' }[v];
  const vNote = scan.informational ? 'Full scan of the default branch: every finding counts and the verdict is for information only.'
    : scan.compared ? 'Only findings this change adds count for the gate.' : 'There was no base commit to compare with, so every finding counts.';

  const heroStats = `<div class="side-stats"><div><b>${c.total ?? 0}</b><span>total</span></div>${scan.compared ? `<div><b style="color:${c.new ? 'var(--fail)' : 'var(--pass)'}">${c.new ?? 0}</b><span>new</span></div><div><b style="color:var(--pass)">${c.fixed ?? 0}</b><span>fixed</span></div>` : ''}<div><b>${scan.duration_sec != null ? scan.duration_sec + '<small style="font-size:14px">s</small>' : '—'}</b><span>duration</span></div></div>`;

  const rules = g.rules.map((r, i) => `<div class="rule ${r.hits ? 'bad' : 'ok'}" style="animation-delay:${0.05 * i}s"><span class="ri">${icon(r.hits ? 'x' : 'check')}</span><div><b>${h(r.name)}</b><span>${r.hits ? `${r.hits} blocking finding${r.hits === 1 ? '' : 's'}` : 'clear'}</span></div></div>`).join('');

  const by = c.bySeverity || {}, nby = c.newBySeverity || {};
  const sevStats = SEVS.map(s => `<div class="stat s-${s}"><div class="k"><span class="sev">${s}</span></div><div class="v">${by[s] || 0}</div><div class="n">${scan.compared ? `${nby[s] || 0} new` : '&nbsp;'}</div></div>`).join('');

  const toolRows = (scan.tools || []).map(t => `<tr><td><b class="mono">${h(t.tool)}</b></td><td>${t.status === 'ok' ? '<span class="tstat ok">ran</span>' : '<span class="tstat err">failed</span>'}</td>
    <td class="num">${t.status === 'ok' ? t.findings : '—'}</td><td class="num">${t.seconds != null ? t.seconds + 's' : '—'}</td><td class="hint" style="max-width:520px">${h(t.error || '')}</td></tr>`).join('');

  const opt = (list, cur, label = x => x) => ['<option value="">All</option>', ...list.map(x => `<option value="${h(x)}"${x === cur ? ' selected' : ''}>${h(label(x))}</option>`)].join('');
  const fRows = findings.map(f => {
    const where = f.category === 'dependency'
      ? `<b class="mono">${h(f.package)}</b> <span class="mono dim">${h(f.installed)}</span>${f.fixed_in ? ` <span class="dim">→</span> <span class="mono" style="color:var(--pass)">${h(f.fixed_in)}</span>` : ''}<div class="where dim">${h(f.file)}</div>`
      : `<span class="where">${h(f.file)}${f.line ? `<span class="dim">:${f.line}</span>` : ''}</span>`;
    return `<tr class="finding"><td><span class="sev s-${h(f.severity)}">${h(f.severity)}</span>${scan.compared && f.is_new ? '<div style="margin-top:8px"><span class="newtag">new</span></div>' : ''}</td>
      <td><span class="tag">${h(CAT_LABEL[f.category] || f.category)}</span></td><td style="min-width:200px">${where}</td>
      <td style="min-width:320px"><div class="msg">${h(f.message)}</div>${f.fix ? `<div class="fix"><b>Fix</b>${h(f.fix)}</div>` : ''}<div class="rid">${h(f.rule)}${f.cwe ? ' · ' + h(f.cwe) : ''}</div></td>
      <td>${String(f.tools).split(',').filter(Boolean).map(t => `<span class="tag">${h(t)}</span>`).join('')}</td></tr>`;
  }).join('');
  const qs = new URLSearchParams(Object.entries(filters).filter(([, x]) => x)).toString();

  return layout({ title: `Scan #${scan.id}`, user, flash, active: 'projects', body: head({ eyebrow, title: `Scan <span class="dim">#${scan.id}</span>`, meta,
      actions: `${scan.type === 'pr' ? `<a class="btn sec" href="${h(project.html_url)}/pull/${h(scan.pr_number)}" target="_blank" rel="noopener">${icon('ext')}View PR</a>` : ''}<a class="btn" href="/api/scans/${scan.id}/report.csv">${icon('download')}Download CSV</a>` })
  + `<div class="hero v-${v}"><div class="orb">${icon(vIcon)}</div><div><div class="vk">${vLabel}${scan.informational ? ' · informational' : ''}</div>
      <div class="vt">${h(g.title || scan.stage || '')}</div><div class="vs">${vNote} Finished ${time(scan.finished_at)}.</div></div>${heroStats}</div>
    ${scan.error ? `<div class="toast err" style="margin-top:16px">${icon('alert')}<span>${h(scan.error)}</span></div>` : ''}
    ${rules ? `<div class="rules">${rules}</div>` : ''}

  <div class="section"><div class="sechead"><h2>By severity</h2></div><div class="statrow" style="margin-bottom:0">${sevStats}</div></div>

  <div class="section"><div class="sechead"><h2>Tools <span class="count">${(scan.tools || []).length}</span></h2></div>
  <div class="tablewrap"><table><thead><tr><th>Tool</th><th>Status</th><th>Findings</th><th>Time</th><th>Details</th></tr></thead><tbody>${toolRows || '<tr><td colspan="5" class="dim">No tools ran.</td></tr>'}</tbody></table></div></div>

  <div class="section" id="findings"><div class="sechead"><h2>Findings <span class="count">${findings.length}${findings.length < total ? ' of ' + total : ''}</span></h2>
    ${c.ignored ? `<span class="hint">${icon('rules')} ${c.ignored} finding${c.ignored === 1 ? '' : 's'} hidden by your ignored rules · <a href="/rules">manage rules</a></span>` : ''}</div>
  <form class="filters" method="get" action="#findings">
    <div><label class="l">Severity</label><select name="severity">${opt(SEVS, filters.severity)}</select></div>
    <div><label class="l">Type</label><select name="category">${opt(CATS, filters.category, x => CAT_LABEL[x])}</select></div>
    <div><label class="l">Tool</label><select name="tool">${opt(ALL_TOOLS, filters.tool)}</select></div>
    ${scan.compared ? `<label class="check"><input type="checkbox" name="new" value="1"${filters.new ? ' checked' : ''}> New only</label>` : ''}
    <button type="submit">${icon('filter')}Apply</button>${qs ? `<a class="btn sec" href="/scans/${scan.id}#findings">Clear</a>` : ''}
    <a class="btn sec" style="margin-left:auto" href="/api/scans/${scan.id}/report.csv${qs ? '?' + h(qs) : ''}">${icon('download')}CSV of this view</a>
  </form>
  ${findings.length ? `<div class="tablewrap"><table><thead><tr><th>Severity</th><th>Type</th><th>Where</th><th>Problem and fix</th><th>Found by</th></tr></thead><tbody>${fRows}</tbody></table></div>
    ${findings.length < total ? `<p class="hint" style="margin-top:10px">Showing the first ${findings.length}. Download the CSV for all ${total}.</p>` : ''}`
    : empty('check', 'Nothing here', total === 0 && !qs ? 'No findings in this scan.' : 'No findings match these filters.')}</div>

  ${(scan.fixed || []).length ? `<div class="section"><div class="sechead"><h2>Fixed by this change <span class="count">${scan.fixed.length}</span></h2></div><div class="tablewrap"><table><thead><tr><th>Severity</th><th>Type</th><th>Where</th><th>Problem</th></tr></thead><tbody>${scan.fixed.map(f => `<tr><td><span class="sev s-${h(f.severity)}">${h(f.severity)}</span></td><td><span class="tag">${h(CAT_LABEL[f.category] || f.category)}</span></td><td class="where">${h(f.package || f.file)}${f.line ? ':' + f.line : ''}</td><td>${h(f.message)}</td></tr>`).join('')}</tbody></table></div></div>` : ''}

  <div class="section"><details class="log"><summary>${icon('term')}Scan log</summary><div class="term"><div class="bar"><i></i><i></i><i></i><span>scan log</span></div><pre>${h(scan.log || '')}</pre></div></details></div>` });
}

// ---------- settings ----------
const state = (ok, yes = 'set', no = 'not set') => `<span class="state ${ok ? 'on' : 'off'}">${ok ? '✓ ' + h(yes) : h(no)}</span>`;

export function settingsPage({ user, s, flash, webhookUrl }) {
  const toolBoxes = ALL_TOOLS.map(t => `<label class="check"><input type="checkbox" name="tools" value="${t}"${s.tools.includes(t) ? ' checked' : ''}>${t}</label>`).join('');
  const r = s.rules;
  const ruleBox = (name, label) => `<label class="check" style="font-family:var(--sans)"><input type="checkbox" name="${name}" value="1"${r[name] ? ' checked' : ''}>${label}</label>`;
  return layout({ title: 'Settings', user, flash, active: 'settings', body:
    head({ eyebrow: `${icon('sliders')}Account`, title: 'Settings', lede: `These settings belong to <b>${h(user.username)}</b>. Other users on this server have their own. Secrets are stored encrypted and never shown again; leave a secret field empty to keep the stored value.` })
  + `<div class="settings"><nav class="toc">
      <a href="#github">${icon('plug')}GitHub App</a><a href="#sonar">${icon('radar')}SonarQube</a><a href="#gate">${icon('gate')}Tools &amp; gate</a><a href="#cleanup">${icon('trash')}Housekeeping</a><a href="#password">${icon('key')}Password</a></nav>
  <div>

  <section class="panel" id="github"><div class="ptitle"><span class="pic">${icon('plug')}</span><h2>GitHub App</h2></div>
  <p class="pdesc">The Quality Gate talks to GitHub as a <b>GitHub App</b> that you own. You need three things from that App: its <b>App ID</b>, a <b>private key</b> and the <b>webhook secret</b>.</p>
  ${s.appName ? `<div class="connected"><span class="ci">${icon('check')}</span><div style="flex:1"><b>${h(s.appName)}</b><span>App ID ${h(s.appId)} · owner ${h(s.appOwner)}</span></div><a class="btn sec" href="https://github.com/apps/${encodeURIComponent(s.appSlug)}" target="_blank" rel="noopener">${icon('ext')}App page</a></div>` : ''}

  <details class="guide"${s.appId ? '' : ' open'}><summary>${icon('spark')}How to create the GitHub App and find these values</summary>
  <ol class="steps">
    <li><b>Choose a webhook secret</b><p>A random password GitHub uses to sign every event it sends here, so this server knows the event is real.</p>
      <div class="secretbox"><code id="gensecret">click Generate</code><button class="sec" type="button" id="genbtn">${icon('spark')}Generate</button><button class="sec" type="button" id="copybtn" disabled>${icon('copy')}Copy</button></div>
      <p class="hint">Keep it at hand: you type the same value into GitHub (step 2) and into the form below. Generate also fills it in below.</p></li>
    <li><b>Create the App on GitHub</b><p>This opens GitHub's "Register new GitHub App" form with the webhook URL, permissions and events filled in.</p>
      <div class="row" style="margin-top:10px"><input id="ghorg" class="w-sm" placeholder="organisation (optional)"><a class="btn" id="createapp" href="#" target="_blank" rel="noopener">${icon('ext')}Create GitHub App</a></div>
      <p class="hint">Leave the organisation empty to create it under your own account. On GitHub's form: give it a unique <b>name</b>, paste your secret into <b>Webhook secret</b>, then click <b>Create GitHub App</b>.</p>
      <p class="hint">By hand instead? Webhook URL <code>${h(webhookUrl)}</code> · Repository permissions: <b>Checks</b> read &amp; write, <b>Pull requests</b> read &amp; write, <b>Contents</b> read-only, <b>Metadata</b> read-only · Event: <b>Pull request</b> (installation events are always sent).</p></li>
    <li><b>Copy the App ID</b><p>GitHub then shows the App's <b>General</b> page. Near the top, under <i>About</i>, is <b>App ID</b>: a number such as <code>1234567</code>.</p>
      <p class="hint">Not the <i>Client ID</i> (starts with <code>Iv1.</code> or <code>Iv23</code>): that one is for sign-in and is not used here.</p></li>
    <li><b>Generate the private key</b><p>On the same page scroll to <b>Private keys</b> → <b>Generate a private key</b>. Your browser downloads <code>your-app-name.2026-11-25.private-key.pem</code>. Choose that file below.</p>
      <p class="hint">It starts with <code>-----BEGIN RSA PRIVATE KEY-----</code>. GitHub keeps only the public half, so the same key cannot be downloaded again; if it is lost, generate a new one. Not the <i>Client secret</i> and not the <code>SHA256:</code> fingerprint. Delete the downloaded file once it is saved here.</p></li>
    <li><b>Enter the webhook secret</b><p>The value from step 1. Forgot it? App → <b>General</b> → <b>Webhook secret</b> → enter a new one → <b>Save changes</b>, and use that.</p></li>
    <li><b>Save, then install</b><p>Click <b>Save and test</b>, then <b>Connect GitHub</b> on the Projects page (or the App's <b>Install App</b> tab) to choose the repositories to protect.</p></li>
  </ol>
  <div class="helpline">Find your App later: GitHub → profile picture → <b>Settings</b> → <b>Developer settings</b> → <b>GitHub Apps</b> → <b>Edit</b> (for an organisation: its Settings → Developer settings → GitHub Apps).</div>
  </details>

  <form method="post" action="/settings/github">
    <div class="field"><label>App ID ${state(s.appId)}</label><input name="appId" class="w-sm mono" value="${h(s.appId)}" inputmode="numeric" pattern="[0-9]+" placeholder="1234567"><p class="hint">A number, from the App's General page under <i>About</i> (step 3).</p></div>
    <div class="field"><label>Private key ${state(s.hasPrivateKey)}</label>
      <div class="row" style="margin-bottom:8px"><input type="file" accept=".pem,.key,.txt" id="pemfile"><span id="pemmsg" class="hint"></span></div>
      <textarea name="privateKey" rows="5" placeholder="${s.hasPrivateKey ? 'A key is stored. Leave empty to keep it, or choose / paste a new one.' : '-----BEGIN RSA PRIVATE KEY-----&#10;MIIEpAIBAAKCAQEA…&#10;-----END RSA PRIVATE KEY-----'}"></textarea>
      <p class="hint">From <b>Private keys → Generate a private key</b> on the App's General page (step 4).</p></div>
    <div class="field"><label>Webhook secret ${state(s.hasWebhookSecret)}</label><input name="webhookSecret" class="w-md mono" type="password" autocomplete="off" placeholder="${s.hasWebhookSecret ? 'leave empty to keep' : 'same value as the App\'s Webhook secret'}"><p class="hint">Exactly the value in the App's <b>Webhook secret</b> field (steps 1 and 5).</p></div>
    <div class="row"><button type="submit">${icon('check')}Save and test</button></div>
  </form>
  ${s.appId ? `<form method="post" action="/settings/github/clear" style="margin-top:14px" onsubmit="return confirm('Disconnect this GitHub App from your account? Scan history is kept.')"><button class="danger" type="submit">${icon('x')}Disconnect GitHub App</button></form>` : ''}
  </section>

  <section class="panel" id="sonar"><div class="ptitle"><span class="pic">${icon('radar')}</span><h2>SonarQube</h2>${state(s.sonar.hasToken, 'token ' + s.sonar.tokenHint, 'off')}</div>
  <p class="pdesc">Optional. The SonarQube tool runs only when a token is set. Use a <b>user token</b> (SonarQube → My Account → Security → Generate token).</p>
  <form method="post" action="/settings/sonar">
    <div class="grid2"><div class="field"><label>Server URL</label><input name="sonarUrl" class="mono" style="width:100%" value="${h(s.sonar.url)}"><p class="hint">How this server reaches SonarQube.</p></div>
    <div class="field"><label>URL from scanner containers</label><input name="sonarDockerUrl" class="mono" style="width:100%" value="${h(s.sonar.dockerUrl)}"><p class="hint">How the Docker scanner containers reach it.</p></div></div>
    <div class="field"><label>Docker network</label><input name="sonarNetwork" class="w-sm mono" value="${h(s.sonar.network)}"><p class="hint">The network SonarQube runs on. Leave empty if it is not on a Docker network.</p></div>
    <div class="field"><label>Token ${state(s.sonar.hasToken, s.sonar.tokenHint)}</label><input name="sonarToken" class="w-md mono" type="password" autocomplete="off" placeholder="${s.sonar.hasToken ? 'leave empty to keep' : 'squ_…'}">
      ${s.sonar.hasToken ? '<div style="margin-top:8px"><label class="check" style="font-family:var(--sans)"><input type="checkbox" name="clearSonarToken" value="1">Remove the stored token</label></div>' : ''}</div>
    <div class="row"><button type="submit">${icon('check')}Save</button><button class="sec" type="button" id="sonartest">${icon('radar')}Test connection</button><span id="sonarmsg" class="hint"></span></div>
  </form></section>

  <section class="panel" id="gate"><div class="ptitle"><span class="pic">${icon('gate')}</span><h2>Tools and gate rules</h2></div>
  <p class="pdesc">Which tools run on every scan, and what makes the gate fail. If a tool cannot run, the verdict is <b>incomplete</b>, not pass.</p>
  <form method="post" action="/settings/gate">
    <div class="field"><label>Tools to run</label><div class="checks">${toolBoxes}</div><p class="hint">npm audit and ESLint run only when the repository has a package.json (and an ESLint config).</p></div>
    <div class="field"><label>Fail the gate on new…</label><div class="checks">${ruleBox('vulnerabilities', 'Vulnerabilities')}${ruleBox('secrets', 'Secrets (any severity)')}${ruleBox('dependencies', 'Vulnerable dependencies')}</div></div>
    <div class="field"><label>…at or above severity</label><select name="minSeverity" class="w-sm">${['critical', 'high', 'medium'].map(x => `<option${x === r.minSeverity ? ' selected' : ''}>${x}</option>`).join('')}</select></div>
    <button type="submit">${icon('check')}Save</button>
  </form></section>

  <section class="panel" id="cleanup"><div class="ptitle"><span class="pic">${icon('trash')}</span><h2>Housekeeping</h2></div>
  <p class="pdesc">Delete old scans and their findings. Queued and running scans are kept.</p>
  <form method="post" action="/settings/cleanup" class="row" onsubmit="return confirm('Delete these scans and their findings?')">
    <div><label class="hint" style="display:block;margin-bottom:5px">Older than</label><select name="days" class="w-sm"><option value="7">7 days</option><option value="30" selected>30 days</option><option value="90">90 days</option></select></div>
    <button class="danger" type="submit">${icon('trash')}Delete old scans</button></form></section>

  <section class="panel" id="password"><div class="ptitle"><span class="pic">${icon('key')}</span><h2>Your password</h2></div>
  <form method="post" action="/settings/password" class="row">
    <div><label class="hint" style="display:block;margin-bottom:5px">Current password</label><input name="current" type="password" required autocomplete="current-password"></div>
    <div><label class="hint" style="display:block;margin-bottom:5px">New password</label><input name="password" type="password" required minlength="10" autocomplete="new-password"></div>
    <button type="submit">Change password</button></form></section>
  </div></div>
  <script>
  const $=id=>document.getElementById(id);
  // Step 1: a random webhook secret, made in the browser
  $('genbtn').onclick=()=>{const b=new Uint8Array(24);crypto.getRandomValues(b);const v=[...b].map(x=>x.toString(16).padStart(2,'0')).join('');
    $('gensecret').textContent=v;document.querySelector('[name=webhookSecret]').value=v;$('copybtn').disabled=false};
  $('copybtn').onclick=()=>navigator.clipboard.writeText($('gensecret').textContent).then(()=>{$('copybtn').lastChild.textContent='Copied'});
  // Step 2: GitHub's "register a GitHub App" form, pre-filled through URL parameters
  const appUrl=()=>{const org=$('ghorg').value.trim();
    const base=org?'https://github.com/organizations/'+encodeURIComponent(org)+'/settings/apps/new':'https://github.com/settings/apps/new';
    const p=new URLSearchParams({name:'Sakha Quality Gate',description:'Runs code analysis on pull requests and reports a Quality Gate check.',
      url:${JSON.stringify(webhookUrl.replace(/\/github\/webhook$/, '')).replace(/</g, '\\u003c')},webhook_active:'true',webhook_url:${JSON.stringify(webhookUrl).replace(/</g, '\\u003c')},
      public:'false',checks:'write',pull_requests:'write',contents:'read',metadata:'read'});
    p.append('events[]','pull_request');return base+'?'+p};
  $('createapp').onclick=e=>{e.currentTarget.href=appUrl()};
  // Private key file: read it and say whether it looks right before saving
  $('pemfile').onchange=e=>{const f=e.target.files[0];if(!f)return;f.text().then(t=>{
    const ok=/-----BEGIN (RSA )?PRIVATE KEY-----[\\s\\S]+-----END (RSA )?PRIVATE KEY-----/.test(t);
    $('pemmsg').textContent=ok?'✓ looks like a private key':'✗ this file does not contain a private key';$('pemmsg').style.color=ok?'var(--pass)':'var(--fail)';
    if(ok)document.querySelector('[name=privateKey]').value=t.trim()})};
  $('sonartest').onclick=async()=>{const m=$('sonarmsg');m.style.color='';m.textContent='Testing…';
    const j=await (await fetch('/api/settings/sonar/test',{method:'POST'})).json();m.textContent=j.ok?'✓ '+j.message:'✗ '+j.error;m.style.color=j.ok?'var(--pass)':'var(--fail)'};
  </script>` });
}

// ---------- users (admin) ----------
export function usersPage({ user, users, flash }) {
  const rows = users.map(u => `<tr><td><div class="repo"><span class="avatar">${h(u.username.slice(0, 2))}</span><span><b>${h(u.username)}</b><small>${u.id === user.id ? 'you' : 'member since ' + h(String(u.created_at).slice(0, 10))}</small></span></div></td>
    <td>${u.is_admin ? '<span class="pill run">admin</span>' : '<span class="pill ghost">user</span>'}</td><td>${u.github ? `<span class="soft">${icon('plug')} ${u.github}</span>` : '<span class="dim">not connected</span>'}</td><td class="num">${u.projects}</td>
    <td>${u.id === user.id ? '<span class="dim">—</span>' : `<div class="row" style="align-items:center"><form method="post" action="/users/${u.id}/password" class="row" style="align-items:center"><input name="password" type="password" placeholder="new password" minlength="10" required class="w-sm"><button class="sec" type="submit">${icon('key')}Reset</button></form>
    <form method="post" action="/users/${u.id}/delete" onsubmit="return confirm('Delete ${h(u.username)} with all their settings, projects and scans?')"><button class="danger" type="submit" title="Delete user">${icon('trash')}</button></form></div>`}</td></tr>`).join('');
  return layout({ title: 'Users', user, flash, active: 'users', body:
    head({ eyebrow: `${icon('users')}Administration`, title: 'Users', lede: 'Each user connects their own GitHub App and SonarQube, and sees only their own projects and scans.' })
  + `<div class="tablewrap"><table><thead><tr><th>User</th><th>Role</th><th>GitHub App</th><th>Projects</th><th>Manage</th></tr></thead><tbody>${rows}</tbody></table></div>
  <section class="panel" style="margin-top:22px"><div class="ptitle"><span class="pic">${icon('users')}</span><h2>Add a user</h2></div>
  <p class="pdesc">They sign in with these details and set up their own GitHub App in Settings.</p>
  <form method="post" action="/users" class="row">
    <div><label class="hint" style="display:block;margin-bottom:5px">User name</label><input name="username" required></div>
    <div><label class="hint" style="display:block;margin-bottom:5px">Password</label><input name="password" type="password" required minlength="10" autocomplete="new-password"></div>
    <label class="check" style="font-family:var(--sans)"><input type="checkbox" name="isAdmin" value="1">Administrator</label>
    <button type="submit">${icon('check')}Add user</button></form></section>` });
}

export const notFound = ({ user }) => (user
  ? layout({ title: 'Not found', user, body: empty('alert', 'Not found', 'This page does not exist, or it belongs to another user.', '<a class="btn" href="/">Back to projects</a>') })
  : doc('Not found', `<div class="auth" style="grid-template-columns:1fr"><div class="formside">${empty('alert', 'Not found', 'This page does not exist.', '<a class="btn" href="/login">Sign in</a>')}</div></div>`));

// ---------- rules ----------
const SEV_OPTS = ['critical', 'high', 'medium', 'low', 'info'];
export function rulesPage({ user, flash, stats, custom, languages, templates, tools }) {
  const data = JSON.stringify({ templates, cat: CAT_LABEL }).replace(/</g, '\\u003c');
  const off = ['semgrep', 'gitleaks'].filter(t => !tools.includes(t));
  const sets = custom.map(r => `<div class="ruleset${r.enabled ? '' : ' disabled'}">
      <label class="switch" title="${r.enabled ? 'On: runs on every scan' : 'Off'}"><input type="checkbox" data-set="${r.id}"${r.enabled ? ' checked' : ''}><span></span></label>
      <div><b>${h(r.name)}</b> <span class="tag">${h(r.tool)}</span><span class="tag">${{ builder: 'no-code builder', file: 'uploaded file', editor: 'written' }[r.source] || h(r.source)}</span>
        <div class="ids">${r.rule_ids.slice(0, 8).map(x => `<span class="tag" style="color:var(--accent)">${h(x)}</span>`).join('')}${r.rule_ids.length > 8 ? `<span class="dim">+${r.rule_ids.length - 8} more</span>` : ''}</div>
        <div class="hint">${r.rule_ids.length} rule${r.rule_ids.length === 1 ? '' : 's'} · updated ${ago(r.updated_at || r.created_at)}</div></div>
      <div class="actions acts"><button class="sec" type="button" data-edit="${r.id}">${icon('edit')}Edit</button><a class="btn sec" href="/api/rules/custom/${r.id}/download" title="Download">${icon('download')}</a>
        <button class="danger" type="button" data-del="${r.id}" data-name="${h(r.name)}" title="Delete">${icon('trash')}</button></div></div>`).join('');
  const langChecks = languages.map(([k, label]) => `<label class="check"><input type="checkbox" value="${h(k)}"${k === 'javascript' ? ' checked' : ''}>${h(label)}</label>`).join('');
  const langOpts = languages.map(([k, label]) => `<option value="${h(k)}"${k === 'javascript' ? ' selected' : ''}>${h(label)}</option>`).join('');
  const sevSel = (id, def) => `<select id="${id}">${['critical', 'high', 'medium', 'low'].map(x => `<option${x === def ? ' selected' : ''}>${x}</option>`).join('')}</select>`;

  return layout({ title: 'Rules', user, flash, active: 'rules', body:
    head({ eyebrow: `${icon('rules')}Detection`, title: 'Rules', lede: 'Choose which rules count, and add your own. Switch any rule off to ignore it, or write new rules for code in any language and for secrets. Changes apply to the next scan.' })
  + `<div class="statrow">
      <div class="stat tone-acc"><div class="k">Custom rule sets</div><div class="v" id="st-custom">${stats.custom}</div><div class="n">${stats.customEnabled} switched on</div></div>
      <div class="stat tone-fail"><div class="k">Ignored rules</div><div class="v" id="st-ignored">${stats.ignored}</div><div class="n">hidden from reports and the gate</div></div>
      <div class="stat"><div class="k">Custom rule engines</div><div class="v" style="font-size:20px;padding-top:6px">Semgrep · Gitleaks</div><div class="n">30+ languages, text and secrets</div></div></div>
  ${off.length ? `<div class="toast err">${icon('alert')}<span>${off.join(' and ')} ${off.length > 1 ? 'are' : 'is'} switched off in <a href="/settings#gate">Settings → Tools</a>, so custom rules for ${off.length > 1 ? 'them' : 'it'} will not run.</span></div>` : ''}

  <div class="tabs"><button class="tabbtn" data-tab="library" type="button">${icon('grid')}Rule library</button><button class="tabbtn" data-tab="custom" type="button">${icon('wand')}Custom rules <span class="count">${custom.length}</span></button></div>

  <section class="tabpane" id="tab-library">
    <div class="row" style="justify-content:space-between;margin-bottom:14px">
      <div class="seg" id="sources">
        <button type="button" class="srcbtn on" data-src="seen">${icon('radar')}Seen in your scans</button><button type="button" class="srcbtn" data-src="semgrep">Semgrep</button>
        <button type="button" class="srcbtn" data-src="gitleaks">Gitleaks</button><button type="button" class="srcbtn" data-src="sonarqube">SonarQube</button><button type="button" class="srcbtn" data-src="custom">Your custom rules</button></div>
      <button class="sec" type="button" id="f-refresh" title="Download the latest rule list">${icon('sync')}Refresh list</button></div>
    <p class="hint" id="src-note" style="margin:-4px 0 14px"></p>
    <div class="filters">
      <div style="flex:1;min-width:220px"><label class="l">Search</label><input id="f-q" placeholder="rule id, message, language, CWE…" style="width:100%"></div>
      <div><label class="l">Severity</label><select id="f-severity"><option value="">All</option>${SEV_OPTS.map(x => `<option>${x}</option>`).join('')}</select></div>
      <div><label class="l">Type</label><select id="f-category"><option value="">All</option>${CATS.map(x => `<option value="${x}">${CAT_LABEL[x]}</option>`).join('')}</select></div>
      <div><label class="l">Language</label><select id="f-language"><option value="">All</option></select></div>
      <div><label class="l">Status</label><select id="f-status"><option value="">All</option><option value="enabled">On</option><option value="ignored">Ignored</option></select></div>
    </div>
    <div class="bulk"><span class="sum" id="lib-sum">Loading…</span>
      <button class="sec" type="button" id="bulk-on">${icon('check')}Switch all matching on</button><button class="danger" type="button" id="bulk-off">${icon('x')}Ignore all matching</button></div>
    <div class="tablewrap"><table><thead><tr><th style="width:64px">On</th><th>Rule</th><th>Severity</th><th>Type</th><th>Languages</th><th id="last-h">Tool</th></tr></thead><tbody id="lib-body"></tbody></table></div>
    <div class="pager" id="pager"></div>
  </section>

  <section class="tabpane" id="tab-custom" hidden>
    <div class="sechead" style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px"><h2>Your rule sets <span class="count">${custom.length}</span></h2>
      <button type="button" id="c-new">${icon('wand')}New rule</button></div>
    <div class="setlist">${sets || empty('wand', 'No custom rules yet', 'Add a rule with the no-code builder, write one, or upload a Semgrep (.yml) or Gitleaks (.toml) file.')}</div>

    <section class="panel" id="editor" style="margin-top:22px">
      <div class="ptitle"><span class="pic">${icon('wand')}</span><h2 id="c-title">New custom rule</h2><button class="sec" type="button" id="c-cancel" hidden style="margin-left:auto">Cancel edit</button></div>
      <p class="pdesc">Every rule is test-run in the tool before it is saved, so a broken rule can never make a scan fail.</p>
      <div class="row" style="margin-bottom:18px">
        <div class="field" style="margin:0"><label>Engine</label><select id="c-tool" class="w-md"><option value="semgrep">Semgrep: code rules for any language</option><option value="gitleaks">Gitleaks: secrets (keys, tokens, passwords)</option></select></div>
        <div class="field" style="margin:0;flex:1;min-width:220px"><label>Name</label><input id="c-name" placeholder="e.g. Team Java rules" style="width:100%"></div></div>
      <div class="seg" style="margin-bottom:18px"><button type="button" class="modebtn on" data-mode="builder">${icon('wand')}No-code builder</button><button type="button" class="modebtn" data-mode="editor">${icon('code')}Write rule</button><button type="button" class="modebtn" data-mode="file">${icon('upload')}Upload file</button></div>

      <div class="split"><div>
      <div id="m-builder">
        <div class="builder" data-for="semgrep">
          <div class="field"><label>Rule ID</label><input id="b-id" class="mono" placeholder="no-console-log"></div>
          <div class="field"><label>Severity</label>${sevSel('b-severity', 'medium')}</div>
          <div class="field full"><label>Message</label><input id="b-message" placeholder="What is wrong, shown on every match"></div>
          <div class="field"><label>Type</label><select id="b-category"><option value="vulnerability">Vulnerability</option><option value="bug">Bug</option><option value="code_smell" selected>Code smell</option><option value="secret">Secret</option></select></div>
          <div class="field"><label>Match</label><div class="radios"><label class="check"><input type="radio" name="b-match" value="code" checked>Code pattern</label><label class="check"><input type="radio" name="b-match" value="regex">Text / regex</label></div></div>
          <div class="field full"><label>Languages</label><div class="langs" id="b-langs">${langChecks}</div><p class="hint">For "Text / regex" choose <b>Any file</b> to match in every file type.</p></div>
          <div class="field full"><label>Look for <span class="dim" style="font-weight:400">(one pattern per line; any of them matches)</span></label><textarea id="b-patterns" rows="3" placeholder="console.log(...)"></textarea></div>
          <div class="field full"><label>But not <span class="dim" style="font-weight:400">(optional, one per line)</span></label><textarea id="b-nots" rows="2" placeholder="console.log(&quot;debug&quot;)"></textarea></div>
          <div class="field"><label>Only in paths <span class="dim" style="font-weight:400">(optional)</span></label><textarea id="b-include" rows="2" placeholder="src/**"></textarea></div>
          <div class="field"><label>Skip paths <span class="dim" style="font-weight:400">(optional)</span></label><textarea id="b-exclude" rows="2" placeholder="**/test/**"></textarea></div>
          <div class="field full"><label>How to fix <span class="dim" style="font-weight:400">(optional, shown in the report)</span></label><input id="b-fix" placeholder="Use the logger instead."></div>
        </div>
        <div class="builder" data-for="gitleaks" hidden>
          <div class="field"><label>Rule ID</label><input id="b-gid" class="mono" placeholder="internal-api-key"></div>
          <div class="field"><label>Description</label><input id="b-gdesc" placeholder="Internal API key"></div>
          <div class="field full"><label>Secret pattern (regex)</label><input id="b-gregex" class="mono" placeholder="(?i)sakha[_-]?key[_-]?[0-9a-f]{32}"></div>
          <div class="field"><label>Keywords <span class="dim" style="font-weight:400">(comma separated, speeds up scanning)</span></label><input id="b-gkeywords" placeholder="sakha"></div>
          <div class="field"><label>Minimum entropy <span class="dim" style="font-weight:400">(optional, e.g. 3.5)</span></label><input id="b-gentropy" type="number" step="0.1" min="0" max="8"></div>
          <div class="field full"><label>Only in files matching <span class="dim" style="font-weight:400">(optional regex)</span></label><input id="b-gpath" class="mono" placeholder="\\.env$"></div>
        </div>
      </div>
      <div id="m-editor" hidden>
        <div class="row" id="upload-row" hidden style="margin-bottom:10px"><input type="file" id="c-file" accept=".yml,.yaml,.toml,.txt"><span class="hint">Semgrep rule file (.yml) or Gitleaks rules (.toml). Its content appears below so you can check it.</span></div>
        <div class="row" style="justify-content:space-between;margin-bottom:8px"><span class="hint" data-for="semgrep">Semgrep YAML: a <code>rules:</code> list. <a href="https://semgrep.dev/docs/writing-rules/rule-syntax" target="_blank" rel="noopener">Syntax ↗</a></span>
          <span class="hint" data-for="gitleaks" hidden>Gitleaks TOML: one or more <code>[[rules]]</code> blocks. Default rules are always kept. <a href="https://github.com/gitleaks/gitleaks#configuration" target="_blank" rel="noopener">Syntax ↗</a></span>
          <button class="sec" type="button" id="c-template">${icon('spark')}Insert example</button></div>
        <textarea id="c-content" rows="16" spellcheck="false" placeholder="Paste or write the rule here"></textarea>
      </div>
      </div>

      <div><div class="panel" style="padding:16px;background:var(--bg2);box-shadow:none">
        <div class="ptitle" style="margin-bottom:10px"><span class="pic">${icon('beaker')}</span><h2 style="font-size:15px">Try it on a snippet</h2></div>
        <div class="row" style="margin-bottom:8px"><select id="t-lang" style="flex:1">${langOpts}</select></div>
        <textarea id="t-sample" rows="8" spellcheck="false" placeholder="Paste a few lines of code (or text) the rule should catch"></textarea>
        <div class="row" style="margin-top:10px"><button class="sec" type="button" id="c-test">${icon('play')}Run test</button><button class="sec" type="button" id="c-preview">${icon('code')}Show generated rule</button></div>
        <div id="t-out"></div>
        <div class="cheat" data-for="semgrep"><b>Code pattern cheatsheet</b>
          <div><code>eval(...)</code> any call to eval, any arguments</div><div><code>$X == $X</code> the same expression on both sides</div>
          <div><code>requests.get(..., verify=False)</code> a call with that argument</div><div><code>password = "..."</code> any string literal</div>
          <div>Text / regex: <code>(?i)todo|fixme</code>, <code>\\bAKIA[0-9A-Z]{16}\\b</code></div></div>
      </div></div></div>

      <div class="row" style="margin-top:18px;border-top:1px solid var(--line);padding-top:18px"><button type="button" id="c-save">${icon('check')}Test and save</button><span class="hint" id="c-msg"></span></div>
    </section>
  </section>
  <div class="floattoast" id="ftoast">${icon('check')}<span></span></div>
  <script type="application/json" id="rdata">${data}</script><script src="/assets/rules.js"></script>` });
}
