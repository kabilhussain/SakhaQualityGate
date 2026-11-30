// Rules: each user's own custom rules (Semgrep for code in any language, Gitleaks for secrets),
// the rules they ignore, and the rule catalogs the UI lists for no-code on/off switches.
//
// Custom rules come from a file, the editor or the no-code builder; every save is test-run in the tool's
// own container first, so a broken rule can never make a real scan fail.
// Ignored rules are removed from scan results before the gate decides (see isIgnored in scan.mjs).

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import YAML from 'yaml';
import { db, DATA_DIR, now, json } from './db.mjs';
import { docker, CONFIG, sonarApi, sonarSettings } from './scan.mjs';
import { getSettings } from './settings.mjs';

db.exec(`
CREATE TABLE IF NOT EXISTS custom_rules (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tool TEXT NOT NULL,                  -- semgrep | gitleaks
  name TEXT NOT NULL,
  source TEXT NOT NULL,                -- file | editor | builder
  content TEXT NOT NULL,               -- the rule file (YAML for Semgrep, TOML [[rules]] for Gitleaks)
  builder TEXT,                        -- JSON form values, when made with the builder (so it can be edited there again)
  rule_ids TEXT,                       -- JSON list of the rule ids in the file
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS ignored_rules (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tool TEXT NOT NULL,
  rule TEXT NOT NULL,
  title TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (user_id, rule)
);
`);

export const CUSTOM_TOOLS = ['semgrep', 'gitleaks'];

// Languages for the builder, with a file name for test snippets. "regex" matches plain text in any file.
export const LANGUAGES = [
  ['regex', 'Any file (text / regex)', 'sample.txt'], ['generic', 'Generic (any language, code-like)', 'sample.txt'],
  ['javascript', 'JavaScript', 'sample.js'], ['typescript', 'TypeScript', 'sample.ts'], ['python', 'Python', 'sample.py'],
  ['java', 'Java', 'Sample.java'], ['kotlin', 'Kotlin', 'Sample.kt'], ['csharp', 'C#', 'Sample.cs'], ['go', 'Go', 'sample.go'],
  ['ruby', 'Ruby', 'sample.rb'], ['php', 'PHP', 'sample.php'], ['scala', 'Scala', 'Sample.scala'], ['swift', 'Swift', 'sample.swift'],
  ['rust', 'Rust', 'sample.rs'], ['c', 'C', 'sample.c'], ['cpp', 'C++', 'sample.cpp'], ['bash', 'Bash', 'sample.sh'],
  ['dockerfile', 'Dockerfile', 'Dockerfile'], ['terraform', 'Terraform / HCL', 'main.tf'], ['yaml', 'YAML', 'sample.yaml'],
  ['json', 'JSON', 'sample.json'], ['html', 'HTML', 'index.html'], ['solidity', 'Solidity', 'sample.sol'], ['lua', 'Lua', 'sample.lua'],
  ['elixir', 'Elixir', 'sample.ex'], ['dart', 'Dart', 'sample.dart'], ['r', 'R', 'sample.R'], ['julia', 'Julia', 'sample.jl'],
  ['ocaml', 'OCaml', 'sample.ml'], ['clojure', 'Clojure', 'sample.clj'], ['apex', 'Apex', 'Sample.cls'], ['sql', 'SQL', 'sample.sql'],
];
const LANG_FILE = Object.fromEntries(LANGUAGES.map(([k, , f]) => [k, f]));

const SEMGREP_SEV = { critical: 'ERROR', high: 'ERROR', medium: 'WARNING', low: 'INFO', info: 'INFO' };
const FROM_SEMGREP_SEV = { ERROR: 'high', WARNING: 'medium', INFO: 'low', CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low' };
const SEMGREP_CAT = { vulnerability: 'security', bug: 'correctness', secret: 'secrets', code_smell: 'maintainability' };
const semgrepCategory = (id, cat) => (/secret/i.test(id) || cat === 'secrets' ? 'secret' : cat === 'security' ? 'vulnerability' : cat === 'correctness' ? 'bug' : 'code_smell');
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export const TEMPLATES = {
  semgrep: `rules:
  - id: no-eval
    languages: [javascript, typescript]
    severity: ERROR            # ERROR = high, WARNING = medium, INFO = low
    message: Do not use eval(); it runs any text as code.
    metadata:
      category: security       # security -> Vulnerability, correctness -> Bug, secrets -> Secret, other -> Code smell
      fix_hint: Parse the data (JSON.parse) or use a lookup table instead.
    pattern: eval(...)
`,
  gitleaks: `[[rules]]
id = "internal-api-key"
description = "Internal API key"
regex = '''(?i)sakha[_-]?key[_-]?[0-9a-f]{32}'''
keywords = ["sakha"]
`,
};

// ---------- parsing and building ----------
export function parseSemgrep(content) {
  let doc;
  try { doc = YAML.parse(String(content || '')); } catch (e) { throw new Error('Not valid YAML: ' + e.message.split('\n')[0]); }
  if (!doc || !Array.isArray(doc.rules) || !doc.rules.length) throw new Error('A Semgrep rule file needs a top-level "rules:" list with at least one rule.');
  return doc.rules.map((r, i) => {
    if (!r || typeof r !== 'object') throw new Error(`Rule ${i + 1} is not a mapping.`);
    if (!ID_RE.test(String(r.id || ''))) throw new Error(`Rule ${i + 1}: "id" is missing or has characters other than letters, digits, dot, dash and underscore.`);
    for (const k of ['message', 'languages', 'severity']) if (!r[k]) throw new Error(`Rule ${r.id}: "${k}" is required.`);
    return { id: String(r.id), message: String(r.message), severity: FROM_SEMGREP_SEV[String(r.severity).toUpperCase()] || 'low',
      languages: [].concat(r.languages).map(String), category: semgrepCategory(r.id, String((r.metadata || {}).category || '').toLowerCase()) };
  });
}

export function parseGitleaks(content) {
  const t = String(content || '');
  if (/^\s*\[extend\]/m.test(t)) throw new Error('Leave out the [extend] section: the default Gitleaks rules are always kept and your rules are added to them.');
  if (/^\s*\[allowlist\]/m.test(t)) throw new Error('A global [allowlist] is not supported here. Put an allowlist inside your rule ([[rules.allowlists]]).');
  const blocks = t.split(/^\s*\[\[rules\]\]\s*$/m).slice(1);
  if (!blocks.length) throw new Error('A Gitleaks rule starts with a [[rules]] line, then id, description and regex.');
  return blocks.map((b, i) => {
    const id = (b.match(/^\s*id\s*=\s*["']([^"']+)["']/m) || [])[1];
    if (!id || !ID_RE.test(id)) throw new Error(`Rule ${i + 1}: id = "..." is missing or invalid.`);
    if (!/^\s*(regex|path)\s*=/m.test(b)) throw new Error(`Rule ${id}: a regex (or path) is required.`);
    return { id, message: (b.match(/^\s*description\s*=\s*["']([^"']*)["']/m) || [])[1] || id, severity: 'high', languages: ['any'], category: 'secret' };
  });
}

export const parseRules = (tool, content) => (tool === 'gitleaks' ? parseGitleaks(content) : parseSemgrep(content));

const lines = v => (Array.isArray(v) ? v : String(v || '').split('\n')).map(x => String(x).trim()).filter(Boolean);

// The no-code builder: form values -> a rule file.
export function buildRule(tool, b) {
  b = b || {};
  const id = String(b.id || '').trim();
  if (!ID_RE.test(id)) throw new Error('Rule ID: letters, digits, dot, dash and underscore only, e.g. no-console-log.');
  if (tool === 'gitleaks') {
    const regex = String(b.regex || '').trim();
    if (!regex) throw new Error('Enter the regular expression that matches the secret.');
    if (regex.includes("'''")) throw new Error("The regex cannot contain three single quotes (''').");
    try { new RegExp(regex.replace(/^\(\?i\)/, '')); } catch (e) { throw new Error('The regex is not valid: ' + e.message); }
    const kw = lines(String(b.keywords || '').replace(/,/g, '\n')).map(k => k.toLowerCase());
    const q = s => JSON.stringify(String(s));
    const out = ['[[rules]]', `id = ${q(id)}`, `description = ${q(String(b.message || id).trim())}`, `regex = '''${regex}'''`];
    if (kw.length) out.push(`keywords = [${kw.map(q).join(', ')}]`);
    if (Number(b.entropy) > 0) out.push(`entropy = ${Number(b.entropy)}`);
    if (String(b.path || '').trim()) { if (String(b.path).includes("'''")) throw new Error("The path cannot contain '''."); out.push(`path = '''${String(b.path).trim()}'''`); }
    return out.join('\n') + '\n';
  }
  const message = String(b.message || '').trim();
  if (!message) throw new Error('Enter the message shown when the rule matches.');
  const regexMode = b.matchType === 'regex';
  let languages = [].concat(b.languages || []).map(String).filter(l => LANG_FILE[l]);
  if (!languages.length) languages = [regexMode ? 'regex' : 'generic'];
  if (!regexMode && languages.includes('regex')) throw new Error('"Any file (text / regex)" works with the Text / regex match type only.');
  const pats = lines(b.patterns), nots = lines(b.notPatterns);
  if (!pats.length) throw new Error('Enter at least one pattern to look for.');
  if (regexMode) for (const p of [...pats, ...nots]) { try { new RegExp(p.replace(/^\(\?i\)/, '')); } catch (e) { throw new Error(`Not a valid regex: ${p} (${e.message})`); } }
  const k = regexMode ? 'pattern-regex' : 'pattern', kn = regexMode ? 'pattern-not-regex' : 'pattern-not';
  const rule = {
    id, languages, severity: SEMGREP_SEV[b.severity] || 'WARNING', message,
    metadata: { category: SEMGREP_CAT[b.category] || 'maintainability', ...(String(b.fix || '').trim() ? { fix_hint: String(b.fix).trim() } : {}), source: 'sakha-quality-gate builder' },
  };
  const include = lines(b.include), exclude = lines(b.exclude);
  if (include.length || exclude.length) rule.paths = { ...(include.length ? { include } : {}), ...(exclude.length ? { exclude } : {}) };
  const any = pats.length === 1 ? { [k]: pats[0] } : { 'pattern-either': pats.map(p => ({ [k]: p })) };
  if (nots.length) rule.patterns = [any, ...nots.map(p => ({ [kn]: p }))];
  else Object.assign(rule, any);
  return YAML.stringify({ rules: [rule] }, { lineWidth: 0 });
}

// ---------- running a rule against a snippet ----------
const GITLEAKS_HEAD = 'title = "Sakha Quality Gate"\n\n[extend]\nuseDefault = true\n\n';

export async function testRule({ tool, content, sample, language, filename }) {
  if (!CUSTOM_TOOLS.includes(tool)) throw new Error('Custom rules are supported for Semgrep and Gitleaks.');
  const rand = crypto.randomBytes(5).toString('hex');
  const dir = path.join(CONFIG.workRoot, `ruletest-${rand}`);
  const file = String(filename || '').trim().replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80) || LANG_FILE[language] || 'sample.txt';
  fs.mkdirSync(path.join(dir, 'rules'), { recursive: true }); fs.mkdirSync(path.join(dir, 'sample'), { recursive: true }); fs.mkdirSync(path.join(dir, 'out'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'sample', file), String(sample || ''));
  try {
    if (tool === 'semgrep') {
      fs.writeFileSync(path.join(dir, 'rules', 'rule.yml'), content);
      const out = path.join(dir, 'out', 'semgrep.json');
      const r = await docker({ name: `gate-ruletest-${rand}`, image: CONFIG.images.semgrep, stdoutFile: out, timeoutSec: 180, okCodes: [0, 1, 2, 3, 4, 5, 7],
        mounts: [`${dir}/rules:/rules:ro`, `${dir}/sample:/sample:ro`],
        command: ['semgrep', 'scan', '--config', '/rules/rule.yml', '--metrics=off', '--json', '--no-git-ignore', '--scan-unknown-extensions', '/sample'] });
      let j = null; try { j = JSON.parse(fs.readFileSync(out, 'utf8')); } catch {}
      if (!j) return { ok: false, errors: [r.error || 'Semgrep gave no output'], matches: [] };
      const errors = (j.errors || []).filter(e => String(e.level || 'error').toLowerCase() === 'error')
        .map(e => String(e.long_msg || e.message || e.type || 'error').replace(/\s+/g, ' ').slice(0, 400));
      const matches = (j.results || []).map(x => ({ line: x.start && x.start.line, rule: String(x.check_id || '').replace(/^rules\./, ''), message: x.extra && x.extra.message, code: (x.extra && x.extra.lines || '').slice(0, 300) }));
      return { ok: !errors.length, errors, matches, file };
    }
    // Gitleaks: the rule on its own (so only its matches are shown), then the full config the scans will use.
    fs.writeFileSync(path.join(dir, 'rules', 'gitleaks.toml'), 'title = "test"\n\n' + content);
    const run = async cfg => docker({ name: `gate-ruletest-${rand}-${crypto.randomBytes(2).toString('hex')}`, image: CONFIG.images.gitleaks, timeoutSec: 120,
      mounts: [`${dir}/rules:/rules:ro`, `${dir}/sample:/sample:ro`, `${dir}/out:/out`],
      command: ['detect', '--source', '/sample', '--no-git', '--config', `/rules/${cfg}`, '--report-format', 'json', '--report-path', '/out/r.json', '--exit-code', '0'] });
    const r = await run('gitleaks.toml');
    if (!r.ok) return { ok: false, errors: [r.error.replace(/^exit \d+: /, '')], matches: [] };
    let found = []; try { found = JSON.parse(fs.readFileSync(path.join(dir, 'out', 'r.json'), 'utf8')) || []; } catch {}
    return { ok: true, errors: [], file, matches: found.map(x => ({ line: x.StartLine, rule: x.RuleID, message: x.Description, code: '' })) };
  } finally { try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} }
}

// The Gitleaks config a scan uses: the default rules plus every enabled custom Gitleaks rule of the user.
function gitleaksConfig(rows) {
  if (!rows.length) return '';
  return GITLEAKS_HEAD + rows.map(r => `# ---- ${String(r.name).replace(/\n/g, ' ')}\n${r.content.trim()}\n`).join('\n');
}

async function checkGitleaksCombined(rows) {
  const cfg = gitleaksConfig(rows);
  if (!cfg) return;
  const rand = crypto.randomBytes(5).toString('hex');
  const dir = path.join(CONFIG.workRoot, `ruletest-${rand}`);
  fs.mkdirSync(path.join(dir, 'sample'), { recursive: true }); fs.mkdirSync(path.join(dir, 'out'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'gitleaks.toml'), cfg);
  try {
    const r = await docker({ name: `gate-ruletest-${rand}`, image: CONFIG.images.gitleaks, timeoutSec: 120, mounts: [`${dir}:/w`],
      command: ['detect', '--source', '/w/sample', '--no-git', '--config', '/w/gitleaks.toml', '--report-format', 'json', '--report-path', '/w/out/r.json', '--exit-code', '0'] });
    if (!r.ok) throw new Error('Together with your other Gitleaks rules the config does not load: ' + r.error.replace(/^exit \d+: /, ''));
  } finally { try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} }
}

// ---------- custom rules (CRUD) ----------
const rowView = r => r && ({ ...r, builder: json(r.builder, null), rule_ids: json(r.rule_ids, []), enabled: !!r.enabled });
export const listCustom = userId => db.prepare('SELECT * FROM custom_rules WHERE user_id = ? ORDER BY tool, name COLLATE NOCASE').all(userId).map(rowView);
export const getCustom = (userId, id) => rowView(db.prepare('SELECT * FROM custom_rules WHERE id = ? AND user_id = ?').get(Number(id), userId));

export async function saveCustom(userId, input) {
  const tool = String(input.tool || '');
  if (!CUSTOM_TOOLS.includes(tool)) throw new Error('Custom rules are supported for Semgrep and Gitleaks.');
  const source = ['file', 'editor', 'builder'].includes(input.source) ? input.source : 'editor';
  const content = source === 'builder' ? buildRule(tool, input.builder) : String(input.content || '').replace(/\r\n/g, '\n');
  if (content.length > 300000) throw new Error('The rule file is larger than 300 KB.');
  const parsed = parseRules(tool, content);
  const ids = parsed.map(r => r.id);
  const dupInFile = ids.find((x, i) => ids.indexOf(x) !== i);
  if (dupInFile) throw new Error(`The rule id "${dupInFile}" is used twice in this file.`);
  const others = listCustom(userId).filter(r => r.tool === tool && r.id !== Number(input.id));
  const clash = ids.find(x => others.some(o => o.rule_ids.includes(x)));
  if (clash) throw new Error(`Another of your ${tool} rule sets already has a rule with id "${clash}".`);
  const name = String(input.name || '').trim().slice(0, 120) || (parsed.length === 1 ? parsed[0].id : `${parsed.length} ${tool} rules`);

  // Test-run before saving, so a broken rule never reaches a real scan.
  const test = await testRule({ tool, content, sample: '', language: 'regex' });
  if (!test.ok) throw new Error('The tool rejected this rule: ' + test.errors.join(' | '));
  if (tool === 'gitleaks') await checkGitleaksCombined([...others.filter(o => o.enabled), { name, content }]);

  const values = { user_id: userId, tool, name, source, content, builder: source === 'builder' ? JSON.stringify(input.builder) : null, rule_ids: JSON.stringify(ids), updated_at: now() };
  if (input.id) {
    const ch = db.prepare(`UPDATE custom_rules SET tool=@tool, name=@name, source=@source, content=@content, builder=@builder, rule_ids=@rule_ids, updated_at=@updated_at
      WHERE id=@id AND user_id=@user_id`).run({ ...values, id: Number(input.id) }).changes;
    if (!ch) throw new Error('Rule set not found.');
    return getCustom(userId, input.id);
  }
  const id = db.prepare(`INSERT INTO custom_rules (user_id, tool, name, source, content, builder, rule_ids, updated_at)
    VALUES (@user_id, @tool, @name, @source, @content, @builder, @rule_ids, @updated_at)`).run(values).lastInsertRowid;
  return getCustom(userId, id);
}
export async function setCustomEnabled(userId, id, enabled) {
  const row = getCustom(userId, id);
  if (!row) throw new Error('Rule set not found.');
  if (enabled && row.tool === 'gitleaks') await checkGitleaksCombined([...listCustom(userId).filter(o => o.tool === 'gitleaks' && o.enabled && o.id !== row.id), row]);
  db.prepare('UPDATE custom_rules SET enabled = ?, updated_at = ? WHERE id = ? AND user_id = ?').run(enabled ? 1 : 0, now(), row.id, userId);
}
export const deleteCustom = (userId, id) => db.prepare('DELETE FROM custom_rules WHERE id = ? AND user_id = ?').run(Number(id), userId).changes;

// What a scan of this user needs.
export function customRulesFor(userId) {
  const on = listCustom(userId).filter(r => r.enabled);
  return {
    semgrep: on.filter(r => r.tool === 'semgrep').map(r => ({ name: r.name, content: r.content })),
    gitleaks: gitleaksConfig(on.filter(r => r.tool === 'gitleaks')),
  };
}
export const ignoredFor = userId => db.prepare('SELECT rule FROM ignored_rules WHERE user_id = ?').all(userId).map(r => r.rule);

export function setIgnored(userId, items, ignored) {
  const add = db.prepare('INSERT INTO ignored_rules (user_id, tool, rule, title) VALUES (?, ?, ?, ?) ON CONFLICT (user_id, rule) DO UPDATE SET tool = excluded.tool, title = excluded.title');
  const del = db.prepare('DELETE FROM ignored_rules WHERE user_id = ? AND rule = ?');
  db.transaction(() => {
    for (const it of items.slice(0, 5000)) {
      const rule = String(it.rule || '').trim().slice(0, 300);
      if (!rule) continue;
      if (ignored) add.run(userId, String(it.tool || '').slice(0, 40), rule, String(it.title || '').slice(0, 300));
      else del.run(userId, rule);
    }
  })();
}

// ---------- catalogs ----------
const CAT_DIR = path.join(DATA_DIR, 'catalog');
const WEEK = 7 * 86400000;
const mem = {};
async function cached(key, maxAge, load, refresh) {
  const file = path.join(CAT_DIR, key + '.json');
  if (!refresh && mem[key] && Date.now() - mem[key].at < maxAge) return mem[key].rules;
  if (!refresh) { try { const j = JSON.parse(fs.readFileSync(file, 'utf8')); if (Date.now() - j.at < maxAge) { mem[key] = j; return j.rules; } } catch {} }
  const rules = await load();
  mem[key] = { at: Date.now(), rules };
  fs.mkdirSync(CAT_DIR, { recursive: true });
  fs.writeFileSync(file, JSON.stringify(mem[key]));
  return rules;
}
async function fetchText(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(60000), headers: { 'user-agent': 'sakha-quality-gate' } });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.text();
}

// The rule packs every scan runs (p/default and p/secrets), from the Semgrep registry.
const semgrepCatalog = refresh => cached('semgrep', WEEK, async () => {
  const out = new Map();
  for (const pack of ['default', 'secrets']) {
    const doc = YAML.parse(await fetchText(`https://semgrep.dev/c/p/${pack}`));
    for (const r of doc.rules || []) {
      if (!r.id || out.has(r.id)) continue;
      const md = r.metadata || {};
      out.set(r.id, { tool: 'semgrep', id: r.id, title: String(r.message || '').replace(/\s+/g, ' ').slice(0, 220), severity: FROM_SEMGREP_SEV[String(r.severity).toUpperCase()] || 'low',
        category: semgrepCategory(r.id, String(md.category || '').toLowerCase()), languages: [].concat(r.languages || []), cwe: (String([].concat(md.cwe || [])[0] || '').match(/CWE-\d+/) || [''])[0], pack: 'p/' + pack });
    }
  }
  return [...out.values()];
}, refresh);

// Gitleaks' built-in rules (the same list the scanner uses).
const gitleaksCatalog = refresh => cached('gitleaks', WEEK, async () => {
  const t = await fetchText('https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml');
  return t.split(/^\[\[rules\]\]\s*$/m).slice(1).map(b => {
    const id = (b.match(/^\s*id\s*=\s*"([^"]+)"/m) || [])[1];
    return id && { tool: 'gitleaks', id, title: (b.match(/^\s*description\s*=\s*"([^"]*)"/m) || [])[1] || id, severity: 'high', category: 'secret', languages: ['any'] };
  }).filter(Boolean);
}, refresh);

// SonarQube's rules, from the user's own SonarQube server.
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4, '': 5 };
const SONAR_SEV = { BLOCKER: 'critical', CRITICAL: 'high', MAJOR: 'medium', MINOR: 'low', INFO: 'info' };
const SONAR_IMPACT = { BLOCKER: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', INFO: 'info' };
const SONAR_TYPE = { VULNERABILITY: 'vulnerability', BUG: 'bug', CODE_SMELL: 'code_smell', SECURITY_HOTSPOT: 'vulnerability' };
const sonarCatalog = (userId, refresh) => cached(`sonar-${userId}`, 3600000, async () => {
  const s = sonarSettings(getSettings(userId).sonar);
  if (!s.token) throw new Error('Set a SonarQube token in Settings to list its rules.');
  const out = [];
  for (let p = 1; p <= 40; p++) {
    // "type" and "impacts" are always returned; asking for "type" in f= is refused by newer SonarQube versions.
    const j = await sonarApi(s, 'rules/search', { f: 'name,langName,severity', ps: 500, p });
    for (const r of j.rules || []) {
      const impact = (r.impacts || []).map(x => SONAR_IMPACT[x.severity]).filter(Boolean).sort((a, b) => SEV_RANK[a] - SEV_RANK[b])[0];
      const security = (r.impacts || []).some(x => x.softwareQuality === 'SECURITY');
      out.push({ tool: 'sonarqube', id: r.key, title: r.name, severity: SONAR_SEV[r.severity] || impact || 'info',
        category: SONAR_TYPE[r.type] || (security ? 'vulnerability' : 'code_smell'), languages: [r.langName || r.lang || ''] });
    }
    if (out.length >= (j.paging ? j.paging.total : j.total || 0) || !(j.rules || []).length) break;
  }
  return out;
}, refresh);

// Every rule that reported something in this user's scans, from any tool.
function seenCatalog(userId) {
  const rows = db.prepare(`SELECT f.rule, f.tools, f.severity, f.category, f.message, COUNT(*) n FROM findings f JOIN scans s ON s.id = f.scan_id
    WHERE s.user_id = ? GROUP BY f.rule, f.tools, f.severity, f.category ORDER BY n DESC LIMIT 20000`).all(userId);
  const map = new Map();
  for (const r of rows) for (const rule of String(r.rule || '').split(', ').filter(Boolean)) {
    const cur = map.get(rule) || { tool: String(r.tools).split(',')[0], id: rule, title: r.message, severity: r.severity, category: r.category, languages: [], hits: 0, tools: new Set() };
    cur.hits += r.n; String(r.tools).split(',').filter(Boolean).forEach(t => cur.tools.add(t));
    map.set(rule, cur);
  }
  // Ignored rules no longer show up in findings; keep them listed so they can be switched back on.
  for (const ig of db.prepare('SELECT * FROM ignored_rules WHERE user_id = ?').all(userId)) {
    if (!map.has(ig.rule)) map.set(ig.rule, { tool: ig.tool, id: ig.rule, title: ig.title || '', severity: '', category: '', languages: [], hits: 0, tools: new Set([ig.tool]) });
  }
  return [...map.values()].map(x => ({ ...x, tool: [...x.tools].join(', ') || x.tool, tools: undefined }));
}

function customCatalog(userId) {
  return listCustom(userId).flatMap(r => { try { return parseRules(r.tool, r.content).map(x => ({ ...x, tool: r.tool, set: r.name, setId: r.id, setEnabled: r.enabled })); } catch { return []; } });
}

export const CATALOG_SOURCES = ['seen', 'semgrep', 'gitleaks', 'sonarqube', 'custom'];

export async function catalog(userId, { source = 'seen', q = '', severity = '', language = '', category = '', status = '', page = 1, per = 50, refresh = false } = {}) {
  if (!CATALOG_SOURCES.includes(source)) source = 'seen';
  let all;
  if (source === 'semgrep') all = await semgrepCatalog(refresh);
  else if (source === 'gitleaks') all = await gitleaksCatalog(refresh);
  else if (source === 'sonarqube') all = await sonarCatalog(userId, refresh);
  else if (source === 'custom') all = customCatalog(userId);
  else all = seenCatalog(userId);
  const ignored = new Set(ignoredFor(userId));
  const isOff = id => ignored.has(id) || [...ignored].some(i => id.endsWith('.' + i));
  const languages = [...new Set(all.flatMap(r => r.languages || []).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  const words = String(q).toLowerCase().split(/\s+/).filter(Boolean);
  let rows = all.filter(r => (!severity || r.severity === severity) && (!category || r.category === category) && (!language || (r.languages || []).includes(language))
    && (!words.length || words.every(w => `${r.id} ${r.title} ${(r.languages || []).join(' ')} ${r.cwe || ''}`.toLowerCase().includes(w))));
  rows = rows.map(r => ({ ...r, ignored: isOff(r.id) }));
  if (status === 'ignored') rows = rows.filter(r => r.ignored);
  if (status === 'enabled') rows = rows.filter(r => !r.ignored);
  if (source === 'seen') rows.sort((a, b) => b.hits - a.hits);
  else rows.sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || a.id.localeCompare(b.id));
  per = Math.min(Math.max(Number(per) || 50, 10), 200);
  const pages = Math.max(1, Math.ceil(rows.length / per));
  page = Math.min(Math.max(Number(page) || 1, 1), pages);
  return { source, total: all.length, matched: rows.length, ignoredCount: rows.filter(r => r.ignored).length, page, pages, per, languages,
    rows: rows.slice((page - 1) * per, page * per), allIds: rows.length <= 5000 ? rows.map(r => ({ rule: r.id, tool: r.tool.split(', ')[0], title: r.title })) : null };
}

export const ruleStats = userId => ({
  ignored: db.prepare('SELECT COUNT(*) n FROM ignored_rules WHERE user_id = ?').get(userId).n,
  custom: db.prepare('SELECT COUNT(*) n FROM custom_rules WHERE user_id = ?').get(userId).n,
  customEnabled: db.prepare('SELECT COUNT(*) n FROM custom_rules WHERE user_id = ? AND enabled = 1').get(userId).n,
});
