// Sakha Quality Gate: one Node process that receives GitHub events, runs the scans, applies the
// gate rules, reports back to GitHub and shows the results in a web UI.
//
// Start:   npm install && npm start      (then open http://localhost:8787)
//
// No GitHub or SonarQube credentials are needed to start. Every user signs in and enters their
// own GitHub App and SonarQube settings on the Settings page.
//
// Optional environment variables:
//   PORT, HOST        default 8787, 127.0.0.1
//   PUBLIC_URL        the public address (tunnel), e.g. https://abc.trycloudflare.com. Used for links from GitHub to reports
//   DATA_DIR          where the SQLite database and master.key live (default ./data)
//   APP_SECRET_KEY    64 hex characters to encrypt stored secrets with, instead of DATA_DIR/master.key
//   TRUST_PROXY       Express "trust proxy" setting (default: loopback, for a tunnel on the same machine)
//   plus the tool settings of scan.mjs (TOOL_TIMEOUT_SEC, IMAGE_*, RUNNER_WORK_DIR, ...)

import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { db, DATA_DIR } from './db.mjs';
import * as auth from './auth.mjs';
import * as gh from './github.mjs';
import * as views from './views.mjs';
import { checkRef, sonarApi, sonarSettings, ALL_TOOLS, CONFIG } from './scan.mjs';
import { getSettings, publicSettings, saveSettings, settingsForApp, allGithubSettings, githubReady } from './settings.mjs';
import * as rules from './rules.mjs';
import { parseRepoUrl, lsRemote, addUrlProject, resolveAccess, setProjectToken, projectToken, tokenHint } from './publicrepo.mjs';
import { startWorker, enqueuePr, enqueueBranch, syncAll, syncInstallation, removeInstallation, saveInstallation,
  upsertProject, queueState, deleteOldScans, scanView } from './worker.mjs';

// Clones go under the data folder by default: Docker Desktop can only mount folders under your home.
if (!process.env.RUNNER_WORK_DIR) CONFIG.workRoot = path.join(DATA_DIR, 'work');

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '127.0.0.1';
const PUBLIC_URL = (process.env.PUBLIC_URL || '').replace(/\/+$/, '');
const ts = () => new Date().toISOString();

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', process.env.TRUST_PROXY || 'loopback');
app.use((req, res, next) => { res.set({ 'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'referrer-policy': 'same-origin' }); next(); });

app.get('/health', (_req, res) => res.json({ ok: true, ...queueState() }));
app.use('/assets', express.static(path.join(path.dirname(fileURLToPath(import.meta.url)), 'public'), { maxAge: '1h', index: false }));

// ---------- GitHub webhook ----------
// Each user connects their own GitHub App, so the delivery is matched to a user by the App id GitHub
// sends in X-GitHub-Hook-Installation-Target-ID, and verified with that user's webhook secret.
const PR_ACTIONS = ['opened', 'synchronize', 'reopened', 'ready_for_review'];

app.post('/github/webhook', express.raw({ type: '*/*', limit: '25mb' }), (req, res) => {
  const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  const sig = req.get('x-hub-signature-256');
  const appId = req.get('x-github-hook-installation-target-id');
  let s = appId ? settingsForApp(appId) : null;
  if (s && !gh.verifySignature(raw, sig, s.webhookSecret)) s = null;
  if (!s) s = allGithubSettings().find(x => gh.verifySignature(raw, sig, x.webhookSecret)) || null;
  if (!s) {
    console.log(`${ts()} [github] webhook rejected: no user has App ${appId || '?'} with a matching webhook secret`);
    return res.status(401).json({ error: 'Signature does not match the webhook secret of any connected GitHub App' });
  }
  let payload;
  try { payload = JSON.parse(raw.toString('utf8')); } catch { return res.status(400).json({ error: 'Body is not JSON' }); }
  const event = String(req.get('x-github-event') || '');
  res.status(202).json({ ok: true });                       // answer at once; GitHub gives up after 10 seconds
  handleEvent(s, event, payload).catch(e => console.log(`${ts()} [github] ${event} for user ${s.userId} failed: ${e.message}`));
});

async function handleEvent(s, event, p) {
  const inst = p.installation || {};
  if (event === 'ping') return console.log(`${ts()} [github] ping from App ${s.appId}`);
  if (event === 'installation') {
    if (p.action === 'deleted') return removeInstallation(s.userId, inst.id);
    if (p.action === 'suspend') return db.prepare('UPDATE installations SET suspended = 1 WHERE id = ? AND user_id = ?').run(inst.id, s.userId);
    const n = await syncInstallation(s, inst);
    return console.log(`${ts()} [github] installation ${inst.id} (${inst.account && inst.account.login}) ${p.action}: ${n} repositories`);
  }
  if (event === 'installation_repositories') {
    const n = await syncInstallation(s, await gh.getInstallation(s, inst.id));
    return console.log(`${ts()} [github] installation ${inst.id} repositories ${p.action}: now ${n}`);
  }
  if (event !== 'pull_request') return;
  const pr = p.pull_request || {};
  if (!PR_ACTIONS.includes(p.action) || pr.draft || !inst.id) return;
  if (!db.prepare('SELECT 1 FROM installations WHERE id = ?').get(inst.id)) {
    try { saveInstallation(s.userId, await gh.getInstallation(s, inst.id)); } catch { saveInstallation(s.userId, { id: inst.id }); }
  }
  const project = upsertProject(s.userId, inst.id, p.repository);
  await enqueuePr(s, project, {
    prNumber: pr.number, prTitle: pr.title || '', headSha: pr.head.sha, headBranch: pr.head.ref,
    baseSha: pr.base.sha, baseBranch: pr.base.ref,
  });
}

// ---------- sessions and sign in ----------
app.use(express.urlencoded({ extended: false, limit: '200kb' }));
app.use(express.json({ limit: '1mb' }));             // custom rule files can be up to 300 KB
app.use(auth.sessionMiddleware);

const flashOf = q => ({ ok: q.ok ? String(q.ok) : '', err: q.err ? String(q.err) : '' });
const back = (res, path, kind, msg) => res.redirect(`${path}?${kind}=${encodeURIComponent(String(msg).slice(0, 300))}`);
const safeNext = n => (typeof n === 'string' && /^\/(?!\/)/.test(n) ? n : '/');

app.get('/setup', (req, res) => (auth.userCount() ? res.redirect('/login') : res.send(views.setupPage({}))));
app.post('/setup', (req, res) => {
  if (auth.userCount()) return res.redirect('/login');
  try { auth.createUser(String(req.body.username || '').trim(), String(req.body.password || ''), true); }
  catch (e) { return res.send(views.setupPage({ err: e.message })); }
  auth.login(res, req.body.username, req.body.password, req.secure);
  res.redirect('/settings?ok=' + encodeURIComponent('Admin account created. Now connect your GitHub App.'));
});
app.get('/login', (req, res) => (auth.userCount() ? res.send(views.loginPage({ next: req.query.next })) : res.redirect('/setup')));
app.post('/login', (req, res) => {
  const u = auth.login(res, String(req.body.username || '').trim(), String(req.body.password || ''), req.secure);
  if (!u) return res.status(401).send(views.loginPage({ err: 'Wrong user name or password.', next: req.body.next }));
  res.redirect(safeNext(req.body.next));
});
app.post('/logout', (req, res) => { auth.logout(req, res); res.redirect('/login'); });

// Everything below needs a signed-in user.
app.use((req, res, next) => {
  if (req.user) return next();
  if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Sign in first' });
  if (!auth.userCount()) return res.redirect('/setup');
  res.redirect('/login?next=' + encodeURIComponent(req.originalUrl));
});
const adminOnly = (req, res, next) => (req.user.isAdmin ? next() : res.status(403).send(views.notFound({ user: req.user })));

// Loads a project or scan of the signed-in user; other users' data looks like it does not exist.
const ownProject = (req, id) => db.prepare('SELECT * FROM projects WHERE id = ? AND user_id = ?').get(Number(id), req.user.id);
const ownScan = (req, id) => scanView(db.prepare('SELECT * FROM scans WHERE id = ? AND user_id = ?').get(Number(id), req.user.id));

function findingsFor(scanId, q, limit = 1000) {
  const where = ['scan_id = @scanId'], p = { scanId };
  if (q.severity) { where.push('severity = @severity'); p.severity = String(q.severity); }
  if (q.category) { where.push('category = @category'); p.category = String(q.category); }
  if (q.tool && ALL_TOOLS.includes(String(q.tool))) { where.push("(',' || tools || ',') LIKE @tool"); p.tool = `%,${q.tool},%`; }
  if (q.new === '1' || q.new === 'true') where.push('is_new = 1');
  const w = where.join(' AND ');
  const order = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, is_new DESC, file, line";
  return {
    rows: db.prepare(`SELECT * FROM findings WHERE ${w} ORDER BY ${order} LIMIT ${Number(limit)}`).all(p),
    total: db.prepare(`SELECT COUNT(*) n FROM findings WHERE ${w}`).get(p).n,
  };
}
const filtersOf = q => ({ severity: String(q.severity || ''), category: String(q.category || ''), tool: String(q.tool || ''), new: q.new === '1' ? '1' : '' });

function projectsWithLast(userId) {
  return db.prepare('SELECT * FROM projects WHERE user_id = ? ORDER BY active DESC, full_name COLLATE NOCASE').all(userId).map(p => ({
    ...p, access_token_enc: undefined, hasToken: !!p.access_token_enc,
    last: p.last_scan_id ? scanView(db.prepare('SELECT * FROM scans WHERE id = ?').get(p.last_scan_id)) : null,
  }));
}

// ---------- pages ----------
app.get('/', (req, res) => res.send(views.projectsPage({
  user: req.user, projects: projectsWithLast(req.user.id), settings: publicSettings(req.user.id), flash: flashOf(req.query), queue: queueState(),
})));

app.get('/projects/:id', (req, res) => {
  const project = ownProject(req, req.params.id);
  if (!project) return res.status(404).send(views.notFound({ user: req.user }));
  const scans = db.prepare('SELECT * FROM scans WHERE project_id = ? ORDER BY id DESC LIMIT 200').all(project.id).map(scanView);
  res.send(views.projectPage({ user: req.user, project: { ...project, access_token_enc: undefined, hasToken: !!project.access_token_enc, tokenHint: tokenHint(project) }, scans, flash: flashOf(req.query) }));
});

app.get('/scans/:id', (req, res) => {
  const row = db.prepare('SELECT * FROM scans WHERE id = ? AND user_id = ?').get(Number(req.params.id), req.user.id);
  if (!row) return res.status(404).send(views.notFound({ user: req.user }));
  const scan = { ...scanView(row), log: row.log };
  const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(scan.project_id);
  const filters = filtersOf(req.query);
  const { rows, total } = findingsFor(scan.id, filters);
  res.send(views.scanPage({ user: req.user, scan, project, findings: rows, filters, total, flash: flashOf(req.query) }));
});

// ---------- public repositories by link ----------
// Checks the link, adds the project (or finds the existing one) and, unless asked not to, starts a scan.
async function addByLink(req, { url, branch, scan, token }) {
  const info = parseRepoUrl(url);
  const access = await resolveAccess(info.cloneUrl, token);   // the token is kept only if the repository is private
  const remote = access.remote;
  const want = String(branch || info.branch || '').trim() || remote.defaultBranch;
  checkRef(want, 'branch');
  if (!remote.branches.some(b => b.name === want)) throw new Error(`Branch "${want}" was not found. Branches: ${remote.branches.slice(0, 8).map(b => b.name).join(', ')}${remote.branches.length > 8 ? ', …' : ''}`);
  const { project, existed } = addUrlProject(req.user.id, info, remote.defaultBranch, access.token);
  const scanId = scan ? await enqueueBranch(getSettings(req.user.id), project, want) : null;
  return { project, existed, scanId, branch: want, tokenNotNeeded: access.tokenNotNeeded, private: !!access.token };
}

app.post('/projects/add', async (req, res) => {
  try {
    const r = await addByLink(req, { url: req.body.url, branch: req.body.branch, scan: req.body.scan === '1', token: req.body.token });
    const note = r.tokenNotNeeded ? ' The repository is public, so the access token was not needed and was not saved.' : r.private ? ' The access token is saved, encrypted, for this repository.' : '';
    if (r.scanId) return note ? back(res, `/scans/${r.scanId}`, 'ok', 'Scan started.' + note) : res.redirect(`/scans/${r.scanId}`);
    back(res, `/projects/${r.project.id}`, 'ok', (r.existed ? 'You already have this repository; here it is.' : `Added ${r.project.full_name}.`) + note);
  } catch (e) { back(res, '/', 'err', e.message); }
});

app.post('/api/projects', async (req, res) => {
  const b = req.body || {};
  try {
    const r = await addByLink(req, { url: b.url, branch: b.branch, scan: b.scan !== false, token: b.token });
    res.status(r.scanId ? 202 : 200).json({ projectId: r.project.id, existed: r.existed, scanId: r.scanId, branch: r.branch, private: r.private, tokenSaved: r.private, tokenNotNeeded: r.tokenNotNeeded });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// Add, replace or remove the access token of a repository added by link.
app.post('/projects/:id/token', async (req, res) => {
  const project = ownProject(req, req.params.id);
  if (!project) return res.status(404).send(views.notFound({ user: req.user }));
  if (project.source !== 'url') return back(res, `/projects/${project.id}`, 'err', 'This repository comes from your GitHub App, which gives its own access.');
  if (req.body.clear === '1') {
    setProjectToken(project.id, '');
    let still = true; try { await lsRemote(project.clone_url); } catch { still = false; }
    return back(res, `/projects/${project.id}`, 'ok', 'Access token removed.' + (still ? '' : ' The repository is private, so scans will fail until a token is added again.'));
  }
  try {
    const access = await resolveAccess(project.clone_url, req.body.token);
    if (!access.token) return back(res, `/projects/${project.id}`, 'ok', access.tokenNotNeeded ? 'This repository is public, so no access token is needed; it was not saved.' : 'Enter an access token.');
    setProjectToken(project.id, access.token);
    back(res, `/projects/${project.id}`, 'ok', `Access token saved. It can read ${project.full_name} (${access.remote.branches.length} branches).`);
  } catch (e) { back(res, `/projects/${project.id}`, 'err', e.message); }
});

app.post('/projects/:id/delete', (req, res) => {
  const project = ownProject(req, req.params.id);
  if (!project) return res.status(404).send(views.notFound({ user: req.user }));
  if (project.source !== 'url' && project.active) return back(res, `/projects/${project.id}`, 'err', 'This repository comes from your GitHub App. Remove it from the App installation on GitHub instead.');
  if (db.prepare("SELECT 1 FROM scans WHERE project_id = ? AND status IN ('queued','running')").get(project.id)) return back(res, `/projects/${project.id}`, 'err', 'A scan of this repository is queued or running. Try again when it is done.');
  db.prepare('DELETE FROM projects WHERE id = ?').run(project.id);
  back(res, '/', 'ok', `Removed ${project.full_name} and its scan history.`);
});

// ---------- settings ----------
const webhookUrl = req => `${PUBLIC_URL || `${req.protocol}://${req.get('host')}`}/github/webhook`;
app.get('/settings', (req, res) => res.send(views.settingsPage({ user: req.user, s: publicSettings(req.user.id), flash: flashOf(req.query), webhookUrl: webhookUrl(req) })));

app.post('/settings/github', async (req, res) => {
  const cur = getSettings(req.user.id);
  const appId = String(req.body.appId || '').trim();
  const newKey = String(req.body.privateKey || '').trim();
  const newSecret = String(req.body.webhookSecret || '').trim();
  const privateKey = newKey || cur.privateKey, webhookSecret = newSecret || cur.webhookSecret;
  const fail = m => back(res, '/settings', 'err', m);
  if (!/^\d{1,12}$/.test(appId)) return fail('App ID must be a number (it is shown on the GitHub App\'s settings page).');
  if (!privateKey) return fail('Paste the GitHub App private key (.pem).');
  const keyErr = gh.checkPrivateKey(privateKey);
  if (keyErr) return fail(keyErr);
  if (!webhookSecret) return fail('Enter the webhook secret you typed into the GitHub App settings.');
  if (newSecret && newSecret.length < 12) return fail('Use a webhook secret of at least 12 characters (openssl rand -hex 24).');
  const taken = db.prepare('SELECT 1 FROM settings WHERE app_id = ? AND user_id != ?').get(appId, req.user.id);
  if (taken) return fail('This GitHub App is already connected by another user of this server. Each user needs their own App.');
  let ghApp;
  try { ghApp = await gh.getApp({ appId, privateKey }); }
  catch (e) { return fail(`GitHub did not accept the App ID and private key: ${e.message}`); }
  saveSettings(req.user.id, { appId, appSlug: ghApp.slug, appName: ghApp.name, appOwner: ghApp.owner && ghApp.owner.login,
    privateKey: newKey || undefined, webhookSecret: newSecret || undefined });
  try {
    const r = await syncAll(getSettings(req.user.id));
    back(res, '/settings', 'ok', `Connected to ${ghApp.name}. ${r.installations} installation(s), ${r.repos} repositories.`);
  } catch (e) { back(res, '/settings', 'err', `Saved, but the repositories could not be read: ${e.message}`); }
});

app.post('/settings/github/clear', (req, res) => {
  saveSettings(req.user.id, { clearGithub: true });
  db.prepare("UPDATE projects SET active = 0 WHERE user_id = ? AND source = 'app'").run(req.user.id);   // repositories added by link stay
  db.prepare('DELETE FROM installations WHERE user_id = ?').run(req.user.id);
  back(res, '/settings', 'ok', 'GitHub App disconnected. Scan history is kept.');
});

app.post('/settings/github/sync', async (req, res) => {
  const s = getSettings(req.user.id);
  if (!githubReady(s)) return back(res, '/', 'err', 'Set up the GitHub App in Settings first.');
  try { const r = await syncAll(s); back(res, '/', 'ok', `Synced: ${r.installations} installation(s), ${r.repos} repositories.`); }
  catch (e) { back(res, '/', 'err', 'Sync failed: ' + e.message); }
});

app.post('/settings/sonar', (req, res) => {
  const b = req.body;
  const url = String(b.sonarUrl || '').trim(), dockerUrl = String(b.sonarDockerUrl || '').trim();
  for (const u of [url, dockerUrl]) if (u && !/^https?:\/\/[^\s]+$/.test(u)) return back(res, '/settings', 'err', `Not a valid URL: ${u}`);
  const network = String(b.sonarNetwork || '').trim();
  if (network && !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(network)) return back(res, '/settings', 'err', 'Not a valid Docker network name.');
  saveSettings(req.user.id, { sonarUrl: url, sonarDockerUrl: dockerUrl, sonarNetwork: network,
    sonarToken: String(b.sonarToken || '').trim() || undefined, clearSonarToken: b.clearSonarToken === '1' });
  back(res, '/settings', 'ok', 'SonarQube settings saved.');
});

app.post('/api/settings/sonar/test', async (req, res) => {
  const s = sonarSettings(getSettings(req.user.id).sonar);
  if (!s.token) return res.json({ ok: false, error: 'No token set' });
  try {
    const st = await sonarApi(s, 'system/status');
    const v = await sonarApi(s, 'authentication/validate');
    if (!v.valid) return res.json({ ok: false, error: `SonarQube ${st.version || ''} is ${st.status}, but the token is not valid` });
    res.json({ ok: true, message: `SonarQube ${st.version || ''} is ${st.status}, token is valid` });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

app.post('/settings/gate', (req, res) => {
  const list = v => (Array.isArray(v) ? v : v ? [v] : []).map(String);
  const tools = list(req.body.tools).filter(t => ALL_TOOLS.includes(t));
  if (!tools.length) return back(res, '/settings', 'err', 'Select at least one tool.');
  const minSeverity = ['critical', 'high', 'medium'].includes(req.body.minSeverity) ? req.body.minSeverity : 'high';
  saveSettings(req.user.id, { tools, rules: { vulnerabilities: req.body.vulnerabilities === '1', secrets: req.body.secrets === '1', dependencies: req.body.dependencies === '1', minSeverity } });
  back(res, '/settings', 'ok', 'Tools and gate rules saved. They apply to the next scan.');
});

app.post('/settings/cleanup', (req, res) => {
  const days = [7, 30, 90].includes(Number(req.body.days)) ? Number(req.body.days) : 30;
  back(res, '/settings', 'ok', `${deleteOldScans(req.user.id, days)} scan(s) deleted.`);
});

app.post('/settings/password', (req, res) => {
  const u = db.prepare('SELECT pass_hash FROM users WHERE id = ?').get(req.user.id);
  if (!auth.checkPassword(String(req.body.current || ''), u.pass_hash)) return back(res, '/settings', 'err', 'The current password is wrong.');
  try { auth.setPassword(req.user.id, String(req.body.password || '')); } catch (e) { return back(res, '/settings', 'err', e.message); }
  auth.login(res, req.user.username, String(req.body.password), req.secure);
  back(res, '/settings', 'ok', 'Password changed.');
});

// ---------- rules ----------
app.get('/rules', (req, res) => res.send(views.rulesPage({
  user: req.user, flash: flashOf(req.query), stats: rules.ruleStats(req.user.id), custom: rules.listCustom(req.user.id),
  languages: rules.LANGUAGES, templates: rules.TEMPLATES, tools: getSettings(req.user.id).tools,
})));

app.get('/api/rules/catalog', async (req, res) => {
  const q = req.query;
  try {
    res.json(await rules.catalog(req.user.id, { source: String(q.source || 'seen'), q: String(q.q || ''), severity: String(q.severity || ''),
      category: String(q.category || ''), language: String(q.language || ''), status: String(q.status || ''), page: q.page, per: q.per, refresh: q.refresh === '1' }));
  } catch (e) { res.status(502).json({ error: `Could not load the rule list: ${e.message}` }); }
});

app.post('/api/rules/ignore', (req, res) => {
  const b = req.body || {};
  if (!Array.isArray(b.items)) return res.status(400).json({ error: 'items must be a list' });
  rules.setIgnored(req.user.id, b.items, !!b.ignored);
  res.json({ ok: true, ...rules.ruleStats(req.user.id) });
});

const ruleInput = b => ({ id: b.id ? Number(b.id) : undefined, tool: String(b.tool || ''), name: String(b.name || ''), source: String(b.source || 'editor'),
  content: typeof b.content === 'string' ? b.content : '', builder: b.builder && typeof b.builder === 'object' ? b.builder : undefined });

app.post('/api/rules/build', (req, res) => {
  try { res.json({ content: rules.buildRule(String(req.body.tool || ''), req.body.builder) }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});

app.post('/api/rules/test', async (req, res) => {
  const b = ruleInput(req.body || {});
  try {
    const content = b.source === 'builder' ? rules.buildRule(b.tool, b.builder) : b.content;
    rules.parseRules(b.tool, content);
    const r = await rules.testRule({ tool: b.tool, content, sample: String(req.body.sample || '').slice(0, 200000), language: String(req.body.language || ''), filename: String(req.body.filename || '') });
    res.json({ ...r, content });
  } catch (e) { res.status(400).json({ ok: false, errors: [e.message], matches: [] }); }
});

app.get('/api/rules/custom/:id', (req, res) => {
  const r = rules.getCustom(req.user.id, req.params.id);
  return r ? res.json(r) : res.status(404).json({ error: 'Not found' });
});
app.get('/api/rules/custom/:id/download', (req, res) => {
  const r = rules.getCustom(req.user.id, req.params.id);
  if (!r) return res.status(404).json({ error: 'Not found' });
  const name = String(r.name).replace(/[^A-Za-z0-9._-]+/g, '-').slice(0, 60) || 'rules';
  res.set({ 'content-type': 'text/plain; charset=utf-8', 'content-disposition': `attachment; filename="${name}.${r.tool === 'gitleaks' ? 'toml' : 'yml'}"` }).send(r.content);
});
app.post('/api/rules/custom', async (req, res) => {
  try { res.json(await rules.saveCustom(req.user.id, ruleInput(req.body || {}))); }
  catch (e) { res.status(400).json({ error: e.message }); }
});
app.post('/api/rules/custom/:id/enabled', async (req, res) => {
  try { await rules.setCustomEnabled(req.user.id, req.params.id, !!(req.body && req.body.enabled)); res.json({ ok: true }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});
app.delete('/api/rules/custom/:id', (req, res) => (rules.deleteCustom(req.user.id, req.params.id) ? res.json({ ok: true }) : res.status(404).json({ error: 'Not found' })));

// ---------- users (admin) ----------
app.get('/users', adminOnly, (req, res) => {
  const users = auth.listUsers().map(u => {
    const s = db.prepare('SELECT app_name, app_id FROM settings WHERE user_id = ?').get(u.id);
    return { ...u, github: s && s.app_id ? views.h(`${s.app_name || 'App'} (${s.app_id})`) : '', projects: db.prepare('SELECT COUNT(*) n FROM projects WHERE user_id = ? AND active = 1').get(u.id).n };
  });
  res.send(views.usersPage({ user: req.user, users, flash: flashOf(req.query) }));
});
app.post('/users', adminOnly, (req, res) => {
  try { auth.createUser(String(req.body.username || '').trim(), String(req.body.password || ''), req.body.isAdmin === '1'); }
  catch (e) { return back(res, '/users', 'err', e.message); }
  back(res, '/users', 'ok', `User ${req.body.username} added. They can sign in and set up their own GitHub App.`);
});
app.post('/users/:id/password', adminOnly, (req, res) => {
  try { auth.setPassword(Number(req.params.id), String(req.body.password || '')); } catch (e) { return back(res, '/users', 'err', e.message); }
  back(res, '/users', 'ok', 'Password reset.');
});
app.post('/users/:id/delete', adminOnly, (req, res) => {
  const id = Number(req.params.id);
  if (id === req.user.id) return back(res, '/users', 'err', 'You cannot delete yourself.');
  if (db.prepare("SELECT 1 FROM scans WHERE user_id = ? AND status IN ('queued','running')").get(id)) return back(res, '/users', 'err', 'That user has a scan queued or running. Try again when it is done.');
  auth.deleteUser(id);
  back(res, '/users', 'ok', 'User deleted.');
});

// ---------- JSON API ----------
app.get('/api/projects', (req, res) => res.json(projectsWithLast(req.user.id).map(p => ({
  id: p.id, fullName: p.full_name, defaultBranch: p.default_branch, htmlUrl: p.html_url, active: !!p.active,
  lastScan: p.last && { id: p.last.id, status: p.last.status, verdict: p.last.verdict, counts: p.last.counts, finishedAt: p.last.finished_at },
}))));

app.get('/api/projects/:id/branches', async (req, res) => {
  const project = ownProject(req, req.params.id);
  if (!project) return res.status(404).json({ error: 'Not found' });
  const s = getSettings(req.user.id);
  try {
    let list, main = project.default_branch || 'main';
    if (project.source === 'url') {
      const r = await lsRemote(project.clone_url, projectToken(project));
      main = r.defaultBranch;
      list = r.branches.map(b => ({ name: b.name, commit: { sha: b.sha } }));
    } else {
      if (!githubReady(s)) return res.status(400).json({ error: 'Set up the GitHub App in Settings first.' });
      const token = await gh.installationToken(s, project.installation_id);
      list = await gh.listBranches(token, project.owner, project.name);
    }
    res.json({ branches: list.map(b => ({ name: b.name, sha: b.commit && b.commit.sha, default: b.name === main }))
      .sort((a, b) => (b.default - a.default) || a.name.localeCompare(b.name)) });
  } catch (e) { res.status(502).json({ error: e.message }); }
});

app.post('/api/projects/:id/scans', async (req, res) => {
  const project = ownProject(req, req.params.id);
  if (!project) return res.status(404).json({ error: 'Not found' });
  if (!project.active) return res.status(400).json({ error: 'This repository is no longer part of your GitHub App installation.' });
  const branch = String((req.body && req.body.branch) || '').trim();
  try { checkRef(branch, 'branch'); } catch (e) { return res.status(400).json({ error: e.message }); }
  const s = getSettings(req.user.id);
  if (project.source !== 'url' && !githubReady(s)) return res.status(400).json({ error: 'Set up the GitHub App in Settings first.' });
  try { res.status(202).json({ id: await enqueueBranch(s, project, branch), status: 'queued' }); }
  catch (e) { res.status(502).json({ error: e.message }); }
});

app.get('/api/scans/:id', (req, res) => {
  const row = db.prepare('SELECT * FROM scans WHERE id = ? AND user_id = ?').get(Number(req.params.id), req.user.id);
  if (!row) return res.status(404).json({ error: 'Not found' });
  res.json({ ...scanView(row), log: req.query.log ? row.log : undefined });
});

app.get('/api/scans/:id/findings', (req, res) => {
  const scan = ownScan(req, req.params.id);
  if (!scan) return res.status(404).json({ error: 'Not found' });
  const { rows, total } = findingsFor(scan.id, filtersOf(req.query), 5000);
  res.json({ total, findings: rows.map(f => ({ ...f, tools: String(f.tools).split(',').filter(Boolean), is_new: !!f.is_new })) });
});

app.get('/api/scans/:id/report.csv', (req, res) => {
  const scan = ownScan(req, req.params.id);
  if (!scan) return res.status(404).json({ error: 'Not found' });
  const { rows } = findingsFor(scan.id, filtersOf(req.query), 100000);
  // Quote every cell; a leading = + - @ would make a spreadsheet run it as a formula.
  const cell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
  const cols = ['fid', 'is_new', 'severity', 'category', 'tools', 'file', 'line', 'package', 'installed', 'fixed_in', 'rule', 'cwe', 'message', 'fix'];
  const csv = [cols.join(','), ...rows.map(f => cols.map(c => cell(c === 'is_new' ? (scan.compared ? (f.is_new ? 'new' : 'existing') : '') : f[c])).join(','))].join('\r\n');
  res.set({ 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="quality-gate-scan-${scan.id}.csv"` });
  res.send('﻿' + csv);
});

app.use((req, res) => (req.path.startsWith('/api/') ? res.status(404).json({ error: 'Not found' }) : res.status(404).send(views.notFound({ user: req.user }))));
app.use((err, req, res, _next) => {
  console.log(`${ts()} [http] ${req.method} ${req.path}: ${err.stack || err.message}`);
  if (res.headersSent) return;
  res.status(err.status || 500).json({ error: err.expose ? err.message : 'Internal error' });
});

startWorker();
app.listen(PORT, HOST, () => {
  console.log(`Sakha Quality Gate on http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}${PUBLIC_URL ? ` (public: ${PUBLIC_URL})` : ''}`);
  if (!auth.userCount()) console.log('No users yet: open the address above to create the admin account.');
});
