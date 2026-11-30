// Scan queue, runner and GitHub reporter.
// Scans are saved in SQLite as "queued" and run one at a time (Docker tools are heavy).
// The queue survives a restart: scans that were running when the app stopped are queued again.

import { db, json, now } from './db.mjs';
import { scanPullRequest } from './scan.mjs';
import { evaluate, MARKER } from './gate.mjs';
import * as gh from './github.mjs';
import { getSettings, githubReady } from './settings.mjs';
import { customRulesFor, ignoredFor } from './rules.mjs';
import { lsRemote, projectToken } from './publicrepo.mjs';

const PUBLIC_URL = (process.env.PUBLIC_URL || '').replace(/\/+$/, '');
const LOG_LINES = 300;
const log = (scanId, msg) => console.log(`${new Date().toISOString()} [scan ${scanId}] ${msg}`);
export const reportUrl = id => (PUBLIC_URL ? `${PUBLIC_URL}/scans/${id}` : '');

// ---------- projects and installations ----------
export function upsertProject(userId, installationId, repo) {
  db.prepare(`INSERT INTO projects (user_id, repo_id, full_name, owner, name, default_branch, clone_url, html_url, private, installation_id, active)
    VALUES (@user_id, @repo_id, @full_name, @owner, @name, @default_branch, @clone_url, @html_url, @private, @installation_id, 1)
    ON CONFLICT (user_id, repo_id) DO UPDATE SET full_name = excluded.full_name, owner = excluded.owner, name = excluded.name,
      default_branch = COALESCE(excluded.default_branch, projects.default_branch), clone_url = excluded.clone_url,
      html_url = excluded.html_url, private = excluded.private, installation_id = excluded.installation_id, active = 1`).run({
    user_id: userId, repo_id: repo.id, full_name: repo.full_name,
    owner: (repo.owner && repo.owner.login) || repo.full_name.split('/')[0], name: repo.name || repo.full_name.split('/')[1],
    default_branch: repo.default_branch || null,
    clone_url: repo.clone_url || `https://github.com/${repo.full_name}.git`,
    html_url: repo.html_url || `https://github.com/${repo.full_name}`,
    private: repo.private ? 1 : 0, installation_id: installationId,
  });
  return db.prepare('SELECT * FROM projects WHERE user_id = ? AND repo_id = ?').get(userId, repo.id);
}

export function saveInstallation(userId, inst) {
  db.prepare(`INSERT INTO installations (id, user_id, account, account_type, suspended) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT (id) DO UPDATE SET user_id = excluded.user_id, account = excluded.account, account_type = excluded.account_type, suspended = excluded.suspended`)
    .run(inst.id, userId, inst.account && inst.account.login, inst.account && inst.account.type, inst.suspended_at ? 1 : 0);
}

export function removeInstallation(userId, installationId) {
  db.prepare('UPDATE projects SET active = 0 WHERE user_id = ? AND installation_id = ?').run(userId, installationId);
  db.prepare('DELETE FROM installations WHERE user_id = ? AND id = ?').run(userId, installationId);
}

// Reads the repositories of one installation from GitHub and brings the projects table up to date.
export async function syncInstallation(s, inst) {
  saveInstallation(s.userId, inst);
  const token = await gh.installationToken(s, inst.id);
  const repos = await gh.listInstallationRepos(token);
  const ids = new Set();
  for (const repo of repos) { upsertProject(s.userId, inst.id, repo); ids.add(repo.id); }
  for (const p of db.prepare('SELECT id, repo_id FROM projects WHERE user_id = ? AND installation_id = ? AND active = 1').all(s.userId, inst.id)) {
    if (!ids.has(p.repo_id)) db.prepare('UPDATE projects SET active = 0 WHERE id = ?').run(p.id);
  }
  return repos.length;
}

// All installations of the user's App. Used by "Sync now" in the UI and after saving settings.
export async function syncAll(s) {
  const list = await gh.listInstallations(s);
  const seen = new Set(list.map(i => i.id));
  for (const old of db.prepare('SELECT id FROM installations WHERE user_id = ?').all(s.userId)) if (!seen.has(old.id)) removeInstallation(s.userId, old.id);
  let repos = 0;
  for (const inst of list) repos += await syncInstallation(s, inst);
  return { installations: list.length, repos };
}

// ---------- adding scans to the queue ----------
const insertScan = db.prepare(`INSERT INTO scans (project_id, user_id, type, pr_number, pr_title, branch, base_branch, head_sha, base_sha, status, stage, informational)
  VALUES (@project_id, @user_id, @type, @pr_number, @pr_title, @branch, @base_branch, @head_sha, @base_sha, 'queued', 'Queued', @informational)`);

export async function enqueuePr(s, project, ev) {
  // An older push to the same PR that has not started yet is no longer worth scanning.
  // Done in one step, before any await, so a scan the runner has already picked up is never touched.
  const older = db.prepare(`UPDATE scans SET status = 'cancelled', stage = 'Superseded by a newer commit', finished_at = ?
    WHERE project_id = ? AND type = 'pr' AND pr_number = ? AND status = 'queued' RETURNING id, check_run_id`).all(now(), project.id, ev.prNumber);
  const id = Number(insertScan.run({
    project_id: project.id, user_id: s.userId, type: 'pr', pr_number: ev.prNumber, pr_title: ev.prTitle,
    branch: ev.headBranch, base_branch: ev.baseBranch, head_sha: ev.headSha, base_sha: ev.baseSha, informational: 0,
  }).lastInsertRowid);
  db.prepare('UPDATE projects SET last_scan_id = ? WHERE id = ?').run(id, project.id);
  log(id, `queued: ${project.full_name}#${ev.prNumber} ${String(ev.headSha).slice(0, 8)}`);
  let token = '';
  try {
    token = await gh.installationToken(s, project.installation_id);
    const check = await gh.createCheck(token, project.owner, project.name, {
      name: 'Quality Gate', head_sha: ev.headSha, status: 'queued', details_url: reportUrl(id) || undefined,
      output: { title: 'Waiting to scan…', summary: 'The scan is queued. It usually takes a few minutes.' },
    });
    db.prepare('UPDATE scans SET check_run_id = ? WHERE id = ?').run(check.id, id);
  } catch (e) { appendLog(id, 'could not create the GitHub check: ' + e.message); }
  for (const o of older) {
    if (o.check_run_id && token) gh.updateCheck(token, project.owner, project.name, o.check_run_id, {
      status: 'completed', conclusion: 'skipped', completed_at: now(), output: { title: 'Superseded', summary: 'A newer commit was pushed; that one is scanned instead.' },
    }).catch(e => log(o.id, 'could not close superseded check: ' + e.message));
  }
  kick();
  return id;
}

// Default branch and the commit ids of a branch and of the default branch, from the App or (public repos) git ls-remote.
async function resolveBranch(s, project, branch) {
  let main, headSha, mainSha;
  if (project.source === 'url') {
    const r = await lsRemote(project.clone_url, projectToken(project));
    main = r.defaultBranch;
    const head = r.branches.find(b => b.name === branch);
    if (!head) throw new Error(`Branch "${branch}" was not found in ${project.full_name}.`);
    headSha = head.sha; mainSha = (r.branches.find(b => b.name === main) || {}).sha;
  } else {
    const token = await gh.installationToken(s, project.installation_id);
    const repo = await gh.getRepo(token, project.owner, project.name);
    main = repo.default_branch || project.default_branch || 'main';
    headSha = (await gh.getBranch(token, project.owner, project.name, branch)).commit.sha;
    mainSha = branch === main ? headSha : (await gh.getBranch(token, project.owner, project.name, main)).commit.sha;
  }
  if (main && main !== project.default_branch) {
    db.prepare('UPDATE projects SET default_branch = ? WHERE id = ?').run(main, project.id);
    project.default_branch = main;
  }
  return { main, headSha, mainSha };
}

export async function enqueueBranch(s, project, branch) {
  const { main, headSha, mainSha } = await resolveBranch(s, project, branch);
  const isMain = branch === main;
  // The base is resolved to a commit id now, so the base results can be cached between scans.
  const baseSha = isMain ? null : mainSha;
  const id = Number(insertScan.run({
    project_id: project.id, user_id: s.userId, type: 'branch', pr_number: null, pr_title: null,
    branch, base_branch: isMain ? null : main, head_sha: headSha, base_sha: baseSha, informational: isMain ? 1 : 0,
  }).lastInsertRowid);
  db.prepare('UPDATE projects SET last_scan_id = ? WHERE id = ?').run(id, project.id);
  log(id, `queued: ${project.full_name} branch ${branch}${isMain ? ' (full scan)' : ' vs ' + main}`);
  kick();
  return id;
}

// ---------- progress ----------
const lastPhase = new Map();      // scan id -> last "[head]" / "[base]" line, to label the tool steps
function appendLog(id, msg) {
  const r = db.prepare('SELECT log FROM scans WHERE id = ?').get(id);
  const lines = String((r && r.log) || '').split('\n').filter(Boolean);
  lines.push(`${new Date().toISOString().slice(11, 19)} ${msg}`);
  // The stage shown in the UI changes only on the steps of a scan, not on every detail line.
  const text = String(msg).trim();
  let stage = null, m;
  if ((m = text.match(/^\[(head|base)\] fetching/))) stage = `Cloning the ${m[1] === 'base' ? 'base' : 'head'} commit`;
  else if ((m = text.match(/^\[(head|base)\] using cached/))) stage = 'Using cached base results';
  else if ((m = text.match(/^(\S+) \.\.\.$/))) stage = `Running ${m[1]}`;  if (stage && /^Running /.test(stage) && /\[base\]/.test(lastPhase.get(id) || '')) stage += ' (base commit)';
  if (/^\[(head|base)\]/.test(text)) lastPhase.set(id, text);
  db.prepare('UPDATE scans SET log = ?, stage = COALESCE(?, stage) WHERE id = ?').run(lines.slice(-LOG_LINES).join('\n'), stage && stage.slice(0, 200), id);
  log(id, msg);
}

// ---------- the runner ----------
let busy = false;
export const queueState = () => ({
  running: busy,
  queued: db.prepare("SELECT COUNT(*) n FROM scans WHERE status = 'queued'").get().n,
});

export function kick() { if (!busy) setImmediate(loop); }

async function loop() {
  if (busy) return;
  busy = true;
  try {
    for (;;) {
      const scan = db.prepare("SELECT * FROM scans WHERE status = 'queued' ORDER BY id LIMIT 1").get();
      if (!scan) break;
      await runScan(scan).catch(e => {
        db.prepare("UPDATE scans SET status = 'failed', error = ?, finished_at = ? WHERE id = ?").run(String(e.message).slice(0, 1000), now(), scan.id);
        log(scan.id, 'internal error: ' + e.stack);
      }).finally(() => lastPhase.delete(scan.id));
    }
  } finally { busy = false; }
}

const insertFinding = db.prepare(`INSERT INTO findings (scan_id, fid, severity, category, file, line, rule, cwe, message, fix, tools, package, installed, fixed_in, is_new)
  VALUES (@scan_id, @fid, @severity, @category, @file, @line, @rule, @cwe, @message, @fix, @tools, @package, @installed, @fixed_in, @is_new)`);

async function runScan(scan) {
  const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(scan.project_id);
  const s = getSettings(scan.user_id);
  db.prepare("UPDATE scans SET status = 'running', stage = 'Starting', started_at = ?, error = NULL WHERE id = ?").run(now(), scan.id);
  const isPr = scan.type === 'pr';

  let token = '', status = 'done', error = '', result = null;
  try {
    // Repositories added by link are cloned with their own access token when private, or without one.
    if (project.source !== 'url') {
      if (!githubReady(s)) throw new Error('The GitHub App is not set up for this user. Open Settings.');
      token = await gh.installationToken(s, project.installation_id);
    } else token = projectToken(project);
    if (isPr && scan.check_run_id) await gh.updateCheck(token, project.owner, project.name, scan.check_run_id, {
      status: 'in_progress', started_at: now(), output: { title: 'Scanning…', summary: 'The code analysis tools are running. This usually takes a few minutes.' },
    }).catch(e => appendLog(scan.id, 'could not update the GitHub check: ' + e.message));
    result = await scanPullRequest({
      cloneUrl: project.clone_url, token, headRef: scan.head_sha, baseRef: scan.base_sha || '', tools: s.tools,
      jobId: 's' + scan.id, log: m => appendLog(scan.id, m), sonar: s.sonar,
      customRules: customRulesFor(scan.user_id), ignoreRules: ignoredFor(scan.user_id),
    });
  } catch (e) { status = 'failed'; error = e.message; appendLog(scan.id, 'scan failed: ' + e.message); }

  const gate = evaluate({ status, error, result, rulesCfg: s.rules, headSha: scan.head_sha, reportUrl: reportUrl(scan.id) });
  db.transaction(() => {
    db.prepare('DELETE FROM findings WHERE scan_id = ?').run(scan.id);
    for (const f of (result && result.findings) || []) insertFinding.run({
      scan_id: scan.id, fid: f.id, severity: f.severity, category: f.category, file: f.file || '', line: f.line || null,
      rule: f.rule || '', cwe: f.cwe || '', message: f.message || '', fix: f.fix || '', tools: (f.tools || []).join(','),
      package: f.package || '', installed: f.installed || '', fixed_in: f.fixedIn || '', is_new: f.isNew ? 1 : 0,
    });
    db.prepare(`UPDATE scans SET status = ?, stage = ?, verdict = ?, gate = ?, counts = ?, tools = ?, fixed = ?, compared = ?, duration_sec = ?, error = ?, finished_at = ?,
      base_sha = COALESCE(?, base_sha) WHERE id = ?`).run(
      status, status === 'done' ? 'Done' : 'Failed', gate.verdict,
      JSON.stringify({ title: gate.title, rules: gate.rules, toolErrors: gate.toolErrors }),
      JSON.stringify(result ? { ...result.counts, truncated: !!result.truncated } : {}), JSON.stringify(result ? result.tools : []),
      JSON.stringify(result ? result.fixed : []), result && result.comparedWithBase ? 1 : 0, result ? result.durationSec : null,
      error || null, now(), (result && result.baseSha) || null, scan.id);
  })();
  appendLog(scan.id, `finished: ${gate.title}`);

  // Pull requests are reported on GitHub. Branch scans live in the UI only.
  if (!isPr) return;
  try {
    token = await gh.installationToken(s, project.installation_id);       // the scan may have outlived the first token
    const output = { title: gate.title, summary: gate.summary.slice(0, 65000), text: gate.text || undefined };
    if (scan.check_run_id) await gh.updateCheck(token, project.owner, project.name, scan.check_run_id, { status: 'completed', conclusion: gate.conclusion, completed_at: now(), output });
    else await gh.createCheck(token, project.owner, project.name, { name: 'Quality Gate', head_sha: scan.head_sha, status: 'completed', conclusion: gate.conclusion, completed_at: now(), details_url: reportUrl(scan.id) || undefined, output });
    await gh.upsertComment(token, project.owner, project.name, scan.pr_number, MARKER, gate.comment);
    appendLog(scan.id, 'reported on GitHub');
  } catch (e) { appendLog(scan.id, 'could not report on GitHub: ' + e.message); }
}

export function startWorker() {
  const n = db.prepare("UPDATE scans SET status = 'queued', stage = 'Queued again after a restart' WHERE status = 'running'").run().changes;
  if (n) console.log(`${n} scan(s) were interrupted by a restart and are queued again`);
  kick();
}

// ---------- housekeeping ----------
export function deleteOldScans(userId, days) {
  const cutoff = new Date(Date.now() - Number(days) * 86400000).toISOString().replace('T', ' ').slice(0, 19);
  return db.transaction(() => {
    const ids = db.prepare("SELECT id FROM scans WHERE user_id = ? AND created_at < ? AND status NOT IN ('queued', 'running')").all(userId, cutoff).map(r => r.id);
    for (const id of ids) db.prepare('DELETE FROM scans WHERE id = ?').run(id);
    db.prepare(`UPDATE projects SET last_scan_id = (SELECT MAX(id) FROM scans WHERE scans.project_id = projects.id) WHERE user_id = ?`).run(userId);
    return ids.length;
  })();
}

export const scanView = r => r && ({
  ...r, counts: json(r.counts, {}), tools: json(r.tools, []), gate: json(r.gate, null), fixed: json(r.fixed, []), log: undefined,
});
