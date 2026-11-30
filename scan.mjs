// gate-runner: clones a repository at a commit and runs the code analysis tools in Docker.
// Used by server.mjs, and usable on its own:
//   node scan.mjs <clone-url> <head ref or sha> [base ref or sha]
//
// Every tool runs in its own container with a memory, CPU and time limit, and with no
// credentials inside. The repository is mounted read-only for the scanners; only the two
// npm-based tools (npm audit, ESLint) get a writable mount, because they install packages.

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const env = process.env;

export const CONFIG = {
  workRoot: env.RUNNER_WORK_DIR || path.join(os.tmpdir(), 'gate-runner'),
  cacheRoot: env.RUNNER_CACHE_DIR || path.join(os.homedir(), '.cache', 'gate-runner'),
  allowedHosts: (env.ALLOWED_HOSTS || 'github.com,gitlab.com').split(',').map(s => s.trim()).filter(Boolean),
  allowLocal: env.ALLOW_LOCAL_REPOS === '1',          // file:// clone URLs, for testing only
  memory: env.TOOL_MEMORY || '2g',
  cpus: env.TOOL_CPUS || '2',
  dns: (env.DOCKER_DNS || '').split(',').map(s => s.trim()).filter(Boolean),   // e.g. 8.8.8.8,1.1.1.1 when containers cannot resolve names
  semgrepRules: env.SEMGREP_RULES_DIR || path.join(os.homedir(), 'semgrep-rules'),   // your own Semgrep rules (*.yml); used when the folder has any
  // Local SonarQube (Community Build). Defaults only: the app passes each user's own SonarQube
  // settings to scanPullRequest({ sonar }). The tool runs only when a token is set.
  sonar: {
    token: '',                                                           // never taken from the server environment: each user sets their own token in the UI (CLI: SONAR_TOKEN)
    url: (env.SONAR_URL || 'http://localhost:9000').replace(/\/+$/, ''),  // how the runner reaches SonarQube
    dockerUrl: env.SONAR_DOCKER_URL || 'http://sonarqube:9000',         // how the scanner containers reach it
    network: env.SONAR_NETWORK || 'sonar',                               // Docker network that SonarQube is on
    waitSec: Number(env.SONAR_WAIT_SEC || 300),                          // how long to wait for SonarQube to process a report
    timeoutSec: Number(env.SONAR_TIMEOUT_SEC || 1800),                   // build + scan time limit (first Maven run downloads a lot)
  },
  toolTimeoutSec: Number(env.TOOL_TIMEOUT_SEC || 600),
  cloneTimeoutSec: Number(env.CLONE_TIMEOUT_SEC || 180),
  // Pin these to fixed versions once the setup works, so results do not change between runs.
  images: {
    semgrep: env.IMAGE_SEMGREP || 'semgrep/semgrep:latest',
    osv: env.IMAGE_OSV || 'ghcr.io/google/osv-scanner:latest',
    gitleaks: env.IMAGE_GITLEAKS || 'zricethezav/gitleaks:latest',
    trivy: env.IMAGE_TRIVY || 'aquasec/trivy:latest',
    node: env.IMAGE_NODE || 'node:20-slim',
    maven: env.IMAGE_MAVEN || 'maven:3.9-eclipse-temurin-17',
    sonarScanner: env.IMAGE_SONAR_SCANNER || 'sonarsource/sonar-scanner-cli:latest',
  },
};
export const ALL_TOOLS = ['semgrep', 'osv', 'npm-audit', 'eslint', 'gitleaks', 'trivy', 'sonarqube'];

// ---------- small helpers ----------
function run(cmd, args, { cwd, extraEnv, timeoutSec, stdoutFile, onTimeout } = {}) {
  return new Promise(resolve => {
    const child = spawn(cmd, args, { cwd, env: { ...env, ...extraEnv }, stdio: ['ignore', 'pipe', 'pipe'] });
    const out = stdoutFile ? fs.createWriteStream(stdoutFile) : null;
    let stdout = '', stderr = '', stderrHead = '', timedOut = false;
    child.stdout.on('data', d => { if (out) out.write(d); else if (stdout.length < 200000) stdout += d; });
    child.stderr.on('data', d => { if (stderrHead.length < 4000) stderrHead += String(d).slice(0, 4000 - stderrHead.length); stderr = (stderr + d).slice(-4000); });
    const timer = timeoutSec ? setTimeout(() => { timedOut = true; if (onTimeout) onTimeout(); child.kill('SIGKILL'); }, timeoutSec * 1000) : null;
    const done = code => { if (timer) clearTimeout(timer); if (out) out.end(() => resolve({ code, stdout, stderr, stderrHead, timedOut })); else resolve({ code, stdout, stderr, stderrHead, timedOut }); };
    child.on('error', e => { stderr += String(e.message); done(127); });
    child.on('close', code => done(code));
  });
}
const tail = (s, n = 3) => String(s || '').trim().split('\n').slice(-n).join(' ').slice(0, 400);
const slugOf = d => (d || 'root').replace(/[\/ ]/g, '_');

export function checkCloneUrl(cloneUrl) {
  let u;
  try { u = new URL(cloneUrl); } catch { throw new Error('cloneUrl is not a valid URL'); }
  if (u.protocol === 'file:') {
    if (!CONFIG.allowLocal) throw new Error('file:// repositories are only allowed with ALLOW_LOCAL_REPOS=1');
    return;
  }
  if (u.protocol !== 'https:') throw new Error('cloneUrl must use https');
  if (u.username || u.password) throw new Error('cloneUrl must not contain credentials; pass the token separately');
  if (!CONFIG.allowedHosts.includes(u.hostname)) throw new Error(`Host ${u.hostname} is not allowed. Allowed: ${CONFIG.allowedHosts.join(', ')}`);
}
export function checkRef(ref, name) {
  if (!/^[A-Za-z0-9][A-Za-z0-9._\/-]{0,199}$/.test(String(ref || '')) || String(ref).includes('..')) throw new Error(`${name} is not a valid commit or branch name`);
}

// ---------- clone ----------
// Git environment that sends an access token. The token goes to git through environment variables, so it is
// never written to disk and does not show up in the process list. GitHub takes any user name with a token
// (x-access-token is the convention); GitLab expects "oauth2".
export function gitAuthEnv(cloneUrl, token) {
  if (!token) return {};
  let host = '';
  try { host = new URL(cloneUrl).hostname.toLowerCase(); } catch {}
  const user = /(^|\.)gitlab\./.test(host) ? 'oauth2' : 'x-access-token';
  return { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'http.extraheader', GIT_CONFIG_VALUE_0: 'AUTHORIZATION: basic ' + Buffer.from(user + ':' + token).toString('base64') };
}

async function cloneAt({ cloneUrl, token, ref, dir }) {
  fs.mkdirSync(dir, { recursive: true });
  const gitEnv = { ...gitAuthEnv(cloneUrl, token), GIT_TERMINAL_PROMPT: '0' };
  const steps = [
    ['init', '-q', dir],
    ['-C', dir, 'remote', 'add', 'origin', cloneUrl],
    ['-C', dir, 'fetch', '-q', '--depth', '1', 'origin', ref],
    ['-C', dir, '-c', 'advice.detachedHead=false', 'checkout', '-q', 'FETCH_HEAD'],
  ];
  for (const args of steps) {
    const r = await run('git', args, { extraEnv: gitEnv, timeoutSec: CONFIG.cloneTimeoutSec });
    if (r.code !== 0) {
      const why = r.timedOut ? 'timed out' : tail(r.stderr).replace(/x-access-token:[^@\s]+/g, 'x-access-token:***');
      if (!r.timedOut && /could not read Username|Authentication failed|Invalid username or (password|token)|terminal prompts disabled|returned error: 40[13]/i.test(r.stderr)) {
        throw new Error(token
          ? `Could not fetch ${ref} from ${cloneUrl}: the access token was refused or cannot read this repository (expired, revoked, or without read access to the code).`
          : `Could not fetch ${ref} from ${cloneUrl}: the repository is private or does not exist. Add an access token on the project page.`);
      }
      throw new Error(`Could not fetch ${ref} from ${cloneUrl}: ${why}`);
    }
  }
  const sha = (await run('git', ['-C', dir, 'rev-parse', 'HEAD'])).stdout.trim();
  return sha;
}

// ---------- project detection ----------
function findNpmProjects(repo) {
  const found = [];
  const walk = (rel, depth) => {
    if (found.length >= 10 || depth > 4) return;
    let entries;
    try { entries = fs.readdirSync(path.join(repo, rel), { withFileTypes: true }); } catch { return; }
    if (entries.some(e => e.isFile() && e.name === 'package.json')) found.push(rel);
    for (const e of entries) {
      if (!e.isDirectory() || e.isSymbolicLink()) continue;
      if (['node_modules', '.git', 'dist', 'build', 'vendor', 'coverage'].includes(e.name)) continue;
      walk(rel ? rel + '/' + e.name : e.name, depth + 1);
    }
  };
  walk('', 0);
  return found.sort();
}
const hasEslintConfig = dir => {
  try { return fs.readdirSync(dir).some(f => /^(eslint\.config\.[cm]?[jt]s|\.eslintrc(\.(js|cjs|json|ya?ml))?)$/.test(f)); } catch { return false; }
};

// ---------- your own Semgrep rules ----------
// Returns the rule files in CONFIG.semgrepRules, or [] when there are none.
export function ownRuleFiles() {
  try {
    return fs.readdirSync(CONFIG.semgrepRules).filter(f => /\.ya?ml$/i.test(f)).sort()
      .map(f => path.join(CONFIG.semgrepRules, f));
  } catch { return []; }
}
// Changes when a rule file changes, so cached base results are not reused with old rules.
function rulesHash() {
  const h = crypto.createHash('sha256');
  for (const f of ownRuleFiles()) { h.update(f); h.update(fs.readFileSync(f)); }
  return h.digest('hex').slice(0, 16);
}

// ---------- local SonarQube ----------
function shallowestFile(repo, fileName) {
  // Breadth-first, so the first folder found is the one closest to the root
  let level = [''];
  for (let depth = 0; depth <= 4 && level.length; depth++) {
    const next = [];
    for (const rel of level.sort()) {
      let entries;
      try { entries = fs.readdirSync(path.join(repo, rel), { withFileTypes: true }); } catch { continue; }
      if (entries.some(e => e.isFile() && e.name === fileName)) return rel;
      for (const e of entries) {
        if (e.isDirectory() && !e.isSymbolicLink() && !['node_modules', '.git', 'target', 'build', 'dist', 'vendor'].includes(e.name)) next.push(rel ? rel + '/' + e.name : e.name);
      }
    }
    level = next;
  }
  return null;     // folder (relative, '' = root) or null
}
const hasJavaFiles = repo => {
  let found = false;
  const walk = (dir, depth) => {
    if (found || depth > 8) return;
    let entries; try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (found) return;
      if (e.isFile() && e.name.endsWith('.java')) { found = true; return; }
      if (e.isDirectory() && !e.isSymbolicLink() && !['node_modules', '.git', 'target', 'build'].includes(e.name)) walk(path.join(dir, e.name), depth + 1);
    }
  };
  walk(repo, 0);
  return found;
};
export function sonarProjectKey(cloneUrl) {
  let p = '';
  try { p = new URL(cloneUrl).pathname; } catch { p = String(cloneUrl); }
  return 'gate_' + p.replace(/^\/+|\.git$/g, '').replace(/[^A-Za-z0-9_.-]+/g, '_').slice(0, 300);
}
export async function sonarApi(s, apiPath, params = {}) {
  const r = await fetch(`${s.url}/api/${apiPath}?${new URLSearchParams(params)}`, {
    headers: { authorization: 'Basic ' + Buffer.from(s.token + ':').toString('base64') }, signal: AbortSignal.timeout(30000),
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`SonarQube ${apiPath}: HTTP ${r.status} ${text.slice(0, 200)}`);
  return JSON.parse(text);
}
async function sonarAll(s, apiPath, params, field) {
  const out = [];
  for (let p = 1; p <= 20; p++) {
    const j = await sonarApi(s, apiPath, { ...params, ps: 500, p });
    out.push(...(j[field] || []));
    const total = j.paging ? j.paging.total : (j.total || 0);
    if (out.length >= total || !(j[field] || []).length) break;
  }
  return out;
}
async function runSonar({ repo, q, name, projectKey, log, sonar }) {
  const s = sonar;
  const clientEnv = { SONAR_TOKEN: s.token };   // given to the docker client only; the container gets it via "-e SONAR_TOKEN" 
  // Is SonarQube up? Fail early with a clear message.
  try {
    const st = await sonarApi(s, 'system/status', {});
    if (st.status !== 'UP') return `SonarQube at ${s.url} is not ready (status ${st.status})`;
  } catch (e) { return `cannot reach SonarQube at ${s.url}: ${e.message}`; }

  const envVars = { SONAR_HOST_URL: s.dockerUrl, SONAR_TOKEN: null };
  const pomDir = shallowestFile(repo, 'pom.xml');
  const scannerLog = path.join(q, 'sonarqube-scanner.log');     // the scanner's output, to find the task id and explain failures
  let dir = '.', reportFile, r;
  if (pomDir !== null) {
    // Maven project: compile, then analyse with the Maven plugin (most accurate for Java).
    // This runs the project's Maven build, including its plugins, inside the container.
    dir = pomDir || '.';
    const m2 = path.join(CONFIG.cacheRoot, 'm2');
    fs.mkdirSync(m2, { recursive: true });
    log(`  sonarqube: Maven build in ${dir}`);
    r = await docker({ name, image: CONFIG.images.maven, network: s.network, envVars, clientEnv, timeoutSec: s.timeoutSec, stdoutFile: scannerLog,
      mounts: [`${repo}:/src`, `${m2}:/m2`], workdir: path.posix.join('/src', pomDir),
      command: ['mvn', '-B', '-DskipTests', '-Dmaven.repo.local=/m2', 'test-compile',
        'org.sonarsource.scanner.maven:sonar-maven-plugin:sonar',
        `-Dsonar.projectKey=${projectKey}`, `-Dsonar.projectName=${projectKey}`, '-Dsonar.scm.disabled=true'] });
    reportFile = path.join(repo, pomDir, 'target', 'sonar', 'report-task.txt');
  } else {
    // Anything else: the generic scanner. Java without Maven is analysed from source only (less precise).
    const extra = [];
    if (hasJavaFiles(repo)) {
      fs.mkdirSync(path.join(repo, '.gate-no-classes'), { recursive: true });
      extra.push('-Dsonar.java.binaries=.gate-no-classes');
    }
    // The working directory is set explicitly: recent scanner images default to /tmp/.scannerwork inside the
    // container, so report-task.txt would disappear with the container.
    r = await docker({ name, image: CONFIG.images.sonarScanner, network: s.network, envVars, clientEnv, timeoutSec: s.timeoutSec, stdoutFile: scannerLog,
      mounts: [`${repo}:/usr/src`], workdir: '/usr/src',
      command: [`-Dsonar.projectKey=${projectKey}`, `-Dsonar.projectName=${projectKey}`, '-Dsonar.sources=.',
        '-Dsonar.projectBaseDir=/usr/src', '-Dsonar.working.directory=/usr/src/.scannerwork',
        '-Dsonar.exclusions=**/node_modules/**,**/dist/**,**/build/**,**/target/**,**/vendor/**,.gate-no-classes/**',
        '-Dsonar.scm.disabled=true', ...extra] });
    reportFile = path.join(repo, '.scannerwork', 'report-task.txt');
  }
  let out = '';
  try { out = fs.readFileSync(scannerLog, 'utf8'); } catch {}
  const errorLines = () => out.split('\n').filter(l => /\bERROR\b|BUILD FAILURE|EXECUTION FAILURE/.test(l)).slice(0, 3).map(l => l.replace(/^\S+\s+/, '').trim()).join(' | ').slice(0, 400);
  if (!r.ok) return `scan failed: ${errorLines() || r.error}`;

  // Wait for SonarQube to process the report, then read the results of this analysis.
  // The task id comes from report-task.txt, or else from the scanner's own output
  // ("More about the report processing at .../api/ce/task?id=<id>").
  let taskId = '';
  try { taskId = (fs.readFileSync(reportFile, 'utf8').match(/^ceTaskId=(.+)$/m) || [])[1] || ''; } catch {}
  if (!taskId) taskId = (out.match(/api\/ce\/task\?id=([A-Za-z0-9_-]+)/) || [])[1] || '';
  if (!taskId) return `the scanner finished but did not say which analysis it uploaded${errorLines() ? ': ' + errorLines() : ''}`;
  log(`  sonarqube: report uploaded, waiting for SonarQube to process task ${taskId}`);
  const until = Date.now() + s.waitSec * 1000;
  for (;;) {
    const t = (await sonarApi(s, 'ce/task', { id: taskId })).task || {};
    if (t.status === 'SUCCESS') break;
    if (['FAILED', 'CANCELED'].includes(t.status)) return `SonarQube could not process the analysis (${t.status}${t.errorMessage ? ': ' + t.errorMessage : ''})`;
    if (Date.now() > until) return `SonarQube did not finish processing within ${s.waitSec}s`;
    await new Promise(res => setTimeout(res, 3000));
  }
  const issues = await sonarAll(s, 'issues/search', { components: projectKey, resolved: 'false' }, 'issues');
  let hotspots = [], warning = '';
  // Newer SonarQube versions call the parameter "project"; older ones "projectKey".
  try { hotspots = await sonarAll(s, 'hotspots/search', { project: projectKey, status: 'TO_REVIEW' }, 'hotspots'); }
  catch (e1) {
    try { hotspots = await sonarAll(s, 'hotspots/search', { projectKey, status: 'TO_REVIEW' }, 'hotspots'); }
    catch (e) { warning = 'hotspots not read: ' + e.message.slice(0, 150); }
  }
  fs.writeFileSync(path.join(q, 'sonarqube.json'), JSON.stringify({ projectKey, dir, issues, hotspots, warning }));
  log(`  sonarqube: ${issues.length} issues, ${hotspots.length} hotspots (${s.url}/dashboard?id=${projectKey})`);
  return '';
}

// ---------- one tool in one container ----------
export async function docker({ name, image, mounts, command, stdoutFile, envVars = {}, clientEnv = {}, okCodes = [0], network = '', workdir = '', timeoutSec = CONFIG.toolTimeoutSec }) {
  const uid = typeof process.getuid === 'function' ? `${process.getuid()}:${process.getgid()}` : null;
  const args = ['run', '--rm', '--name', name, '--memory', CONFIG.memory, '--cpus', CONFIG.cpus, '--pids-limit', '512',
    '--security-opt', 'no-new-privileges', '-e', 'HOME=/tmp'];
  if (uid) args.push('-u', uid);
  for (const d of CONFIG.dns) args.push('--dns', d);
  for (const [k, v] of Object.entries(envVars)) args.push('-e', v === null ? k : `${k}=${v}`);   // null = pass the runner's own value (keeps secrets off the command line)
  if (network) args.push('--network', network);
  if (workdir) args.push('-w', workdir);
  for (const m of mounts) args.push('-v', m);
  args.push(image, ...command);
  const r = await run('docker', args, { timeoutSec, stdoutFile, extraEnv: clientEnv, onTimeout: () => { spawn('docker', ['kill', name], { stdio: 'ignore' }); } });
  if (r.timedOut) return { ok: false, error: `timed out after ${timeoutSec}s` };
  if (!okCodes.includes(r.code)) {
    // exit 125 = Docker itself could not start the container; its reason is the line starting with "docker:"
    const dockerLine = r.code === 125 ? String(r.stderr).split('\n').find(l => /^docker: /.test(l.trim())) : '';
    // A crash (Go panic, fatal log line) explains itself in its first lines; the end is only a stack trace.
    const fatal = String(r.stderrHead || '').split('\n').map(l => l.trim()).find(l => /^(panic:|fatal error:)|\b(FTL|FATAL)\b/.test(l));
    return { ok: false, code: r.code, error: `exit ${r.code}: ${dockerLine ? dockerLine.trim().slice(0, 400) : fatal ? fatal.replace(/\x1b\[[0-9;]*m/g, '').slice(0, 400) : tail(r.stderr)}` };
  }
  return { ok: true, code: r.code };
}

async function runTools({ repo, q, jobId, tools, npmDirs, projectKey, log, sonar, userRules }) {
  // userRules: { dir, semgrep: bool, gitleaks: bool } - the user's own rules, written next to the clone
  const ro = `${repo}:/src:ro`;
  const timed = async (tool, fn) => {
    const start = Date.now();
    log(`  ${tool} ...`);
    let error = '';
    try { error = (await fn()) || ''; } catch (e) { error = e.message; }
    fs.writeFileSync(path.join(q, `${tool}.seconds`), String(Math.round((Date.now() - start) / 1000)));
    if (error) fs.writeFileSync(path.join(q, `${tool}.error`), `${tool} failed: ${error}`);
    log(`  ${tool} ${error ? 'FAILED: ' + error : 'done'} (${Math.round((Date.now() - start) / 1000)}s)`);
  };
  const name = t => `gate-${jobId}-${t}`;

  if (tools.includes('gitleaks')) await timed('gitleaks', async () => {
    // With the user's own rules, the config extends Gitleaks' default rules ([extend] useDefault = true).
    const own = userRules && userRules.gitleaks;
    if (own) log('  gitleaks also uses your custom rules');
    const r = await docker({ name: name('gitleaks'), image: CONFIG.images.gitleaks, mounts: own ? [ro, `${q}:/out`, `${userRules.dir}:/user-rules:ro`] : [ro, `${q}:/out`],
      command: ['detect', '--source', '/src', '--no-git', '--redact', '--report-format', 'json', '--report-path', '/out/gitleaks.json', '--exit-code', '0',
        ...(own ? ['--config', '/user-rules/gitleaks.toml'] : [])] });
    return r.ok ? '' : r.error;
  });

  if (tools.includes('semgrep')) await timed('semgrep', async () => {
    const ownRules = ownRuleFiles();
    if (ownRules.length) log(`  semgrep also uses ${ownRules.length} rule file(s) from ${CONFIG.semgrepRules}`);
    const userSemgrep = !!(userRules && userRules.semgrep);
    if (userSemgrep) log('  semgrep also uses your custom rules');
    const mounts = [ro, ...(ownRules.length ? [`${CONFIG.semgrepRules}:/rules:ro`] : []), ...(userSemgrep ? [`${userRules.dir}/semgrep:/user-rules:ro`] : [])];
    const extra = [...(ownRules.length ? ['--config', '/rules'] : []), ...(userSemgrep ? ['--config', '/user-rules'] : [])];
    // Semgrep downloads its rules from semgrep.dev at the start. Try once more if the network failed.
    let r;
    for (let attempt = 1; attempt <= 2; attempt++) {
      r = await docker({ name: name('semgrep-' + attempt), image: CONFIG.images.semgrep, stdoutFile: path.join(q, 'semgrep.json'),
        mounts, command: ['semgrep', 'scan', '--config', 'p/default', '--config', 'p/secrets', ...extra, '--metrics=off', '--json', '/src'] });
      if (r.ok || !/ConnectionError|NameResolution|Max retries|timed out|Temporary failure/i.test(r.error || '')) break;
      if (attempt === 1) log('  semgrep could not reach semgrep.dev, trying again');
    }
    if (!r.ok && /NameResolution|Failed to resolve/i.test(r.error || '')) return 'could not download rules: the container could not resolve semgrep.dev (network or DNS problem)';
    return r.ok ? '' : r.error;
  });

  if (tools.includes('osv')) await timed('osv', async () => {
    // 0 = nothing found, 1 = vulnerabilities found, 128 = no dependency files. Anything else is an error.
    const r = await docker({ name: name('osv'), image: CONFIG.images.osv, mounts: [ro], stdoutFile: path.join(q, 'osv.json'),
      command: ['scan', 'source', '-r', '--format', 'json', '/src'], okCodes: [0, 1, 128] });
    if (r.ok && r.code === 128) fs.writeFileSync(path.join(q, 'osv.json'), '{"results":[]}');
    return r.ok ? '' : r.error;
  });

  if (tools.includes('trivy')) await timed('trivy', async () => {
    const cache = path.join(CONFIG.cacheRoot, 'trivy');
    fs.mkdirSync(cache, { recursive: true });
    const r = await docker({ name: name('trivy'), image: CONFIG.images.trivy, mounts: [ro, `${cache}:/cache`], stdoutFile: path.join(q, 'trivy.json'),
      command: ['fs', '--quiet', '--cache-dir', '/cache', '--scanners', 'vuln,misconfig', '--format', 'json', '/src'] });
    return r.ok ? '' : r.error;
  });

  // The npm-based tools install packages, so they get a writable mount. Scripts never run (--ignore-scripts).
  const rw = `${repo}:/src`;
  const npmEnv = { npm_config_cache: '/tmp/.npm', npm_config_update_notifier: 'false', npm_config_fund: 'false' };

  if (tools.includes('npm-audit')) await timed('npm-audit', async () => {
    if (!npmDirs.length) return 'No package.json found in the repository';
    const errors = [];
    for (const d of npmDirs) {
      const slug = slugOf(d);
      fs.writeFileSync(path.join(q, `npm-audit.${slug}.dir`), d);
      // npm audit exits 1 when it finds vulnerabilities. Real errors appear as an "error" key in its JSON.
      const r = await docker({ name: name('npmaudit-' + slug.slice(0, 20)), image: CONFIG.images.node, mounts: [rw], envVars: npmEnv,
        stdoutFile: path.join(q, `npm-audit.${slug}.json`), okCodes: [0, 1],
        command: ['sh', '-c', 'cd "/src/$1" && { [ -f package-lock.json ] || npm install --package-lock-only --ignore-scripts >/dev/null 2>&1; }; npm audit --json 2>/dev/null', '_', d] });
      if (!r.ok) { errors.push(`${d || 'root'}: ${r.error}`); continue; }
      // npm reports its own failures (no network, bad lockfile) as an "error" object in the JSON.
      try {
        const out = JSON.parse(fs.readFileSync(path.join(q, `npm-audit.${slug}.json`), 'utf8'));
        if (out.error) {
          const e = out.error;
          errors.push(`${d || 'root'}: npm audit failed: ${[e.code, e.summary, e.detail].filter(Boolean).join(' - ').slice(0, 300) || out.message || 'no reason given'}`);
          fs.rmSync(path.join(q, `npm-audit.${slug}.json`));     // no result for this project
        }
      } catch (e) { errors.push(`${d || 'root'}: npm audit gave no readable output`); }
    }
    return errors.join(' | ');
  });

  if (tools.includes('eslint')) await timed('eslint', async () => {
    const dirs = npmDirs.filter(d => hasEslintConfig(path.join(repo, d)));
    if (!dirs.length) return 'No ESLint config found in any npm project';
    const errors = [];
    for (const d of dirs) {
      const slug = slugOf(d);
      // ESLint exits 0 when clean, 1 when it found problems, 2 when it could not run.
      const r = await docker({ name: name('eslint-' + slug.slice(0, 20)), image: CONFIG.images.node, mounts: [rw], envVars: npmEnv,
        stdoutFile: path.join(q, `eslint.${slug}.json`), okCodes: [0, 1],
        command: ['sh', '-c', 'cd "/src/$1" && { npm ci --ignore-scripts || npm install --ignore-scripts; } >/tmp/install.log 2>&1; npx --no-install eslint . -f json', '_', d] });
      if (!r.ok) { errors.push(`${d || 'root'}: ${r.error}`); try { fs.unlinkSync(path.join(q, `eslint.${slug}.json`)); } catch {} }
    }
    return errors.join(' | ');
  });

  // SonarQube runs last: it needs a writable copy (build output) and may take longest.
  if (tools.includes('sonarqube')) await timed('sonarqube', () => runSonar({ repo, q, name: name('sonarqube'), projectKey, log, sonar }));
}

// ---------- scan one commit ----------
export const sonarSettings = (over = {}) => {
  const s = { ...CONFIG.sonar };
  for (const [k, v] of Object.entries(over || {})) if (v !== undefined && v !== null) s[k] = v;
  s.url = String(s.url).replace(/\/+$/, '');
  return s;
};

// The user's custom rules as files the tool containers can mount.
function writeUserRules(job, customRules) {
  const c = customRules || {};
  const dir = path.join(job, 'user-rules');
  const semgrep = (c.semgrep || []).filter(r => r && r.content);
  fs.mkdirSync(path.join(dir, 'semgrep'), { recursive: true });
  semgrep.forEach((r, i) => fs.writeFileSync(path.join(dir, 'semgrep', `rules-${String(i + 1).padStart(3, '0')}.yml`), r.content));
  if (c.gitleaks) fs.writeFileSync(path.join(dir, 'gitleaks.toml'), c.gitleaks);
  return { dir, semgrep: semgrep.length > 0, gitleaks: !!c.gitleaks };
}

export async function scanCommit({ cloneUrl, token, ref, tools, jobId, label = 'head', log = () => {}, sonar, customRules }) {
  checkCloneUrl(cloneUrl); checkRef(ref, 'ref');
  sonar = sonarSettings(sonar);
  const job = path.join(CONFIG.workRoot, `${jobId}-${label}`);
  const repo = path.join(job, 'repo'), q = path.join(job, '.quality');
  fs.rmSync(job, { recursive: true, force: true });
  fs.mkdirSync(q, { recursive: true });
  try {
    const userRules = writeUserRules(job, customRules);
    log(`[${label}] fetching ${ref}`);
    const sha = await cloneAt({ cloneUrl, token, ref, dir: repo });
    const npmDirs = findNpmProjects(repo);
    fs.writeFileSync(path.join(q, 'npm-dirs.txt'), npmDirs.map(d => d + '\n').join(''));
    const wanted = (tools && tools.length ? tools : ALL_TOOLS).filter(t => ALL_TOOLS.includes(t));
    // Skip the npm tools when the repository has nothing for them to check
    const selected = wanted.filter(t => (t === 'npm-audit' ? npmDirs.length > 0 : t === 'eslint' ? npmDirs.some(d => hasEslintConfig(path.join(repo, d))) : t === 'sonarqube' ? !!sonar.token : true));
    log(`[${label}] commit ${sha.slice(0, 8)}, tools: ${selected.join(', ')}`);
    await runTools({ repo, q, jobId: `${jobId}-${label}`, tools: selected, npmDirs, projectKey: sonarProjectKey(cloneUrl), log, sonar, userRules });
    const n = await run('node', [path.join(HERE, 'normalize.mjs')], { cwd: job, timeoutSec: 120,
      extraEnv: { GITHUB_WORKSPACE: repo, SHA: sha, TOOLS: selected.join(','), APP_DIR: '', RUN_KEY: jobId, TARGET_REPO: cloneUrl, TARGET_REF: ref } });
    if (n.code !== 0) throw new Error('Could not merge the tool results: ' + tail(n.stderr));
    const result = JSON.parse(fs.readFileSync(path.join(q, 'findings.json'), 'utf8'));
    result.skippedTools = wanted.filter(t => !selected.includes(t));
    return result;
  } finally {
    // Containers that ran as another user can leave files we cannot delete directly; never fail the scan for that.
    try { fs.rmSync(job, { recursive: true, force: true }); } catch (e) { log(`[${label}] could not clean up ${job}: ${e.message}`); }
  }
}

// ---------- which findings did the pull request add? ----------
const rulesOf = f => String(f.rule || '').split(', ').filter(Boolean);
function sameFinding(a, b) {
  if (a.category === 'dependency' || b.category === 'dependency') {
    return a.category === b.category && (a.project || '.') === (b.project || '.') && a.package === b.package &&
      (a.ids || []).some(id => (b.ids || []).includes(id));
  }
  // Line numbers shift when code is edited, so match on file + type + rule instead
  return a.category === b.category && a.file === b.file && rulesOf(a).some(r => rulesOf(b).includes(r));
}
export function markNew(head, base) {
  const pool = base.findings.map(f => ({ f, used: false }));
  for (const f of head.findings) {
    const hit = pool.find(p => !p.used && sameFinding(f, p.f));
    if (hit) hit.used = true;
    f.isNew = !hit;
  }
  return pool.filter(p => !p.used).map(p => p.f); // in base but gone in head = fixed by this change
}

// ---------- scan a pull request: head, and base for comparison ----------
// A finding is dropped when every rule that reported it is on the user's ignore list.
// Semgrep prefixes the ids of rules loaded from a folder ("user-rules.my-rule"), so a suffix match counts too.
export function isIgnored(f, ignored) {
  if (!ignored || !ignored.size) return false;
  // A vulnerable package can be ignored by any of its advisory ids (CVE, GHSA, ...).
  if (f.category === 'dependency' && (f.ids || []).some(id => ignored.has(id))) return true;
  const hit = id => ignored.has(id) || [...ignored].some(i => id.endsWith('.' + i));
  const rules = rulesOf(f);
  return rules.length > 0 && rules.every(hit);
}

export async function scanPullRequest({ cloneUrl, token, headRef, baseRef, tools, jobId, log = () => {}, sonar, customRules, ignoreRules }) {
  const started = Date.now();
  jobId = jobId || crypto.randomBytes(5).toString('hex');
  const ignored = new Set(ignoreRules || []);
  const customHash = crypto.createHash('sha256').update(JSON.stringify(customRules || {})).digest('hex').slice(0, 16);
  const head = await scanCommit({ cloneUrl, token, ref: headRef, tools, jobId, label: 'head', log, sonar, customRules });
  const before = head.findings.length;
  head.findings = head.findings.filter(f => !isIgnored(f, ignored));
  const ignoredCount = before - head.findings.length;
  if (ignoredCount) log(`${ignoredCount} finding(s) hidden by your ignored rules`);
  let base = null, baseFromCache = false, fixed = [];
  if (baseRef) {
    const ranTools = head.tools.filter(t => t.status !== 'skipped').map(t => t.tool);
    const isSha = /^[0-9a-f]{40}$/.test(baseRef);
    const key = crypto.createHash('sha256').update([cloneUrl, baseRef, ranTools.join(','), ranTools.includes('semgrep') ? rulesHash() : '', customHash].join('|')).digest('hex').slice(0, 32);
    const cacheFile = path.join(CONFIG.cacheRoot, 'base', key + '.json');
    if (isSha && fs.existsSync(cacheFile)) { base = JSON.parse(fs.readFileSync(cacheFile, 'utf8')); baseFromCache = true; log('[base] using cached results'); }
    else {
      base = await scanCommit({ cloneUrl, token, ref: baseRef, tools: ranTools, jobId, label: 'base', log, sonar, customRules });
      // Only cache a full commit id (a branch name moves), and only when every tool worked
      if (isSha && base.tools.every(t => t.status !== 'error')) {
        fs.mkdirSync(path.dirname(cacheFile), { recursive: true });
        fs.writeFileSync(cacheFile, JSON.stringify(base));
      }
    }
    base = { ...base, findings: base.findings.filter(f => !isIgnored(f, ignored)) };
    fixed = markNew(head, base);
  } else {
    for (const f of head.findings) f.isNew = true; // nothing to compare with: everything counts
  }
  const count = (list, k) => list.reduce((o, f) => (o[f[k]] = (o[f[k]] || 0) + 1, o), {});
  const fresh = head.findings.filter(f => f.isNew);
  return {
    jobId, repo: cloneUrl, headSha: head.sha, baseSha: base ? base.sha : '', comparedWithBase: !!base, baseFromCache,
    durationSec: Math.round((Date.now() - started) / 1000),
    tools: head.tools.filter(t => t.status !== 'skipped'), skippedTools: head.skippedTools,
    baseToolErrors: base ? base.tools.filter(t => t.status === 'error').map(t => t.tool) : [],
    counts: { total: head.findings.length, new: fresh.length, fixed: fixed.length, ignored: ignoredCount, bySeverity: count(head.findings, 'severity'),
      newBySeverity: count(fresh, 'severity'), newByCategory: count(fresh, 'category') },
    findings: head.findings,
    fixed: fixed.slice(0, 200).map(f => ({ severity: f.severity, category: f.category, file: f.file, line: f.line, package: f.package, rule: f.rule, message: f.message })),
    truncated: !!head.truncated,
  };
}

// ---------- command line ----------
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [cloneUrl, headRef, baseRef] = process.argv.slice(2);
  if (!cloneUrl || !headRef) {
    console.error('Usage: node scan.mjs <clone-url> <head ref or sha> [base ref or sha]\n  Private repos: set GIT_TOKEN to a GitHub token.');
    process.exit(2);
  }
  scanPullRequest({ cloneUrl, token: env.GIT_TOKEN || '', headRef, baseRef, tools: (env.TOOLS || '').split(',').map(s => s.trim()).filter(Boolean), log: m => console.error(m), sonar: { token: env.SONAR_TOKEN || '' } })
    .then(r => {
      fs.writeFileSync('findings.json', JSON.stringify(r, null, 2));
      console.error(`\nDone in ${r.durationSec}s. ${r.counts.total} findings, ${r.counts.new} new, ${r.counts.fixed} fixed. Saved to findings.json`);
      for (const t of r.tools) console.error(`  ${t.tool}: ${t.status}, ${t.findings} findings${t.error ? ' - ' + t.error : ''}`);
    })
    .catch(e => { console.error('Scan failed: ' + e.message); process.exit(1); });
}
