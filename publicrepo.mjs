// Repositories added by URL, without the GitHub App. Branches and the default branch are read with
// "git ls-remote", which works for any Git host without an API or rate limit.
// Public repositories need nothing else. A private repository needs an access token from someone who can
// read it; it is stored encrypted per project and only ever given to git (never to the tool containers).
// Only hosts in ALLOWED_HOSTS (default github.com, gitlab.com) can be added, the same as for scans.

import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import { db, seal, open } from './db.mjs';
import { CONFIG, checkCloneUrl, gitAuthEnv } from './scan.mjs';

// A projects.source column tells App repositories ('app') from repositories added by URL ('url').
if (!db.prepare('PRAGMA table_info(projects)').all().some(c => c.name === 'source')) {
  db.exec("ALTER TABLE projects ADD COLUMN source TEXT NOT NULL DEFAULT 'app'");
}
// The access token of a repository added by link (encrypted), when it is private.
if (!db.prepare('PRAGMA table_info(projects)').all().some(c => c.name === 'access_token_enc')) {
  db.exec('ALTER TABLE projects ADD COLUMN access_token_enc TEXT');
}

export function checkToken(token) {
  const t = String(token || '').trim();
  if (!t) return '';
  if (/\s/.test(t) || t.length < 8 || t.length > 500) throw new Error('That does not look like an access token: it must be one word, 8 to 500 characters, with no spaces.');
  return t;
}
export const projectToken = project => (project && project.access_token_enc ? open(project.access_token_enc) : '');
export const tokenHint = project => { const t = projectToken(project); return t ? '•••• ' + t.slice(-4) : ''; };
export function setProjectToken(projectId, token) {
  db.prepare('UPDATE projects SET access_token_enc = ?, private = ? WHERE id = ?').run(token ? seal(token) : null, token ? 1 : 0, projectId);
}

// Accepts https://github.com/owner/repo, ...repo.git, ...repo/tree/<branch>, gitlab.com/group/sub/repo/-/tree/<branch>,
// and the same without "https://".
export function parseRepoUrl(input) {
  let text = String(input || '').trim();
  if (!text) throw new Error('Paste the repository link, e.g. https://github.com/owner/repo');
  if (/^git@/i.test(text)) throw new Error('Use the https link of the repository (git@ SSH links need a key).');
  if (!/^[a-z]+:\/\//i.test(text)) text = 'https://' + text;
  let u;
  try { u = new URL(text); } catch { throw new Error('That is not a valid link.'); }
  if (u.protocol !== 'https:') throw new Error('Use an https:// link.');
  if (u.username || u.password) throw new Error('The link must not contain a user name or password. Only public repositories can be added by link.');
  const host = u.hostname.toLowerCase();
  if (!CONFIG.allowedHosts.includes(host)) throw new Error(`Repositories on ${host} are not allowed. Allowed hosts: ${CONFIG.allowedHosts.join(', ')} (server setting ALLOWED_HOSTS).`);

  let parts = decodeURIComponent(u.pathname).split('/').filter(Boolean);
  let branch = '';
  // Branch links: GitHub /owner/repo/tree/<branch>, GitLab /group/repo/-/tree/<branch>
  const dash = parts.indexOf('-');
  if (dash > 0) { if (parts[dash + 1] === 'tree') branch = parts.slice(dash + 2).join('/'); parts = parts.slice(0, dash); }
  else if (host === 'github.com' && parts.length > 2) { if (['tree', 'commits'].includes(parts[2])) branch = parts.slice(3).join('/'); parts = parts.slice(0, 2); }
  if (parts.length < 2) throw new Error('The link must point to a repository: https://' + host + '/owner/repository');
  parts[parts.length - 1] = parts[parts.length - 1].replace(/\.git$/i, '');
  if (!parts.every(p => /^[A-Za-z0-9._-]+$/.test(p))) throw new Error('The repository path has characters that are not allowed.');
  const fullName = parts.join('/');
  const cloneUrl = `https://${host}/${fullName}.git`;
  checkCloneUrl(cloneUrl);
  return { host, fullName, owner: parts.slice(0, -1).join('/'), name: parts[parts.length - 1], cloneUrl, htmlUrl: `https://${host}/${fullName}`, branch };
}

// Default branch and branches of a repository, without cloning it. With a token for private repositories.
export function lsRemote(cloneUrl, token = '') {
  checkCloneUrl(cloneUrl);
  return new Promise((resolve, reject) => {
    execFile('git', ['ls-remote', '--symref', cloneUrl, 'HEAD', 'refs/heads/*'], {
      timeout: 30000, maxBuffer: 20 * 1024 * 1024,
      // Never ask for a password: a private or missing repository fails at once instead of hanging.
      env: { ...process.env, ...gitAuthEnv(cloneUrl, token), GIT_TERMINAL_PROMPT: '0', GIT_ASKPASS: 'echo', SSH_ASKPASS: 'echo', GCM_INTERACTIVE: 'never' },
    }, (err, stdout, stderr) => {
      if (err) {
        const why = String(stderr || err.message);
        if (err.killed) return reject(new Error('The repository host did not answer within 30 seconds.'));
        if (/could not read Username|Authentication failed|not found|403|401|terminal prompts disabled|Invalid username or (password|token)/i.test(why)) {
          return reject(new Error(token
            ? 'The access token was refused, or it cannot read this repository. Check that the token is valid, not expired, and has read access to the code (GitHub: Contents read-only, or the repo scope; GitLab: read_repository).'
            : 'Repository not found, or it is private. For a private repository, add an access token from someone who can read it.'));
        }
        if (/Could not resolve host|unable to access/i.test(why)) return reject(new Error('Could not reach the repository host: ' + why.trim().split('\n').pop().slice(0, 200)));
        return reject(new Error('git ls-remote failed: ' + why.trim().split('\n').pop().slice(0, 200)));
      }
      let defaultBranch = '';
      const branches = [];
      for (const line of String(stdout).split('\n')) {
        let m;
        if ((m = line.match(/^ref: refs\/heads\/(\S+)\s+HEAD$/))) defaultBranch = m[1];
        else if ((m = line.match(/^([0-9a-f]{40})\s+refs\/heads\/(.+)$/))) branches.push({ name: m[2], sha: m[1] });
      }
      if (!branches.length) return reject(new Error('The repository has no branches yet.'));
      if (!defaultBranch || !branches.some(b => b.name === defaultBranch)) defaultBranch = (branches.find(b => ['main', 'master'].includes(b.name)) || branches[0]).name;
      resolve({ defaultBranch, branches: branches.slice(0, 2000) });
    });
  });
}

// A stable id per URL. Negative, so it can never clash with a GitHub repository id from the App.
const urlRepoId = cloneUrl => -parseInt(crypto.createHash('sha256').update(cloneUrl.toLowerCase()).digest('hex').slice(0, 12), 16);

// Adds the repository for this user, or returns the project they already have for it (added by link or through the App).
// A token given here is saved on a project added by link; an App project keeps using the App.
export function addUrlProject(userId, info, defaultBranch, token = '') {
  const existing = db.prepare("SELECT * FROM projects WHERE user_id = ? AND active = 1 AND lower(clone_url) IN (lower(?), lower(?))")
    .get(userId, info.cloneUrl, info.cloneUrl.replace(/\.git$/, ''))
    || db.prepare('SELECT * FROM projects WHERE user_id = ? AND active = 1 AND lower(full_name) = lower(?) AND (source = \'url\' OR clone_url LIKE ?)')
      .get(userId, info.fullName, `https://${info.host}/%`);
  if (existing) {
    if (token && existing.source === 'url') { setProjectToken(existing.id, token); return { project: db.prepare('SELECT * FROM projects WHERE id = ?').get(existing.id), existed: true }; }
    return { project: existing, existed: true };
  }
  db.prepare(`INSERT INTO projects (user_id, repo_id, full_name, owner, name, default_branch, clone_url, html_url, private, installation_id, active, source, access_token_enc)
    VALUES (@user_id, @repo_id, @full_name, @owner, @name, @default_branch, @clone_url, @html_url, @private, NULL, 1, 'url', @access_token_enc)
    ON CONFLICT (user_id, repo_id) DO UPDATE SET active = 1, default_branch = excluded.default_branch,
      access_token_enc = COALESCE(excluded.access_token_enc, projects.access_token_enc), private = MAX(excluded.private, projects.private)`).run({
    user_id: userId, repo_id: urlRepoId(info.cloneUrl), full_name: info.fullName, owner: info.owner, name: info.name,
    default_branch: defaultBranch, clone_url: info.cloneUrl, html_url: info.htmlUrl,
    private: token ? 1 : 0, access_token_enc: token ? seal(token) : null,
  });
  return { project: db.prepare('SELECT * FROM projects WHERE user_id = ? AND repo_id = ?').get(userId, urlRepoId(info.cloneUrl)), existed: false };
}

// Reads the repository, using the token only when the repository needs one. A public repository is read
// without it, and the token is not kept: there is no reason to store somebody's credential for nothing.
// Returns the branches and the token to save ('' when none is needed).
export async function resolveAccess(cloneUrl, rawToken) {
  const token = checkToken(rawToken);
  try {
    const remote = await lsRemote(cloneUrl);
    return { remote, token: '', tokenNotNeeded: !!token };
  } catch (e) {
    if (!token || !/private|not found/i.test(e.message)) throw e;
  }
  return { remote: await lsRemote(cloneUrl, token), token, tokenNotNeeded: false };
}
