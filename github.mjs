// GitHub App helpers. Nothing here reads the environment: every call gets the App settings
// of the user it works for ({ appId, privateKey }), so each user can connect their own App.

import crypto from 'node:crypto';

const API = (process.env.GITHUB_API || 'https://api.github.com').replace(/\/$/, '');
const b64url = b => Buffer.from(b).toString('base64url');
const HEADERS = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'user-agent': 'sakha-quality-gate' };

// True when the body was signed by GitHub with this webhook secret.
export function verifySignature(rawBody, signatureHeader, secret) {
  if (!secret || !signatureHeader) return false;
  const expected = Buffer.from('sha256=' + crypto.createHmac('sha256', secret).update(rawBody).digest('hex'));
  const given = Buffer.from(String(signatureHeader));
  return given.length === expected.length && crypto.timingSafeEqual(given, expected);
}

// Returns '' for a usable key, or a message that says what was pasted instead.
export function checkPrivateKey(pem) {
  const t = String(pem || '').trim();
  const help = ' On the GitHub App\'s General page, use "Private keys → Generate a private key" and choose the downloaded .pem file.';
  if (/^SHA256:/i.test(t)) return 'That is the key\'s fingerprint, not the key itself.' + help;
  if (/^Iv[0-9a-z.]+$/i.test(t)) return 'That is the App\'s Client ID, not the private key.' + help;
  if (/^[0-9a-f]{40}$/i.test(t)) return 'That looks like the App\'s Client secret, not the private key.' + help;
  if (/BEGIN (PUBLIC KEY|CERTIFICATE|OPENSSH PRIVATE KEY)/.test(t)) return 'That is a different kind of key (public key, certificate or SSH key).' + help;
  if (!/-----BEGIN (RSA )?PRIVATE KEY-----/.test(t) || !/-----END (RSA )?PRIVATE KEY-----/.test(t)) return 'The private key must be the whole .pem file, from "-----BEGIN RSA PRIVATE KEY-----" to "-----END RSA PRIVATE KEY-----".' + help;
  try { crypto.createPrivateKey(t); return ''; } catch (e) { return 'The private key could not be read (' + e.message + '). Paste the whole file without changing it.' + help; }
}

function appJwt({ appId, privateKey }) {
  if (!appId || !privateKey) throw new Error('The GitHub App is not set up. Open Settings and enter the App ID and private key.');
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify({ iat: now - 60, exp: now + 540, iss: String(appId) }));
  const sig = crypto.createSign('RSA-SHA256').update(`${head}.${body}`).sign(privateKey).toString('base64url');
  return `${head}.${body}.${sig}`;
}

async function call(auth, method, apiPath, body) {
  const r = await fetch(API + apiPath, {
    method, signal: AbortSignal.timeout(30000),
    headers: { ...HEADERS, authorization: 'Bearer ' + auth, ...(body ? { 'content-type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let j = null; try { j = text ? JSON.parse(text) : null; } catch { j = null; }
  if (!r.ok) {
    const e = new Error(`GitHub ${method} ${apiPath.split('?')[0]}: HTTP ${r.status} ${(j && j.message) || text.slice(0, 200)}`);
    e.status = r.status; throw e;
  }
  return j;
}
async function paged(auth, apiPath, field, max = 1000) {
  const out = [];
  for (let page = 1; out.length < max; page++) {
    const j = await call(auth, 'GET', `${apiPath}${apiPath.includes('?') ? '&' : '?'}per_page=100&page=${page}`);
    const list = field ? (j[field] || []) : (j || []);
    out.push(...list);
    if (list.length < 100) break;
  }
  return out;
}

// ---------- App level (JWT) ----------
export const getApp = cfg => call(appJwt(cfg), 'GET', '/app');
export const listInstallations = cfg => paged(appJwt(cfg), '/app/installations', null);
export const getInstallation = (cfg, id) => call(appJwt(cfg), 'GET', `/app/installations/${Number(id)}`);

// A short-lived token (1 hour) for the repositories of one installation.
export async function installationToken(cfg, installationId) {
  if (!/^\d+$/.test(String(installationId || ''))) throw new Error('installationId must be a number');
  const j = await call(appJwt(cfg), 'POST', `/app/installations/${installationId}/access_tokens`);
  return j.token;
}

// ---------- Installation level (token) ----------
export const listInstallationRepos = token => paged(token, '/installation/repositories', 'repositories');
const rp = (owner, repo) => `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
export const listBranches = (token, owner, repo) => paged(token, `${rp(owner, repo)}/branches`, null, 500);
export const getBranch = (token, owner, repo, branch) => call(token, 'GET', `${rp(owner, repo)}/branches/${encodeURIComponent(branch)}`);
export const getRepo = (token, owner, repo) => call(token, 'GET', rp(owner, repo));

export const createCheck = (token, owner, repo, body) => call(token, 'POST', `${rp(owner, repo)}/check-runs`, body);
export const updateCheck = (token, owner, repo, id, body) => call(token, 'PATCH', `${rp(owner, repo)}/check-runs/${Number(id)}`, body);

// Creates the gate's PR comment, or updates it when an earlier one (with the marker) exists.
export async function upsertComment(token, owner, repo, prNumber, marker, body) {
  const list = await paged(token, `${rp(owner, repo)}/issues/${Number(prNumber)}/comments`, null, 1000);
  const mine = list.find(c => String(c.body || '').includes(marker));
  if (mine) return call(token, 'PATCH', `${rp(owner, repo)}/issues/comments/${mine.id}`, { body });
  return call(token, 'POST', `${rp(owner, repo)}/issues/${Number(prNumber)}/comments`, { body });
}
