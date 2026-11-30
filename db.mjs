// SQLite storage (one file) and encryption of the secrets users type into Settings.
//
// Secrets (GitHub App private key, webhook secret, SonarQube token) are encrypted with AES-256-GCM.
// The key comes from APP_SECRET_KEY (64 hex characters) or, if not set, from <data dir>/master.key,
// which is created on first start. Back up that file together with the database: without it the
// stored secrets cannot be read and every user has to enter them again.

import Database from 'better-sqlite3';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(HERE, 'data'));
fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

// ---------- encryption of stored secrets ----------
function masterKey() {
  const fromEnv = process.env.APP_SECRET_KEY || '';
  if (fromEnv) {
    if (!/^[0-9a-f]{64}$/i.test(fromEnv)) throw new Error('APP_SECRET_KEY must be 64 hex characters (openssl rand -hex 32)');
    return Buffer.from(fromEnv, 'hex');
  }
  const file = path.join(DATA_DIR, 'master.key');
  if (!fs.existsSync(file)) fs.writeFileSync(file, crypto.randomBytes(32).toString('hex') + '\n', { mode: 0o600, flag: 'wx' });
  return Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex');
}
const KEY = masterKey();

export function seal(plain) {
  if (plain === null || plain === undefined || plain === '') return null;
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const data = Buffer.concat([c.update(String(plain), 'utf8'), c.final()]);
  return ['v1', iv.toString('base64'), c.getAuthTag().toString('base64'), data.toString('base64')].join(':');
}
export function open(sealed) {
  if (!sealed) return '';
  const [v, iv, tag, data] = String(sealed).split(':');
  if (v !== 'v1') throw new Error('Unknown secret format');
  const d = crypto.createDecipheriv('aes-256-gcm', KEY, Buffer.from(iv, 'base64'));
  d.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([d.update(Buffer.from(data, 'base64')), d.final()]).toString('utf8');
}

// ---------- schema ----------
export const db = new Database(path.join(DATA_DIR, 'quality-gate.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.pragma('busy_timeout = 5000');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pass_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,                 -- sha256 of the cookie value
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
-- One row per user: their own GitHub App, SonarQube and gate settings.
CREATE TABLE IF NOT EXISTS settings (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  app_id TEXT UNIQUE,                  -- one GitHub App can be connected by one user only (webhooks are routed by App id)
  app_slug TEXT, app_name TEXT, app_owner TEXT,
  private_key_enc TEXT, webhook_secret_enc TEXT,
  sonar_url TEXT, sonar_docker_url TEXT, sonar_network TEXT, sonar_token_enc TEXT,
  tools TEXT,                          -- JSON array of enabled tools
  rules TEXT,                          -- JSON gate rule settings
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS installations (
  id INTEGER PRIMARY KEY,              -- GitHub installation id
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account TEXT, account_type TEXT,
  suspended INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS projects (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  repo_id INTEGER NOT NULL,
  full_name TEXT NOT NULL, owner TEXT NOT NULL, name TEXT NOT NULL,
  default_branch TEXT, clone_url TEXT, html_url TEXT, private INTEGER,
  installation_id INTEGER,
  active INTEGER NOT NULL DEFAULT 1,  -- 0 when the repo was removed from the App (history is kept)
  last_scan_id INTEGER,
  UNIQUE (user_id, repo_id)
);
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL,                  -- pr | branch
  pr_number INTEGER, pr_title TEXT,
  branch TEXT, base_branch TEXT,
  head_sha TEXT, base_sha TEXT,
  status TEXT NOT NULL,                -- queued | running | done | failed | cancelled
  stage TEXT, log TEXT,
  verdict TEXT,                        -- pass | fail | incomplete
  informational INTEGER NOT NULL DEFAULT 0,  -- full scan of the default branch: verdict for information only
  gate TEXT,                           -- JSON: rules and their hits, title
  counts TEXT, tools TEXT, fixed TEXT, -- JSON
  compared INTEGER, duration_sec INTEGER, error TEXT,
  check_run_id INTEGER,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  started_at TEXT, finished_at TEXT
);
CREATE INDEX IF NOT EXISTS scans_project ON scans(project_id, id);
CREATE INDEX IF NOT EXISTS scans_status ON scans(status, id);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  fid TEXT, severity TEXT, category TEXT, file TEXT, line INTEGER,
  rule TEXT, cwe TEXT, message TEXT, fix TEXT, tools TEXT,
  package TEXT, installed TEXT, fixed_in TEXT,
  is_new INTEGER
);
CREATE INDEX IF NOT EXISTS findings_scan ON findings(scan_id);
`);

export const now = () => new Date().toISOString();
export const json = (v, d = null) => { try { return v ? JSON.parse(v) : d; } catch { return d; } };
