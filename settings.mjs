// Per-user settings: the GitHub App, SonarQube, enabled tools and gate rules.
// These used to be environment variables of the runner; now every user sets their own in the UI.

import { db, seal, open, json, now } from './db.mjs';
import { ALL_TOOLS, CONFIG } from './scan.mjs';
import { DEFAULT_RULES } from './gate.mjs';

const row = userId => db.prepare('SELECT * FROM settings WHERE user_id = ?').get(userId);

// Full settings with secrets decrypted. Server side only: never send this to the browser.
export function getSettings(userId) {
  const r = row(userId) || {};
  const tools = json(r.tools, null);
  return {
    userId,
    appId: r.app_id || '', appSlug: r.app_slug || '', appName: r.app_name || '', appOwner: r.app_owner || '',
    privateKey: open(r.private_key_enc), webhookSecret: open(r.webhook_secret_enc),
    sonar: {
      url: r.sonar_url || CONFIG.sonar.url, dockerUrl: r.sonar_docker_url || CONFIG.sonar.dockerUrl,
      network: r.sonar_network ?? CONFIG.sonar.network, token: open(r.sonar_token_enc),
    },
    tools: Array.isArray(tools) ? tools.filter(t => ALL_TOOLS.includes(t)) : [...ALL_TOOLS],
    rules: { ...DEFAULT_RULES, ...json(r.rules, {}) },
    updatedAt: r.updated_at || '',
  };
}

// What the Settings page may show: whether each secret is set, never its value.
export function publicSettings(userId) {
  const s = getSettings(userId);
  const hint = v => (v ? '•••• ' + v.slice(-4) : '');
  return {
    appId: s.appId, appSlug: s.appSlug, appName: s.appName, appOwner: s.appOwner,
    hasPrivateKey: !!s.privateKey, hasWebhookSecret: !!s.webhookSecret,
    sonar: { url: s.sonar.url, dockerUrl: s.sonar.dockerUrl, network: s.sonar.network, hasToken: !!s.sonar.token, tokenHint: hint(s.sonar.token) },
    tools: s.tools, rules: s.rules, updatedAt: s.updatedAt,
  };
}

export const githubReady = s => !!(s.appId && s.privateKey && s.webhookSecret);

// Saves the fields that are given. A secret left empty keeps its stored value; clear* removes it.
export function saveSettings(userId, p) {
  const cur = row(userId);
  if (!cur) db.prepare('INSERT INTO settings (user_id, updated_at) VALUES (?, ?)').run(userId, now());
  const set = {};
  if (p.appId !== undefined) set.app_id = p.appId || null;
  if (p.appSlug !== undefined) set.app_slug = p.appSlug || null;
  if (p.appName !== undefined) set.app_name = p.appName || null;
  if (p.appOwner !== undefined) set.app_owner = p.appOwner || null;
  if (p.privateKey) set.private_key_enc = seal(p.privateKey);
  if (p.webhookSecret) set.webhook_secret_enc = seal(p.webhookSecret);
  if (p.clearGithub) Object.assign(set, { app_id: null, app_slug: null, app_name: null, app_owner: null, private_key_enc: null, webhook_secret_enc: null });
  if (p.sonarUrl !== undefined) set.sonar_url = p.sonarUrl || null;
  if (p.sonarDockerUrl !== undefined) set.sonar_docker_url = p.sonarDockerUrl || null;
  if (p.sonarNetwork !== undefined) set.sonar_network = p.sonarNetwork;
  if (p.sonarToken) set.sonar_token_enc = seal(p.sonarToken);
  if (p.clearSonarToken) set.sonar_token_enc = null;
  if (p.tools !== undefined) set.tools = JSON.stringify(p.tools.filter(t => ALL_TOOLS.includes(t)));
  if (p.rules !== undefined) set.rules = JSON.stringify(p.rules);
  set.updated_at = now();
  const cols = Object.keys(set);
  db.prepare(`UPDATE settings SET ${cols.map(c => `${c} = @${c}`).join(', ')} WHERE user_id = @user_id`).run({ ...set, user_id: userId });
}

// Which user owns the GitHub App that sent a webhook (GitHub sends the App id in a header).
export function settingsForApp(appId) {
  const r = db.prepare('SELECT user_id FROM settings WHERE app_id = ?').get(String(appId || ''));
  return r ? getSettings(r.user_id) : null;
}
export function allGithubSettings() {
  return db.prepare('SELECT user_id FROM settings WHERE app_id IS NOT NULL AND webhook_secret_enc IS NOT NULL').all().map(r => getSettings(r.user_id));
}
