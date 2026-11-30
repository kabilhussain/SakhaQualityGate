// User accounts and sessions. The first account created becomes the admin; the admin adds the others.
// Passwords are hashed with scrypt. The session cookie is HttpOnly and SameSite=Lax.

import crypto from 'node:crypto';
import { db } from './db.mjs';

const COOKIE = 'sqg_session';
const SESSION_DAYS = 14;
const sha = v => crypto.createHash('sha256').update(v).digest('hex');

export function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('base64')}$${hash.toString('base64')}`;
}
export function checkPassword(pw, stored) {
  const [kind, salt, hash] = String(stored || '').split('$');
  if (kind !== 'scrypt') return false;
  const want = Buffer.from(hash, 'base64');
  const got = crypto.scryptSync(String(pw), Buffer.from(salt, 'base64'), want.length, { N: 16384, r: 8, p: 1 });
  return crypto.timingSafeEqual(got, want);
}
export function validateNewUser(username, password) {
  if (!/^[A-Za-z0-9._-]{3,40}$/.test(String(username || ''))) return 'User name: 3 to 40 letters, digits, dot, dash or underscore.';
  if (String(password || '').length < 10) return 'Password: at least 10 characters.';
  return '';
}

export const userCount = () => db.prepare('SELECT COUNT(*) n FROM users').get().n;
export const listUsers = () => db.prepare('SELECT id, username, is_admin, created_at FROM users ORDER BY id').all();

export function createUser(username, password, isAdmin = false) {
  const err = validateNewUser(username, password);
  if (err) throw new Error(err);
  if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) throw new Error('That user name is taken.');
  return Number(db.prepare('INSERT INTO users (username, pass_hash, is_admin) VALUES (?, ?, ?)').run(username, hashPassword(password), isAdmin ? 1 : 0).lastInsertRowid);
}
export function setPassword(userId, password) {
  if (String(password || '').length < 10) throw new Error('Password: at least 10 characters.');
  db.prepare('UPDATE users SET pass_hash = ? WHERE id = ?').run(hashPassword(password), userId);
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
}
export function deleteUser(userId) { db.prepare('DELETE FROM users WHERE id = ?').run(userId); }

export function login(res, username, password, secure) {
  const u = db.prepare('SELECT * FROM users WHERE username = ?').get(String(username || ''));
  // Hash even for unknown users, so response time does not tell which names exist.
  const ok = checkPassword(password, u ? u.pass_hash : 'scrypt$AAAAAAAAAAAAAAAAAAAAAA==$' + 'A'.repeat(86) + '==');
  if (!u || !ok) return null;
  const token = crypto.randomBytes(32).toString('base64url');
  db.prepare('INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)').run(sha(token), u.id, Date.now() + SESSION_DAYS * 86400000);
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now());
  res.cookie(COOKIE, token, { httpOnly: true, sameSite: 'lax', secure, maxAge: SESSION_DAYS * 86400000, path: '/' });
  return u;
}
export function logout(req, res) {
  const t = readCookie(req);
  if (t) db.prepare('DELETE FROM sessions WHERE id = ?').run(sha(t));
  res.clearCookie(COOKIE, { path: '/' });
}

function readCookie(req) {
  const m = String(req.headers.cookie || '').split(/;\s*/).find(c => c.startsWith(COOKIE + '='));
  return m ? decodeURIComponent(m.slice(COOKIE.length + 1)) : '';
}

// Sets req.user when the session cookie is valid.
export function sessionMiddleware(req, _res, next) {
  const t = readCookie(req);
  if (t) {
    const row = db.prepare('SELECT u.id, u.username, u.is_admin, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?').get(sha(t));
    if (row && row.expires_at > Date.now()) req.user = { id: row.id, username: row.username, isAdmin: !!row.is_admin };
  }
  next();
}
