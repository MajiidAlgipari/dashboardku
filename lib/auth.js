import crypto from 'crypto';

export function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pw, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(pw, stored) {
  if (!stored) return false;
  const [salt, hash] = stored.split(':');
  const test = crypto.scryptSync(pw, salt, 64);
  return crypto.timingSafeEqual(test, Buffer.from(hash, 'hex'));
}

function sign(payload) {
  return crypto.createHmac('sha256', process.env.SESSION_SECRET)
    .update(payload).digest('base64url');
}

export function signToken(userId) {
  const payload = Buffer.from(JSON.stringify({
    u: userId,
    exp: Date.now() + 7 * 24 * 3600 * 1000 // 7 hari
  })).toString('base64url');
  return `${payload}.${sign(payload)}`;
}

export function readToken(token) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  if (sig !== sign(payload)) return null;
  const d = JSON.parse(Buffer.from(payload, 'base64url').toString());
  return d.exp > Date.now() ? d.u : null;
}
