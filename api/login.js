import { kv } from '@vercel/kv';
import { verifyPassword, signToken } from '../lib/auth.js';

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();

  const { userId, password } = req.body || {};
  const u = userId ? await kv.hgetall(`user:${userId}`) : null;

  if (!u || u.approved !== 'yes' || !verifyPassword(password || '', u.passwordHash)) {
    return res.status(401).json({ error: 'ID / password salah, atau belum di-approve' });
  }
  res.json({ token: signToken(userId), name: u.name });
}
