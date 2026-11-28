import { kv } from '@vercel/kv';
import crypto from 'crypto';
import { hashPassword } from '../lib/auth.js';

export default async function handler(req, res) {
  if (req.headers['x-admin-key'] !== process.env.ADMIN_KEY) {
    return res.status(401).json({ error: 'unauthorized' });
  }

  if (req.method === 'GET') {
    const keys = await kv.keys('user:*');
    const users = await Promise.all(keys.map(async (k) => {
      const u = await kv.hgetall(k);
      return { id: k.slice(5), name: u.name, approved: u.approved === 'yes', secret: u.secret };
    }));
    return res.json({ users });
  }

  if (req.method === 'POST') {
    const { action, userId, name, password, approved } = req.body || {};
    if (!userId) return res.status(400).json({ error: 'userId wajib' });
    const key = `user:${userId}`;

    if (action === 'create') {
      const secret = crypto.randomBytes(16).toString('hex');
      await kv.hset(key, {
        name: name || userId,
        passwordHash: hashPassword(password),
        secret,
        approved: 'yes'
      });
      return res.json({ ok: true, secret });
    }

    if (action === 'approve') {
      await kv.hset(key, { approved: approved ? 'yes' : 'no' });
      return res.json({ ok: true });
    }

    if (action === 'password') {
      await kv.hset(key, { passwordHash: hashPassword(password) });
      return res.json({ ok: true });
    }

    return res.status(400).json({ error: 'action tidak dikenal' });
  }

  res.status(405).end();
}
