import { kv } from '@vercel/kv';
import { readToken } from '../lib/auth.js';

export default async function handler(req, res) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  const userId = readToken(token);
  if (!userId) return res.status(401).json({ error: 'login dulu' });

  // Cek approval setiap request, supaya pencabutan langsung berlaku
  const u = await kv.hgetall(`user:${userId}`);
  if (!u || u.approved !== 'yes') return res.status(403).json({ error: 'akses dicabut' });

  const snapshot = await kv.get(`snap:${userId}`);
  res.json({ name: u.name, snapshot });
}
