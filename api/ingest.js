import { kv } from '@vercel/kv';

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();

  const { userId, secret, snapshot } = req.body || {};
  if (!userId || !snapshot) return res.status(400).json({ error: 'data kurang' });

  const user = await kv.hgetall(`user:${userId}`);
  if (!user || user.approved !== 'yes' || user.secret !== secret) {
    return res.status(403).json({ error: 'ID belum di-approve atau secret salah' });
  }

  await kv.set(`snap:${userId}`, { ...snapshot, receivedAt: Date.now() });
  res.json({ ok: true });
}
