// Blind relay: sees only an opaque channel ID and ciphertext.
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

const LUA = `
if ARGV[3] ~= '' then
  redis.call('XADD', KEYS[1], '*', 'd', ARGV[3])
  redis.call('PEXPIRE', KEYS[1], 300000)
end
redis.call('XTRIM', KEYS[1], 'MINID', ARGV[1])
if ARGV[3] ~= '' then return {} end
return redis.call('XRANGE', KEYS[1], ARGV[2], '+', 'COUNT', 5)`;

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).end();
  if (!URL_ || !TOKEN) return res.status(500).json({ error: 'Redis is not connected' });

  const { c, since = '', msg = '' } = req.body || {};
  const valid = /^[\w-]{43}$/.test(c) && /^(\d+-\d+)?$/.test(since) &&
    typeof msg === 'string' && msg.length <= 900000 && /^[\w-]*$/.test(msg);
  if (!valid) return res.status(400).json({ error: 'Bad request' });

  const now = Date.now();
  try {
    const r = await fetch(URL_, {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN}` },
      body: JSON.stringify(['EVAL', LUA, 1, `room:${c}`, now - 300000, since ? `(${since}` : '-', msg])
    });
    const { result, error } = await r.json();
    if (error) throw new Error(error);
    res.json({ now, messages: result.map(([id, fields]) => [id, fields[1]]) });
  } catch {
    res.status(502).json({ error: 'Storage error' });
  }
}
