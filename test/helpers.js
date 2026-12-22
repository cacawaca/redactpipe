// Fake keys are joined at runtime, so secret scanners do not mistake this repository for a leak.
export const join = (...parts) => parts.join('');
const chars = 'aB3dE5fG7hJ9kL2mN4pQ6rS8tU1vW0xYz';
export const filler = (n) => chars.repeat(Math.ceil(n / chars.length)).slice(0, n);

export const KEYS = {
  openai: join('sk', '-proj-', filler(40)),
  anthropic: join('sk', '-ant-api03-', filler(60)),
  github: join('gh', 'p_', filler(36)),
  githubFine: join('github', '_pat_', filler(60)),
  gitlab: join('gl', 'pat-', filler(20)),
  aws: join('AK', 'IA', 'Z2Y3X4W5V6U7T2S3'),
  google: join('AI', 'za', filler(35)),
  slack: join('xo', 'xb-', '123456789012-', filler(24)),
  stripe: join('sk', '_live_', filler(24)),
  npm: join('np', 'm_', filler(36)),
  huggingface: join('h', 'f_', filler(34)),
  telegram: join('123456789', ':AA', filler(33)),
};

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
export const JWT = join(b64({ alg: 'HS256', typ: 'JWT' }), '.', b64({ sub: '42' }), '.', filler(43));

export const pem = (kind = 'RSA ', nl = '\n') => join('-----BEGIN ', kind, 'PRIVATE', ' KEY-----', nl, filler(64), nl, filler(64), nl, filler(30), '==', nl, '-----END ', kind, 'PRIVATE', ' KEY-----');

/** Small deterministic generator (mulberry32), so a failure can be repeated. */
export function random(seed) {
  let a = seed;
  const next = () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (n) => Math.floor(next() * n);
  return { next, int, pick: (list) => list[int(list.length)] };
}
