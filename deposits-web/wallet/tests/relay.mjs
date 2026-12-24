// A relay's answers, for tests: Nostr events over updates, and a `fetchEvents` that hands out at most
// `cap` of them a query, the newest first, as relays do.
import { schnorr } from '../vendor/noble-curves-secp256k1.js';
import { sha256 } from '../vendor/noble-hashes-sha256.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '../vendor/noble-hashes-utils.js';

const SENDER = new Uint8Array(32).fill(7);

// `update` (its encoding, hex) as `key` publishes it at `at`. The tags are read off the encoding.
export function event(update, at, key = SENDER) {
  const raw = hexToBytes(update);
  const f = new Map();
  for (let i = 0; i < raw.length;) {
    const num = () => { const b = raw[i++]; if (b < 0xfd) return b; let v = 0; for (let n = b === 0xfd ? 2 : b === 0xfe ? 4 : 8; n > 0; n--) v = v * 256 + raw[i++]; return v; };
    const type = num(), len = num();
    if (!f.has(type)) f.set(type, raw.slice(i, i + len));
    i += len;
  }
  const seq = f.get(4).reduce((n, b) => n * 256 + b, 0);
  const tags = [['d', bytesToHex(f.get(2)).slice(0, 16)], ['n', String(seq)], ['t', String(f.get(8)[2])]];
  const content = Buffer.from(raw).toString('base64'), pubkey = bytesToHex(schnorr.getPublicKey(key));
  const id = sha256(utf8ToBytes(JSON.stringify([0, pubkey, at, 9100, tags, content])));
  return { id: bytesToHex(id), pubkey, created_at: at, kind: 9100, tags, content, sig: bytesToHex(schnorr.sign(id, key)), seq };
}

export function relay(events, { cap = 100, whole = true } = {}) {
  const r = { queries: 0, fetchEvents: async f => {
    r.queries++;
    const has = (e, k) => !f['#' + k] || e.tags.some(t => t[0] === k && f['#' + k].includes(t[1]));
    const got = events.filter(e => f.kinds.includes(e.kind) && (!f.authors || f.authors.includes(e.pubkey))
      && ['d', 'n', 't', 'i'].every(k => has(e, k)) && e.created_at >= (f.since ?? 0) && e.created_at <= (f.until ?? Infinity));
    const out = got.sort((a, b) => b.created_at - a.created_at).slice(0, Math.min(cap, f.limit ?? Infinity));
    out.whole = whole;
    return out;
  } };
  return r;
}
