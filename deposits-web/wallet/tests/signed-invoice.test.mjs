// DEP-10 §Offline receive: the wallet page's `invoiceFault` against the shared vector
// (deposits-core/tests/vectors/signed_invoice.json), and its caller. Both are taken out of
// index.html as written, with the page's own curve library.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { schnorr } from '../vendor/noble-curves-secp256k1.js';

const here = dirname(fileURLToPath(import.meta.url));
const page = readFileSync(join(here, '..', 'index.html'), 'utf8');
const take = f => page.match(new RegExp(`(?:async )?function ${f}\\([\\s\\S]*?\\n}\\n`))[0];
const src = take('attested') + take('invoiceFault');
const invoiceFault = new Function(`${src}; return invoiceFault;`)();
// JSON numbers above 2^53 do not survive the page's parser, and no invoice is for that much.
const v = JSON.parse(readFileSync(join(here, '..', '..', '..', 'deposits-core', 'tests', 'vectors', 'signed_invoice.json'), 'utf8'));
const cases = v.cases.filter(c => Number.isSafeInteger(c.amount_msat));
const bytes = h => Uint8Array.from(h.match(/../g) || [], b => parseInt(b, 16));
const flip = h => (h[0] === '0' ? '1' : '0') + h.slice(1);
// The page's BOLT11 reader is its own; here an invoice is "hash:msat".
const decode = s => { const [h, m] = s.split(':'); return { paymentHash: bytes(h), amountMsat: Number(m) }; };
const crypto = {
  sha256: d => new Uint8Array(createHash('sha256').update(d).digest()),
  verify: (sig, hash, key) => schnorr.verify(sig, hash, key),
  bytes, decode,
};
const answerOf = c => ({ ...c, invoice: `${c.payment_hash}:${c.amount_msat}`, cosigner_ledger_hash: c.member_ledger_hash, cosign_required: true });

test('signed_invoice.json', () => {
  assert.equal(cases.length, 2);
  for (const c of cases) {
    const asked = { ledgerId: c.ledger_id, depositIdHex: c.deposit_id, operator: c.operator_pubkey, amountMsat: c.amount_msat };
    const fault = (change = {}, ask = {}) => invoiceFault({ ...answerOf(c), ...change }, { ...asked, ...ask }, crypto);
    assert.equal(fault(), null, c.name);
    assert.match(fault({ operator_signature: undefined }), /operator's signature/);
    assert.match(fault({ operator_signature: c.cosign_signature }), /operator's signature/);
    assert.match(fault({}, { operator: c.cosigner_pubkey }), /operator's signature/);
    assert.match(fault({}, { depositIdHex: flip(c.deposit_id) }), /operator's signature/);
    assert.match(fault({}, { ledgerId: flip(c.ledger_id) }), /operator's signature/);
    const other = flip(c.payment_hash);
    assert.match(fault({ payment_hash: other, invoice: `${other}:${c.amount_msat}` }), /operator's signature/);
    assert.match(fault({ invoice: `${other}:${c.amount_msat}` }), /another hash/);
    assert.match(fault({ invoice: `${c.payment_hash}:${c.amount_msat + 1}` }), /another amount/);
    assert.match(fault({}, { amountMsat: c.amount_msat + 1 }), /another amount/);
    assert.match(fault({ cosign_signature: flip(c.cosign_signature) }), /cosignature does not verify/);
    assert.match(fault({ cosign_signature: undefined, cosigner_pubkey: undefined }), /malformed/);
    assert.equal(fault({ cosign_signature: undefined, cosigner_pubkey: undefined, cosign_required: false }), null);
  }
});

test('invoiceUsable refuses, and stores nothing', async () => {
  const c = cases[0];
  const run = async (r, opener = c.operator_pubkey) => {
    const said = [], stored = [];
    const env = {
      ledgerResponders: async () => opener && { opener },
      computeDepositIdFromDescriptor: () => bytes(c.deposit_id),
      bytesToHex: b => Buffer.from(b).toString('hex'), hexToBytes: bytes, sha256: crypto.sha256, schnorr,
      decodeBolt11: decode, log: m => said.push(m), storeEvidence: (...a) => stored.push(a),
    };
    const f = new Function(...Object.keys(env), `${src}; ${take('invoiceUsable')}; return invoiceUsable;`)(...Object.values(env));
    return [await f(r, { ledger_id: c.ledger_id, alias: 'a' }, 'd', c.amount_msat / 1000), stored.length];
  };
  assert.deepEqual(await run(answerOf(c)), [true, 1]);
  assert.deepEqual(await run({ ...answerOf(c), operator_signature: undefined }), [false, 0]);
  assert.deepEqual(await run(answerOf(c), null), [false, 0]);
});

test('every invoice the page asks for goes through invoiceUsable before it is shown or paid', () => {
  const asked = page.split("'make_invoice'").slice(1);
  assert.equal(asked.length, 5);
  for (const after of asked) {
    const check = after.indexOf('invoiceUsable(');
    const use = Math.min(...['showRecvResult(', "'invoice-text'", 'alert(', "'pay_invoice'"].map(s => after.indexOf(s)).filter(i => i >= 0));
    assert.ok(check >= 0 && check < use);
  }
});
