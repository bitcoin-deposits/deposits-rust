// DEP-10 §Offers: the wallet page's `offerFault` against the shared vector
// (deposits-core/tests/vectors/signed_offer.json). The function is taken out of index.html as
// written, with the page's own curve library.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { schnorr } from '../vendor/noble-curves-secp256k1.js';

const here = dirname(fileURLToPath(import.meta.url));
const page = readFileSync(join(here, '..', 'index.html'), 'utf8');
const src = page.match(/function offerFault\([\s\S]*?\n}\n/)[0];
const offerFault = new Function(`${src}; return offerFault;`)();
const v = JSON.parse(readFileSync(join(here, '..', '..', '..', 'deposits-core', 'tests', 'vectors', 'signed_offer.json'), 'utf8'));
const bytes = h => Uint8Array.from(h.match(/../g) || [], b => parseInt(b, 16));
const crypto = {
  sha256: d => new Uint8Array(createHash('sha256').update(d).digest()),
  verify: (sig, hash, key) => schnorr.verify(sig, hash, key),
  bytes,
};

test('signed_offer.json', () => {
  assert.equal(v.cases.length, 3);
  for (const c of v.cases) {
    const { member_ledger_hash, ledger_id, deposit_id, name, offer_digest, cosign_digest, ...rest } = c;
    const answer = { ...rest, deposit_id, cosigner_ledger_hash: member_ledger_hash, cosign_required: true };
    const asked = { ledgerId: ledger_id, depositIdHex: deposit_id, operator: c.operator_id, minSats: c.min_sats, maxSats: c.max_sats, height: c.deadline_block - 1 };
    const fault = (change = {}, ask = {}) => offerFault({ ...answer, ...change }, { ...asked, ...ask }, crypto);
    const flip = h => (h[0] === '0' ? '1' : '0') + h.slice(1);
    assert.equal(fault(), null, name);
    // unsigned, however well cosigned
    assert.match(fault({ operator_signature: undefined }), /operator's signature/);
    assert.match(fault({ operator_signature: flip(c.operator_signature) }), /operator's signature/);
    // signed by another key: the one that answers for the operator, say
    assert.match(fault({ operator_signature: c.cosign_signature }), /operator's signature/);
    assert.match(fault({ operator_id: c.cosigner_pubkey }), /does not name/);
    assert.match(fault({}, { operator: c.cosigner_pubkey }), /does not name/);
    // cosigned by a key the ledger's quorum does not seat, or by nobody where there is a quorum
    assert.equal(fault({}, { members: [c.cosigner_pubkey] }), null);
    assert.match(fault({}, { members: [c.operator_id] }), /not in the ledger's quorum/);
    assert.match(fault({ cosign_required: undefined, cosign_signature: undefined, cosigner_pubkey: undefined }, { members: [c.cosigner_pubkey] }), /malformed/);
    // any term changed after it was signed
    for (const change of [{ funding_address: 'bcrt1qthief' }, { deadline_block: c.deadline_block + 1 }, { max_sats: c.max_sats + 1 },
      { min_sats: c.min_sats - 1 }, { offer_id: flip(c.offer_id) }]) {
      assert.match(fault(change), /operator's signature/, JSON.stringify(change));
    }
    assert.match(fault({ deposit_id: undefined }, { depositIdHex: flip(deposit_id) }), /operator's signature/);
    assert.match(fault({}, { depositIdHex: flip(deposit_id) }), /another deposit/);
    assert.match(fault({}, { ledgerId: flip(ledger_id) }), /operator's signature/);
    // not what was asked for
    assert.match(fault({}, { maxSats: c.max_sats + 1 }), /not what was asked/);
    assert.match(fault({}, { minSats: c.min_sats - 1 }), /not what was asked/);
    assert.match(fault({}, { height: c.deadline_block }), /ended/);
    // the cosignature
    assert.match(fault({ cosign_signature: flip(c.cosign_signature) }), /cosignature does not verify/);
    assert.match(fault({ cosigner_ledger_hash: flip(member_ledger_hash) }), /cosignature does not verify/);
    assert.match(fault({ cosign_signature: undefined, cosigner_pubkey: undefined }), /malformed/);
    assert.equal(fault({ cosign_signature: undefined, cosigner_pubkey: undefined, cosign_required: false }), null);
  }
});

// The page's own caller, its collaborators stubbed: on false neither of its two callers shows the
// address. Nothing is stored as evidence unless the offer is good.
test('offerAddressUsable refuses, and stores nothing', async () => {
  const usable = page.match(/async function offerAddressUsable\([\s\S]*?\n}\n/)[0];
  const c = v.cases[0];
  const answer = { ...c, cosigner_ledger_hash: c.member_ledger_hash, cosign_required: true };
  const run = async (r, operator = c.operator_id) => {
    const said = [], stored = [];
    const env = {
      ledgerResponders: async () => operator && { operator, members: [c.cosigner_pubkey] },
      window: { _ledgerUnverified: {} },
      computeDepositIdFromDescriptor: () => bytes(c.deposit_id),
      bytesToHex: b => Buffer.from(b).toString('hex'), hexToBytes: bytes, sha256: crypto.sha256, schnorr,
      cachedBlockHeight: c.deadline_block - 1,
      log: m => said.push(m), storeEvidence: (...a) => stored.push(a),
    };
    const f = new Function(...Object.keys(env), `${src}; ${usable}; return offerAddressUsable;`)(...Object.values(env));
    const took = await f(r, { ledger_id: c.ledger_id, alias: 'a' }, { descriptor: 'd', min_sats: c.min_sats, max_sats: c.max_sats });
    return { took, stored: stored.length, said: said.join(' ') };
  };
  const good = await run(answer);
  assert.deepEqual([good.took, good.stored], [true, 1]);
  const bad = 'f'.repeat(128);
  for (const [r, operator] of [[{ ...answer, operator_signature: undefined }], [{ ...answer, operator_signature: bad }], [answer, null], [answer, c.cosigner_pubkey]]) {
    const { took, stored, said } = await run(r, operator === undefined ? c.operator_id : operator);
    assert.deepEqual([took, stored], [false, 0]);
    assert.match(said, /NOT shown/);
  }
});
