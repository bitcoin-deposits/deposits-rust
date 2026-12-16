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
