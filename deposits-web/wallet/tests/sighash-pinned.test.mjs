// Cross-implementation drift detector for dep17.js.
//
// Mirrors the pinned-sighash tests on the rust side
// (deposits-core/tests/dep16_authorizer_test.rs::dep17_*_sighash_pinned)
// against the JS implementation in vendor/dep17.js. If any hash here
// disagrees with rust, the JS port has silently diverged — every signature
// the wallet produces would be rejected by the operator.
//
// Run with: `node --test deposits-web/wallet/tests/`
// (no install step; uses Node's built-in test runner. Requires Node ≥18.)

import { test } from 'node:test';
import { strict as assert } from 'node:assert';

import {
  buildInvoiceLockOp,
  buildReceiveOp,
  operationPreimage,
  operationSighash,
} from '../vendor/dep17.js';

function toHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// The canonical deposit_id used on both sides of the cross-impl pin.
const CANONICAL_DID = new Uint8Array([
  0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
  0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
]);

test('InvoiceLock sighash matches rust pin', () => {
  const op = buildInvoiceLockOp({
    deposit_id: CANONICAL_DID,
    amount_msats: 100_000,
    payment_id: new Uint8Array(32).fill(0xaa),
    nonce: 42,
    expiry: 0xFFFFFFFF,
  });
  const sighash = operationSighash(operationPreimage(op));
  // Rust pin: deposits-core/tests/dep16_authorizer_test.rs
  //          ::dep17_invoice_lock_sighash_pinned
  assert.equal(
    toHex(sighash),
    '60317ef178dce942d76273d3873c9f7a945906b31209d25db69c72fc4428251c',
    'dep-17 InvoiceLock sighash drifted from rust — update both sides together'
  );
});

test('receive_op sighash (no transfer_id) matches rust pin', () => {
  const op = buildReceiveOp({
    deposit_id: CANONICAL_DID,
    nonce: 42,
    expiry: 0xFFFFFFFF,
  });
  const sighash = operationSighash(operationPreimage(op));
  // Rust pin: deposits-core/tests/dep16_authorizer_test.rs
  //          ::dep17_receive_op_sighash_pinned (no_tx branch)
  assert.equal(
    toHex(sighash),
    'ea8dbd030cbe8b4734dbf277cac107c2db62e47883e02e58c58e4ed1e3b1072e',
    'receive_op (no transfer_id) sighash drifted from rust — update both sides together'
  );
});

test('receive_op sighash (with transfer_id) matches rust pin', () => {
  const op = buildReceiveOp({
    deposit_id: CANONICAL_DID,
    nonce: 42,
    expiry: 0xFFFFFFFF,
    transfer_id: new Uint8Array(32).fill(0xAB),
  });
  const sighash = operationSighash(operationPreimage(op));
  // Rust pin: deposits-core/tests/dep16_authorizer_test.rs
  //          ::dep17_receive_op_sighash_pinned (with_tx branch)
  assert.equal(
    toHex(sighash),
    '9f050992d374b517e322e5e0f62030e73ae71c7c43b20f771ffaa49feaec672a',
    'receive_op (with transfer_id) sighash drifted from rust — update both sides together'
  );
});

// The ledger-bound preimage (confirmed-vault-v10): the vector shared with rust, cl-deposits and the
// spec, for the operations this wallet signs.
import { readFileSync } from 'node:fs';
import * as dep17 from '../vendor/dep17.js';

const hex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
const vector = JSON.parse(readFileSync(
  new URL('../../../deposits-core/tests/vectors/operation_preimage_v2.json', import.meta.url)));

test('operation_preimage_v2: both forms of every operation the wallet signs', () => {
  const deposit_id = hex(vector.deposit_id);
  const fill = (b, n = 32) => new Uint8Array(n).fill(b);
  const build = {
    'InvoiceLock': () => buildInvoiceLockOp({
      deposit_id, amount_msats: 100000, payment_id: fill(0xaa), nonce: 42, expiry: 1144 }),
    'OnchainLock': () => dep17.buildOnchainLockOp({
      deposit_id, amount_msats: 5000000, fee_sats: 500,
      destination_address: 'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080',
      withdrawal_id: fill(0xbb), nonce: 44, expiry: 1144 }),
    'TransferLock': () => dep17.buildTransferLockOp({
      transfer_nonce: fill(0xc1), source_deposit_id: deposit_id, destination_deposit_id: fill(0xd1, 16),
      amount_msats: 40000, fee_msats: 82, completion_script: `sha256(${toHex(fill(0xe1))})`,
      timeout_height: 1100, transfer_id: fill(0xc2), nonce: 45, expiry: 1144 }),
    'receive, for an invoice or an offer': () => buildReceiveOp({ deposit_id, nonce: 49, expiry: 1144 }),
    'receive, for a transfer': () => buildReceiveOp({ deposit_id, nonce: 50, expiry: 1144, transfer_id: fill(0xc2) }),
  };
  const forms = { v1: null, ledger_a: hex(vector.ledger_a), ledger_b: hex(vector.ledger_b) };
  let seen = 0;
  for (const c of vector.cases) {
    if (!build[c.name]) continue;
    seen++;
    for (const [name, form] of Object.entries(forms)) {
      const p = operationPreimage(build[c.name](), form);
      assert.equal(toHex(p), c[name].preimage, `${c.name}, ${name}`);
      assert.equal(toHex(operationSighash(p)), c[name].sighash, `${c.name}, ${name}`);
    }
  }
  assert.equal(seen, Object.keys(build).length);
});

test('a wallet signs again, once, when its ledger moves to the other form', async () => {
  const ledger = 'a7'.repeat(32);
  let ruleset = 'yield-evidence-v9';
  const sent = [];
  const send = async (form) => {
    sent.push(form && toHex(form));
    const bound = ruleset === 'confirmed-vault-v10';
    return bound === (form !== null)
      ? { success: true }
      : { success: false, error: `commit: invalid witness: sign again [resign ruleset=${ruleset}]` };
  };
  assert.ok((await dep17.inLedgerForm(ledger, send)).success);
  ruleset = 'confirmed-vault-v10';
  assert.ok((await dep17.inLedgerForm(ledger, send)).success);
  assert.ok((await dep17.inLedgerForm(ledger, send)).success);
  ruleset = 'yield-evidence-v9';
  assert.ok((await dep17.inLedgerForm(ledger, send)).success);
  assert.deepEqual(sent, [null, null, ledger, ledger, ledger, null]);
  // an advertisement older than the refusal changes nothing; a later one does
  dep17.noteRuleset(ledger, 'confirmed-vault-v10', 1);
  assert.equal(dep17.formFor(ledger), null);
  dep17.noteRuleset(ledger, 'confirmed-vault-v10', Math.floor(Date.now() / 1000) + 10);
  assert.equal(toHex(dep17.formFor(ledger)), ledger);
  // any other refusal is the answer
  let n = 0;
  const r = await dep17.inLedgerForm(ledger, async () => { n++; return { success: false, error: 'no' }; });
  assert.equal(r.error, 'no');
  assert.equal(n, 1);
});
