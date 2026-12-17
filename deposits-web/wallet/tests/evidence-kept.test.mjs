// The wallet page keeps what a payment is proven with for as long as it can be needed (DEP-10: "the
// wallet retains the offer"). It dropped every offer after a day, before its credit could be overdue,
// and said it had sent a proof no node could read.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const page = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'index.html'), 'utf8');
const take = name => page.match(new RegExp(`(async )?function ${name}\\([\\s\\S]*?\\n}\\n`))[0];

test('an offer outlives its deadline', () => {
  const kept = new Function(`${take('keptEvidence')}; return keptEvidence;`)();
  const day = 86400, now = 1000 * day;
  const at = (type, age, more = {}) => ({ type, created: now - age, ...more });
  assert.equal(kept([at('offer', 30 * day), at('offer', 30 * day, { settled: true })], now).length, 2);
  assert.equal(kept([at('offer', 400 * day), at('invoice', 7200), at('invoice', 60, { settled: true })], now).length, 0);
  assert.equal(kept([at('invoice', 60), at('invoice', 30 * day, { preimage: '00' })], now).length, 2);
});

test('an overdue credit is told once, with the offer, and nothing is sent', async () => {
  const said = [];
  const offer = { type: 'offer', offer_id: 'aa', deposit_alias: 'd', cosign_verified: true, deadline_block: 100, funding_address: 'bc1q', operator_signature: 'bb' };
  const state = { evidence: [offer], deposits: [{ alias: 'd', amount_sats: 0 }] };
  const run = height => new Function('state', 'cachedBlockHeight', 'log', 'saveState', `${take('checkForFraud')}; return checkForFraud();`)(state, height, m => said.push(m), () => {});
  await run(171);
  assert.equal(said.length, 0);
  await run(172);
  await run(173);
  assert.equal(said.length, 2);
  assert.match(said[0], /sent nothing to anyone/);
  assert.equal(JSON.parse(said[1]).operator_signature, 'bb');
});
