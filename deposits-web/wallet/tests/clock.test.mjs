// The height the page signs at: `signingClock`, taken out of index.html as written; the cases of
// deposits-wallet's clock.rs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const signingClock = new Function(`${page.match(/function signingClock\([\s\S]*?\n}\n/)[0]}; return signingClock;`)();

test('the chain is a floor and the quorum term a ceiling', () => {
  const at = (seen, told) => signingClock({ seen, told, end: 5000 });
  assert.deepEqual(at(1000, 1010), { tip: 1010, opExpiry: 1154 });
  assert.deepEqual(at(1000, 3), { tip: 1000, opExpiry: 1144 });
  assert.deepEqual(at(1000, 0), { tip: 1000, opExpiry: 1144 });
  assert.deepEqual(at(1000, 4999), { tip: 4999, opExpiry: 5000 });
  assert.match(at(1000, 5000).why, /quorum ended/);
  assert.match(at(1000, 0xffffffff).why, /nothing signed/);
});

test('with no height nothing is signed', () => {
  assert.match(signingClock({}).why, /nothing signed/);
  assert.match(signingClock({ end: 5000 }).why, /nothing signed/);
});

test('no height comes from a price event or another ledger', () => {
  const price = page.match(/async function fetchPrice\(\) {[\s\S]*?\n}\n/)[0];
  assert.doesNotMatch(price, /block_height/);
  // every signer asks for its own ledger's
  assert.equal((page.match(/opExpiry } = await clockFor\(\w+\.ledger_id\)/g) || []).length, 10);
  // and sends it there, under the name its function knows the deposit by
  for (const m of page.matchAll(/opExpiry } = await clockFor\((\w+)\.ledger_id\)/g)) {
    const sent = page.slice(m.index).match(/sendRequest\((\w+)\.ledger_id/);
    assert.equal(sent[1], m[1], page.slice(m.index - 300, m.index));
  }
  // the proof embedding in checkForFraud is another branch's (depositor-proof)
  assert.equal((page.match(/0xffffffff/g) || []).length, 1);
});
