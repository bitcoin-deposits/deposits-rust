// The web wallet's spends expire: it signed every invoice lock and transfer lock with expiry 0xffffffff, so a
// request it sent could be carried out at any later time while its nonce was unused (review, 2026-12-22).
//
// Run with: `node --test deposits-web/wallet/tests/`

import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { spendExpiry, SPEND_EXPIRY_BLOCKS } from '../vendor/dep17.js';

test('a spend signed at a block expires 144 blocks on, as the cl and Rust wallets sign', () => {
  assert.equal(SPEND_EXPIRY_BLOCKS, 144);
  assert.equal(spendExpiry(1000), 1144);
});

test('where the height is not known, nothing is signed', () => {
  for (const tip of [0, -1, undefined, null, NaN, 1.5]) assert.throws(() => spendExpiry(tip), /block height is not known/);
});

test('the page signs no spend that never expires', () => {
  const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  // (a receive witness is not a spend: its expiry is receive-bound's, DEP-08)
  assert.doesNotMatch(page, /opExpiry\s*=\s*(0xffffffff|4294967295)/i);
  const sites = page.match(/const opExpiry = [^;]*;/g) || [];
  // invoice locks (auto-spread, rebalance, two pays), transfer locks (transfer, lock, swap, bridge pay, the
  // fraud-proof lock), withdrawals (two)
  assert.equal(sites.length, 11, 'every spend the page signs');
  for (const s of sites) assert.equal(s, 'const opExpiry = dep17.spendExpiry(cachedBlockHeight);');
});
