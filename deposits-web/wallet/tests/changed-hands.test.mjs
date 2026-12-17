// A ledger the relays show a DisputeAcquire on may have passed from its opener to a member of its
// quorum. The wallet reads no chain, so it takes nobody for its operator, and says why. The functions are
// taken out of index.html as written; what they call is stubbed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const src = page.match(/async function ledgerResponders\([\s\S]*?\n}\n/)[0];
const id = 'ab'.repeat(32), opener = '02' + 'cd'.repeat(32);

async function responders(acquires, whole = true) {
  const window = { _ledgerResponders: {}, _ledgerUnverified: {} };
  const asked = [];
  const env = {
    window, ledgerTag: i => i.slice(0, 16), verifyNostrEvent: () => true, ledgerOpener: async () => opener,
    fetchEvents: async f => { asked.push(f); return Object.assign(f.kinds[0] === 9100 ? acquires : [], { whole }); },
  };
  const f = new Function(...Object.keys(env), `${src}; return ledgerResponders;`)(...Object.values(env));
  return { who: await f(id), why: window._ledgerUnverified[id], asked };
}

test('its opener answers for a ledger that shows no DisputeAcquire', async () => {
  const { who, asked } = await responders([]);
  assert.equal(who.opener, opener);
  assert.deepEqual([asked[0]['#d'], asked[0]['#t']], [[id.slice(0, 16)], ['55']]);
});
test('nobody does for one that shows a DisputeAcquire, whoever sent it', async () => {
  const { who, why } = await responders([{ pubkey: 'ef'.repeat(32) }]);
  assert.equal(who, null);
  assert.match(why, /DisputeAcquire/);
});
test('nor where the relays did not finish answering', async () => {
  const { who, why } = await responders([], false);
  assert.equal(who, null);
  assert.match(why, /did not say/);
});
