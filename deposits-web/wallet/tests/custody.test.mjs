// Whose a ledger is, as the web wallet reads it (vendor/custody.js; DEP-04 §"Reading a long ledger",
// PROPOSED): the vector shared with deposits-core and cl-deposits, run on the module the page loads,
// and the page's own walk over a relay that hides, floods, pages or does not finish.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readCustody } from '../vendor/custody.js';
import { custody_case } from '../vendor/deposits_custody_wasm.js';
import { event, relay } from './relay.mjs';

const wasm = readFileSync(new URL('../vendor/deposits_custody_wasm_bg.wasm', import.meta.url));
const { cases } = JSON.parse(readFileSync(new URL('../../../deposits-core/tests/vectors/custody_read.json', import.meta.url), 'utf8'));
const named = n => cases.find(c => c.name === n) ?? assert.fail(n);
const now = Math.floor(Date.now() / 1000);
const events = c => c.updates.map((u, i) => { const e = event(u, now - 1000); return event(u, now - 1000 + e.seq); });
const read = (c, r, kept) => readCustody(c.ledger_id, r.fetchEvents, kept, wasm);
// The reading without the height it was read at, which the vector does not name.
const plain = got => {
  if (!got) return got;
  const { height, ...rest } = got;
  assert.ok(Number.isInteger(height) && height > 0, 'a height');
  return rest;
};
const TWO = 'every update';
// What a case expects the page to read: the vector's reading without the lock, which the page asks apart.
const reading = c => { const { lock, ...want } = c.expect; return want; };

test('custody_read.json', async () => {
  await read(named(TWO), relay([]));   // loads the module
  assert.equal(cases.length, 11);
  for (const c of cases) assert.deepEqual(JSON.parse(custody_case(JSON.stringify(c))), c.expect, c.name);
});

test('the page reads each of them off a relay', async () => {
  for (const c of cases) {
    if (c.expect.wants || c.asked?.length) continue;   // asked is null where nothing was
    const { read: got, why } = await read(c, relay(events(c), { cap: 5 }));
    if (c.expect.unread) { assert.equal(got, null, c.name); assert.ok(why, c.name); continue; }
    const { lock, ...want } = c.expect;
    assert.deepEqual(plain(got), want, c.name);
  }
});

test('an update a change of custody stands on is asked for by its sequence', async () => {
  // the payment its QuorumRemoval extends is no custody update: the page asks for it by its sequence
  const c = named("its custody updates, the operator's newest, and the update its removal extends");
  const { lock, ...want } = c.expect;
  const { read: got } = await read(c, relay(events(c)));
  assert.deepEqual(plain(got), want);
  // and where no relay shows it the removal is left out, and the seated key's quorum stands on nothing
  const without = named("the same, asked for and not shown: the removal is left out, and the seated key's quorum stands on nothing");
  const hidden = await read(without, relay(events(without)));
  assert.equal(hidden.read, null);
  assert.ok(hidden.why);
});

test('a flood under the tag changes nothing', async () => {
  const c = named(TWO), all = events(c);
  const begun = all.filter(e => e.tags[2][1] === '12').pop();
  const stranger = new Uint8Array(32).fill(66);
  // in the very second of the second quorum's beginning, of which the relay then hands out a part
  const flood = Array.from({ length: 300 }, (_, i) => {
    const raw = Buffer.from(c.updates[all.indexOf(begun)], 'hex');
    raw[raw.indexOf(Buffer.from([0, 33])) + 3] ^= 1 + (i & 127);   // by another key
    return event(raw.toString('hex'), begun.created_at, i % 2 ? stranger : new Uint8Array(32).fill(100 + (i % 50)));
  });
  const r = relay([...flood, ...all]);
  // on a ledger so long that its newest hundred updates do not reach back to that second
  const fetchEvents = async f => {
    const got = await r.fetchEvents(f);
    return f['#t'] ? got : Object.assign(got.filter(e => e !== begun), { whole: got.whole });
  };
  assert.deepEqual(plain((await read(c, { fetchEvents })).read), reading(c));
});

test('a relay that does not finish is no reading, and the next one goes on from there', async () => {
  const c = named(TWO), all = events(c);
  const cut = await read(c, relay(all, { whole: false }));
  assert.equal(cut.read, null);
  assert.match(cut.why, /did not finish/);
  const then = await read(c, relay(all), cut);
  assert.deepEqual(plain(then.read), reading(c));
  // and a later one asks only for what is new
  const later = relay(all.filter(e => e.created_at > now - 1000 + 20));
  assert.deepEqual(plain((await read(c, later, then)).read), reading(c));
});

test('an event its sender did not sign is dropped', async () => {
  const c = named(TWO), all = events(c).map(e => ({ ...e, pubkey: 'ab'.repeat(32) }));
  assert.equal((await read(c, relay(all))).read, null);
});
