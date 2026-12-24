// Whose a ledger is, as the page itself reads it in a real browser: its wasm module, its socket to a
// relay (a stub that hands out pages) and what it then takes an answer from. The cases are
// tests/custody.test.mjs's, from custody_read.json.
//
// RELAY=ws://… LEDGERS=file reads every ledger in the file off that relay instead, and writes what it
// read to OUT, a line each: for comparing with the other wallets over a recorded network.

import { test, expect } from '@playwright/test';
import { readFileSync, writeFileSync } from 'node:fs';
import { event, relay } from '../relay.mjs';

const { cases } = JSON.parse(readFileSync(new URL('../../../../deposits-core/tests/vectors/custody_read.json', import.meta.url), 'utf8'));
const URL_ = process.env.RELAY || 'ws://127.0.0.1:17999';

async function open(page, events) {
  if (events) {
    const r = relay(events, { cap: 5 });
    await page.routeWebSocket(URL_, ws => ws.onMessage(async m => {
      const [type, id, filter] = JSON.parse(m);
      if (type !== 'REQ') return;
      for (const e of await r.fetchEvents(filter)) ws.send(JSON.stringify(['EVENT', id, e]));
      ws.send(JSON.stringify(['EOSE', id]));
    }));
  }
  await page.goto('/index.html');
  await page.waitForFunction(() => window._test !== undefined, { timeout: 5000 });
  await page.evaluate(u => { window._test.setState({ seed: new Uint8Array(32).fill(0x11), relays: [u] }); window._test.connect(); }, URL_);
  await page.waitForFunction(() => window._test.socketsConnected() > 0, { timeout: 10000 });
}
const read = (page, id) => page.evaluate(async id => {
  const t = performance.now(), who = await window._test.ledgerResponders(id);
  return { who, why: window._test.ledgerUnverified(id), ms: Math.round(performance.now() - t) };
}, id);

if (process.env.LEDGERS) {
  test('every ledger of a relay', async ({ page }) => {
    test.setTimeout(3_600_000);
    await open(page);
    const out = [];
    for (const id of readFileSync(process.env.LEDGERS, 'utf8').trim().split('\n')) {
      const { who, why, ms } = await read(page, id);
      const heap = await page.evaluate(() => Math.round((performance.memory?.usedJSHeapSize ?? 0) / 1e6));
      out.push(`${id.slice(0, 16)} ${who ? `${who.operator} ${who.members.map(m => m.slice(0, 10)).sort().join(',')}` : `UNREAD ${why}`} ${ms} ms ${heap} MB`);
      writeFileSync(process.env.OUT, out.join('\n') + '\n');
    }
  });
} else {
  const named = n => cases.find(c => c.name === n);
  const of = c => c.updates.map(u => { const e = event(u, 1); return event(u, Math.floor(Date.now() / 1000) - 1000 + e.seq); });
  test('a ledger that changed hands is its winner\'s', async ({ page }) => {
    const c = named('the winner seated a quorum');
    await open(page, of(c));
    const { who } = await read(page, c.ledger_id);
    expect(who.operator).toBe(c.expect.operator);
    expect(who.members).toEqual(c.expect.members);
    expect(who.keys).toEqual([c.expect.operator.slice(2)]);
  });
  test('one whose acquire the relay hides is nobody\'s', async ({ page }) => {
    const c = named("the winner's quorum, and its acquire hidden");
    await open(page, of(c));
    const { who, why } = await read(page, c.ledger_id);
    expect(who).toBe(null);
    expect(why).toMatch(/do not show the whole of the dispute/);
  });
}
