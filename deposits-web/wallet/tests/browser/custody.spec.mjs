// Whose a ledger is, as a page reads it in a real browser: the wasm module fetched and compiled as
// the page would, vendor/custody.js walking a relay that hands out pages (tests/browser/custody.html).
// The cases are tests/custody.test.mjs's, from custody_read.json, a one-vault ledger (DEP-23).
//
// The paused page (index.html) reads no ledger, so this drives the module itself.

import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { event } from '../relay.mjs';

const { cases } = JSON.parse(readFileSync(new URL('../../../../deposits-core/tests/vectors/custody_read.json', import.meta.url), 'utf8'));
const named = n => cases.find(c => c.name === n) ?? expect(n).toBe('a case');
const of = c => c.updates.map(u => { const e = event(u, 1); return event(u, Math.floor(Date.now() / 1000) - 1000 + e.seq); });
// The reading the vector expects of the page: without the lock, which a page asks apart.
const reading = c => { const { lock, ...want } = c.expect; return want; };

async function open(page) {
  await page.goto('/tests/browser/custody.html');
  await page.waitForFunction(() => window._loaded === true);
}
const read = async (page, c) => {
  const { read, why } = await page.evaluate(([id, events]) => window.custody.read(id, events), [c.ledger_id, of(c)]);
  if (!read) return { read, why };
  const { height, ...rest } = read;
  expect(Number.isInteger(height) && height > 0).toBe(true);
  return { read: rest, why };
};

test('custody_read.json, by the module the browser compiled', async ({ page }) => {
  await open(page);
  await read(page, cases[0]);   // loads the module
  expect(cases.length).toBe(11);
  const got = await page.evaluate(cases => window.custody.results(cases), cases);
  cases.forEach((c, i) => expect(got[i], c.name).toEqual(c.expect));
});

test('a ledger whose vault key took the seat and rotated is that key\'s quorum\'s', async ({ page }) => {
  const c = named('every update');
  await open(page);
  const { read: got } = await read(page, c);
  expect(got).toEqual(reading(c));
  expect(got.vacant).toBe(false);
  expect(got.seated).toBe(false);
  expect(got.members).not.toContain(got.operator);
});

test('one read up to its QuorumRemoval is vacant, and up to its OperatorSeat a vault key holds the seat', async ({ page }) => {
  await open(page);
  const vacant = named('up to its QuorumRemoval: vacant');
  const first = await read(page, vacant);
  expect(first.read).toEqual(reading(vacant));
  expect(first.read.operator).toBe(null);
  expect(first.read.vacant).toBe(true);
  const seated = named('up to its OperatorSeat: a key seated, the vault not yet rotated');
  const then = await read(page, seated);
  expect(then.read).toEqual(reading(seated));
  expect(then.read.seated).toBe(true);
  expect(then.read.members).toContain(then.read.operator);
});

test('one whose OperatorSeat the relay hides is nobody\'s', async ({ page }) => {
  await open(page);
  const { read: got, why } = await read(page, named('without its OperatorSeat'));
  expect(got).toBe(null);
  expect(why).toBeTruthy();
});
