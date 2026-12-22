// The paused page reads one value, and gives it to its owner as a file. It has no way to do anything else.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { withHashes } from './policy.mjs';

const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const SCRIPT = fileURLToPath(new URL('../web-wallet-to-cli.py', import.meta.url));

test('the policy names the script and the style the page has: run `node tests/policy.mjs`', () => {
  assert.ok(page === withHashes(page));
  assert.match(page, /default-src 'none'; script-src 'sha256-[^' ]+'; style-src 'sha256-[^' ]+'; base-uri 'none'; form-action 'none'"/);
});
test('the page connects to nothing, submits nothing and writes no markup', () => {
  const script = page.match(/<script>([^]*)<\/script>/)[1];
  assert.doesNotMatch(script, /WebSocket|fetch|XMLHttp|sendBeacon|innerHTML|outerHTML|insertAdjacent|document\.write|import|setItem|removeItem|clear\(/);
  assert.doesNotMatch(page, /<form|<iframe|<img|<link|\son[a-z]+=|https?:\/\//);
  assert.equal(page.match(/<script/g).length, 1);
});
test('the image carries what the page links to', () => {
  const copied = readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
  for (const file of ['index.html', 'web-wallet-to-cli.py', 'sw.js']) assert.ok(copied.includes(` ${file} `), file);
});

const KEY = '02' + 'ab'.repeat(32), LEDGER = 'cd'.repeat(32);
const convert = state => {
  const dir = mkdtempSync(join(tmpdir(), 'paused-')), file = join(dir, 's.json');
  writeFileSync(file, JSON.stringify(state), { mode: 0o644 });
  return { dir, file, ...spawnSync('python3', [SCRIPT, file, join(dir, 'out')], { encoding: 'utf8' }) };
};
test('the saved state becomes a wallet directory only its owner can read', () => {
  const r = convert({ seed: '11'.repeat(32), network: 'signet', ledgerRelay: 'wss://r.example', relays: ['wss://x; rm -rf ~'], keyIndex: 1,
    deposits: [{ alias: 'a', ledger_id: LEDGER, deposit_pubkey: KEY, key_index: 4 }, { alias: '\u001b[2Jb', ledger_id: LEDGER, descriptor: `pk(${KEY})` }] });
  assert.equal(r.status, 0, r.stderr);
  const read = f => readFileSync(join(r.dir, 'out', f), 'utf8'), ds = JSON.parse(read('deposits.json'));
  assert.equal(read('seed.hex'), '11'.repeat(32));
  assert.equal(read('deposit_key_index.txt'), '5');
  assert.equal(ds[0].deposit_id, ds[1].deposit_id);
  assert.deepEqual([ds[0].descriptor, ds[0].key_index, ds[1].key_index], [`pk(${KEY})`, 4, 0]);
  for (const f of ['out', 'out/seed.hex', 'out/deposits.json', 's.json']) assert.equal(statSync(join(r.dir, f)).mode & 0o077, 0, f);
  assert.match(r.stdout, /--network signet --relay wss:\/\/r\.example\n/);
  assert.doesNotMatch(r.stdout, /rm -rf|\u001b/);
});
test('a file without a seed, and a directory that is there, are refused', () => {
  assert.notEqual(convert({ deposits: [] }).status, 0);
  const r = convert({ seed: '11'.repeat(32), deposits: [] });
  assert.notEqual(spawnSync('python3', [SCRIPT, r.file, join(r.dir, 'out')]).status, 0);
});

// What the steps tell an owner to do (review, 2026-12-22).
const steps = page.match(/<ol>([^]*)<\/ol>/)[1].split('<li>').slice(1);
test('each new deposit gets a name of its own: an alias is refused the second time', () => {
  const open = steps.find(s => s.includes('deposits-wallet open'));
  assert.match(open, /a name of its own \(<code>new-1<\/code>, then <code>new-2<\/code>/);
});
test('nothing is deleted while an old deposit can still be paid, and the phrase is kept whatever is deleted', () => {
  const last = steps[steps.length - 1];
  assert.match(last, /Write down the recovery phrase and keep it, whatever you delete/);
  assert.match(last, /only way back to the old key/);
  assert.match(last, /only when every old deposit reads 0 sats with nothing pending and nothing more can arrive/);
  assert.ok(steps.slice(0, -1).every(s => !/[Dd]elete/.test(s)), 'no earlier step deletes anything');
  assert.match(steps[steps.length - 2], /comes back when its lock times out[^]*still be confirming[^]*for the fee/);
});
test('the page says what becomes of the offers and invoices the web wallet kept', () => {
  assert.match(page, /holds what the web wallet kept of the offers and invoices[^<]*prove nothing by themselves/);
});
test('a send that ends with an error or a timeout is not run again before both balances are looked at', () => {
  const send = steps.find(s => s.includes('deposits-wallet send'));
  assert.match(send, /If the command ends with an error or a timeout, don't run it again at once: look at both balances first[^]*Run again, it is a second payment\./);
});
