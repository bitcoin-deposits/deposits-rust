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
test('an offer goes along with its deposit, and one whose deposit is gone goes in a file of its own', () => {
  const at = (offer_id, pubkey) => ({ type: 'offer', offer_id, ledger_id: LEDGER, descriptor: `pk(${pubkey})`, funding_address: 'bc1q' + offer_id, operator_signature: 'bb', settled: true });
  const other = '03' + 'ef'.repeat(32), evidence = [at('a1', KEY), at('a2', KEY), at('b1', other), { type: 'invoice', payment_hash: 'cc', preimage: 'dd', ledger_id: LEDGER }];
  const r = convert({ seed: '11'.repeat(32), evidence, deposits: [{ alias: 'a', ledger_id: LEDGER, deposit_pubkey: KEY }, { alias: 'b', ledger_id: 'ee'.repeat(32), deposit_pubkey: KEY }] });
  assert.equal(r.status, 0, r.stderr);
  const read = f => JSON.parse(readFileSync(join(r.dir, 'out', f), 'utf8')), [a, b] = read('deposits.json');
  assert.deepEqual([a.offers, a.offer], [evidence.slice(0, 2), evidence[1]]);
  assert.ok(!('offers' in b) && !('offer' in b));
  assert.deepEqual([read('offer-1.json'), read('web-evidence.json')], [evidence[2], evidence]);
  for (const f of ['offer-1.json', 'web-evidence.json']) assert.equal(statSync(join(r.dir, 'out', f)).mode & 0o077, 0, f);
  assert.match(r.stdout, /a +has 2 offers/);
});
test('a file without a seed, and a directory that is there, are refused', () => {
  assert.notEqual(convert({ deposits: [] }).status, 0);
  const r = convert({ seed: '11'.repeat(32), deposits: [] });
  assert.notEqual(spawnSync('python3', [SCRIPT, r.file, join(r.dir, 'out')]).status, 0);
});
