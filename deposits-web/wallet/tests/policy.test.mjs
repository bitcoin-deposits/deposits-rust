// The rules that keep what strangers publish from being read as part of the page.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { withHash } from './policy.mjs';

const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8');

test('the policy names the script the page has: run `node tests/policy.mjs`', () => {
  assert.ok(page === withHash(page));
});
test('markup is written in one place, and no element carries a handler', () => {
  assert.equal(page.match(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/g).length, 1);
  assert.equal(page.match(/<[a-z][^>]*\son[a-z]+\s*=/g), null);
  assert.equal(page.match(/<script/g).length, 1);
});
test('every name an element gives is one the page has', () => {
  const names = [...page.matchAll(/ data-(?:click|input|change|submit|enter)="(\w+)"/g)].map(m => m[1]);
  assert.ok(names.length > 60);
  for (const n of names) assert.ok(new RegExp(`window\\.${n} = `).test(page), n);
});
test('the image carries every file the page loads', () => {
  const copied = readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
  for (const [, file] of page.matchAll(/(?:from |import\(|register\()'\.\/([^'/]+)'/g)) assert.match(copied, new RegExp(`COPY.*(^| )${file.replaceAll('.', '\\.')} `), file);
});
