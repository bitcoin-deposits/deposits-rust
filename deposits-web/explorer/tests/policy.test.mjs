// The rules that keep what strangers publish from being read as part of a page.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pages, withPolicy } from './policy.mjs';

for (const [f, page] of pages()) {
  test(`${f}: its policy names the script it has: run \`node tests/policy.mjs\``, () => {
    assert.match(page, /Content-Security-Policy/);
    assert.ok(page === withPolicy(page));
  });
  test(`${f}: one script, and no element carries a handler`, () => {
    assert.equal(page.match(/<script/g).length, 1);
    assert.equal(page.match(/<[a-z][^>]*\son[a-z]+\s*=/g), null);
  });
}
