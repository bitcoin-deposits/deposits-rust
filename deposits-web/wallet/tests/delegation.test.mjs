// DEP-04 Delegated responders: the wallet page's `delegationNames` against the shared vector
// (deposits-node/tests/vectors/delegated_response.json). The function is taken out of
// index.html as written. The event's signature is checked by `verifyNostrEvent`, which needs
// the page's crypto; here it is replaced by one that fails only the vector's forged event, so
// this covers who signed, for whom, for which ledger, and the validity window.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const page = readFileSync(join(here, '..', 'index.html'), 'utf8');
const src = page.match(/function delegationNames\([\s\S]*?\n}\n/)[0];
const v = JSON.parse(readFileSync(join(here, '..', '..', '..', 'deposits-node', 'tests', 'vectors', 'delegated_response.json'), 'utf8'));
const verifyNostrEvent = ev => !/^0+$/.test(ev.sig);
const delegationNames = new Function('verifyNostrEvent', `${src}; return delegationNames;`)(verifyNostrEvent);

test('delegated_response.json', () => {
  assert.equal(v.cases.length, 16);
  for (const c of v.cases) {
    assert.equal(delegationNames(c.delegation, v.operator, v.ledger_id, v.delegate, c.at), c.counts, c.name);
  }
  const r = JSON.parse(v.response_content);
  assert.equal(delegationNames(r.delegation, v.operator, v.ledger_id, v.delegate, v.response_at), true);
  // judged by the clock when no time is given: the vector's word is long expired
  assert.equal(delegationNames(r.delegation, v.operator, v.ledger_id, v.delegate), false);
});
