// PROPOSED (decision 22): the wallet page stops at a ledger whose custody may have changed. Its
// `custodyClaimed`, taken out of index.html as written, with the page's own hash, signature and TLV
// code, against the shared vector (deposits-node/tests/vectors/custody_explorer.json).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const page = readFileSync(join(here, '..', 'index.html'), 'utf8');
const imported = (name) => page.match(new RegExp(`import \\{[^}]*\\b${name}\\b[^}]*\\} from '(\\./vendor/[^']+)'`))[1];
const { sha256 } = await import(join(here, '..', imported('sha256')));
const { bytesToHex, hexToBytes } = await import(join(here, '..', imported('bytesToHex')));
const { schnorr } = await import(join(here, '..', imported('schnorr')));
const take = (re) => page.match(re)[0];
const { custodyClaimed, parseTlv } = new Function(`${take(/function readVarint\([\s\S]*?\n}\n/)}
${take(/function parseTlv\([\s\S]*?\n}\n/)}
${take(/function custodyClaimed\([\s\S]*?\n}\n/)}
return { custodyClaimed, parseTlv };`)();
const crypto = { sha256, verify: (s, h, k) => schnorr.verify(s, h, k), bytes: hexToBytes, hex: bytesToHex, parse: parseTlv };
const v = JSON.parse(readFileSync(join(here, '..', '..', '..', 'deposits-node', 'tests', 'vectors', 'custody_explorer.json'), 'utf8'));
const b64 = (h) => Buffer.from(h, 'hex').toString('base64');
const field = (u, t) => parseTlv(hexToBytes(u)).find(r => r.type === t).value;

test('custody_explorer.json: whatever a wallet with no explorer does not verify, the page refuses', () => {
  assert.equal(v.cases.length, 15);
  for (const c of v.cases) {
    const opener = bytesToHex(field(c.updates[0], 0));
    const at = custodyClaimed(c.updates.map(b64), opener, c.ledger_id, crypto);
    assert.equal(at === null, c.operator_without === opener, c.name);
  }
});

test('only an acquire its author signed, of this ledger, counts', () => {
  const c = v.cases[1], opener = bytesToHex(field(c.updates[0], 0));
  const i = c.updates.findIndex(u => field(u, 8)[2] === 55);
  const broken = [...c.updates];
  broken[i] = broken[i].slice(0, -2) + (broken[i].endsWith('00') ? '01' : '00');
  assert.notEqual(custodyClaimed(c.updates.map(b64), opener, c.ledger_id, crypto), null);
  assert.equal(custodyClaimed(broken.map(b64), opener, c.ledger_id, crypto), null);
  assert.equal(custodyClaimed(c.updates.map(b64), opener, 'ab'.repeat(32), crypto), null);
  // a quorum somebody else wrote seats nobody
  assert.equal(custodyClaimed(c.updates.map(b64), '02' + 'ab'.repeat(32), c.ledger_id, crypto), null);
});
