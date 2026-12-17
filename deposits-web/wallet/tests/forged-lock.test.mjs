// Our secret is not given up for a lock this page cannot check: neither payment that ends so is begun.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const body = start => { const i = page.indexOf(start); assert.ok(i > 0, start); return page.slice(i, page.indexOf('\n}', i) + 2); };

test('receiving through a bridge is refused before anything is asked', async () => {
  const asked = [];
  const receive = new Function('sendAgentRequest', 'sendRequest', 'waitForTransferLock',
    `${body('function refuseUncheckedLock(')}\n${body('async function bridgeRecvLightning(')}\nreturn bridgeRecvLightning;`)(
    (...a) => asked.push(a), (...a) => asked.push(a), (...a) => asked.push(a));
  await assert.rejects(receive({}, 1000, {}), /switched off.*Nothing was sent/);
  assert.deepEqual(asked, []);
});

test('paying through a courier is refused before anything is locked', async () => {
  const said = [], asked = [];
  const element = () => ({ style: {} });
  const window = {};
  new Function('show', 'markup', 'window', 'document', 'log', 'sendRequest', 'sendAgentRequest', 'waitForTransferLock',
    `${body('function refuseUncheckedLock(')}\n${body('window.doRoutedTransfer = async function() {')};`)(
    (el, m) => said.push(m), (parts, ...values) => String.raw({ raw: parts }, ...values), window, { getElementById: element }, m => said.push(m), (...a) => asked.push(a), (...a) => asked.push(a), (...a) => asked.push(a));
  await window.doRoutedTransfer();
  assert.ok(said.some(m => /switched off.*Nothing was sent/.test(m)), said.join());
  assert.deepEqual(asked, []);
});
