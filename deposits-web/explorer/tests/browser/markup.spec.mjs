// What strangers publish is text to these pages, never markup. Anyone can publish an advertisement or an
// event under a ledger's tag, a link can name a relay that answers with anything at all, and the gateway
// serves these pages on the web wallet's host too: a script here reads the wallet's seed. One hostile event
// for every kind a page reads, a script in every field, and everything it puts on the page clicked.
import { test, expect } from '@playwright/test';
import { fileURLToPath } from 'node:url';

const RELAY = 'ws://127.0.0.1:7777';
const RAN = `window.ran=localStorage.getItem('deposits-wallet-state');`;
const SCRIPTS = { tag: `<img src=x onerror="${RAN.replaceAll('"', '&quot;')}">`, quote: `');${RAN}//`, attribute: `" onmouseover="${RAN}" onclick="${RAN}" x="` };
const ID = 'ab'.repeat(32), KEY = 'cd'.repeat(32), MEMBER = '02' + KEY, DEPOSIT = 'ef'.repeat(16);
const now = Math.floor(Date.now() / 1000);
const until = async (page, there, arg) => { await expect.poll(() => page.evaluate(there, arg), { timeout: 15000 }).toBeTruthy(); };
let n = 0;
const event = (kind, content, tags = [], more = {}) => ({
  id: (++n).toString(16).padStart(64, '0'), pubkey: KEY, created_at: now, kind, tags,
  content: typeof content === 'string' ? content : JSON.stringify(content), sig: '00'.repeat(64), ...more });

const AD = ['ledger_id', 'network', 'operator_name', 'operator_pubkey', 'delegate_pubkey', 'reserves_address', 'annual_fee_bps', 'annualized_fixed_msats',
  'fee_period_blocks', 'reserves_amount_msats', 'collateral_amount_msats', 'max_deposit_balance_msats', 'quorum_state', 'access_control'];
const ad = (s, more) => ({ ...Object.fromEntries(AD.map(f => [f, s])), quorum_members: [s, MEMBER], ...more });

// An update by somebody: TLV, every text in it `s`.
const bytes = s => [...new TextEncoder().encode(s)];
const tlv = (type, v) => [...(type < 0xfd ? [type] : [0xfd, type >> 8, type & 255]), ...(v.length < 0xfd ? [v.length] : [0xfd, v.length >> 8, v.length & 255]), ...v];
const hex = h => h.match(/../g).map(b => parseInt(b, 16));
const u64 = v => [0, 0, 0, 0, 0, 0, v >> 8, v & 255];
function update(op, fields, seq = 3) {
  const message = [tlv(0, [op]), ...fields.map(([t, v]) => tlv(t, v))].flat();
  const cosig = [...hex(MEMBER), ...Array(96).fill(7)];
  const raw = [tlv(0, hex(MEMBER)), tlv(2, hex(ID)), tlv(4, u64(seq)), tlv(6, Array(32).fill(1)), tlv(8, message), tlv(10, [0, 0, 1, 0]), tlv(22, [0, 129, ...cosig])].flat();
  return btoa(String.fromCharCode(...raw));
}
const tags = (op, s) => [['d', ID.slice(0, 16)], ['n', s], ['t', String(op)], ['i', DEPOSIT], [s, s]];
const updates = s => [
  event(9100, update(20, [[200, hex(DEPOSIT)], [202, bytes(`tr(${s},{pk(${s}),${s}(${s})})`)]]), tags(20, s)),
  event(9100, update(1, [[40, bytes(s)], [61, bytes(s)], [999, bytes(s)]], 4), tags(1, s)),
  event(9100, update(43, [[44, hex(MEMBER)], [114, bytes(s)]], 5), tags(43, s)),
  event(9100, update(12, [[6, hex(MEMBER)], [276, [s.length, ...bytes(s)]], [86, [0, 0, 9, 9]]], 6), tags(12, s)),
];
// What only a relay can send: ids, kinds and times that are none.
const lies = s => ['id', 'kind', 'created_at', 'pubkey', 'sig'].flatMap(f => updates(s).map(e => ({ ...e, [f]: s })))
  .concat(updates(s).map(e => ({ ...e, content: { length: s } })));

async function open(page, path, events, { any = false } = {}) {
  await page.addInitScript(() => localStorage.setItem('deposits-wallet-state', '{"seed":"1111"}'));
  await page.context().route(/^https:/, r => r.abort());
  // the gateway serves it beside these pages
  await page.context().route('**/vendor/noble-curves-secp256k1.js', r => r.fulfill({ path: fileURLToPath(new URL('../../../wallet/vendor/noble-curves-secp256k1.js', import.meta.url)) }));
  await page.routeWebSocket(RELAY, ws => ws.onMessage(m => {
    const [type, id, f] = JSON.parse(m);
    if (type !== 'REQ') return;
    const fits = e => any || ((!f.kinds || f.kinds.includes(e.kind)) && (!f.ids || f.ids.includes(e.id)) && (!f['#t'] || e.tags.some(t => t[0] === 't' && f['#t'].includes(t[1]))));
    for (const e of events) if (fits(e)) ws.send(JSON.stringify(['EVENT', id, e]));
    ws.send(JSON.stringify(['EOSE', id]));
  }));
  await page.goto(`${path}&relay=${encodeURIComponent(RELAY)}`);
}
// What sits in an onclick runs when it is clicked, in an onmouseover when it is passed.
async function nothingRan(page, shown) {
  if (shown) await until(page, s => !!document.querySelector(s), shown);
  const touch = () => page.evaluate(() => document.querySelectorAll('main *, body > div *').forEach(e => {
    e.closest('a')?.addEventListener('click', x => x.preventDefault(), { once: true });
    for (const t of ['mouseover', 'click']) e.dispatchEvent(new MouseEvent(t, { bubbles: true, cancelable: true }));
  }));
  await touch(); await page.waitForTimeout(300); await touch(); await page.waitForTimeout(200);
  expect(await page.evaluate(() => window.ran ?? 'nothing')).toBe('nothing');
}

for (const [kind, s] of Object.entries(SCRIPTS)) {
  test.describe(kind, () => {
    const L = `#ledger=${ID}`;
    test("an advertisement on the overview", async ({ page }) => {
      await open(page, '/explorer.html#x=1', [event(39100, ad(s, { ledger_id: ID, quorum_members: { length: s } })), event(39100, ad(s, { ledger_id: KEY }))]);
      await nothingRan(page, '.ledger-tile');
    });
    test("one unreadable advertisement hides no other", async ({ page }) => {
      const sound = event(39100, { ledger_id: ID, operator_name: 'Sound' });
      await open(page, '/explorer.html#x=1', [event(39100, ad(s)), event(39100, { ledger_id: 7, operator_name: {} }), event(39100, 'null'), event(39100, { ledger_id: KEY, operator_name: { a: 1 } }), sound]);
      await expect(page.locator('.operator-name', { hasText: 'Sound' })).toBeVisible();
      await nothingRan(page);
    });
    for (const [what, more] of [['', {}], [', its members no list', { quorum_members: { length: s } }]])
      test(`an advertisement on its ledger's page${what}`, async ({ page }) => {
        await open(page, `/ledger.html${L}`, [event(39100, ad(s, { ledger_id: ID, ...more })), ...updates(s)]);
        await expect(page.locator('#overview-body')).toContainText('quorum', { timeout: 15000 });
        await nothingRan(page, '.vs-row');
      });
    for (const [path, shown] of [[`/ledger.html${L}`, '.vs-row'], [`/deposit.html${L}&deposit=${DEPOSIT}`, 'table.tl'], [`/deposits.html${L}`, 'table.dl'], ['/live.html#x=1', '.row']]) {
      test(`updates on ${path.split('#')[0]}`, async ({ page }) => {
        await open(page, path, [event(39101, { price: s, block_height: s }), ...updates(s)]);
        await nothingRan(page, shown);
      });
      test(`a relay that lies on ${path.split('#')[0]}`, async ({ page }) => {
        await open(page, path, [event(39100, ad(s, { ledger_id: ID })), ...lies(s)]);
        await page.waitForTimeout(1000);
        await nothingRan(page);
      });
    }
    test('an update on its own page', async ({ page }) => {
      for (const e of updates(s)) {
        await open(page, `/update.html#event=${e.id}`, updates(s).map(u => ({ ...u, id: e.id })).filter(u => u.content === e.content));
        await page.reload();
        await nothingRan(page, '#message');
      }
    });
    test('a relay that lies on an update\'s own page', async ({ page }) => {
      test.setTimeout(90000);
      for (const e of lies(s)) {
        await open(page, `/update.html#event=${KEY}`, [e], { any: true });
        await page.reload();
        await page.waitForTimeout(300);
        await nothingRan(page);
      }
    });
  });
}

// The second lock: markup that gets in by a way nobody thought of still runs nothing.
for (const p of ['explorer', 'ledger', 'deposit', 'deposits', 'live', 'update', 'request-payment'])
  test(`${p}: its policy stops a handler, a script and a javascript: address, and nothing of its own`, async ({ page }) => {
    await page.addInitScript(() => { window.offences = []; document.addEventListener('securitypolicyviolation', e => window.offences.push(`${e.violatedDirective} ${e.blockedURI} ${e.sample}`)); });
    await open(page, `/${p}.html#ledger=${ID}&deposit=${DEPOSIT}&event=${KEY}`, updates('x'));
    await page.waitForTimeout(800);
    expect(await page.evaluate(() => window.offences)).toEqual([]);
    await page.evaluate(([tag, ran]) => {
      const el = document.createElement('div'); document.body.append(el);
      el.innerHTML = `${tag}<button onclick="${ran}">x</button><a href="javascript:void(${ran.slice(0, -1)})">y</a>`;
      el.querySelectorAll('button, a').forEach(e => e.click());
      const s = document.createElement('script'); s.textContent = ran; document.body.append(s);
    }, [SCRIPTS.tag, RAN]);
    await page.waitForTimeout(300);
    expect(await page.evaluate(() => window.ran ?? 'nothing')).toBe('nothing');
  });
