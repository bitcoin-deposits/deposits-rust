// What strangers publish is text to this page, never markup: anyone can publish an advertisement, or an
// event that names one of our deposits, and answers come from whoever runs a ledger; the page holds the
// seed. One hostile event for every kind the page reads, with a script in every field, and everything it
// puts on the page clicked. None may run.
import { test, expect } from '@playwright/test';

const RELAY = 'ws://127.0.0.1:17998';
const RAN = `window.ran=(window.ran||'')+'ran ';`;
const SCRIPTS = { tag: `<img src=x onerror="${RAN.replaceAll('"', '&quot;')}">`, quote: `');${RAN}//`, attribute: `" onmouseover="${RAN}" onclick="${RAN}" x="` };
const ID = 'ab'.repeat(32), KEY = 'cd'.repeat(32), now = Math.floor(Date.now() / 1000);
let n = 0;
// Not page.waitForFunction: it waits by eval, which the page's policy forbids.
const until = async (page, there, arg, ms = 15000) => { await expect.poll(() => page.evaluate(there, arg), { timeout: ms }).toBeTruthy(); };
const event = (kind, content, tags = []) => ({
  id: (++n).toString(16).padStart(64, '0'), pubkey: KEY, created_at: now, kind, tags,
  content: typeof content === 'string' ? content : JSON.stringify(content), sig: '00'.repeat(64) });

// Every field the page reads of them, by the kind that carries it.
const AD = ['ledger_id', 'operator_pubkey', 'delegate_pubkey', 'operator_name', 'relay_url', 'annual_fee_bps', 'min_fee_sats', 'fee_period_blocks',
  'transfer_fee_fixed_msats', 'transfer_fee_rate_bps', 'reserves_amount_msats', 'quorum_size', 'current_block', 'verifier_pubkey'];
const LEG = ['ledger_id', 'deposit_id', 'balance_msats', 'fee_in_fixed_msats', 'fee_in_rate_bps', 'fee_out_fixed_msats', 'fee_out_rate_bps'];
const ANSWER = ['invoice', 'payment_hash', 'deposit_id', 'amount_sats', 'balance_msats', 'locked_msats', 'block_height', 'bolt11', 'cosigner_ledger_hash',
  'cosigner_pubkey', 'cosign_signature', 'deadline_block', 'funding_address', 'offer_id', 'operator_id', 'service_fee_msats', 'transfer_fee_msats',
  'status', 'message', 'session_id', 'attestation_event_id', 'bridge_deposit_id', 'agent_deposit_id', 'error'];
const all = (fields, script, sound = {}) => ({ ...Object.fromEntries(fields.map(f => [f, script])), ...sound });
const answer = script => ({ ...all(ANSWER, script), success: true, result: { ...all(ANSWER, script) } });

async function open(page, { events = [], answers = () => null, deposits = 0 } = {}) {
  page.on('dialog', d => d.dismiss());
  await page.context().route(/^https:/, r => r.abort());
  await page.routeWebSocket(RELAY, ws => ws.onMessage(m => {
    const [type, id, filter] = JSON.parse(m);
    if (type === 'REQ') {
      for (const e of events) if (filter.kinds.includes(e.kind)) ws.send(JSON.stringify(['EVENT', id, e]));
      ws.send(JSON.stringify(['EOSE', id]));
    } else if (type === 'EVENT') {
      const a = answers(id);
      if (a) ws.send(JSON.stringify(['EVENT', 'x', event(20102, a, [['e', id.id]])]));
    }
  }));
  await page.goto('/index.html');
  await until(page, () => window._test !== undefined);
  await page.evaluate(([u, n, ledger]) => {
    const seed = new Uint8Array(32).fill(0x11), T = window._test;
    const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
    const deposits = Array.from({ length: n }, (_, i) => ({ alias: `mine-${i}`, ledger_id: ledger, deposit_pubkey: hex(T.getCompressedPubkey(T.deriveSecretKey(seed, i))), key_index: i, status: 'active', amount_sats: 1000 }));
    T.setState({ seed, relays: [u], deposits });
    T.connect();
    window.toggleBalanceVisibility(); window.toggleBalanceVisibility(); // draws the deposits
  }, [RELAY, deposits, ID]);
  await until(page, () => window._test.socketsConnected() > 0);
}
// What sits in an onclick runs when it is clicked, in an onmouseover when it is passed.
async function nothingRan(page, list, shown = '*') {
  if (list) {
    await until(page, s => !!document.querySelector(s), `${list} ${shown}`);
    await page.evaluate(s => document.querySelectorAll(`${s} *`).forEach(e => {
      for (const t of ['mouseover', 'click']) e.dispatchEvent(new MouseEvent(t, { bubbles: true, cancelable: true }));
    }), list);
  }
  await page.waitForTimeout(400);
  expect(await page.evaluate(() => window.ran)).toBeUndefined();
}

for (const [kind, script] of Object.entries(SCRIPTS)) {
  test.describe(kind, () => {
    for (const [what, ids] of [['but its ids', { ledger_id: ID }], ['', {}]]) {
      test(`an operator's advertisement, every field ${what}`, async ({ page }) => {
        const ad = all(AD, script, ids);
        await open(page, { events: [1, 2].map(i => event(39100, ids.ledger_id ? { ...ad, ledger_id: ID.slice(0, 62) + '0' + i } : ad)) });
        const [list, shown] = ids.ledger_id ? ['#wallet-open-list', 'button'] : ['#wallet-open-list', '*'];
        await page.evaluate(() => window.showWalletOpen());
        await nothingRan(page, list, shown);
        await page.evaluate(() => window.toggleNewDeposit());
        await nothingRan(page, '#new-deposit-list', shown);
      });
    }
    test("a courier's advertisement", async ({ page }) => {
      const leg = { ledger_id: ID, deposit_id: ID.slice(0, 32) };
      await open(page, { deposits: 1, events: [
        event(39102, { service: script, agent_pubkey: KEY, ledgers: [all(LEG, script, leg), all(LEG, script, { ...leg, ledger_id: KEY }), all(LEG, script)] }),
        event(39102, { service: script, agent_pubkey: script, ledgers: [all(LEG, script, leg)] }),
        event(39100, { ledger_id: ID, operator_name: script }), event(39100, { ledger_id: KEY, operator_name: `${script}2` })] });
      await page.evaluate(() => window.refreshAgentAds());
      await nothingRan(page, '#agent-ads-list');
      await page.evaluate(() => window.updateRoutedQuote());
      await nothingRan(page, '#routed-agent');
    });
    test("a bridge's advertisement and its answers", async ({ page }) => {
      await open(page, { deposits: 1, answers: () => answer(script), events: [
        event(39104, { bridge_pubkey: KEY, ledgers: [{ ...all(LEG, script), ledger_id: ID }] })] });
      await page.evaluate(() => { document.getElementById('wallet-recv-amount').value = '1000'; return window.showWalletReceive(); });
      await page.evaluate(() => window.doWalletRecvLightning());
      await nothingRan(page);
    });
    test('a price', async ({ page }) => {
      await open(page, { deposits: 1, events: [event(39101, { price: script, block_height: script })] });
      await page.waitForTimeout(3500);
      await nothingRan(page, '#wallet-recv-deposit', 'option');
    });
    test('updates that name our deposit', async ({ page }) => {
      await open(page, { deposits: 1 });
      const ours = await page.evaluate(() => window._test.getOurDepositIds()[0]);
      const told = [event(9100, script, [['d', script], ['i', ours]]), event(9100, btoa('not an update'), [['d', script], ['i', ours], ['i', script]])];
      await open(page, { deposits: 1, events: told });
      await page.evaluate(() => window.toggleHistory());
      await nothingRan(page, '#history-list', '[data-click],[onclick]');
    });
    test("a ledger's answers: deposit, balance, offer, invoice, payment, withdrawal", async ({ page }) => {
      test.setTimeout(60000);
      await open(page, { deposits: 2, answers: () => answer(script), events: [event(39100, { ledger_id: ID })] });
      await page.evaluate(async () => {
        const set = (id, v) => { document.getElementById(id).value = v; };
        await window._test.syncAll();
        window.selectDeposit('mine-0');
        set('action-amount', '1000'); set('wallet-recv-amount', '1000'); set('wallet-send-amount', '1000'); set('wallet-send-address', 'x');
        for (const go of ['doFundLightning', 'doAddOffer', 'doWalletRecvLightning', 'doWalletRecvOnchain', 'doWalletWithdraw', 'doWithdraw', 'doWalletTransfer'])
          await Promise.race([window[go](), new Promise(r => setTimeout(r, 3000))]).catch(() => {});
      });
      // An invoice as an older page kept it.
      await page.evaluate(s => { window._test.getState().evidence = [{ type: 'invoice', deposit_alias: 'mine-0', payment_hash: s, amount_sats: s }]; window.selectDeposit('mine-0'); }, script);
      for (const list of ['#deposit-detail', '#deposits-list', '#outstanding-invoices-list']) await nothingRan(page, list);
    });
    test("a ledger's refusal", async ({ page }) => {
      await open(page, { deposits: 2, answers: () => ({ success: false, error: script }) });
      await page.evaluate(async () => { await window._test.syncAll(); document.getElementById('action-amount').value = '1000'; window.selectDeposit('mine-0'); await window.doFundLightning(); });
      await nothingRan(page, '#activity-log');
    });
  });
}

// The second lock: markup that gets in by a way nobody thought of still runs nothing.
test('a handler written into the page does not run, nor does a script or a javascript: address', async ({ page }) => {
  await open(page);
  await page.evaluate(([tag, ran]) => {
    const el = document.createElement('div'); document.body.append(el);
    el.innerHTML = `${tag}<button onclick="${ran}">x</button><a href="javascript:void(${ran.slice(0, -1)})">y</a>`;
    el.querySelectorAll('button, a').forEach(e => e.click());
    const s = document.createElement('script'); s.textContent = ran; document.body.append(s);
  }, [SCRIPTS.tag, RAN]);
  await nothingRan(page);
});
test('the page itself offends against no rule of its policy', async ({ page }) => {
  await page.addInitScript(() => { window.offences = []; document.addEventListener('securitypolicyviolation', e => window.offences.push(`${e.violatedDirective} ${e.blockedURI} ${e.sample}`)); });
  await open(page, { deposits: 1 });
  await page.evaluate(() => { for (const b of document.querySelectorAll('[data-click^="toggle"], [data-click^="show"]')) b.click(); });
  await page.waitForTimeout(500);
  expect(await page.evaluate(() => window.offences)).toEqual([]);
});
test('every element that names something names what the page has', async ({ page }) => {
  await open(page, { deposits: 2 });
  expect(await page.evaluate(() => ['click', 'input', 'change', 'submit', 'enter'].flatMap(k => [...document.querySelectorAll(`[data-${k}]`)].map(e => e.dataset[k])).filter(n => typeof window[n] !== 'function'))).toEqual([]);
});
test('a click, a key and a form do what they did', async ({ page }) => {
  await open(page, { deposits: 2, events: [event(39100, { ledger_id: ID, operator_name: 'One' }), event(39100, { ledger_id: KEY, operator_name: 'Two' })] });
  const shown = id => page.evaluate(i => document.getElementById(i).style.display, id);
  await page.evaluate(() => window.toggleHistory()); expect(await shown('history-panel')).toBe('block');
  await page.evaluate(() => document.querySelector('[data-click="toggleHistory"] *').click()); expect(await shown('history-panel')).toBe('none');
  await page.evaluate(() => document.querySelector('.deposit-tile[data-arg="mine-1"] .alias').click());
  expect(await page.evaluate(() => document.getElementById('detail-alias').textContent)).toBe('mine-1');
  await page.evaluate(() => window.toggleNewDeposit());
  await until(page, () => !!document.querySelector('#new-deposit-list [data-click="toggleGroup"]'));
  const group = await page.evaluate(() => { const b = document.querySelector('#new-deposit-list [data-click="toggleGroup"]'); b.click(); return b.dataset.arg; });
  expect(await page.evaluate(g => document.querySelector(`#new-deposit-list [id="${g}"]`).style.display, group)).toBe('flex');
  await page.evaluate(() => { document.getElementById('error-modal').classList.add('visible'); document.querySelector('#error-modal > *').click(); });
  expect(await page.evaluate(() => document.getElementById('error-modal').classList.contains('visible'))).toBe(true);
  await page.evaluate(() => document.getElementById('error-modal').click());
  expect(await page.evaluate(() => document.getElementById('error-modal').classList.contains('visible'))).toBe(false);
  const did = await page.evaluate(() => {
    const did = [];
    for (const f of ['importWallet', 'verifySubmitAmounts', 'updateTransferFee', 'onRoutedToChange', 'showQRFullscreenFrom']) window[f] = (...a) => did.push([f, ...a].join(' '));
    const tell = (sel, e) => document.querySelector(sel).dispatchEvent(e);
    const on = { bubbles: true, cancelable: true };
    const gone = tell('[data-submit="importWallet"]', new SubmitEvent('submit', on));
    for (const key of ['a', 'Enter']) tell('#verify-amounts-input', new KeyboardEvent('keydown', { ...on, key }));
    tell('#transfer-amount', new InputEvent('input', on)); tell('#routed-to', new Event('change', on)); tell('#wallet-recv-qr', new MouseEvent('click', on));
    return [gone, ...did];
  });
  expect(did).toEqual([false, 'importWallet', 'verifySubmitAmounts', 'updateTransferFee', 'onRoutedToChange', 'showQRFullscreenFrom wallet']);
});
