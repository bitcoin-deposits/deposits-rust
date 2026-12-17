// /request-payment page (explorer): ledger-from-context + form validation + URL
// prefill. The invoice fetch (/api/request-payment) needs the live LNURL service,
// so this only covers client-side behaviour that doesn't touch the network.

import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';

const HEX = '57f60e1dbef339e25e53efe356b2291e2c10ebdeaf95069a9876172fdad6d610';

test.describe('request-payment page', () => {
  test('uses the ledger from #ledger= context instead of asking for it', async ({ page }) => {
    await page.goto(`/request-payment.html#ledger=${HEX}&deposit=dep123`);
    // Ledger shown as a read-only context chip; manual input row hidden.
    await expect(page.locator('#ledger-ctx')).toBeVisible();
    await expect(page.locator('#ledger-row')).toBeHidden();
    await expect(page.locator('#ledger')).toHaveValue(HEX);
    await expect(page.locator('#deposit')).toHaveValue('dep123');
    // "change" reveals the manual input.
    await page.click('#ledger-change');
    await expect(page.locator('#ledger-row')).toBeVisible();
  });

  test('falls back to a manual ledger field with no context', async ({ page }) => {
    await page.goto('/request-payment.html');
    await expect(page.locator('#ledger-row')).toBeVisible();
    await expect(page.locator('#ledger-ctx')).toBeHidden();
    await page.click('#gen');
    await expect(page.locator('#err')).toHaveText(/ledger is required/i);
  });

  test('validates deposit and amount before generating', async ({ page }) => {
    await page.goto(`/request-payment.html#ledger=${HEX}`);
    await page.click('#gen');
    await expect(page.locator('#err')).toHaveText(/deposit is required/i);
    await page.fill('#deposit', 'dep123');
    await page.click('#gen');
    await expect(page.locator('#err')).toHaveText(/amount in sats/i);
  });

  test('decodeCredit pulls payment_hash + amount from an InvoiceCredit op', async ({ page }) => {
    await page.goto(`/request-payment.html#ledger=${HEX}`);
    const ph = '11'.repeat(32);
    const content = buildCredit(ph, 50_000);
    const r = await page.evaluate((c) => window.__rp.decodeCredit(c), content);
    expect(r.ph).toBe(ph);   // exact payment_hash → precise paid detection
    expect(r.amt).toBe(50_000);
  });

  // Whoever has the invoice knows its payment hash, the payer first of all.
  for (const [what, hash, amount, says] of [
    ['an unsigned credit with its payment hash', '11'.repeat(32), 50_000, /NOT verified/],
    ['a credit of the same amount, with no hash to look for', null, 50_000, /cannot say/],
    ["another invoice's credit", '22'.repeat(32), 50_000, /cannot say/],
  ]) test(`${what} does not make it say paid`, async ({ page }) => {
    await page.routeWebSocket(/^wss:/, ws => ws.onMessage(m => {
      const [type, id] = JSON.parse(m);
      if (type === 'REQ') ws.send(JSON.stringify(['EVENT', id, { kind: 9100, tags: [], content: buildCredit('11'.repeat(32), 50_000) }]));
    }));
    await page.goto(`/request-payment.html#ledger=${HEX}`);
    await page.evaluate(([h, a]) => { document.getElementById('result').classList.add('show'); window.__rp.watchPayment('dep', h, a); }, [hash, amount]);
    await page.waitForTimeout(500);
    await expect(page.locator('#status')).toHaveText(says);
    await expect(page.locator('#status')).not.toHaveClass(/paid/);
    expect(await page.locator('#qr-wrap').evaluate(el => el.style.display)).not.toBe('none');
  });
});

// The whole way: the chain, the invoice, what is published then (deposits-node's the_invoice_chain_fixture).
test.describe('an invoice is paid', () => {
  const f = JSON.parse(readFileSync(new URL('../../../../deposits-audit/tests/fixtures/invoice_chain.json', import.meta.url), 'utf8'));
  const seqOf = (blob) => {  // the update's sequence, TLV tag 5 of eight bytes or fewer, by its place here
    const a = f.alone, own = a.cases.find(c => c.updates.includes(blob));
    if (own || a.chain.includes(blob)) return own ? a.tip + 1 + own.updates.indexOf(blob) : a.chain.indexOf(blob);
    const i = f.chain.indexOf(blob);
    if (i >= 0) return i;
    const c = f.cases.find(c => c.updates.includes(blob));
    return f.tip + 1 + (/later update/.test(c.name) ? c.updates.indexOf(blob) : /missing/.test(c.name) ? 1 : 0);
  };
  const event = (blob, i) => ({ id: String(i).padStart(64, '0'), kind: 9100, created_at: 1_000 + i, tags: [], content: blob, seq: seqOf(blob) });

  const status = (page) => page.locator('#status');

  // A relay that holds `held`, and shows `then` once the invoice is out. `cut`: it never ends a whole read.
  async function shop(page, then, { cut = false, hash = f.payment_hash, of = f } = {}) {
    let held = of.chain.map(event);
    const live = [];
    await page.routeWebSocket(/127\.0\.0\.1:7777/, (ws) => ws.onMessage((m) => {
      const [type, id, filter] = JSON.parse(m);
      if (type !== 'REQ') return;
      if (filter['#i']) return live.push((e) => ws.send(JSON.stringify(['EVENT', id, e])));
      const named = filter['#n'];
      for (const e of held) {
        if ((!named || named.includes(String(e.seq))) && e.created_at <= (filter.until ?? Infinity)) ws.send(JSON.stringify(['EVENT', id, e]));
      }
      if (!cut || named) ws.send(JSON.stringify(['EOSE', id]));
    }));
    await page.route('**/api/request-payment?*', (r) => r.fulfill({ json: { pr: 'lnbc1x', attestations: { payment_hash: hash } } }));
    await page.goto(`/request-payment.html#ledger=${of.ledger_id}&deposit=${f.deposit_id}&amount=${f.amount_msats / 1000}&relay=ws://127.0.0.1:7777`);
    await expect(page.locator('#result')).toHaveClass(/show/, { timeout: 15_000 });
    if (!cut) await expect(status(page)).toHaveText(/waiting/);  // the chain was verified
    const events = then.map((b, i) => event(b, 5_000 + i));
    held = [...held, ...events];
    await expect.poll(() => live.length).toBeGreaterThan(0);
    events.forEach(e => live.forEach(send => send(e)));
  }

  for (const c of f.cases) test(c.name, async ({ page }) => {
    await shop(page, c.updates);
    if (c.name.startsWith('paid')) {
      await expect(status(page)).toHaveText(/^Paid: /);
      await expect(status(page)).toHaveClass(/paid/);
      return;
    }
    if (c.name.startsWith('refused')) await expect(status(page)).toHaveText(/cannot say whether .*(signed two|dispute)/);
    await page.waitForTimeout(1500);
    await expect(status(page)).not.toHaveText(/^Paid/);
    await expect(status(page)).not.toHaveClass(/paid/);
  });

  for (const c of f.alone.cases) test(c.name, async ({ page }) => {
    await shop(page, c.updates, { of: f.alone });
    await expect(status(page)).toHaveText(/^The operator says .*Only the operator's word .*no quorum/);
    await expect(status(page)).not.toHaveClass(/paid/);
    await expect(page.locator('#qr-wrap')).toBeHidden();
  });

  test("unpaid: the payment is on the chain from before the invoice", async ({ page }) => {
    await shop(page, [f.chain.at(-1)], { hash: f.older_payment_hash });
    await expect(status(page)).toHaveText(/NOT verified/);
    await page.waitForTimeout(1500);
    await expect(status(page)).not.toHaveText(/^Paid/);
  });

  test('a ledger that could not be read in time is never said to be paid', async ({ page }) => {
    await shop(page, f.cases.find(c => c.name === 'paid').updates, { cut: true });
    await expect(status(page)).toHaveText(/NOT verified/);
    await page.waitForTimeout(1500);
    await expect(status(page)).not.toHaveText(/^Paid/);
  });
});

// Build an InvoiceCredit (op 30) content blob: disc(0)=30, payment_hash(14, 32B),
// amount(2, 8-byte big-endian). Single-byte varints suffice (tags/lens < 0xfd).
function buildCredit(paymentHashHex, amountMsats) {
  const ph = paymentHashHex.match(/.{2}/g).map(b => parseInt(b, 16));
  const amt = new Array(8); let n = amountMsats;
  for (let i = 7; i >= 0; i--) { amt[i] = n & 0xff; n = Math.floor(n / 256); }
  const tlv = (type, val) => [type, val.length, ...val];
  const inner = [...tlv(0, [30]), ...tlv(14, ph), ...tlv(2, amt)];
  const outer = [...tlv(8, inner)];
  return Buffer.from(outer).toString('base64');
}
