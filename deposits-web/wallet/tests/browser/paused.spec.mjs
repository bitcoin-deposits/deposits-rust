// The paused page in a real browser, over what the old page left there.
import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';

const SCRIPT = '<img src=x onerror="window.ran = 1">';
const STATE = JSON.stringify({ seed: '11'.repeat(32), mnemonic: 'the twelve words', network: 'signet', relays: ['wss://r.example'], ledgerRelay: 'wss://r.example', keyIndex: 2,
  deposits: [{ alias: SCRIPT, ledger_id: SCRIPT, deposit_id: 'x', amount_sats: 123456 }, { alias: 'b', ledger_id: 'y', deposit_id: 'z' }] });

// `stored` is put there as the old page would have: before this one is opened, from the same address.
async function open(page, stored) {
  const out = [];
  page.on('request', r => out.push(`${r.method()} ${new URL(r.url()).pathname}`)); page.on('websocket', w => out.push(`socket ${w.url()}`));
  await page.goto('/package.json');
  if (stored !== undefined) await page.evaluate(s => localStorage.setItem('deposits-wallet-state', s), stored);
  out.length = 0;
  await page.goto('/index.html');
  return out;
}
test('a stored wallet is saved to a file, whole, and nothing leaves the browser', async ({ page }) => {
  const out = await open(page, STATE);
  await expect(page.locator('#found')).toHaveText('This browser holds a wallet with 2 deposits.');
  const [file] = await Promise.all([page.waitForEvent('download'), page.click('#save')]);
  expect(file.suggestedFilename()).toBe('deposits-wallet-state.json');
  expect(readFileSync(await file.path(), 'utf8')).toBe(STATE);
  await expect(page.locator('#saved')).toBeVisible();
  expect(await page.evaluate(() => localStorage.getItem('deposits-wallet-state'))).toBe(STATE);
  await page.waitForTimeout(500);
  expect(out.filter(r => !/^GET \/(index.html|favicon.ico)$/.test(r))).toEqual([]);
  const text = await page.evaluate(() => document.documentElement.outerHTML);
  for (const secret of ['11'.repeat(32), 'the twelve words', '123456', 'onerror']) expect(text).not.toContain(secret);
  expect(await page.evaluate(() => window.ran)).toBeUndefined();
});
test('with no wallet there is nothing to save', async ({ page }) => {
  await open(page);
  await expect(page.locator('#found')).toContainText('holds no wallet');
  await expect(page.locator('#save')).toBeHidden();
});
test('a state that cannot be read is saved as it is', async ({ page }) => {
  await open(page, '{"seed":"11');
  await expect(page.locator('#found')).toContainText('cannot be read');
  const [file] = await Promise.all([page.waitForEvent('download'), page.click('#save')]);
  expect(readFileSync(await file.path(), 'utf8')).toBe('{"seed":"11');
});
test('the policy lets no other script run and no connection be made', async ({ page }) => {
  await open(page, STATE);
  const got = await page.evaluate(async tag => {
    document.body.insertAdjacentHTML('beforeend', `${tag}<button id="b" onclick="window.ran = 1">x</button>`); document.getElementById('b').click();
    const s = document.createElement('script'); s.textContent = 'window.ran = 1'; document.body.append(s);
    const fetched = await fetch('/index.html').then(() => 'fetched', () => 'refused');
    const socket = await new Promise(r => { try { const w = new WebSocket('ws://127.0.0.1:8123'); document.addEventListener('securitypolicyviolation', () => r('refused')); w.onopen = () => r('open'); } catch { r('refused'); } setTimeout(() => r('?'), 2000); });
    return [window.ran, fetched, socket];
  }, SCRIPT);
  expect(got).toEqual([undefined, 'refused', 'refused']);
});
