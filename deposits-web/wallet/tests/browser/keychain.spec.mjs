// Saving to the keychain submits a form with the seed in it, for the browser to offer to save. The Service
// Worker answers it; without one it would go to the server, so then it is not sent.
import { test, expect } from '@playwright/test';

const SECRET = 'the seed itself';
async function save(page, context, worker) {
  const posted = [];
  context.on('request', r => { if (r.method() === 'POST' && !r.serviceWorker()) posted.push(r); });
  if (!worker) await context.route('**/sw.js', r => r.abort());
  await page.goto('/index.html');
  if (worker) await expect.poll(() => page.evaluate(() => !!navigator.serviceWorker.controller)).toBe(true);
  await page.evaluate(s => { window._keychainUsername = 'x'; window._keychainSecret = s; window.keychainConfirmSave(); }, SECRET);
  await page.waitForTimeout(1000);
  return posted;
}
test('on a first visit the worker has the page, and answers the form', async ({ page, context }) => {
  const posted = await save(page, context, true);
  expect(posted.length).toBe(1);
  expect((await posted[0].response()).fromServiceWorker()).toBe(true);
});
test('with no worker the form is not sent', async ({ page, context }) => {
  expect(await save(page, context, false)).toEqual([]);
  expect(await page.evaluate(() => document.getElementById('error-modal-msg').textContent)).toMatch(/NOT saved/);
});
