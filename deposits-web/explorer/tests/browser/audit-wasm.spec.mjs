// Browser end-to-end test for the explorer's solvency audit wasm.
//
// Loads the deposits-audit wasm module in real Chromium and runs it over the same chain as the native
// `deposits-audit` test, so this proves the wasm build — secp256k1 C compiled to wasm and all —
// loads and computes identically in the actual browser engine users run. Then it audits on the page.

import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';

// Fixture lives in the audit crate; read it node-side and inject.
const FIXTURE = new URL(
  '../../../../deposits-audit/tests/fixtures/ledger_a7bd842ab0d815c0.json',
  import.meta.url,
);
const contents = JSON.parse(readFileSync(FIXTURE, 'utf8'));
// A stranger's LedgerOpen under the same ledger's tag and id, at seq 1,000,000.
const stranger = JSON.parse(readFileSync(new URL('./stranger_far_ahead.json', FIXTURE), 'utf8'));
const LEDGER = 'a7bd842ab0d815c0d3c27b4914771650f35e8ea032ba270819db7a92a4ae3e9c';

async function loadHarness(page) {
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  await page.goto('/tests/browser/wasm-harness.html');
  await page.waitForFunction(
    () => window.__auditReady === true || window.__auditError,
    { timeout: 15_000 },
  );
  const err = await page.evaluate(() => window.__auditError);
  expect(err, `wasm init error: ${err} ${errors.join(';')}`).toBeFalsy();
}

test.describe('explorer solvency audit (wasm)', () => {
  test.beforeEach(async ({ page }) => loadHarness(page));

  test('reproduces the CLI audit figures in-browser', async ({ page }) => {
    const report = await page.evaluate(([id, blobs]) => {
      return JSON.parse(window.__audit(id, JSON.stringify(blobs)));
    }, [LEDGER, contents]);

    // Exact figures, identical to the native audit test.
    expect(report.obligations_msats).toBe(1000000);
    expect(report.locked_msats).toBe(0);
    expect(report.reserves_msats).toBe(20000000);
    expect(report.collateral_msats).toBe(30000000);
    expect(report.deposits).toBe(2);
    expect(report.verified).toBe(true);
    expect(report.solvent).toBe(true);
  });

  test('says nothing of a ledger it read nothing of', async ({ page }) => {
    const report = await page.evaluate(() => JSON.parse(window.__audit('00'.repeat(32), '[]')));
    expect(report.verified).toBe(false);
    expect(report.solvent).toBe(null);
  });

  test('deposits() lists per-deposit rows matching the aggregate', async ({ page }) => {
    const [rows, report] = await page.evaluate(([id, blobs]) => {
      const j = JSON.stringify(blobs);
      return [JSON.parse(window.__deposits(id, j)), JSON.parse(window.__audit(id, j))];
    }, [LEDGER, contents]);

    expect(Array.isArray(rows)).toBe(true);
    expect(rows.length).toBe(report.deposits);
    // Σ row balances == aggregate obligations.
    expect(rows.reduce((s, r) => s + r.balance_msats, 0)).toBe(report.obligations_msats);
    // Sorted by descending balance; each row internally consistent.
    for (let i = 1; i < rows.length; i++) {
      expect(rows[i - 1].balance_msats).toBeGreaterThanOrEqual(rows[i].balance_msats);
    }
    for (const r of rows) {
      expect(r.deposit_id).toMatch(/^[0-9a-f]{32}$/);
      expect(r.descriptor.length).toBeGreaterThan(0);
      expect(r.available_msats).toBe(r.balance_msats - r.locked_msats);
    }
  });
});

// The page itself, against a relay that serves `blobs`; `cut`: it never says that it is done.
async function audited(page, blobs, { cut = false } = {}) {
  await page.routeWebSocket(/127\.0\.0\.1:7777/, (ws) => ws.onMessage((m) => {
    const [op, sub, filter] = JSON.parse(m);
    if (op !== 'REQ') return;
    const all = !filter.kinds.includes(9100) || filter['#t'] ? [] : blobs.map((content, i) => ({
      id: String(i), kind: 9100, pubkey: '00'.repeat(32), tags: [], content, created_at: 1000 + i,
    }));
    all.filter((e) => filter.until == null || e.created_at <= filter.until)
      .sort((a, b) => b.created_at - a.created_at).slice(0, 5)  // a relay's own cap, far below 500
      .forEach((e) => ws.send(JSON.stringify(['EVENT', sub, e])));
    if (cut && filter.until != null) ws.close(); else ws.send(JSON.stringify(['EOSE', sub]));
  }));
  await page.goto(`/ledger.html#ledger=${LEDGER}&relay=ws://127.0.0.1:7777`);
  await page.click('#audit-run');
  const verdict = page.locator('#audit-result .audit-verdict');
  await expect(verdict).toBeVisible({ timeout: 60_000 });
  return [await verdict.textContent(), await page.locator('#audit-result').textContent()];
}

test.describe('the ledger page says SOLVENT only of a chain verified to its end', () => {
  test('the whole chain, and a stranger beside it', async ({ page }) => {
    const [verdict, text] = await audited(page, [...contents, ...stranger]);
    expect(verdict).toBe('SOLVENT');
    expect(text).toContain('not on its chain');
  });
  test('a stranger alone', async ({ page }) => {
    const [verdict, text] = await audited(page, stranger);
    expect(verdict).toBe('NOT VERIFIED');
    expect(text).not.toContain('SOLVENT');
  });
  test('a relay that does not finish', async ({ page }) => {
    const [verdict, text] = await audited(page, contents, { cut: true });
    expect(verdict).toBe('NOT VERIFIED');
    expect(text).not.toContain('SOLVENT');
  });
  test('a chain without its beginning, or with a gap', async ({ page }) => {
    const seq = (c) => Number('0x' + Buffer.from(c, 'base64').toString('hex').match(/0408([0-9a-f]{16})0620/)[1]);
    expect(contents.map(seq).sort()).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8]);
    for (const gone of [0, 4]) {
      const part = contents.filter((c) => seq(c) !== gone);
      const [verdict] = await audited(page, part);
      expect(verdict).toBe('NOT VERIFIED');
      await page.goto('about:blank');
    }
  });
});
