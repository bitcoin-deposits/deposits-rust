// Each page's Content-Security-Policy names its script by hash, so nothing else that gets into the page
// runs. `node tests/policy.mjs` writes it into the pages as they are now; policy.test.mjs fails while it
// is out of date.
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const DIR = new URL('../', import.meta.url);
export const pages = () => readdirSync(DIR).filter(f => f.endsWith('.html')).map(f => [f, readFileSync(new URL(f, DIR), 'utf8')]);
export const withPolicy = page => {
  const [, script] = page.match(/<script type="module">([^]*?)<\/script>/);
  const hash = createHash('sha256').update(script).digest('base64');
  const wasm = script.includes('/wasm/') ? " 'wasm-unsafe-eval'" : '';
  const tag = `  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self' 'sha256-${hash}'${wasm}; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self' wss: ws:; base-uri 'none'; form-action 'none'">\n`;
  return page.replace(/ *<meta http-equiv="Content-Security-Policy".*\n/, '').replace('  <meta charset="utf-8">\n', m => m + tag);
};
if (import.meta.url === pathToFileURL(process.argv[1]).href) for (const [f, page] of pages()) writeFileSync(new URL(f, DIR), withPolicy(page));
