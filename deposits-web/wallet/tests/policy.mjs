// The page's Content-Security-Policy names its script and its style by hash. `node tests/policy.mjs` writes the
// hashes of the two as they are now into index.html; tests/paused.test.mjs fails while they are not there.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const PAGE = new URL('../index.html', import.meta.url);
export const withHashes = page => ['script', 'style'].reduce((page, what) => {
  const text = page.match(new RegExp(`<${what}>([^]*?)</${what}>`))[1];
  return page.replace(new RegExp(`${what}-src 'sha256-[^']*'`), `${what}-src 'sha256-${createHash('sha256').update(text).digest('base64')}'`);
}, page);
if (import.meta.url === pathToFileURL(process.argv[1]).href) writeFileSync(PAGE, withHashes(readFileSync(PAGE, 'utf8')));
