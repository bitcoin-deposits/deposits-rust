// The page's Content-Security-Policy names its script by hash. `node tests/policy.mjs` writes the hash of
// the script as it is now into index.html; tests/policy.test.mjs fails while it is not there.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const PAGE = new URL('../index.html', import.meta.url);
export const withHash = page => {
  const [, script] = page.match(/<script type="module">([^]*?)<\/script>/);
  return page.replace(/'sha256-[^']*'/, `'sha256-${createHash('sha256').update(script).digest('base64')}'`);
};
if (import.meta.url === pathToFileURL(process.argv[1]).href) writeFileSync(PAGE, withHash(readFileSync(PAGE, 'utf8')));
