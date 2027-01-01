/* SPDX-License-Identifier: MPL-2.0 */

//  Creates public/index.html, a single file that loads nothing else.

import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { build } from 'esbuild';

const root = new URL('.', import.meta.url);
const read = (name) => readFileSync(new URL(name, root), 'utf8');
const sha256 = (text, encoding) => createHash('sha256').update(text).digest(encoding);

//  Not minified, so that people can read what they run
const result = await build({
  absWorkingDir: new URL('.', root).pathname,
  entryPoints: ['src/page.mjs'],
  bundle: true,
  format: 'iife',
  target: 'es2022',
  charset: 'ascii',
  legalComments: 'inline',
  write: false,
});
const js = '\n' + result.outputFiles[0].text;
const css = '\n' + read('src/page.css');
if (/<\/script|<!--/i.test(js) || /<\/style/i.test(css)) throw new Error('unsafe to embed');

//  Only our own script and style may run, and nothing may be loaded or sent.
const csp = [
  "default-src 'none'",
  `script-src 'sha256-${sha256(js, 'base64')}'`,
  `style-src 'sha256-${sha256(css, 'base64')}'`,
  'img-src data:',
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

const html = read('src/index.html')
  .replace('{{CSP}}', () => csp)
  .replace('{{CSS}}', () => css)
  .replace('{{JS}}', () => js);
mkdirSync(new URL('public', root), { recursive: true });
writeFileSync(new URL('public/index.html', root), html);
console.log(`public/index.html ${html.length} bytes, sha256 ${sha256(html, 'hex')}`);
