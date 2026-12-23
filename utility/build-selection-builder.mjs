// Embeds public/tools/portabase-inventory.sql into public/tools/selection-builder.html (the page must stay one
// self-contained file so it works offline) and writes the page's SHA-256 next to it for customers to check.
// Run after editing either file:  node utility/build-selection-builder.mjs
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const dir = new URL('../public/tools/', import.meta.url);
const sql = readFileSync(new URL('portabase-inventory.sql', dir), 'utf8').replace(/\r\n/g, '\n');
if (/<\/script/i.test(sql)) throw new Error('the query must not contain </script');
const pagePath = new URL('selection-builder.html', dir);
const page = readFileSync(pagePath, 'utf8').replace(/\r\n/g, '\n');
const open = '<script type="text/plain" id="pb-sql">';
const start = page.indexOf(open), end = page.indexOf('</script>', start);
if (start < 0 || end < 0) throw new Error('pb-sql block not found');
const next = page.slice(0, start + open.length) + sql.replace(/\n$/, '') + page.slice(end);
writeFileSync(pagePath, next);
const hash = createHash('sha256').update(next).digest('hex');
writeFileSync(new URL('selection-builder.html.sha256', dir), `${hash}  selection-builder.html\n`);
console.log(`selection-builder.html ${hash}`);
