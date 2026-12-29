/* Runs every *.test.mjs in this folder in a child Node process and aggregates. */
import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const files = readdirSync(here).filter((f) => f.endsWith('.test.mjs')).sort();
let failedFiles = 0;
const t0 = Date.now();
for (const f of files) {
  console.log('\n########## ' + f + ' ##########');
  const r = spawnSync(process.execPath, [join(here, f)], { stdio: 'inherit', cwd: join(here, '..') });
  if (r.status !== 0) failedFiles++;
}
console.log('\n==================================================');
console.log(`Suite finished in ${((Date.now() - t0) / 1000).toFixed(1)} s — ${files.length - failedFiles}/${files.length} test files passed.`);
if (failedFiles) process.exitCode = 1;
