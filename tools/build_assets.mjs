/** Build generated assets (solver -> edge/solver-text.mjs, php/powgate.php). */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const solver = readFileSync(resolve(root, 'python/powgate/solver.js'), 'utf8');
mkdirSync(resolve(root, 'edge'), { recursive: true });
mkdirSync(resolve(root, 'php'), { recursive: true });
writeFileSync(resolve(root, 'edge/solver-text.mjs'), `// GENERATED from python/powgate/solver.js by tools/build_assets.mjs — do not edit\nexport const SOLVER_TEXT = ${JSON.stringify(solver)};\n`);
const template = readFileSync(resolve(root, 'php/powgate.template.php'), 'utf8');
if (!template.includes('//__SOLVER_JS__')) throw new Error('php template placeholder missing');
writeFileSync(resolve(root, 'php/powgate.php'), template.replace('//__SOLVER_JS__', solver));
console.log('assets built: edge/solver-text.mjs, php/powgate.php');
