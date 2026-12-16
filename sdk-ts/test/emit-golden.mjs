// Regenerate crates/protocol/tests/sdk_ts_golden.json after `npm run build`:
//   node test/emit-golden.mjs
import { writeFileSync } from 'node:fs';
import { GOLDEN_PATH, goldenOps } from './golden-ops.mjs';

const ops = goldenOps();
writeFileSync(GOLDEN_PATH, JSON.stringify(ops, null, 2) + '\n');
console.log(`Wrote ${Object.keys(ops).length} golden TS ops to ${GOLDEN_PATH.pathname}`);
