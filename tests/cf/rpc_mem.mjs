// tests/cf/rpc_mem.mjs CORE.wasm LINES[.gz]: a core's heap after a "#lines"
// feed: where its next mapping and arena allocation would start (step.tl's
// "#mem" test feed), the memory a CF_RPC=1 build adds measured against the
// same build without it.
import fs from 'node:fs';
import zlib from 'node:zlib';
import { makeCore } from './follow_host.mjs';
const [core, lines] = process.argv.slice(2);
const c = await makeCore(core, {});
if (c.init('start=0\nrole=chain\n') !== 0) throw new Error('tf_init failed');
let b = fs.readFileSync(lines);
if (lines.endsWith('.gz')) b = zlib.gunzipSync(b);
const body = b.toString().split('\n').filter((l) => l && !l.startsWith('C ')).join('\n');
const r = c.step(4, Buffer.from('#lines\n' + body + '\n'));
if (r.error) throw new Error(r.error);
const m = c.step(4, Buffer.from('#mem'));
const [heap, arena] = m.acts[0].bytes.toString().split(' ').map(Number);
console.log('heap_next ' + heap + ' arena_next ' + arena + ' memory ' + c.pages * 65536);
