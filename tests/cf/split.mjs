// tests/cf/split.mjs: host/worker.js's batch split and join (splitBatch,
// joinBatches) on node alone: a batch cut into parts of n calls and their
// answers joined back in order; a non-batch or a short batch is one part; a
// part that is not an array fails the join. Node built-ins only.
import fs from 'node:fs';
import assert from 'node:assert/strict';
const src = fs.readFileSync(new URL('../../host/worker.js', import.meta.url), 'utf8');
const fns = src.slice(src.indexOf('function splitBatch'), src.indexOf('function concat'));
const enc = new TextEncoder(), dec = new TextDecoder();
const { splitBatch, joinBatches } = new Function('enc', 'dec', fns + 'return { splitBatch, joinBatches };')(enc, dec);
const a = Array.from({ length: 10 }, (_, i) => ({ jsonrpc: '2.0', id: i, method: 'eth_getProof', params: [] }));
const parts = splitBatch(enc.encode(JSON.stringify(a)), 4);
assert.deepEqual(parts.map((p) => JSON.parse(dec.decode(p)).length), [4, 4, 2]);
const ans = parts.map((p) => enc.encode(' ' + JSON.stringify(JSON.parse(dec.decode(p)).map((c) => ({ id: c.id, result: c.id }))) + '\n'));
assert.deepEqual(JSON.parse(dec.decode(joinBatches(ans))).map((x) => x.id), [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
assert.equal(joinBatches([enc.encode('[1]'), enc.encode('{"error":1}')]), null);
assert.equal(dec.decode(joinBatches([enc.encode('[]'), enc.encode('[1]')])), '[1]');
assert.equal(splitBatch(enc.encode('{"a":1}'), 4).length, 1);
assert.equal(splitBatch(enc.encode(JSON.stringify(a.slice(0, 4))), 4).length, 1);
assert.equal(splitBatch(new Uint8Array(0), 4).length, 1);
assert.equal(splitBatch(enc.encode(JSON.stringify(a)), 0).length, 1);
console.log('ok   split  a batch of 10 in parts of 4 and back in order; short, non-batch and GET bodies stay whole');
