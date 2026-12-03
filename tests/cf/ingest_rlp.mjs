// tests/cf/ingest_rlp.mjs CORE.wasm BLOCKS.jsonl[.gz]: the block ingest's RLP
// rebuild (src-tl/cf/ingest.tl, its "#rlp" feed) over blocks as
// eth_getBlockByNumber(n, true) returns them, one JSON object a line. The
// core checks keccak(header) against each block's hash and keccak(envelope)
// against every transaction's hash itself; a transaction it cannot re-encode
// is counted missing (the ingest fetches it with
// eth_getRawTransactionByBlockNumberAndIndex). Exits 1 on any header that
// does not hash to its block's hash, or unless the transactions missing are
// exactly those with a key authorization or an AA authorization list (which
// the ingest does not re-encode).
import fs from 'node:fs';
import zlib from 'node:zlib';
import { makeCore } from './follow_host.mjs';

const [core, file] = process.argv.slice(2);
let b = fs.readFileSync(file);
if (file.endsWith('.gz')) b = zlib.gunzipSync(b);
const lines = b.toString().split('\n').filter((l) => l.trim());
const c = await makeCore(core);
if (c.init('start=1\nrole=chain\n') !== 0) throw new Error('tf_init failed');
let blocks = 0, hdrBad = 0, txs = 0, missing = 0, other = 0, bytes = 0, expect = 0;
const bad = [];
for (const l of lines) {
  const j = JSON.parse(l);
  const r = c.step(4, Buffer.from('#rlp\n' + l));
  if (r.error) { console.error('step: ' + r.error); process.exit(1); }
  const out = r.acts.find((a) => a.kind === 4).bytes.toString();
  const [code, herr, ntx, miss, hex] = out.split(' ');
  blocks++;
  txs += j.transactions.length;
  for (const t of j.transactions) if ((t.keyAuthorization !== undefined && t.keyAuthorization !== null) || (t.aaAuthorizationList && t.aaAuthorizationList.length)) expect++;
  if (+ntx !== j.transactions.length) { other++; bad.push(Number(j.number) + ' ntx ' + ntx); }
  if (code === '1') { if (herr === '2') hdrBad++; else other++; bad.push(Number(j.number) + ' herr ' + herr); continue; }
  missing += +miss;
  if (code === '0') bytes += (hex || '').length / 2;
}
console.log('ingest_rlp: blocks ' + blocks + ', headers that hash to the block hash ' + (blocks - hdrBad - other) + ', txs ' + txs + ' rebuilt from JSON ' + (txs - missing) + ', raw needed ' + missing + ' (with a key or AA authorization: ' + expect + '), rlp bytes ' + bytes + (bad.length ? ', first failures ' + bad.slice(0, 5).join('; ') : ''));
process.exit(hdrBad === 0 && other === 0 && missing === expect ? 0 : 1);
