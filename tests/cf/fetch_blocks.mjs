// tests/cf/fetch_blocks.mjs: recorded blocks for the full-state core's
// offline runs (tests/cf/full_host.mjs --lines): blocks FIRST..LAST of an
// upstream as vector lines, per block "Z <certificate hex>" (from
// consensus_getFinalization, when it has one) and "R <block RLP hex>",
// a blank line between blocks. The RLP comes from debug_getRawBlock: a
// test recording only (the core itself never calls debug_*: its ingest
// rebuilds the block from eth_getBlockByNumber).
//
//   node tests/cf/fetch_blocks.mjs FIRST LAST OUT [--rpc URL] [--per N]
import fs from 'node:fs';
import zlib from 'node:zlib';
const [a, b, out] = process.argv.slice(2);
const opt = (k, d) => { const i = process.argv.indexOf(k); return i >= 0 ? process.argv[i + 1] : d; };
const rpc = opt('--rpc', 'https://rpc.tempo.xyz');
const per = Number(opt('--per', 20));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const chunks = [];
for (let s = Number(a); s <= Number(b); s += per) {
  const e = Math.min(Number(b), s + per - 1);
  const body = [];
  for (let n = s; n <= e; n++) {
    body.push({ jsonrpc: '2.0', id: 2 * n, method: 'debug_getRawBlock', params: ['0x' + n.toString(16)] });
    body.push({ jsonrpc: '2.0', id: 2 * n + 1, method: 'consensus_getFinalization', params: [{ height: n }] });
  }
  let j = null;
  for (let t = 0; t < 30; t++) {
    try {
      const r = await fetch(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
      if (r.status === 429 || r.status >= 500) { await sleep(Math.min(30000, 1000 * 2 ** t)); continue; }
      j = await r.json();
      if (Array.isArray(j) && j.every((x) => x.id % 2 === 1 || x.result)) break;
      j = null; await sleep(2000);
    } catch { await sleep(2000); }
  }
  if (!j) { console.error('fetch ' + s + '..' + e + ' failed'); process.exit(1); }
  const by = new Map(j.map((x) => [x.id, x.result]));
  for (let n = s; n <= e; n++) {
    const raw = by.get(2 * n), fin = by.get(2 * n + 1);
    let l = '';
    if (fin && typeof fin.certificate === 'string') l += 'Z ' + fin.certificate.replace(/^0x/, '') + '\n';
    l += 'R ' + raw.replace(/^0x/, '') + '\n';
    chunks.push(l);
  }
  await sleep(250);
}
const txt = chunks.join('\n');
fs.writeFileSync(out, out.endsWith('.gz') ? zlib.gzipSync(txt) : txt);
console.error('fetch_blocks: ' + a + '..' + b + ' ' + chunks.length + ' blocks, ' + txt.length + ' bytes');
