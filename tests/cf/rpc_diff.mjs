// tests/cf/rpc_diff.mjs: a differential compare of a tempoflare node with
// a reference node (https://rpc.tempo.xyz) at its head and at blocks sampled
// across the node's history, over every method family the reference serves.
// Zero dependencies (node 24).
//
//   node tests/cf/rpc_diff.mjs NODE_URL [--ref URL] [--samples N] [--lo BLOCK]
//       [--seed S] [--out FILE.json] [--lat N]
//
// Blocks: the node's head (eth_blockNumber) and N blocks drawn uniformly
// (seeded) from [lo, head - 1], lo the node's history start (tf_status
// hist_lo, or --lo). Per block: the block by number and hash (both
// forms), its header, counts, receipts, raw forms, logs over the 4 blocks
// up to it (no filter, by address, by topic), fee history, each of up to 3
// transactions by hash, by index, its receipt and raw form; and the state
// at the block of the addresses and tokens the block touched
// (eth_getBalance, eth_getTransactionCount, eth_getCode, eth_getStorageAt,
// eth_call of TIP-20 views and balanceOf, eth_estimateGas,
// eth_createAccessList). Results are compared after JSON normalization
// (keys sorted, hex lowercased); errors by code only. Prints one line per
// mismatch (first 40), then a JSON summary per method, head and history
// apart, and (--lat N) both nodes' latency per method over N single
// requests on one kept-alive connection each.
import { writeFileSync } from 'node:fs';

const args = process.argv.slice(2);
const NODE = args[0];
const opt = (k, d) => { const i = args.indexOf('--' + k); return i >= 0 && i + 1 < args.length ? args[i + 1] : d; };
const REF = opt('ref', 'https://rpc.tempo.xyz');
const SAMPLES = Number(opt('samples', 20));
let seed = Number(opt('seed', 1));
const rnd = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
const hex = (n) => '0x' + n.toString(16);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function post(url, body) {
  for (let t = 0; t < 8; t++) {
    try {
      const r = await fetch(url, { method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'application/json' } });
      if (r.status === 429 || r.status >= 500) { await sleep(500 << t); continue; }
      return JSON.parse(await r.text());
    } catch { await sleep(500 << t); }
  }
  throw new Error('rpc_diff: ' + url + ' kept refusing');
}
async function many(url, reqs) {
  const out = [];
  for (let i = 0; i < reqs.length; i += 25) {
    const b = reqs.slice(i, i + 25).map((r, j) => ({ jsonrpc: '2.0', id: i + j + 1, method: r.method, params: r.params }));
    const res = await post(url, b);
    const byId = new Map((Array.isArray(res) ? res : [res]).map((x) => [x.id, x]));
    for (let j = 0; j < b.length; j++) out.push(byId.get(i + j + 1) ?? { error: { code: 0, message: 'no answer' } });
  }
  return out;
}
const one = async (url, method, params) => (await post(url, { jsonrpc: '2.0', id: 1, method, params }));
function norm(v) {
  if (Array.isArray(v)) return v.map(norm);
  if (v && typeof v === 'object') { const o = {}; for (const k of Object.keys(v).sort()) o[k] = norm(v[k]); return o; }
  if (typeof v === 'string' && /^0x[0-9a-fA-F]*$/.test(v)) return v.toLowerCase();
  return v;
}
const said = (r) => (r && 'result' in r ? { result: r.result } : { error: r && r.error ? r.error.code : 'none' });
const canon = (x) => JSON.stringify(norm(x));
const SEL = ['0x06fdde03', '0x95d89b41', '0x313ce567', '0x18160ddd', '0xe5a6b10f'];
const pad = (a) => a.toLowerCase().replace(/^0x/, '').padStart(64, '0');

// The requests for block n (its reference body in blk).
function reqsAt(n, blk, logs) {
  const B = hex(n);
  const R = [];
  const q = (method, params) => R.push({ method, params });
  q('eth_getBlockByNumber', [B, false]);
  q('eth_getBlockByNumber', [B, true]);
  q('eth_getBlockByHash', [blk.hash, false]);
  q('eth_getBlockByHash', [blk.hash, true]);
  q('eth_getHeaderByNumber', [B]);
  q('eth_getHeaderByHash', [blk.hash]);
  q('eth_getBlockTransactionCountByNumber', [B]);
  q('eth_getBlockTransactionCountByHash', [blk.hash]);
  q('eth_getUncleCountByBlockNumber', [B]);
  q('eth_getBlockReceipts', [B]);
  q('debug_getRawBlock', [B]);
  q('debug_getRawHeader', [B]);
  q('debug_getRawReceipts', [B]);
  q('eth_feeHistory', ['0x4', B, [25, 75]]);
  const from = hex(Math.max(0, n - 3));
  q('eth_getLogs', [{ fromBlock: from, toBlock: B }]);
  const lg = (logs || [])[0];
  if (lg) {
    q('eth_getLogs', [{ fromBlock: from, toBlock: B, address: lg.address }]);
    q('eth_getLogs', [{ fromBlock: from, toBlock: B, topics: [lg.topics[0]] }]);
    q('eth_getLogs', [{ blockHash: blk.hash }]);
  }
  const addrs = new Set(['0x0000000000000000000000000000000000000000']);
  const tokens = new Set(['0x20c0000000000000000000000000000000000000']);
  const txs = blk.transactions || [];
  txs.slice(-3).forEach((tx) => {
    const i = hex(Number(tx.transactionIndex));
    q('eth_getTransactionByHash', [tx.hash]);
    q('eth_getTransactionReceipt', [tx.hash]);
    q('eth_getTransactionByBlockNumberAndIndex', [B, i]);
    q('eth_getTransactionByBlockHashAndIndex', [blk.hash, i]);
    q('eth_getRawTransactionByHash', [tx.hash]);
    q('debug_getRawTransaction', [tx.hash]);
  });
  for (const tx of txs) {
    if (tx.from) addrs.add(tx.from.toLowerCase());
    for (const c of tx.calls || (tx.to ? [{ to: tx.to, input: tx.input }] : [])) {
      if (!c.to) continue;
      const to = c.to.toLowerCase();
      if (to.startsWith('0x20c0')) tokens.add(to); else addrs.add(to);
      const d = (c.input || c.data || '').toLowerCase();
      if (d.startsWith('0xa9059cbb') && d.length >= 74) addrs.add('0x' + d.slice(34, 74));
    }
  }
  const A = [...addrs].slice(0, 6), T = [...tokens].slice(0, 3);
  for (const a of A) {
    q('eth_getBalance', [a, B]);
    q('eth_getTransactionCount', [a, B]);
    q('eth_getCode', [a, B]);
    q('eth_getStorageAt', [a, '0x0', B]);
  }
  for (const t of T) {
    for (const s of SEL) q('eth_call', [{ to: t, data: s }, B]);
    for (const a of A) q('eth_call', [{ to: t, data: '0x70a08231' + pad(a) }, B]);
    q('eth_estimateGas', [{ to: t, data: SEL[3] }, B]);
    q('eth_createAccessList', [{ to: t, data: '0x70a08231' + pad(A[A.length - 1]) }, B]);
  }
  return R;
}

const st = await one(NODE, 'tf_status', []);
const head = Number((await one(NODE, 'eth_blockNumber', [])).result);
const lo = Number(opt('lo', st.result && st.result.hist_lo != null ? st.result.hist_lo : head - 1000)) + 1;
const blocks = [head];
for (let i = 0; i < SAMPLES && head - 1 > lo; i++) blocks.push(lo + Math.floor(rnd() * (head - 1 - lo)));
const per = { head: {}, hist: {} };
let shown = 0;
const bad = [];
for (const n of blocks) {
  const [b] = await many(REF, [{ method: 'eth_getBlockByNumber', params: [hex(n), true] }]);
  const [lg] = await many(REF, [{ method: 'eth_getLogs', params: [{ fromBlock: hex(Math.max(0, n - 3)), toBlock: hex(n) }] }]);
  if (!b.result) continue;
  const R = reqsAt(n, b.result, lg.result);
  const [mine, ref] = await Promise.all([many(NODE, R), many(REF, R)]);
  const side = n === head ? per.head : per.hist;
  for (let i = 0; i < R.length; i++) {
    const m = (side[R[i].method] ??= { ok: 0, n: 0 });
    m.n++;
    const g = said(mine[i]), w = said(ref[i]);
    if (canon(g) === canon(w)) { m.ok++; continue; }
    bad.push({ block: n, method: R[i].method, params: R[i].params });
    if (shown++ < 40) console.log('MISMATCH ' + n + ' ' + R[i].method + ' ' + JSON.stringify(R[i].params).slice(0, 140) + '\n  node: ' + canon(g).slice(0, 240) + '\n  ref:  ' + canon(w).slice(0, 240));
  }
  console.log('block ' + n + (n === head ? ' (head)' : '') + ': ' + R.length + ' requests');
}
const tot = (s) => Object.values(s).reduce((a, v) => [a[0] + v.ok, a[1] + v.n], [0, 0]);
const out = { node: NODE, ref: REF, head, history_lo: lo - 1, blocks: blocks.length, head_match: tot(per.head), hist_match: tot(per.hist), per_method: per, mismatches: bad.slice(0, 200) };
const L = Number(opt('lat', 0));
if (L > 0) {
  const lat = {};
  const hb = hex(blocks[1] ?? head);
  const cases = [['eth_chainId', []], ['eth_blockNumber', []], ['eth_getBlockByNumber', ['latest', false]], ['eth_getBalance', ['0x0000000000000000000000000000000000000001', 'latest']],
    ['eth_call', [{ to: '0x20c0000000000000000000000000000000000000', data: SEL[3] }, 'latest']], ['eth_call@hist', [{ to: '0x20c0000000000000000000000000000000000000', data: SEL[3] }, hb]],
    ['eth_getBlockByNumber@hist', [hb, false]], ['eth_getLogs@hist', [{ fromBlock: hb, toBlock: hb }]]];
  for (const [name, params] of cases) {
    const method = name.split('@')[0];
    for (const [who, url] of [['node', NODE], ['ref', REF]]) {
      const ms = [];
      for (let i = 0; i < L; i++) { const t0 = performance.now(); await one(url, method, params); ms.push(performance.now() - t0); }
      ms.sort((a, b) => a - b);
      (lat[name] ??= {})[who] = { p50: +ms[Math.floor(L / 2)].toFixed(1), p99: +ms[Math.min(L - 1, Math.floor(L * 0.99))].toFixed(1) };
    }
  }
  out.latency_ms = lat;
}
console.log('rpc_diff: head ' + out.head_match.join('/') + ', history ' + out.hist_match.join('/') + ' over ' + (blocks.length - 1) + ' sampled blocks in [' + (lo) + ', ' + (head - 1) + ']');
console.log(JSON.stringify({ per_method: per, latency_ms: out.latency_ms }));
if (opt('out')) writeFileSync(opt('out'), JSON.stringify(out, null, 1));
