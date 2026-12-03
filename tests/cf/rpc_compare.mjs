// tests/cf/rpc_compare.mjs: the node's JSON-RPC answers against a reference
// node's (https://rpc.tempo.xyz) at the same block, after JSON normalization
// (parsed, keys sorted, hex strings lowercased). Zero dependencies (node 24).
//
//   node tests/cf/rpc_compare.mjs gen --block N [--ref URL] [--back K] [--max M] > reqs.jsonl
//       a request set at block N: eth_blockNumber, eth_chainId,
//       eth_getBlockByNumber (false and true) for N and the K blocks below
//       it, eth_getBalance, eth_getTransactionCount, eth_getCode and
//       eth_getStorageAt of the addresses those blocks touched, and eth_call
//       of TIP-20 views (name, symbol, decimals, currency, totalSupply,
//       balanceOf) on the tokens they called; every block parameter is N in
//       hex (the node's head), never a tag
//   node tests/cf/rpc_compare.mjs cmp --reqs reqs.jsonl (--node URL | --answers FILE)
//       [--ref URL] [--block N] [--record FILE] [--fixture FILE]
//       the node's answer to each request (from a URL, or FILE: the
//       follower's "rpc <json>" lines in request order) against the
//       reference's; --fixture FILE compares with a recorded reference
//       instead of the network; --record FILE writes the reference's answers
//       (the offline gate's fixture); FILEs ending in .gz are read gunzipped
// eth_blockNumber is compared with N itself (the reference's head moves on).
// A response is compared by its result, or by its error code alone (messages
// differ between nodes). Prints one line per mismatch and "rpc_compare: M of
// T match at block N (per method)"; exits 1 on any mismatch.
import { readFileSync as readRaw, writeFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';

// A file's text (gunzipped when its name ends in .gz).
const readFileSync = (f) => { const b = readRaw(f); return (f.endsWith('.gz') ? gunzipSync(b) : b).toString('utf8'); };

const args = process.argv.slice(2);
const cmd = args[0];
const opt = (k, d) => {
  const i = args.indexOf('--' + k);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : d;
};
const REF = opt('ref', 'https://rpc.tempo.xyz');
const hex = (n) => '0x' + n.toString(16);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let last = 0;
async function post(url, body, tries = 8) {
  for (let t = 0; t < tries; t++) {
    const wait = 250 - (Date.now() - last); // at most ~4 POSTs a second
    if (wait > 0) await sleep(wait);
    last = Date.now();
    let r;
    try {
      r = await fetch(url, { method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'application/json' } });
    } catch {
      await sleep(1000 << t);
      continue;
    }
    if (r.status === 429 || r.status >= 500) {
      await sleep(1000 << t);
      continue;
    }
    return JSON.parse(await r.text());
  }
  throw new Error('rpc_compare: ' + url + ' kept refusing');
}

// Batches of at most 50 calls (the reference takes 100 a POST).
async function many(url, reqs) {
  const out = [];
  for (let i = 0; i < reqs.length; i += 50) {
    const b = reqs.slice(i, i + 50).map((r, j) => ({ jsonrpc: '2.0', id: i + j + 1, method: r.method, params: r.params }));
    const res = await post(url, b);
    const byId = new Map((Array.isArray(res) ? res : [res]).map((x) => [x.id, x]));
    for (let j = 0; j < b.length; j++) out.push(byId.get(i + j + 1) ?? { error: { code: 0, message: 'no answer' } });
  }
  return out;
}

function norm(v) {
  if (Array.isArray(v)) return v.map(norm);
  if (v && typeof v === 'object') {
    const o = {};
    for (const k of Object.keys(v).sort()) o[k] = norm(v[k]);
    return o;
  }
  if (typeof v === 'string' && /^0x[0-9a-fA-F]*$/.test(v)) return v.toLowerCase();
  return v;
}
const canon = (x) => JSON.stringify(norm(x));
const said = (r) => (r && 'result' in r ? { result: r.result } : { error: r && r.error ? r.error.code : 'none' });

const SEL = { name: '0x06fdde03', symbol: '0x95d89b41', decimals: '0x313ce567', totalSupply: '0x18160ddd', currency: '0xe5a6b10f' };
const pad = (a) => a.toLowerCase().replace(/^0x/, '').padStart(64, '0');

async function gen() {
  const n = Number(opt('block'));
  if (!Number.isSafeInteger(n) || n <= 0) throw new Error('gen: --block N');
  const back = Number(opt('back', 8));
  const max = Number(opt('max', 12));
  const B = hex(n);
  const reqs = [
    { method: 'eth_blockNumber', params: [] },
    { method: 'eth_chainId', params: [] },
  ];
  const nums = [];
  for (let k = 0; k <= back; k++) if (n - k >= 0) nums.push(n - k);
  const blocks = await many(REF, nums.map((x) => ({ method: 'eth_getBlockByNumber', params: [hex(x), true] })));
  const addrs = new Set(['0x0000000000000000000000000000000000000000']);
  const tokens = new Set(['0x20c0000000000000000000000000000000000000']);
  for (const x of nums) {
    reqs.push({ method: 'eth_getBlockByNumber', params: [hex(x), false] });
    reqs.push({ method: 'eth_getBlockByNumber', params: [hex(x), true] });
  }
  for (const b of blocks) {
    for (const tx of (b.result && b.result.transactions) || []) {
      if (tx.from) addrs.add(tx.from.toLowerCase());
      const calls = tx.calls || (tx.to ? [{ to: tx.to, input: tx.input }] : []);
      for (const c of calls) {
        if (!c.to) continue;
        const to = c.to.toLowerCase();
        if (to.startsWith('0x20c0')) tokens.add(to);
        else addrs.add(to);
        const d = (c.input || c.data || '').toLowerCase();
        if (d.startsWith('0xa9059cbb') && d.length >= 74) addrs.add('0x' + d.slice(34, 74));
      }
    }
  }
  const A = [...addrs].slice(0, max);
  const Tk = [...tokens].slice(0, max);
  for (const a of A) {
    reqs.push({ method: 'eth_getBalance', params: [a, B] });
    reqs.push({ method: 'eth_getTransactionCount', params: [a, B] });
    reqs.push({ method: 'eth_getCode', params: [a, B] });
    reqs.push({ method: 'eth_getStorageAt', params: [a, '0x0', B] });
  }
  for (const t of Tk) {
    for (const s of Object.values(SEL)) reqs.push({ method: 'eth_call', params: [{ to: t, data: s }, B] });
    for (const a of A) reqs.push({ method: 'eth_call', params: [{ to: t, data: '0x70a08231' + pad(a) }, B] });
  }
  for (const r of reqs) process.stdout.write(JSON.stringify(r) + '\n');
}

async function cmp() {
  const reqs = readFileSync(opt('reqs')).split('\n').filter(Boolean).map((l) => JSON.parse(l));
  let block = opt('block');
  const fixture = opt('fixture');
  let ref;
  if (fixture) {
    const f = JSON.parse(readFileSync(fixture));
    ref = f.answers;
    block = block ?? f.block;
  } else {
    ref = await many(REF, reqs);
  }
  if (block === undefined) {
    const q = reqs.find((r) => r.method === 'eth_getBalance' || r.method === 'eth_call');
    if (q) block = Number(q.params[q.params.length - 1]);
  }
  block = Number(block);
  let mine;
  if (opt('node')) mine = await many(opt('node'), reqs);
  else {
    const lines = readFileSync(opt('answers')).split('\n').filter((l) => l.startsWith('rpc '));
    mine = lines.map((l) => JSON.parse(l.slice(4)));
    if (mine.length !== reqs.length) console.log('answers: ' + mine.length + ' for ' + reqs.length + ' requests');
  }
  if (opt('record')) writeFileSync(opt('record'), JSON.stringify({ block, ref: REF, answers: ref.map(said) }) + '\n');
  const per = {};
  let ok = 0;
  for (let i = 0; i < reqs.length; i++) {
    const q = reqs[i];
    const m = (per[q.method] ??= { ok: 0, n: 0 });
    m.n++;
    const want = q.method === 'eth_blockNumber' ? { result: hex(block) } : said(ref[i]);
    const got = said(mine[i]);
    if (canon(want) === canon(got)) {
      ok++;
      m.ok++;
      continue;
    }
    const s = (x) => canon(x).slice(0, 300);
    console.log('MISMATCH ' + q.method + ' ' + JSON.stringify(q.params).slice(0, 160) + '\n  node: ' + s(got) + '\n  ref:  ' + s(want));
    if (got.result && want.result && typeof got.result === 'object' && typeof want.result === 'object') {
      const g = norm(got.result), w = norm(want.result);
      for (const k of new Set([...Object.keys(g), ...Object.keys(w)])) {
        if (JSON.stringify(g[k]) !== JSON.stringify(w[k])) console.log('  field ' + k + ': node ' + String(JSON.stringify(g[k])).slice(0, 200) + ' ref ' + String(JSON.stringify(w[k])).slice(0, 200));
      }
    }
  }
  const pm = Object.entries(per).map(([k, v]) => k + ' ' + v.ok + '/' + v.n).join(', ');
  console.log('rpc_compare: ' + ok + ' of ' + reqs.length + ' match at block ' + block + ' (' + pm + ')');
  process.exit(ok === reqs.length ? 0 : 1);
}

if (cmd === 'gen') await gen();
else if (cmd === 'cmp') await cmp();
else {
  console.error('usage: rpc_compare.mjs gen --block N | cmp --reqs FILE (--node URL | --answers FILE)');
  process.exit(2);
}
