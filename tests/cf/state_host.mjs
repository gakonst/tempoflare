// tests/cf/state_host.mjs: the Chain DO core with state
// (target/cf/state.wasm, scripts/cf-state-core.sh) following mainnet under
// tests/cf/follow_host.mjs's host, with what the store costs: per window
// the store's own counters (its "pn" log line: proof requests kept,
// accounts and slots resolved from SQLite, node rows read and written),
// the eth_getProof calls and bytes fetched, and at the end the SQLite rows
// and bytes per table. Node built-ins only.
//
//   node tests/cf/state_host.mjs CORE.wasm [--rpc URL] [--start N] [--blocks K] [--json FILE]
//       [--record FILE | --replay FILE] [--dup] [--shuffle] [--restart-every N] [--restart-steps N]
//
// --record and --replay are follow_host.mjs's (every FETCHED answer by
// request; tests/cf/state_replay.sh replays a recorded window offline).
// The store's rows in the "pn" lines are those committed before that
// window (its own writes commit with its pg_sync, after the line).
//
// Exits 0 when every block imported with every check ok (follow_host's
// rule) and the store answered some proofs (warming).
import fs from 'node:fs';
import { follow } from './follow_host.mjs';

const args = process.argv.slice(2);
const core = args[0];
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const has = (k) => args.includes(k);
const rpc = opt('--rpc', 'https://rpc.tempo.xyz');

let start = opt('--start');
if (!start && opt('--replay')) throw new Error('--replay needs --start');
if (!start) {
  const r = await fetch(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getBlockByNumber', params: ['finalized', false] }) });
  start = Number((await r.json()).result.number) - Number(opt('--behind', 50));
}
start = Number(start);
const blocks = Number(opt('--blocks', 200));

const windows = [];
let cur = { proofCalls: 0, proofBytes: 0, calls: 0, bytes: 0, posts: 0 };
const methods = new Map();
const tables = new Map();
const onFetch = (url, body, resp, status) => {
  cur.posts++;
  cur.bytes += body.length + resp.length;
  let calls = [];
  try { const j = JSON.parse(body.toString()); calls = Array.isArray(j) ? j : [j]; } catch (e) { calls = []; }
  let nproof = 0;
  for (const c of calls) {
    const k = methods.get(c.method) || { calls: 0, bytes: 0 };
    k.calls++; methods.set(c.method, k);
    if (c.method === 'eth_getProof') nproof++;
  }
  cur.calls += calls.length;
  if (nproof > 0) { cur.proofCalls += nproof; cur.proofBytes += resp.length; }
  if (calls.length) { const k = methods.get(calls[0].method); k.bytes += resp.length; }
};
const onLog = (s) => {
  if (!s.startsWith('pn ')) { if (has('--verbose')) process.stderr.write('log: ' + s + '\n'); return; }
  const kv = Object.fromEntries(s.slice(3).split(' ').map((x) => x.split('=')).map(([k, v]) => [k, Number(v)]));
  const rows = tables.get(6) ? tables.get(6).size : 0;
  let rowBytes = 0;
  if (tables.get(6)) for (const [k, v] of tables.get(6)) rowBytes += k.length / 2 + v.length;
  windows.push({ blocks: kv.w, req: kv.r, kept: kv.k, acct: kv.a, acct_hit: kv.A, slot: kv.s, slot_hit: kv.S, get: kv.g, get_hit: kv.G, get_bytes: kv.b, stale: kv.x, fresh: kv.f, full: kv.F, put: kv.p, put_bytes: kv.P, stack_over: kv.o, table_n: kv.t, table_bytes: kv.T, proof_calls: cur.proofCalls, proof_bytes: cur.proofBytes, calls: cur.calls, bytes: cur.bytes, posts: cur.posts, rows_after: rows, row_bytes_after: rowBytes });
  cur = { proofCalls: 0, proofBytes: 0, calls: 0, bytes: 0, posts: 0 };
  if (!has('--quiet')) { const w = windows[windows.length - 1]; process.stderr.write('pn window ' + windows.length + ': blocks ' + w.blocks + ' proofs ' + w.proof_calls + ' (' + w.proof_bytes + ' B) of ' + w.req + ' requests, kept ' + w.kept + ', accounts ' + w.acct_hit + '/' + w.acct + ' slots ' + w.slot_hit + '/' + w.slot + ' from the store, rows read ' + w.get_hit + '/' + w.get + ' written ' + w.put + ' (' + w.put_bytes + ' B), table ' + w.table_n + ' entries ' + w.table_bytes + ' B, store ' + rows + ' rows ' + rowBytes + ' B\n'); }
};

const r = await follow(core, { rpc, start, blocks, tables, onLog, onFetch, dup: has('--dup'), shuffle: has('--shuffle'), restartEvery: Number(opt('--restart-every', 0)), restartSteps: Number(opt('--restart-steps', 0)), record: opt('--record'), replay: opt('--replay'), verbose: false, progress: !has('--quiet'), timeoutS: Number(opt('--timeout', 3600)) });

// SQLite: rows and bytes (key + value) per table
const sqlite = {};
for (const [t, m] of tables) { let b = 0; for (const [k, v] of m) b += k.length / 2 + v.length; sqlite[t] = { rows: m.size, bytes: b }; }
// warming: per quarter of the windows, the proofs, bytes and rows per block
const q = [];
const nq = 4;
for (let i = 0; i < nq; i++) {
  const ws = windows.slice(Math.floor(i * windows.length / nq), Math.floor((i + 1) * windows.length / nq));
  const nb = ws.reduce((a, w) => a + w.blocks, 0) || 1;
  const sum = (k) => ws.reduce((a, w) => a + w[k], 0);
  q.push({ part: i + 1, windows: ws.length, blocks: nb, proof_calls_per_block: +(sum('proof_calls') / nb).toFixed(2), proof_bytes_per_block: Math.round(sum('proof_bytes') / nb), bytes_per_block: Math.round(sum('bytes') / nb), calls_per_block: +(sum('calls') / nb).toFixed(2), posts_per_block: +(sum('posts') / nb).toFixed(2), requests_kept: sum('kept') + '/' + sum('req'), accounts_from_store: sum('acct_hit') + '/' + sum('acct'), slots_from_store: sum('slot_hit') + '/' + sum('slot'), rows_read_per_block: +(sum('get') / nb).toFixed(1), rows_written_per_block: +(sum('put') / nb).toFixed(1), row_bytes_written_per_block: Math.round(sum('put_bytes') / nb), table_full: sum('full') });
}
const st = r.status || {};
const ok = st.bad === 0 && st.ok >= blocks && st.fin_ok + st.fin_desc >= blocks && r.summary.rollbacks === 0 && st.height >= start + blocks - 1;
const out = { start, status: st, summary: r.summary, sqlite, warming: q, methods: Object.fromEntries(methods), windows: windows.length };
if (opt('--json')) fs.writeFileSync(opt('--json'), JSON.stringify({ ...out, per_window: windows, per_block: r.perBlock }, null, 1));
console.log(JSON.stringify(out, null, 1));
console.log('state: ' + (ok ? 'ok' : 'FAILED') + ', blocks ' + start + '..' + st.height + ', ok ' + st.ok + ' bad ' + st.bad + ' fin_ok ' + st.fin_ok + ', proofs per block ' + q.map((x) => x.proof_calls_per_block).join(' -> ') + ', store ' + (sqlite[6] ? sqlite[6].rows + ' rows ' + sqlite[6].bytes + ' B' : 'empty') + ', cpu ms/block median ' + r.summary.cpu_ms_per_block_median + ' p99 ' + r.summary.cpu_ms_per_block_p99);
process.exit(ok ? 0 : 1);
