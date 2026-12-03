// Measures what decides the stateful node's commit and storage design
// (docs/DESIGN-stateful.md), node built-ins only:
//
//   node tests/cf/stateful_bench.mjs fetch [blocks=600]   per-block write sets of the last
//        blocks of https://rpc.tempo.xyz (debug_traceBlockByNumber, prestateTracer diffMode)
//        and trie depths (eth_getProof, one call per written contract), rate-limited, into
//        target/cf/stateful/{diffs.jsonl,depths.json}
//   node tests/cf/stateful_bench.mjs rows                 rows written per block when a commit
//        holds W = 1, 8, 64, 512 blocks (rows deduplicated within a commit)
//   node tests/cf/stateful_bench.mjs sql                  the same write sets committed in
//        workerd (wrangler dev, local DO SQLite): one transactionSync per W blocks, or a
//        journal row per block applied every C blocks; and DO SQLite bytes per row
//
// Local workerd is not production. Write sets come from the tracer, so system writes
// (the EIP-2935 history slot) are added by hand, one slot a block. Trie rows are modelled:
// a key's branch rows are the prefixes of its hashed key up to its proof length - 1, with
// sha256 standing in for keccak (any random function gives the same sharing of prefixes).
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, appendFileSync, existsSync } from 'node:fs';

const root = new URL('../..', import.meta.url).pathname;
const dir = root + 'target/cf/stateful/';
mkdirSync(dir, { recursive: true });
const RPC = process.env.RPC || 'https://rpc.tempo.xyz';
const HIST = '0x0000f90827f1c53a10cb7a02335b175320002935';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const median = (xs) => [...xs].sort((a, b) => a - b)[xs.length >> 1];
const H = (s) => createHash('sha256').update(s).digest('hex');

async function post(body) {
  for (let a = 0; a < 8; a++) {
    try {
      const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
      if (r.status === 429 || r.status >= 500) { await sleep(1000 << a); continue; }
      return await r.json();
    } catch { await sleep(1000 << a); }
  }
  throw new Error('upstream gave up');
}

async function fetchCmd(n) {
  const head = parseInt((await post({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] })).result, 16);
  const start = head - n - 50;
  const out = dir + 'diffs.jsonl';
  writeFileSync(out, '');
  for (let b = start; b < start + n; b += 10) { // 10 traces (40 rate units) a POST, one POST every 2.5 s
    const xs = [];
    for (let x = b; x < Math.min(b + 10, start + n); x++) xs.push(x);
    const res = await post(xs.flatMap((x) => [
      { jsonrpc: '2.0', id: x, method: 'debug_traceBlockByNumber', params: ['0x' + x.toString(16), { tracer: 'prestateTracer', tracerConfig: { diffMode: true } }] },
      { jsonrpc: '2.0', id: -x, method: 'eth_getBlockByNumber', params: ['0x' + x.toString(16), false] }]));
    const by = new Map(res.map((r) => [r.id, r]));
    for (const x of xs) {
      const r = by.get(x);
      if (!r || !r.result) { console.error('trace failed', x, r && r.error); continue; }
      const acc = {};
      for (const t of r.result) {
        const d = t.result || t, pre = d.pre || {}, post_ = d.post || {};
        for (const a of new Set([...Object.keys(pre), ...Object.keys(post_)])) {
          const e = (acc[a.toLowerCase()] ||= { s: new Set(), c: 0 });
          for (const k of new Set([...Object.keys(pre[a]?.storage || {}), ...Object.keys(post_[a]?.storage || {})])) e.s.add(k);
          if (post_[a]?.code) e.c = 1;
        }
      }
      const a = Object.fromEntries(Object.entries(acc).map(([k, e]) => [k, { s: [...e.s].sort(), c: e.c }]));
      appendFileSync(out, JSON.stringify({ n: x, txs: r.result.length, a }) + '\n');
    }
    await sleep(2500);
  }
  const rows = readFileSync(out, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const last = Math.max(...rows.map((r) => r.n));
  const slots = new Map(), accts = new Set();
  for (const r of rows) for (const [a, v] of Object.entries(r.a)) { accts.add(a); if (v.s.length) { if (!slots.has(a)) slots.set(a, new Set()); for (const s of v.s) slots.get(a).add(s); } }
  const targets = [...slots].map(([a, s]) => [a, [...s].sort().slice(0, 8)]).concat([...accts].filter((a) => !slots.has(a)).sort().slice(0, 40).map((a) => [a, []]));
  const proofs = {};
  for (let i = 0; i < targets.length; i += 10) {
    const ch = targets.slice(i, i + 10);
    const res = await post(ch.map(([a, s], j) => ({ jsonrpc: '2.0', id: j, method: 'eth_getProof', params: [a, s, '0x' + last.toString(16)] })));
    for (const r of res) if (r.result) proofs[ch[r.id][0]] = { acct: r.result.accountProof.length, st: r.result.storageProof.map((x) => x.proof.length) };
    await sleep(3000);
  }
  writeFileSync(dir + 'depths.json', JSON.stringify({ block: last, proofs }));
  console.log('fetched', rows.length, 'blocks', rows[0].n, '..', last, 'and', Object.keys(proofs).length, 'proofs');
}

function writeSets() {
  const rows = readFileSync(dir + 'diffs.jsonl', 'utf8').trim().split('\n').map((l) => JSON.parse(l)).sort((x, y) => x.n - y.n);
  const P = JSON.parse(readFileSync(dir + 'depths.json', 'utf8')).proofs;
  const adepth = median(Object.values(P).map((v) => v.acct));
  const sdep = new Map(Object.entries(P).filter(([, v]) => v.st.length).map(([a, v]) => [a, median(v.st)]));
  const smed = median([...sdep.values()]);
  const blocks = rows.map((r) => {
    const A = new Set(), S = new Set(), N = new Set();
    const acc = { ...r.a };
    acc[HIST] = { s: [...(acc[HIST]?.s || []), '0x' + ((r.n - 1) % 8191).toString(16)] };
    for (const [a, v] of Object.entries(acc)) {
      A.add(a);
      const ha = H(a);
      for (let k = 0; k < Math.max(1, adepth - 1); k++) N.add('acct|' + ha.slice(0, k));
      const d = sdep.get(a) ?? smed;
      for (const s of v.s) {
        S.add(a + '|' + s);
        const hs = H(a + s);
        for (let k = 0; k < Math.max(1, d - 1); k++) N.add(a + '|' + hs.slice(0, k));
      }
    }
    return [A, S, N];
  });
  return { rows, blocks, adepth, smed };
}

function rowsCmd() {
  const { rows, blocks, adepth, smed } = writeSets();
  const txs = rows.map((r) => r.txs);
  console.log('blocks', rows.length, rows[0].n + '..' + rows[rows.length - 1].n, 'txs/block mean', (txs.reduce((a, b) => a + b, 0) / txs.length).toFixed(2), 'account proof depth', adepth, 'storage proof depth median', smed);
  for (const W of [1, 8, 64, 512]) {
    let a = 0, s = 0, n = 0, c = 0;
    for (let i = 0; i < blocks.length; i += W) {
      const ch = blocks.slice(i, i + W);
      a += new Set(ch.flatMap((b) => [...b[0]])).size;
      s += new Set(ch.flatMap((b) => [...b[1]])).size;
      n += new Set(ch.flatMap((b) => [...b[2]])).size;
      c++;
    }
    const L = blocks.length;
    console.log(('W=' + W).padEnd(6), 'rows written a block: accounts', (a / L).toFixed(2), 'slots', (s / L).toFixed(2), 'trie', (n / L).toFixed(2), 'head', (c / L).toFixed(4), 'total', ((a + s + n + c) / L).toFixed(2), '| a month at 160,000 blocks a day', ((a + s + n + c) / L * 4.8).toFixed(1) + 'M');
  }
}

const WORKER = String.raw`
import { DurableObject } from 'cloudflare:workers';
const KL = [0, 32, 68, 32, 40, 4];
function key(t, id, kl) { const k = new Uint8Array(kl); let x = id >>> 0; for (let i = 0; i < kl; i++) { x = (Math.imul(x ^ (x >>> 15), 2246822507) + i) >>> 0; k[i] = x & 255; } k[0] = t; k[1] = id & 255; k[2] = (id >>> 8) & 255; k[3] = (id >>> 16) & 255; k[4] = (id >>> 24) & 255; k[5] = Math.floor(id / 4294967296) & 255; return k; }
export class B extends DurableObject {
  constructor(ctx, env) { super(ctx, env); this.sql = ctx.storage.sql; this.seq = 0;
    this.sql.exec('CREATE TABLE IF NOT EXISTS pg (t INTEGER NOT NULL, k BLOB NOT NULL, v BLOB NOT NULL, PRIMARY KEY (t, k)) WITHOUT ROWID');
    this.sql.exec('CREATE TABLE IF NOT EXISTS jr (seq INTEGER PRIMARY KEY, d BLOB NOT NULL)'); }
  put(t, id, vl, st) { const c = this.sql.exec('INSERT OR REPLACE INTO pg (t, k, v) VALUES (?, ?, ?)', t, key(t, id, KL[t]), new Uint8Array(vl).fill(7).buffer); c.toArray(); st.w += c.rowsWritten; }
  async fetch(req) {
    const u = new URL(req.url), q = (k, d) => Number(u.searchParams.get(k) ?? d), mode = u.searchParams.get('mode'), st = { w: 0, txns: 0 };
    if (mode === 'fill') {
      const t = q('t'), n = q('n'), vl = q('vl'), base = q('base', 0);
      for (let i = 0; i < n; i += 10000) this.ctx.storage.transactionSync(() => { for (let j = i; j < Math.min(n, i + 10000); j++) this.put(t, base + j, vl, st); });
      return Response.json({ ...st, size: this.ctx.storage.sql.databaseSize });
    }
    const blocks = (await req.json()).blocks, W = q('w', 1), C = q('c', 64);
    if (mode === 'dry') return Response.json({ blocks: blocks.length });
    const union = (bs) => { const m = new Map(); for (const b of bs) for (const r of b) m.set(r[0] * 1e12 + r[1], r); return m.values(); };
    if (mode === 'window') {
      for (let b = 0; b < blocks.length; b += W) {
        const rs = union(blocks.slice(b, b + W));
        this.ctx.storage.transactionSync(() => { for (const r of rs) this.put(r[0], r[1], r[2], st); this.put(5, 0, 48, st); }); st.txns++;
      }
    } else if (mode === 'journal') {
      let from = 0;
      for (let b = 0; b < blocks.length; b++) {
        let bytes = 0; for (const r of blocks[b]) bytes += 12 + KL[r[0]] + r[2];
        const s = ++this.seq, d = new Uint8Array(bytes).fill(3);
        this.ctx.storage.transactionSync(() => { const c = this.sql.exec('INSERT INTO jr (seq, d) VALUES (?, ?)', s, d.buffer); c.toArray(); st.w += c.rowsWritten; }); st.txns++;
        if (b + 1 - from === C || b === blocks.length - 1) {
          const rs = union(blocks.slice(from, b + 1)); from = b + 1;
          this.ctx.storage.transactionSync(() => { for (const r of rs) this.put(r[0], r[1], r[2], st); this.put(5, 0, 48, st); const c = this.sql.exec('DELETE FROM jr WHERE seq <= ?', s); c.toArray(); st.w += c.rowsWritten; }); st.txns++;
        }
      }
    }
    return Response.json(st);
  }
}
export default { async fetch(req, env) { return env.B.get(env.B.idFromName(new URL(req.url).searchParams.get('o') || 'b')).fetch(req); } };
`;

async function sqlCmd() {
  const { blocks } = writeSets();
  const rid = (s) => parseInt(H(s).slice(0, 10), 16);
  const body = JSON.stringify({ blocks: blocks.map(([A, S, N]) => [...[...A].map((x) => [1, rid('a' + x), 152]), ...[...S].map((x) => [2, rid('s' + x), 32]), ...[...N].map((x) => [4, rid('n' + x), 364])]) });
  const app = dir + 'app/';
  mkdirSync(app, { recursive: true });
  writeFileSync(app + 'worker.js', WORKER);
  writeFileSync(app + 'wrangler.toml', 'name = "stateful-bench"\nmain = "worker.js"\ncompatibility_date = "2025-11-01"\n[[durable_objects.bindings]]\nname = "B"\nclass_name = "B"\n[[migrations]]\ntag = "v1"\nnew_sqlite_classes = ["B"]\n');
  const PORT = Number(process.env.PORT || 8852), base = 'http://127.0.0.1:' + PORT;
  const state = dir + 'state-' + Date.now();
  const dev = spawn('npx', ['--yes', 'wrangler@4.169.1', 'dev', '--config', app + 'wrangler.toml', '--ip', '127.0.0.1', '--port', String(PORT), '--persist-to', state, '--show-interactive-dev-session=false', '--log-level', 'warn'],
    { detached: true, stdio: 'ignore', env: { ...process.env, WRANGLER_SEND_METRICS: 'false', NO_PROXY: '127.0.0.1,localhost' } });
  try {
    for (let i = 0; ; i++) { try { await fetch(base + '/?mode=fill&t=1&n=0&vl=0&o=up'); break; } catch { if (i > 600) throw new Error('wrangler dev did not start'); await sleep(100); } }
    const run = async (q) => { const t = performance.now(); const r = await fetch(base + '/?' + q, { method: 'POST', body }); const j = await r.json(); return [performance.now() - t, j]; };
    const modes = [['dry', 'mode=dry'], ['W=1', 'mode=window&w=1'], ['W=8', 'mode=window&w=8'], ['W=64', 'mode=window&w=64'], ['W=512', 'mode=window&w=512'], ['J C=64', 'mode=journal&c=64'], ['J C=512', 'mode=journal&c=512']];
    const res = {};
    for (let rep = 0; rep < 5; rep++) for (const [n, q] of modes) (res[n] ||= []).push(await run(q + '&o=' + encodeURIComponent(n) + rep));
    if (process.env.VERBOSE) console.error(JSON.stringify(Object.fromEntries(Object.entries(res).map(([k, v]) => [k, v.map((x) => Math.round(x[0]))]))));
    const z = median(res.dry.map((x) => x[0]));
    console.log('commit ' + blocks.length + ' blocks of real write sets (local workerd; median of 5, minus a request that parses the same body):');
    for (const [n] of modes.slice(1)) {
      const ms = median(res[n].map((x) => x[0])), j = res[n][0][1];
      console.log(n.padEnd(8), ((ms - z) * 1000 / blocks.length).toFixed(0).padStart(6) + ' us a block', ' rows written', j.w, '(' + (j.w / blocks.length).toFixed(2) + ' a block)', ' transactions', j.txns);
    }
    console.log('DO SQLite bytes a row (databaseSize after 100,000 more rows, one transactionSync per 10,000):');
    for (const [name, t, vl] of [['slot, 68 B key, 32 B value', 2, 32], ['slot, 68 B key, 8 B value', 2, 8], ['account, 32 B key, 152 B value', 1, 152], ['trie row, 40 B key, 364 B value', 4, 364]]) {
      const o = 'size' + t + '-' + vl;
      const a = await (await fetch(base + '/?mode=fill&o=' + o + '&t=' + t + '&n=100000&vl=' + vl + '&base=0')).json();
      const t0 = performance.now();
      const b = await (await fetch(base + '/?mode=fill&o=' + o + '&t=' + t + '&n=100000&vl=' + vl + '&base=100000')).json();
      console.log(name.padEnd(34), ((b.size - a.size) / 100000).toFixed(1) + ' B', ' import', ((performance.now() - t0) / 100).toFixed(1) + ' us a row');
    }
  } finally {
    try { process.kill(-dev.pid, 'SIGTERM'); } catch {}
    await sleep(1000);
    try { process.kill(-dev.pid, 'SIGKILL'); } catch {}
  }
}

const cmd = process.argv[2];
if (cmd === 'fetch') await fetchCmd(Number(process.argv[3] || 600));
else if (cmd === 'rows') rowsCmd();
else if (cmd === 'sql') await sqlCmd();
else { console.error('usage: node tests/cf/stateful_bench.mjs fetch [blocks] | rows | sql'); process.exit(2); }
