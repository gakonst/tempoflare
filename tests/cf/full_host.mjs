// tests/cf/full_host.mjs: a node-only host for the full-state core
// (target/cf/full.wasm, scripts/cf-full-core.sh) whose pages are a real
// SQLite database (node:sqlite, the same pg table host/worker.js makes):
// every step in a transaction, committed at the core's pg_sync, rolled
// back (with the instance dropped) when the step trapped or wrote without
// it, as the Chain DO does. It pushes a TLSNAP02 snapshot in as "#snap"
// events (host/worker.js POST /_tf/snap), then feeds blocks through the
// "#lines" test feed, one block a step, and checks every blk line.
//
//   node tests/cf/full_host.mjs CORE.wasm [--db FILE] [--snap FILE[.gz]] [--chunk BYTES]
//       [--blocks FILE.rlp[.gz] | --lines FILE] [--restart-every N] [--dup] [--flip OFFSET] [--json FILE]
//       [--keep] [--live SECONDS [--every S] --cfg 'rpc=URL\npoll_ms=250\nrole=chain\n']
//
// --blocks: RLP blocks back to back (tempolang's mainnet_*.rlp vectors),
// each fed as "R <hex>"; --lines: vector lines (Z / R ...), a blank line
// between blocks. --restart-every N: a fresh instance over the same
// database every N steps (an eviction), --dup: every #snap chunk twice.
// Prints per-step CPU (ns in tf_step) for the import and per block, the
// rows and bytes per table and the database file's size. Exits 0 when the
// import ended ready with its root ok and every block's checks were ok.
import fs from 'node:fs';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const TF_IN_CAP = 4194304;
const EV_TICK = 1, EV_RPC = 4;
const A_REPLY = 4;
const args = process.argv.slice(2);
const corePath = args[0];
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const has = (k) => args.includes(k);

function memPages(b) {
  let p = 8;
  const uleb = () => { let r = 0, s = 0; for (;;) { const c = b[p++]; r += (c & 127) * 2 ** s; s += 7; if (!(c & 128)) return r; } };
  const name = () => { const n = uleb(); const s = b.subarray(p, p + n).toString(); p += n; return s; };
  while (p < b.length) {
    const id = b[p++]; const n = uleb(); const end = p + n;
    if (id === 2) {
      const k = uleb();
      for (let i = 0; i < k; i++) {
        const m = name(), f = name(); const kind = b[p++];
        if (kind === 0) uleb();
        else if (kind === 2) { const fl = b[p++]; const min = uleb(); const max = fl & 1 ? uleb() : null; if (m === 'tf' && f === 'memory') return { min, max }; }
        else throw new Error('import kind ' + kind);
      }
    }
    p = end;
  }
  throw new Error('no tf.memory import');
}

const dbPath = opt('--db', ':memory:');
if (dbPath !== ':memory:' && !has('--keep')) { try { fs.unlinkSync(dbPath); } catch {} }
const db = new DatabaseSync(dbPath);
db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF');
db.exec('CREATE TABLE IF NOT EXISTS pg (t INTEGER NOT NULL, k BLOB NOT NULL, v BLOB NOT NULL, PRIMARY KEY (t, k)) WITHOUT ROWID');
const qGet = db.prepare('SELECT v FROM pg WHERE t = ? AND k = ?');
const qPut = db.prepare('INSERT OR REPLACE INTO pg (t, k, v) VALUES (?, ?, ?)');
const qDel = db.prepare('DELETE FROM pg WHERE t = ? AND k = ?');
// tf.pg_seek's ordered reads (src-tl/cf/hist.tl): within a key prefix, the
// greatest key <= k, or the least key > k
const qSeekLe = db.prepare('SELECT k, v FROM pg WHERE t = ? AND k <= ? AND k >= ? ORDER BY k DESC LIMIT 1');
const qSeekGt = db.prepare('SELECT k, v FROM pg WHERE t = ? AND k > ? AND k < ? ORDER BY k LIMIT 1');
const qSeekGtAll = db.prepare('SELECT k, v FROM pg WHERE t = ? AND k > ? ORDER BY k LIMIT 1');
// the least byte string above every string that starts with pre (null: none)
function prefixEnd(pre) {
  const e = Uint8Array.from(pre);
  for (let i = e.length - 1; i >= 0; i--) if (e[i] !== 255) { e[i]++; return e.subarray(0, i + 1); }
  return null;
}

const bytes = fs.readFileSync(corePath);
const { min, max } = memPages(bytes);
if (min !== max) throw new Error('memory min != max');
const memory = new WebAssembly.Memory({ initial: min, maximum: max });
const mod = new WebAssembly.Module(bytes);
const m = { steps: 0, rollbacks: 0, boots: 0, gets: 0, puts: 0, dels: 0, putBytes: 0, logs: [] };
let x = null, u8 = null, st = null, initing = false;
const key = (kp, kl) => u8.slice(Number(kp), Number(kp) + Number(kl));
const imports = { tf: {
  memory,
  log: (p, n) => { const s = Buffer.from(u8.subarray(Number(p), Number(p) + Number(n))).toString(); m.logs.push(s); if (m.logs.length > 64) m.logs.shift(); if (has('--verbose')) process.stderr.write('log: ' + s + '\n'); return 0n; },
  now: () => BigInt(Date.now()) * 1000000n + (process.hrtime.bigint() % 1000000n),
  rand: (p, n) => { crypto.randomFillSync(u8, Number(p), Number(n)); return 0n; },
  halt: (c) => { throw new Error('halt ' + c); },
  pg_get: (t, kp, kl, vp, vc) => {
    if (!st && !initing) throw new Error('pg_get outside a step');
    m.gets++;
    const r = qGet.get(Number(t), key(kp, kl));
    if (!r) return -1n;
    const v = r.v;
    u8.set(v.length <= Number(vc) ? v : v.subarray(0, Number(vc)), Number(vp));
    return BigInt(v.length);
  },
  pg_put: (t, kp, kl, vp, vl) => {
    if (!st || st.synced) throw new Error('pg_put outside a step or after pg_sync');
    if (Number(vl) > 1048576) throw new Error('value over TF_VAL_CAP');
    st.wrote = true; m.puts++; m.putBytes += Number(vl) + Number(kl);
    qPut.run(Number(t), key(kp, kl), u8.slice(Number(vp), Number(vp) + Number(vl)));
    return 0n;
  },
  pg_del: (t, kp, kl) => {
    if (!st || st.synced) throw new Error('pg_del outside a step or after pg_sync');
    st.wrote = true; m.dels++;
    qDel.run(Number(t), key(kp, kl));
    return 0n;
  },
  pg_sync: () => { if (!st || st.synced) throw new Error('pg_sync twice or outside a step'); st.synced = true; return 0n; },
  pg_seek: (t, kp, kl, pl, dir, op, oc) => {
    if (!st && !initing) throw new Error('pg_seek outside a step');
    m.seeks = (m.seeks || 0) + 1;
    const k = key(kp, kl);
    const pre = k.subarray(0, Number(pl));
    let r;
    if (dir === 0n) r = qSeekLe.get(Number(t), k, pre);
    else { const hi = prefixEnd(pre); r = hi ? qSeekGt.get(Number(t), k, hi) : qSeekGtAll.get(Number(t), k); }
    if (!r) return -1n;
    const n = 4 + r.k.length + r.v.length;
    const b = Buffer.alloc(n);
    b.writeUInt32LE(r.k.length, 0); b.set(r.k, 4); b.set(r.v, 4 + r.k.length);
    u8.set(n <= Number(oc) ? b : b.subarray(0, Number(oc)), Number(op));
    return BigInt(n);
  },
} };

function boot() {
  new Uint8Array(memory.buffer).fill(0);
  const inst = new WebAssembly.Instance(mod, imports);
  x = inst.exports; u8 = new Uint8Array(memory.buffer);
  const cfg = Buffer.from(opt('--cfg', 'start=0\nrole=chain\n').replace(/\\n/g, '\n'));
  const ia = Number(x.tf_in());
  u8.set(cfg, ia);
  initing = true;
  db.exec('BEGIN');
  try { if (Number(x.tf_init(BigInt(ia), BigInt(cfg.length))) !== 0) throw new Error('tf_init'); }
  finally { initing = false; db.exec('ROLLBACK'); }
  m.boots++;
}

// One step in a transaction: {ok, reply, ns} or {ok: false, err}.
function step(kind, buf) {
  if (!x) boot();
  if (buf.length > TF_IN_CAP) throw new Error('event over TF_IN_CAP');
  u8.set(buf, Number(x.tf_in()));
  st = { wrote: false, synced: false };
  db.exec('BEGIN');
  const t0 = process.hrtime.bigint();
  const c0 = process.cpuUsage();
  let n, err = null;
  try { n = Number(x.tf_step(BigInt(kind), BigInt(buf.length))); if (st.wrote && !st.synced) err = 'wrote without pg_sync'; }
  catch (e) { err = String(e.message || e); }
  const cu = process.cpuUsage(c0);
  // the process's CPU time in the step (user + system), not wall time: the box is shared
  const ns = (cu.user + cu.system) * 1000;
  const wall = Number(process.hrtime.bigint() - t0);
  m.steps++;
  if (err) { db.exec('ROLLBACK'); st = null; x = null; m.rollbacks++; return { ok: false, err, ns }; }
  db.exec('COMMIT');
  st = null;
  const o = Number(x.tf_out());
  const out = Buffer.from(u8.subarray(o, o + n));
  let reply = null;
  for (let i = 0; i < n;) { const k = out.readUInt32LE(i), l = out.readUInt32LE(i + 4); if (k === A_REPLY) reply = out.subarray(i + 8, i + 8 + l).toString('latin1'); i += 8 + l; }
  return { ok: true, reply, ns };
}

// step() with the decoded actions (FETCH, ALARM) as well, for --live.
function stepActs(kind, buf) {
  if (!x) boot();
  u8.set(buf, Number(x.tf_in()));
  st = { wrote: false, synced: false };
  db.exec('BEGIN');
  const t0 = process.hrtime.bigint();
  const c0 = process.cpuUsage();
  let n, err = null;
  try { n = Number(x.tf_step(BigInt(kind), BigInt(buf.length))); if (st.wrote && !st.synced) err = 'wrote without pg_sync'; }
  catch (e) { err = String(e.message || e); }
  const cu = process.cpuUsage(c0);
  // the process's CPU time in the step (user + system), not wall time: the box is shared
  const ns = (cu.user + cu.system) * 1000;
  const wall = Number(process.hrtime.bigint() - t0);
  m.steps++;
  if (err) { db.exec('ROLLBACK'); st = null; x = null; m.rollbacks++; return { ok: false, err, ns }; }
  db.exec('COMMIT');
  st = null;
  const o = Number(x.tf_out());
  const out = Buffer.from(u8.subarray(o, o + n));
  const acts = [];
  for (let i = 0; i < n;) { const k = out.readUInt32LE(i), l = out.readUInt32LE(i + 4); acts.push({ kind: k, bytes: out.subarray(i + 8, i + 8 + l) }); i += 8 + l; }
  return { ok: true, acts, ns };
}

const q = (a, p) => { const s = [...a].sort((u, v) => u - v); return s.length ? s[Math.min(s.length - 1, Math.floor(p * s.length))] : null; };
const restartEvery = Number(opt('--restart-every', 0));
let sinceBoot = 0;
const maybeRestart = () => { if (restartEvery && ++sinceBoot >= restartEvery) { x = null; sinceBoot = 0; } };
const res = { core: corePath, memory_mib: min * 65536 / 1048576 };

// ---- the snapshot ----
const snapPath = opt('--snap');
if (snapPath) {
  let snap = fs.readFileSync(snapPath);
  if (snapPath.endsWith('.gz')) snap = zlib.gunzipSync(snap);
  // --flip OFFSET: one byte of the snapshot changed (a canary: the root check must refuse it)
  if (opt('--flip')) snap[Number(opt('--flip'))] ^= 1;
  const chunk = Number(opt('--chunk', TF_IN_CAP - 13));
  const ns = [];
  let off = 0, last = null, sends = 0;
  const t0 = Date.now();
  const puts0 = m.puts;
  for (let fuel = 0; off < snap.length && fuel < 1e7; fuel++) {
    const n = Math.min(chunk, snap.length - off);
    const ev = Buffer.alloc(13 + n);
    ev.write('#snap', 0, 'latin1');
    ev.writeBigUInt64LE(BigInt(off), 5);
    snap.copy(ev, 13, off, off + n);
    const reps = has('--dup') ? 2 : 1;
    for (let r = 0; r < reps; r++) {
      const s = step(EV_RPC, ev);
      sends++;
      if (!s.ok) { console.error('snap step at ' + off + ' rolled back: ' + s.err + ' ' + m.logs.slice(-3).join(' | ')); process.exit(1); }
      ns.push(s.ns);
      last = JSON.parse(s.reply);
      maybeRestart();
    }
    if (last.phase === 3) { console.error('snapshot refused: ' + JSON.stringify(last)); process.exit(1); }
    if (last.next <= off) { console.error('no progress at ' + off + ': ' + JSON.stringify(last)); process.exit(1); }
    off = last.next;
    if (has('--progress') && sends % 20 === 0) process.stderr.write('snap ' + off + ' / ' + snap.length + ' ' + JSON.stringify(last) + '\n');
  }
  const cpu = ns.reduce((a, b) => a + b, 0);
  res.snapshot = { ...last, bytes: snap.length, events: sends, wall_s: (Date.now() - t0) / 1000, cpu_s: cpu / 1e9, cpu_ms_per_mib: +(cpu / 1e6 / (snap.length / 1048576)).toFixed(1), step_cpu_ms_median: +(q(ns, 0.5) / 1e6).toFixed(1), step_cpu_ms_max: +(Math.max(...ns) / 1e6).toFixed(1), rows_written: m.puts - puts0 };
  console.error('snapshot: ' + JSON.stringify(res.snapshot));
  if (last.phase !== 2) { console.error('snapshot import did not end ready'); process.exit(1); }
}

// ---- blocks ----
function rlpBlocks(b) {
  const out = [];
  for (let o = 0; o < b.length;) {
    const c = b[o];
    let hl, l;
    if (c >= 0xf8) { const ll = c - 0xf7; l = 0; for (let i = 0; i < ll; i++) l = l * 256 + b[o + 1 + i]; hl = 1 + ll; }
    else if (c >= 0xc0) { l = c - 0xc0; hl = 1; }
    else throw new Error('not an RLP list at ' + o);
    out.push(['R ' + b.subarray(o, o + hl + l).toString('hex')]);
    o += hl + l;
  }
  return out;
}
let blocks = [];
if (opt('--blocks')) { let b = fs.readFileSync(opt('--blocks')); if (opt('--blocks').endsWith('.gz')) b = zlib.gunzipSync(b); blocks = rlpBlocks(b); }
if (opt('--lines')) { let b = fs.readFileSync(opt('--lines')); if (opt('--lines').endsWith('.gz')) b = zlib.gunzipSync(b); blocks = b.toString().split('\n\n').map((s) => s.split('\n').filter(Boolean)).filter((a) => a.length); }
const nmax = Number(opt('--max', blocks.length));
// --defer K: blocks fed as "#linesd" (the core commits only when its
// write-back table asks), every K-th as "#lines" (a commit); after a
// restart the feed goes back to the core's committed head + 1, as an
// ingest does (blocks not committed are executed again).
const defer = Number(opt('--defer', 0));
const headOf = () => { const s = step(EV_RPC, Buffer.from('{"jsonrpc":"2.0","id":1,"method":"tf_state","params":[]}')); return JSON.parse(s.reply).result; };
const base = blocks.length && defer ? headOf().block : 0;
let replays = 0;
const bns = [];
let ok = 0, bad = 0, fin = {}, first = null, lastLine = null;
const puts0 = m.puts, gets0 = m.gets;
for (let bi = 0, fuel = 0; bi < Math.min(nmax, blocks.length) && fuel < 1e6; fuel++) {
  // --per N: N blocks a step (an ingest catching up feeds several)
  const per = Math.max(1, Number(opt('--per', 1)));
  const blk = blocks.slice(bi, bi + per).flat();
  if (defer && x === null) { const h = headOf().head; if (h - base < bi + 1) { replays += bi - (h - base); bi = h - base; continue; } }
  const nb = Math.min(per, blocks.length - bi);
  const tag = defer && Math.floor((bi + nb) / defer) === Math.floor(bi / defer) ? '#linesd\n' : '#lines\n';
  const s = step(EV_RPC, Buffer.from(tag + blk.join('\n') + '\n', 'latin1'));
  bi += nb;
  if (!s.ok) { console.error('block step rolled back: ' + s.err + ' ' + m.logs.slice(-3).join(' | ')); bad++; break; }
  bns.push(s.ns);
  const bl = (s.reply || '').split('\n').filter((l) => l.startsWith('blk '));
  if (bl.length !== nb) { console.error('expected ' + nb + ' blk lines: ' + (s.reply || '').slice(0, 400)); bad++; break; }
  for (const line of bl) {
  lastLine = line;
  const kv = Object.fromEntries(line.split(' ').filter((w) => w.includes('=')).map((w) => w.split('=')));
  const checks = ['hdr', 'body', 'txroot', 'senders', 'exec', 'gas', 'rcpt', 'bloom', 'state'];
  const good = checks.every((k) => kv[k] === 'ok');
  fin[kv.fin] = (fin[kv.fin] || 0) + 1;
  if (first === null) first = line.split(' ')[1];
  if (good) ok++; else { bad++; console.error('bad block: ' + line); }
  }
  if (bad && !has('--keep-going')) break;
  maybeRestart();
}
if (blocks.length) {
  const cpu = bns.reduce((a, b) => a + b, 0);
  res.blocks = { fed: bns.length, replayed: replays, ok, bad, fin, first, last: lastLine, cpu_ms_per_step_median: +(q(bns, 0.5) / 1e6).toFixed(2), cpu_ms_per_step_p99: +(q(bns, 0.99) / 1e6).toFixed(2), cpu_ms_total: +(cpu / 1e6).toFixed(1), cpu_ms_per_block_avg: +(cpu / 1e6 / Math.max(1, ok)).toFixed(2), rows_written_per_block: +((m.puts - puts0) / Math.max(1, ok)).toFixed(1), rows_read_per_block: +((m.gets - gets0) / Math.max(1, ok)).toFixed(1) };
  console.error('blocks: ' + JSON.stringify(res.blocks));
}
// ---- --live S: the host's alarm loop against the upstream for S seconds ----
// TICK at each ALARM the core asked for, its FETCHes performed for real
// (at most 16 in flight), each answer a FETCHED step; per-step CPU and
// tf_status (the ingest's) every --every seconds and at the end.
if (opt('--live')) {
  const until = Date.now() + 1000 * Number(opt('--live'));
  const every = 1000 * Number(opt('--every', 60));
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  let nextTick = Date.now(), inflight = 0;
  const ready = [];
  const live = { ticks: 0, fetched: 0, fetch_err: 0, bytes_down: 0, calls: 0, step_ns: [], rollbacks0: m.rollbacks };
  const act = (r) => {
    if (!r.ok) { console.error('live step rolled back: ' + r.err + ' | ' + m.logs.slice(-3).join(' | ')); return; }
    live.step_ns.push(r.ns);
    for (const a of r.acts || []) {
      if (a.kind === 5) { nextTick = Number(a.bytes.readBigUInt64LE(0) / 1000000n); }
      else if (a.kind === 1) {
        const z = a.bytes.indexOf(0);
        const url = a.bytes.subarray(0, z), body = a.bytes.subarray(z + 1);
        if (inflight >= 16) continue;
        inflight++;
        const u = url.toString('latin1');
        live.calls += (body.toString('latin1').match(/"method"/g) || []).length || 1;
        fetch(u.split('#')[0], body.length ? { method: 'POST', headers: { 'content-type': 'application/json' }, body } : {}).then(async (res) => {
          const b = Buffer.from(await res.arrayBuffer());
          return [res.status, b];
        }, () => [0, Buffer.alloc(0)]).then(([status, b]) => {
          inflight--;
          if (b.length + 8 + url.length > TF_IN_CAP) { status = 1; b = Buffer.alloc(0); }
          if (status !== 200) live.fetch_err++;
          live.bytes_down += b.length;
          const ev = Buffer.alloc(8 + url.length + b.length);
          ev.writeUInt32LE(status, 0); ev.writeUInt32LE(url.length, 4); url.copy(ev, 8); b.copy(ev, 8 + url.length);
          ready.push(ev);
        });
      }
    }
  };
  const status = () => { const s = step(EV_RPC, Buffer.from('{"jsonrpc":"2.0","id":1,"method":"tf_status","params":[]}')); try { return JSON.parse(s.reply).result; } catch { return s.reply; } };
  let lastReport = Date.now();
  for (let fuel = 0; Date.now() < until && fuel < 1e8; fuel++) {
    while (ready.length) { live.fetched++; act(stepActs(2, ready.shift())); }
    if (Date.now() >= nextTick) { live.ticks++; const ev = Buffer.alloc(8); ev.writeBigUInt64LE(BigInt(Date.now()) * 1000000n); nextTick = Date.now() + 2000; act(stepActs(EV_TICK, ev)); }
    if (Date.now() - lastReport >= every) { lastReport = Date.now(); console.error('live ' + new Date().toISOString() + ' ' + JSON.stringify(status())); }
    await sleep(ready.length ? 0 : 5);
  }
  const ns = live.step_ns;
  res.live = { seconds: Number(opt('--live')), ticks: live.ticks, fetched: live.fetched, fetch_err: live.fetch_err, calls: live.calls, bytes_down: live.bytes_down, rollbacks: m.rollbacks - live.rollbacks0, step_cpu_ms_median: +(q(ns, 0.5) / 1e6).toFixed(2), step_cpu_ms_p99: +(q(ns, 0.99) / 1e6).toFixed(2), step_cpu_ms_max: +(Math.max(0, ...ns) / 1e6).toFixed(1), cpu_s: +(ns.reduce((a, b) => a + b, 0) / 1e9).toFixed(2), status: status() };
  console.error('live: ' + JSON.stringify(res.live));
}

// --reqs FILE --rpc-out FILE [--rpc-restart]: each request (one
// {method, params} a line, tests/cf/rpc_compare.mjs gen) as its own RPC step
// after the blocks, its reply an "rpc <json>" line of FILE; --rpc-restart
// sends them to a fresh instance over the same database.
if (opt('--reqs')) {
  if (has('--rpc-restart')) x = null;
  const out = [];
  const ns = [];
  let id = 0, rb = 0;
  for (const l of fs.readFileSync(opt('--reqs'), 'utf8').split('\n').filter(Boolean)) {
    const q = JSON.parse(l);
    const s2 = step(EV_RPC, Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: ++id, method: q.method, params: q.params })));
    if (!s2.ok) { rb++; out.push('rpc {"jsonrpc":"2.0","id":' + id + ',"error":{"code":-1,"message":"rolled back"}}'); continue; }
    ns.push(s2.ns);
    out.push('rpc ' + (s2.reply || '{"error":{"code":-2}}'));
  }
  fs.writeFileSync(opt('--rpc-out'), out.join('\n') + '\n');
  res.rpc = { requests: id, rollbacks: rb, cpu_ms_median: +(q(ns, 0.5) / 1e6).toFixed(3), cpu_ms_p99: +(q(ns, 0.99) / 1e6).toFixed(3), cpu_ms_max: +(Math.max(0, ...ns) / 1e6).toFixed(2) };
  console.error('rpc: ' + JSON.stringify(res.rpc));
}
const mem = step(EV_RPC, Buffer.from('#mem'));
if (mem.ok && mem.reply) { const [h, a] = mem.reply.split(' ').map(Number); res.mem = { heap_next: h, arena_next: a, declared: min * 65536 }; }
const stt = step(EV_RPC, Buffer.from('{"jsonrpc":"2.0","id":1,"method":"tf_state","params":[]}'));
if (stt.ok && stt.reply) res.state = JSON.parse(stt.reply).result;
res.sqlite = db.prepare('SELECT t, COUNT(*) AS rows, SUM(length(k) + length(v)) AS bytes FROM pg GROUP BY t').all();
db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
if (dbPath !== ':memory:') res.db_file_bytes = fs.statSync(dbPath).size;
res.host = { steps: m.steps, rollbacks: m.rollbacks, boots: m.boots };
if (opt('--json')) fs.writeFileSync(opt('--json'), JSON.stringify(res, null, 1));
console.log(JSON.stringify(res));
const pass = (!snapPath || res.snapshot.phase === 2) && bad === 0 && ok === Math.min(nmax, blocks.length) + replays && (!res.live || res.live.rollbacks === 0);
console.log('full_host: ' + (pass ? 'ok' : 'FAILED') + (blocks.length ? ', blocks ' + ok + ' ok ' + bad + ' bad' : ''));
process.exit(pass ? 0 : 1);
