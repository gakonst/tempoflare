// tests/cf/replay.mjs: the follower core (target/cf/follow.wasm) against the
// x86 reference, offline. Node built-ins only.
//
// A fixture directory (tests/cf/fixtures/mainnet-<first>-<n>/) holds what
// tempolang's x86 stateless witness follower saw and printed on a window of
// finalized mainnet blocks: calls.jsonl(.gz) (every JSON-RPC call its fetcher
// made, {method, params, response}), vectors.txt(.gz) (the vector lines the
// fetcher fed it) and follow.out (its blk lines and summary).
//
//   node tests/cf/replay.mjs CORE.wasm FIXTURE --lines
//       vectors.txt through the core's test feed: its blk lines must equal
//       follow.out's (the follower alone, x86 against wasm)
//   node tests/cf/replay.mjs CORE.wasm FIXTURE [--scenario NAME] [--seed S]
//       the core as the Chain DO runs it, its FETCHes answered from
//       calls.jsonl with no network: every committed blk line must equal
//       follow.out's up to us= (block hash, so state root, receipts root,
//       bloom and gas, and every verdict: exec, gas, rcpt, bloom, state, fin)
//       and tf_status must agree (height, hash, ok, bad 0, fin_ok, txs)
//   node tests/cf/replay.mjs CORE.wasm FIXTURE --dst [--seeds K]
//       every named scenario, then K seeds of all adversities together
//
// The host is a deterministic simulation of host/worker.js's Chain DO: one
// step at a time, each a transaction (writes land at pg_sync and only if the
// step returns; a rolled-back step's actions never run and the instance is
// rebuilt over the pages), at most 16 FETCHes in flight (more are dropped),
// ALARM as the next TICK on a virtual clock (now() and TICK's ns; it jumps to
// the next alarm when nothing is ready, so the core's 20 s fetch retry costs
// nothing), rand() from the seed. Adversities (README.md, "Actions are at
// most once"): FETCHED twice, out of order or held back, a FETCH lost,
// upstream 429, 502 or status 0, 413 over 100 calls, a step trapped at
// pg_sync (rollback), the instance rebuilt between steps (reboot: in-flight
// answers still land) or evicted (in-flight answers lost).
//
// Upstream: rpc.tempo.xyz as recorded. A batch is split per call and each
// call answered by (method, params) with its own id; eth_getProof also by
// account, block and any subset of the recorded slots (its answer is a pure
// function of those); "finalized" is pinned to the fixture's last block, so
// the core follows exactly the recorded window. A call not in the recording
// gets -32001 "not recorded" and fails the run.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const TF_IN_CAP = 4194304;
const EV_TICK = 1, EV_FETCHED = 2, EV_RPC = 4;
const ACT_FETCH = 1, ACT_REPLY = 4, ACT_ALARM = 5;
const FETCH_MAX = 16, BATCH_MAX = 100, BURST = 240;
const T0 = 1796160733000000000n; // virtual ns at boot (the recording's wall time)

// ---- the fixture ----

const readMaybeGz = (p) => {
  if (fs.existsSync(p)) return fs.readFileSync(p);
  if (fs.existsSync(p + '.gz')) return zlib.gunzipSync(fs.readFileSync(p + '.gz'));
  throw new Error('missing ' + p + '(.gz)');
};
const isQty = (s) => typeof s === 'string' && /^0x[0-9a-fA-F]{1,16}$/.test(s);
const qty = (s) => '0x' + BigInt(s).toString(16);
const slot32 = (s) => '0x' + BigInt(s).toString(16).padStart(64, '0');
// canonical JSON: sorted keys, 0x strings lowercased, quantities without leading zeros
const canon = (v) => {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  if (typeof v === 'string' && v.startsWith('0x')) return JSON.stringify(isQty(v) ? qty(v) : v.toLowerCase());
  return JSON.stringify(v);
};

export function loadFixture(dir) {
  const calls = readMaybeGz(path.join(dir, 'calls.jsonl')).toString().split('\n').filter(Boolean).map((l) => JSON.parse(l));
  const exact = new Map();
  const proofs = new Map(); // addr|block -> {base, slots: Map(slot32 -> entry)}
  for (const c of calls) {
    exact.set(c.method + canon(c.params), c.response);
    if (c.method === 'eth_getProof' && c.response.result) {
      const [a, , b] = c.params;
      const k = a.toLowerCase() + '|' + qty(b);
      const { storageProof, ...base } = c.response.result;
      if (!proofs.has(k)) proofs.set(k, { base, slots: new Map() });
      for (const e of storageProof) proofs.get(k).slots.set(slot32(e.key), e);
    }
  }
  const out = fs.readFileSync(path.join(dir, 'follow.out')).toString().split('\n');
  const blk = out.filter((l) => l.startsWith('blk '));
  const nums = blk.map((l) => Number(l.split(' ')[1]));
  const first = nums[0], last = nums[nums.length - 1];
  const lastHdr = exact.get('eth_getBlockByNumber' + canon([qty(last), false]));
  if (!lastHdr) throw new Error('fixture lacks eth_getBlockByNumber(' + last + ', false)');
  return { dir, calls, exact, proofs, blk, first, last, lastHdr, out };
}

// One call answered from the recording, with the call's id, or null; how in
// how.kind (exact, finalized, subset), the recorded call in how.key.
function answerCall(fx, q, how = {}) {
  const m = q.method, p = q.params || [];
  how.key = m + canon(p);
  how.kind = 'exact';
  // the finalized head is the window's last block (the recording's own was later)
  const fin = m === 'eth_getBlockByNumber' && p[0] === 'finalized';
  let r = fin ? null : fx.exact.get(how.key);
  if (!r) how.kind = m === 'eth_getProof' ? 'subset' : 'finalized';
  if (fin) r = fx.exact.get(m + canon([qty(fx.last), !!p[1]])) || null;
  if (!r && m === 'eth_blockNumber') r = { jsonrpc: '2.0', id: 1, result: qty(fx.last) };
  if (!r && m === 'eth_getProof' && p.length === 3) {
    const e = fx.proofs.get(String(p[0]).toLowerCase() + '|' + qty(p[2]));
    if (e) {
      const sp = [];
      let miss = false;
      for (const s of p[1]) { const x = e.slots.get(slot32(s)); if (!x) { miss = true; break; } sp.push(x); }
      if (!miss) r = { jsonrpc: '2.0', id: 1, result: { ...e.base, storageProof: sp } };
    }
  }
  if (!r) return null;
  return { ...r, id: q.id === undefined ? null : q.id };
}

// A call about a block past the fixture's last (the core plans a window of
// up to 8 blocks in the same batch as the finalized head it caps it with):
// eth_getBlockByNumber and consensus_getFinalization null, debug_* an error.
function beyond(fx, q) {
  const p = q.params || [];
  let n = null;
  if (q.method === 'consensus_getFinalization' && p[0] && p[0].height !== undefined) n = Number(p[0].height);
  else if (/^(eth_getBlockByNumber|debug_getRawBlock|debug_traceBlockByNumber)$/.test(q.method) && isQty(p[0])) n = Number(BigInt(p[0]));
  if (n === null || n <= fx.last) return null;
  const id = q.id === undefined ? null : q.id;
  if (q.method.startsWith('debug_')) return { jsonrpc: '2.0', id, error: { code: -32001, message: 'block not found' } };
  return { jsonrpc: '2.0', id, result: null };
}

// ---- the core ----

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

// compiled once per path; the memory is shared by every run (zeroed at each boot)
const cores = new Map();
function loadCore(corePath) {
  if (cores.has(corePath)) return cores.get(corePath);
  const bytes = fs.readFileSync(corePath);
  const { min, max } = memPages(bytes);
  if (max !== min) throw new Error('memory min ' + min + ' != max ' + max);
  const c = { mod: new WebAssembly.Module(bytes), memory: new WebAssembly.Memory({ initial: min, maximum: max }), pages: min, bytes: bytes.length };
  cores.set(corePath, c);
  return c;
}

// xorshift64*: the run's only randomness
function prng(seed) {
  let s = BigInt.asUintN(64, BigInt(seed) * 0x9E3779B97F4A7C15n + 0x2545F4914F6CDD1Dn) || 1n;
  const next = () => { s ^= s >> 12n; s ^= BigInt.asUintN(64, s << 25n); s ^= s >> 27n; return BigInt.asUintN(64, s * 0x2545F4914F6CDD1Dn); };
  return { u64: next, f: () => Number(next() >> 11n) / 2 ** 53, int: (n) => Number(next() % BigInt(n)) };
}

// One instance over the DO's pages (tables), its memory zeroed and reused on
// every reboot as worker.js does. host: {now(), rand, syncTrap()}.
function makeInstance(core, tables, host) {
  const { mod, memory } = core;
  new Uint8Array(memory.buffer).fill(0);
  const tab = (t) => { if (!tables.has(t)) tables.set(t, new Map()); return tables.get(t); };
  const u8 = () => new Uint8Array(memory.buffer);
  const key = (kp, kl) => Buffer.from(u8().subarray(Number(kp), Number(kp) + Number(kl))).toString('hex');
  const st = { logs: [], pending: [], wrote: false, synced: false, halted: null };
  const imports = { tf: {
    memory,
    log: (p, n) => { st.logs.push(Buffer.from(u8().subarray(Number(p), Number(p) + Number(n))).toString()); return 0n; },
    now: () => host.now(),
    rand: (p, n) => { const a = u8(); for (let i = 0; i < Number(n); i++) a[Number(p) + i] = Number(host.rand.u64() & 255n); return 0n; },
    halt: (c) => { st.halted = Number(c); throw new Error('halt ' + c); },
    pg_get: (t, kp, kl, vp, vc) => {
      const v = tab(Number(t)).get(key(kp, kl));
      if (v === undefined) return -1n;
      u8().set(v.subarray(0, Math.min(v.length, Number(vc))), Number(vp));
      return BigInt(v.length);
    },
    pg_put: (t, kp, kl, vp, vl) => { if (st.synced) throw new Error('write after pg_sync'); st.wrote = true; st.pending.push(['put', Number(t), key(kp, kl), Buffer.from(u8().subarray(Number(vp), Number(vp) + Number(vl)))]); return 0n; },
    pg_del: (t, kp, kl) => { if (st.synced) throw new Error('write after pg_sync'); st.wrote = true; st.pending.push(['del', Number(t), key(kp, kl)]); return 0n; },
    pg_sync: () => { if (st.synced) throw new Error('pg_sync twice'); if (host.syncTrap()) throw new Error('injected rollback at pg_sync'); st.synced = true; return 0n; },
  } };
  const x = new WebAssembly.Instance(mod, imports).exports;
  const inAddr = Number(x.tf_in());
  const write = (buf) => { if (buf.length > TF_IN_CAP) throw new Error('event over TF_IN_CAP'); u8().set(buf, inAddr); };
  // a step as worker.js runs it inside transactionSync: all of it or nothing
  const step = (kind, buf) => {
    write(buf);
    st.pending = []; st.wrote = false; st.synced = false; st.logs = []; st.halted = null;
    let n;
    try {
      n = Number(x.tf_step(BigInt(kind), BigInt(buf.length)));
      if (st.wrote && !st.synced) throw new Error('wrote without pg_sync');
    } catch (e) { return { error: String(e.message || e) + (st.halted !== null ? ' (halt ' + st.halted + ')' : ''), acts: [], logs: [] }; }
    for (const w of st.pending) { if (w[0] === 'put') tab(w[1]).set(w[2], w[3]); else tab(w[1]).delete(w[2]); }
    const o = Number(x.tf_out());
    const m = Buffer.from(u8().subarray(o, o + n));
    const acts = [];
    for (let i = 0; i < n;) { const k = m.readUInt32LE(i), l = m.readUInt32LE(i + 4); acts.push({ kind: k, bytes: m.subarray(i + 8, i + 8 + l) }); i += 8 + l; }
    return { acts, logs: st.logs, wrote: st.wrote };
  };
  const init = (cfg) => { const b = Buffer.from(cfg); write(b); return Number(x.tf_init(BigInt(inAddr), BigInt(b.length))); };
  return { init, step };
}

const cut = (l) => l.replace(/ us=.*$/, '');

function diffFields(a, b) {
  const fa = a.split(' '), fb = b.split(' ');
  const d = [];
  for (let i = 0; i < Math.max(fa.length, fb.length); i++) if (fa[i] !== fb[i]) d.push((fa[i] || '-') + ' vs ' + (fb[i] || '-'));
  return d.join(', ');
}

// Every x86 blk line exactly once, equal up to us=, and no other block.
function compareBlk(fx, got) {
  const bad = [];
  const byNum = new Map();
  for (const g of got) { const n = Number(g.split(' ')[1]); if (!byNum.has(n)) byNum.set(n, []); byNum.get(n).push(g); }
  for (const want of fx.blk) {
    const n = Number(want.split(' ')[1]);
    const ls = byNum.get(n) || [];
    byNum.delete(n);
    if (ls.length !== 1) bad.push('block ' + n + ': ' + ls.length + ' committed blk lines');
    if (ls.length && cut(ls[0]) !== cut(want)) bad.push('block ' + n + ' differs (x86 vs wasm): ' + diffFields(cut(want), cut(ls[0])) + '\n    x86:  ' + cut(want) + '\n    wasm: ' + cut(ls[0]));
  }
  for (const [n, ls] of byNum) bad.push('block ' + n + ' outside the x86 window: ' + cut(ls[0]));
  return bad;
}

// ---- --lines: the follower alone, on the x86's own vector lines ----

export function linesGate(corePath, fx) {
  const core = loadCore(corePath);
  let t = T0;
  const c = makeInstance(core, new Map(), { now: () => (t += 1000n), rand: prng(1), syncTrap: () => false });
  if (c.init('start=0\nrole=chain\n') !== 0) throw new Error('tf_init failed');
  const vec = readMaybeGz(path.join(fx.dir, 'vectors.txt')).toString().split('\n');
  let out = '';
  let chunk = [], size = 0;
  const send = () => {
    const r = c.step(EV_RPC, Buffer.from('#lines\n' + chunk.join('\n') + '\n'));
    if (r.error) throw new Error('step: ' + r.error);
    for (const a of r.acts) if (a.kind === ACT_REPLY) out += a.bytes.toString();
    chunk = []; size = 0;
  };
  for (const l of vec) { if (size + l.length + 1 > 3000000) send(); chunk.push(l); size += l.length + 1; }
  send();
  const bad = compareBlk(fx, out.split('\n').filter((l) => l.startsWith('blk ')));
  return { ok: bad.length === 0, bad };
}

// ---- the Chain DO, simulated ----

// Named runs (seed 1). narrow: the first 3 head answers are over TF_IN_CAP
// (status 1), so the core halves its window 8 -> 4 -> 2 -> 1 and commits each
// block on its own: restarts and rollbacks then also land between windows.
export const SCENARIOS = {
  plain: {},
  narrow: { narrow: 3 },
  dup: { dupP: 1 },
  shuffle: { shuffle: true, holdP: 0.4 },
  lost: { lostP: 0.15 },
  upstream: { errP: 0.2 },
  toobig: { toobigP: 0.15 },
  rollback: { rollbackAt: [1] },
  'narrow-rollback': { narrow: 3, rollbackAt: [1, 3, 4, 6] },
  'narrow-dup-shuffle': { narrow: 3, dupP: 1, shuffle: true, holdP: 0.4 },
  'narrow-reboot': { narrow: 3, rebootP: 0.1 },
  'narrow-evict': { narrow: 3, evictP: 0.05 },
  all: { dupP: 0.3, shuffle: true, holdP: 0.2, lostP: 0.05, errP: 0.08, toobigP: 0.05, rollbackP: 0.15, rebootP: 0.05, evictP: 0.03 },
};

export function chainGate(corePath, fx, a = {}, seed = 1) {
  const core = loadCore(corePath);
  const rnd = prng(seed);
  const tables = new Map();
  let clock = T0;
  let syncs = 0, heads = 0;
  const used = new Set();
  const m = { burst: 0, exact: 0, subset: 0, finalized: 0, toobig: 0,  steps: 0, ticks: 0, fetches: 0, calls: 0, maxBatch: 0, drops: 0, lost: 0, dups: 0, errs: 0, e413: 0, rollbacks: 0, injected: 0, reboots: 0, evictions: 0, misses: [], errors: [], maxInflight: 0, commits: 0, beyond: 0 };
  const host = {
    now: () => (clock += 1000n),
    rand: rnd,
    syncTrap: () => {
      syncs++;
      const hit = !!((a.rollbackAt && a.rollbackAt.includes(syncs)) || (a.rollbackP && rnd.f() < a.rollbackP));
      if (hit) m.injected++;
      return hit;
    },
  };
  const cfg = 'rpc=https://rpc.tempo.xyz\nstart=' + fx.first + '\nrole=chain\n';
  let c;
  let nextAlarm = 0n;
  const boot = () => { c = makeInstance(core, tables, host); if (c.init(cfg) !== 0) throw new Error('tf_init failed'); nextAlarm = 0n; };
  boot();
  let inflight = []; // {ev, at: deliveries before it may land}
  const committed = []; // blk lines of committed steps
  const upstream = (body) => {
    let q;
    try { q = JSON.parse(body.toString()); } catch (e) { return { status: 400, body: '{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}' }; }
    const list = Array.isArray(q) ? q : [q];
    if (process.env.REPLAY_TRACE) process.stderr.write('fetch ' + list.length + ': ' + list.map((x) => x.method + JSON.stringify(x.params).slice(0, +process.env.REPLAY_TRACE)).join(' | ') + '\n');
    m.calls += list.length; if (list.length > m.maxBatch) m.maxBatch = list.length;
    if (list.length > BATCH_MAX) { m.e413++; return { status: 413, body: '{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"request too large"}}' }; }
    // rpc.tempo.xyz's rate limit: eth_getProof and debug_getRawBlock / debug_traceBlockByNumber cost 4 units, others 1, burst 240: a batch over it is refused every time
    const units = list.reduce((u, x) => u + (/^(eth_getProof|debug_getRawBlock|debug_traceBlockByNumber)$/.test(x.method) ? 4 : 1), 0);
    if (units > BURST) { m.burst++; return { status: 429, body: '{"jsonrpc":"2.0","id":null,"error":{"code":-32005,"message":"request costs ' + units + ' rate-limit units, more than the limit\'s burst of ' + BURST + '"}}' }; }
    const res = list.map((x) => {
      const how = {};
      const r = answerCall(fx, x, how);
      if (r) { m[how.kind]++; if (how.kind === 'exact') used.add(how.key); return r; }
      // a block past the pinned finalized head: what upstream answers for one it has not seen yet
      const b = beyond(fx, x);
      if (b) { m.beyond++; return b; }
      m.misses.push(x.method + ' ' + JSON.stringify(x.params).slice(0, 300));
      return { jsonrpc: '2.0', id: x.id === undefined ? null : x.id, error: { code: -32001, message: 'not recorded' } };
    });
    return { status: 200, body: JSON.stringify(Array.isArray(q) ? res : res[0]) };
  };
  const fetchOut = (bytes) => {
    const z = bytes.indexOf(0);
    const urlb = Buffer.from(z < 0 ? bytes : bytes.subarray(0, z)), body = z < 0 ? Buffer.alloc(0) : Buffer.from(bytes.subarray(z + 1));
    if (inflight.length >= FETCH_MAX) { m.drops++; return; }
    m.fetches++;
    if (a.lostP && rnd.f() < a.lostP) { m.lost++; return; }
    let r;
    const head = body.includes('"finalized"');
    if (head && heads++ < (a.narrow || 0)) { m.toobig++; r = { status: 1, body: '' }; }
    else if (a.toobigP && rnd.f() < a.toobigP) { m.toobig++; r = { status: 1, body: '' }; }
    else if (a.errP && rnd.f() < a.errP) {
      m.errs++;
      const k = rnd.int(3);
      r = k === 0 ? { status: 429, body: '{"jsonrpc":"2.0","id":null,"error":{"code":-32005,"message":"rate limited, try again in 100ms"}}' } : k === 1 ? { status: 0, body: '' } : { status: 502, body: 'bad gateway' };
    } else r = upstream(body);
    const b = Buffer.from(r.body);
    const ev = Buffer.alloc(8 + urlb.length + b.length);
    ev.writeUInt32LE(r.status, 0); ev.writeUInt32LE(urlb.length, 4); urlb.copy(ev, 8); b.copy(ev, 8 + urlb.length);
    inflight.push({ ev, at: a.holdP && rnd.f() < a.holdP ? 1 + rnd.int(6) : 0 });
    if (a.dupP && rnd.f() < a.dupP) { inflight.push({ ev, at: rnd.int(8) }); m.dups++; }
    if (inflight.length > m.maxInflight) m.maxInflight = inflight.length;
  };
  const run = (kind, buf) => {
    m.steps++;
    const r = c.step(kind, buf);
    if (r.error) {
      m.rollbacks++;
      if (!/injected rollback/.test(r.error)) m.errors.push(r.error.slice(0, 300));
      m.reboots++; boot(); // worker.js: the instance dropped, the pages as they were
      return null;
    }
    if (r.wrote) m.commits++;
    for (const l of r.logs) if (l.startsWith('blk ')) committed.push(l);
    let reply = null;
    for (const x of r.acts) {
      if (x.kind === ACT_FETCH) fetchOut(Buffer.from(x.bytes));
      else if (x.kind === ACT_ALARM) nextAlarm = x.bytes.readBigUInt64LE(0);
      else if (x.kind === ACT_REPLY) reply = Buffer.from(x.bytes);
    }
    return reply || true;
  };
  const status = () => {
    const r = c.step(EV_RPC, Buffer.from('{"jsonrpc":"2.0","id":1,"method":"tf_status","params":[]}'));
    if (r.error) return null;
    const x = r.acts.find((y) => y.kind === ACT_REPLY);
    return x ? JSON.parse(x.bytes.toString()).result : null;
  };
  // the alarm: the clock jumps to it (worker.js re-arms 1 s ahead when a step leaves none)
  const tick = () => { m.ticks++; if (nextAlarm > clock) clock = nextAlarm; const b = Buffer.alloc(8); b.writeBigUInt64LE(clock); nextAlarm = 0n; run(EV_TICK, b); if (!nextAlarm) nextAlarm = clock + 1000000000n; };
  const maxSteps = a.maxSteps || 20000;
  let s = null;
  tick();
  while (m.steps < maxSteps) {
    // between steps: the instance rebuilt (its fetches' answers still land) or the isolate evicted (they are lost)
    if ((a.rebootAt && a.rebootAt.includes(m.steps)) || (a.rebootP && rnd.f() < a.rebootP)) { m.reboots++; boot(); }
    if ((a.evictAt && a.evictAt.includes(m.steps)) || (a.evictP && rnd.f() < a.evictP)) { m.evictions++; inflight = []; boot(); }
    const ready = inflight.filter((x) => x.at <= 0);
    if (ready.length) {
      const pick = a.shuffle ? ready[rnd.int(ready.length)] : ready[0];
      inflight.splice(inflight.indexOf(pick), 1);
      for (const x of inflight) x.at--;
      run(EV_FETCHED, pick.ev);
    } else if (inflight.length) {
      for (const x of inflight) x.at--;
      continue;
    } else tick();
    const s2 = status();
    if (s2) s = s2;
    if (s && s.height >= fx.last) break;
  }
  // a few more alarms and their answers: nothing past the window, nothing imported twice
  for (let i = 0; i < 3; i++) { tick(); while (inflight.length) run(EV_FETCHED, inflight.shift().ev); }
  { const s2 = status(); if (s2) s = s2; }
  const bad = compareBlk(fx, committed);
  const n = fx.blk.length;
  const want = fx.blk[n - 1].split(' ')[2];
  const sum = Object.fromEntries((fx.out.find((l) => l.startsWith('summary ')) || '').split(' ').slice(1).map((kv) => kv.split('=')));
  if (!s) bad.push('tf_status: none');
  else {
    const ck = (k, got, exp) => { if (got !== exp) bad.push('tf_status: ' + k + ' ' + got + ' != ' + exp); };
    ck('height', s.height, fx.last);
    ck('hash', s.hash, want);
    ck('ok', s.ok, Number(sum.all_ok ?? n));
    ck('bad', s.bad, 0);
    ck('fin_ok', s.fin_ok, Number(sum.fin_ok ?? n));
    if (sum.txs_total !== undefined) ck('txs', s.txs, Number(sum.txs_total));
    ck('last', cut(s.last || ''), cut(fx.blk[n - 1]));
  }
  if (m.misses.length) bad.push(m.misses.length + ' calls not in the recording, first: ' + m.misses[0]);
  if (m.errors.length) bad.push(m.errors.length + ' steps trapped on their own, first: ' + m.errors[0]);
  if (m.maxBatch > BATCH_MAX) bad.push('a batch of ' + m.maxBatch + ' calls (rpc.tempo.xyz answers 413 over ' + BATCH_MAX + ')');
  if (m.steps >= maxSteps) bad.push('did not reach ' + fx.last + ' in ' + maxSteps + ' steps');
  m.unused = fx.exact.size - used.size;
  return { ok: bad.length === 0, bad, status: s, m, virtual_s: Number((clock - T0) / 1000000n) / 1000 };
}

// ---- main ----

const fmt = (m) => 'steps ' + m.steps + ' commits ' + m.commits + ' fetches ' + m.fetches + ' calls ' + m.calls + ' (recorded ' + m.exact + ', proof subsets ' + m.subset + ', finalized pinned ' + m.finalized + ', past the window ' + m.beyond + '; recorded calls never asked ' + m.unused + ') max_batch ' + m.maxBatch + ' max_inflight ' + m.maxInflight + ' dups ' + m.dups + ' lost ' + m.lost + ' upstream_err ' + m.errs + ' toobig ' + m.toobig + ' burst429 ' + m.burst + ' drops ' + m.drops + ' rollbacks ' + m.rollbacks + ' (injected ' + m.injected + ') reboots ' + m.reboots + ' evictions ' + m.evictions;

if (process.argv[1] && process.argv[1].endsWith('replay.mjs')) {
  const args = process.argv.slice(2);
  const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
  const has = (k) => args.includes(k);
  const [core, dir] = args;
  if (!core || !dir) { console.error('usage: node tests/cf/replay.mjs CORE.wasm FIXTURE_DIR [--lines | --dst [--seeds K] | --scenario NAME [--seed S]]'); process.exit(2); }
  const fx = loadFixture(dir);
  const name = path.basename(dir);
  let fail = 0;
  const report = (label, r, extra) => {
    console.log((r.ok ? 'ok   ' : 'FAIL ') + name + ' ' + label + (extra ? ': ' + extra : ''));
    if (!r.ok) { fail = 1; for (const b of r.bad.slice(0, 10)) console.log('  ' + b); }
  };
  const t0 = Date.now();
  if (has('--lines')) {
    report('lines', linesGate(core, fx), 'the x86 vectors through the wasm follower, ' + fx.blk.length + ' blk lines equal up to us=');
  } else {
    const list = has('--dst') ? Object.keys(SCENARIOS) : [opt('--scenario', 'plain')];
    const seed0 = Number(opt('--seed', 1));
    // one-off adversities on top of the scenario (a repro): --narrow N, --reboot-at K,L --evict-at K --rollback-at J
    const at = (k) => (opt(k) ? String(opt(k)).split(',').map(Number) : undefined);
    const extra = Object.fromEntries(Object.entries({ narrow: opt('--narrow') && Number(opt('--narrow')), rebootAt: at('--reboot-at'), evictAt: at('--evict-at'), rollbackAt: at('--rollback-at') }).filter(([, v]) => v));
    for (const sc of list) {
      if (!SCENARIOS[sc]) throw new Error('no scenario ' + sc);
      const r = chainGate(core, fx, { ...SCENARIOS[sc], ...(has('--dst') ? {} : extra) }, seed0);
      report('chain ' + sc + ' seed ' + seed0, r, fx.blk.length + ' blocks, ' + fmt(r.m) + ', virtual ' + r.virtual_s + ' s');
    }
    if (has('--dst')) {
      // a restart, an eviction or a rollback at every point of the plain and the narrow run
      for (const base of [{}, { narrow: 3 }]) {
        const p = chainGate(core, fx, base, seed0);
        const label = base.narrow ? 'narrow' : 'plain';
        const runs = [];
        for (let k = 1; k < p.m.steps; k++) runs.push(['reboot@' + k, { ...base, rebootAt: [k] }], ['evict@' + k, { ...base, evictAt: [k] }]);
        for (let j = 1; j <= p.m.commits; j++) runs.push(['rollback@sync' + j, { ...base, rollbackAt: [j] }]);
        let okn = 0;
        for (const [nm, sc] of runs) { const r = chainGate(core, fx, sc, seed0); if (r.ok) okn++; else report('chain ' + label + ' ' + nm, r, fmt(r.m)); }
        console.log((okn === runs.length ? 'ok   ' : 'FAIL ') + name + ' chain ' + label + ' sweep: ' + okn + '/' + runs.length + ' (a reboot and an eviction before each of its ' + (p.m.steps - 1) + ' later steps, a rollback of each of its ' + p.m.commits + ' commits)');
        if (okn !== runs.length) fail = 1;
      }
      const k = Number(opt('--seeds', 8));
      let okn = 0;
      for (let i = 0; i < k; i++) {
        const sd = seed0 + 1000 + i;
        const r = chainGate(core, fx, i % 2 ? SCENARIOS.all : { ...SCENARIOS.all, narrow: 3 }, sd);
        if (r.ok) okn++; else report('chain all seed ' + sd, r, fmt(r.m));
      }
      console.log((okn === k ? 'ok   ' : 'FAIL ') + name + ' chain all: ' + okn + '/' + k + ' seeds (every adversity at once; half of them narrow)');
      if (okn !== k) fail = 1;
    }
  }
  console.log('replay ' + name + ': ' + (fail ? 'FAILED' : 'ok') + ' in ' + ((Date.now() - t0) / 1000).toFixed(1) + ' s');
  process.exit(fail);
}
