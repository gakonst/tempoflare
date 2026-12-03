// tests/cf/follow_host.mjs: a node-only host for the Chain DO core
// (target/cf/follow.wasm, scripts/cf-follow-core.sh): the tf imports of
// README.md's host ABI (pg_* in Maps, now, rand, log, halt), the memory
// imported as tf.memory at the module's own min == max size, and the
// actions performed for real: FETCH with fetch() (at most TF_FETCH_MAX in
// flight), ALARM as a timer, REPLY to the RPC that asked. Node built-ins
// only.
//
//   node tests/cf/follow_host.mjs CORE.wasm --lines FILE
//       feed vector lines (scripts/node-follow/fetch-live.sh's) through the
//       core's test feed and print what the follower printed
//   node tests/cf/follow_host.mjs CORE.wasm --live [--rpc URL] [--start N] [--blocks K]
//       follow from block N (default: the finalized head - 50) until K
//       blocks were imported, then print the core's tf_status
import fs from 'node:fs';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const TF_IN_CAP = 4194304;
const TF_EV_TICK = 1, TF_EV_FETCHED = 2, TF_EV_BLOB = 3, TF_EV_RPC = 4;
const TF_ACT_FETCH = 1, TF_ACT_BLOB_PUT = 2, TF_ACT_BLOB_GET = 3, TF_ACT_REPLY = 4, TF_ACT_ALARM = 5;

const args = process.argv.slice(2);
const core = args[0];
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const has = (k) => args.includes(k);

// The module's tf.memory limits (import section, kind 2).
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

export async function makeCore(path, opts = {}) {
  const bytes = fs.readFileSync(path);
  const { min, max } = memPages(bytes);
  if (max !== min) throw new Error('memory min ' + min + ' != max ' + max);
  const memory = new WebAssembly.Memory({ initial: min, maximum: max });
  const tables = opts.tables || new Map();
  const tab = (t) => { if (!tables.has(t)) tables.set(t, new Map()); return tables.get(t); };
  const u8 = () => new Uint8Array(memory.buffer);
  const st = { halted: null, logs: [], synced: 0, cpuNs: 0n, steps: 0, pending: [] };
  const key = (kp, kl) => Buffer.from(u8().subarray(Number(kp), Number(kp) + Number(kl))).toString('hex');
  const imports = { tf: {
    memory,
    log: (p, n) => { let s = Buffer.from(u8().subarray(Number(p), Number(p) + Number(n))).toString(); if (process.env.TF_TRACE === '2' && s.startsWith('heap ')) s += ' ' + (new Error().stack || '').split('\n').filter((l) => l.includes('wasm://') && !/wasm-function\[\d+\]/.test(l.split(' (')[0])).slice(0, 4).map((l) => l.trim().split(' ')[1]).join(' < '); st.logs.push(s); if (opts.log) opts.log(s); return 0n; },
    now: () => BigInt(Date.now()) * 1000000n + (process.hrtime.bigint() % 1000000n),
    rand: (p, n) => { crypto.randomFillSync(u8(), Number(p), Number(n)); return 0n; },
    halt: (c) => { st.halted = Number(c); throw new Error('halt ' + c); },
    pg_get: (t, kp, kl, vp, vc) => {
      const v = tab(Number(t)).get(key(kp, kl));
      if (v === undefined) return -1n;
      u8().set(v.subarray(0, Math.min(v.length, Number(vc))), Number(vp));
      return BigInt(v.length);
    },
    pg_put: (t, kp, kl, vp, vl) => { st.pending.push(['put', Number(t), key(kp, kl), Buffer.from(u8().subarray(Number(vp), Number(vp) + Number(vl)))]); return 0n; },
    pg_del: (t, kp, kl) => { st.pending.push(['del', Number(t), key(kp, kl)]); return 0n; },
    pg_sync: () => {
      for (const w of st.pending) { if (w[0] === 'put') tab(w[1]).set(w[2], w[3]); else tab(w[1]).delete(w[2]); }
      st.pending = []; st.synced++; return 0n;
    },
  } };
  const { instance } = await WebAssembly.instantiate(bytes, imports);
  const x = instance.exports;
  const inAddr = Number(x.tf_in());
  const write = (buf) => { if (buf.length > TF_IN_CAP) throw new Error('event over TF_IN_CAP'); u8().set(buf, inAddr); };
  // One step: the event's bytes in, the actions out (none when it rolled back).
  const step = (kind, buf) => {
    write(buf);
    st.pending = [];
    const t0 = process.hrtime.bigint();
    let n;
    try { n = Number(x.tf_step(BigInt(kind), BigInt(buf.length))); }
    catch (e) { st.pending = []; return { error: String(e.message || e) + (process.env.TF_TRACE ? '\n' + e.stack : ''), acts: [] }; }
    finally { st.cpuNs += process.hrtime.bigint() - t0; st.steps++; }
    if (st.pending.length) { st.pending = []; return { error: 'wrote without pg_sync', acts: [] }; }
    const o = Number(x.tf_out());
    const m = Buffer.from(u8().subarray(o, o + n));
    const acts = [];
    for (let i = 0; i < n;) { const k = m.readUInt32LE(i), l = m.readUInt32LE(i + 4); acts.push({ kind: k, bytes: m.subarray(i + 8, i + 8 + l) }); i += 8 + l; }
    return { acts, ns: process.hrtime.bigint() - t0 };
  };
  const init = (cfg) => { const b = Buffer.from(cfg); write(b); return Number(x.tf_init(BigInt(inAddr), BigInt(b.length))); };
  return { init, step, st, tables, memory, pages: min };
}

async function lines(path) {
  const c = await makeCore(core, { log: (s) => process.stderr.write('log: ' + s + '\n') });
  if (c.init('start=0\nrole=chain\n') !== 0) throw new Error('tf_init failed');
  const all = fs.readFileSync(path).toString().split('\n');
  let chunk = [];
  let size = 0;
  const send = () => {
    const r = c.step(TF_EV_RPC, Buffer.from('#lines\n' + chunk.join('\n') + '\n'));
    if (r.error) { console.error('step: ' + r.error + (c.st.halted !== null ? ' (halt ' + c.st.halted + ')' : '')); process.exit(1); }
    for (const a of r.acts) if (a.kind === TF_ACT_REPLY) process.stdout.write(a.bytes);
    chunk = []; size = 0;
  };
  for (const l of all) {
    if (size + l.length + 1 > 3000000) send();
    chunk.push(l); size += l.length + 1;
  }
  send();
  const m = c.step(TF_EV_RPC, Buffer.from('#mem'));
  if (m.acts.length) console.error('mem: heap next ' + m.acts[0].bytes.toString());
  console.error('lines: ' + c.st.steps + ' steps, ' + (Number(c.st.cpuNs) / 1e6).toFixed(1) + ' ms in the core, memory ' + (c.pages * 65536 / 1048576) + ' MiB');
}


// ---- --live / --replay: follow mainnet through the core ----
const rpcCall = async (url, body) => { const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }); return r.json(); };
const qt = (a, p) => { const s = [...a].sort((x, y) => x - y); return s.length ? s[Math.min(s.length - 1, Math.floor(p * s.length))] : null; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The core under a host that behaves like host/worker.js's Chain DO: one
// step at a time, actions only after a step that did not roll back, FETCH
// at most TF_FETCH_MAX (16) in flight (more dropped), ALARM as the next
// TICK. opts: dup (every FETCHED twice), shuffle (FETCHEDs held and
// delivered in random order), restartEvery (a fresh instance over the same
// pages every that many blocks), restartSteps (one fresh instance after
// that many FETCHED steps: an eviction mid-window), record (FILE: every
// FETCHED answer by request, gzipped for .gz, for the offline gate), replay
// (FILE: those answers, call by call, instead of the network: the core may
// batch its calls differently from the recording; FILE,FILE..: several
// recordings, a later one's answer winning); tamperFin (N: in a replay,
// block N's certificate with one signature byte flipped), replayNull (in a
// replay, a call the recording lacks is answered null instead of dropped);
// patch (fn(replay, callKey): edits the replayed answers, tests/cf/ingest_id.mjs);
// until (fn(status): stop once it returns true); pages (FILE: the pg tables
// to start from, as savePages wrote them); savePages (FILE: the pg tables at
// the end, as JSON {table: {key hex: value hex}}).
// tables (a Map of the pg tables, kept across instances), onLog (every log
// line) and onFetch (url, request body, response body, status) let a caller
// (tests/cf/state_host.mjs) measure the store and the fetches.
export async function follow(path, opts) {
  const tables = opts.tables || new Map();
  if (opts.pages) for (const [t, kv] of Object.entries(JSON.parse(fs.readFileSync(opts.pages, 'utf8')))) tables.set(+t, new Map(Object.entries(kv).map(([k, v]) => [k, Buffer.from(v, 'hex')])));
  const mk = async () => {
    const c = await makeCore(path, { tables, log: (s) => { const h = /^heap \w+ \d+ left (\d+)/.exec(s); if (h && +h[1] < m.heapLeftMin) m.heapLeftMin = +h[1]; if (opts.onLog) opts.onLog(s); if (opts.verbose) process.stderr.write('log: ' + s + '\n'); } });
    if (c.init('rpc=' + opts.rpc + '\nstart=' + opts.start + '\n' + (opts.cfg ? opts.cfg.replace(/,/g, '\n') + '\n' : '') + 'role=chain\n') !== 0) throw new Error('tf_init failed');
    return c;
  };
  const m = { kinds: {}, heapLeftMin: Infinity, boots: 0, steps: 0, rollbacks: 0, errors: [], fetches: 0, fetchDrops: 0, upBytes: 0, downBytes: 0, restarts: 0, dups: 0, maxStepMs: 0 };
  let c = await mk();
  let reboot = false;
  let inflight = 0;
  let nextAlarm = 0;
  const ready = [];
  const recBufs = opts.record ? [] : null;
  // replay: the recorded answers per url fragment (boot.gen.i differs per run: keyed by the request body)
  const replay = new Map();
  const callKey = (q) => q.method + ' ' + JSON.stringify(q.params);
  if (opts.replay) for (const rf of opts.replay.split(',')) {
    let b = fs.readFileSync(rf);
    if (rf.endsWith('.gz')) b = zlib.gunzipSync(b);
    for (let o = 0; o < b.length;) {
      const kn = b.readUInt32LE(o); const k = b.subarray(o + 4, o + 4 + kn).toString(); o += 4 + kn;
      const n = b.readUInt32LE(o); const ev = b.subarray(o + 4, o + 4 + n); o += 4 + n;
      // per JSON-RPC call: each recorded batch split into its calls' results
      if (ev.readUInt32LE(0) !== 200) continue;
      const ul = ev.readUInt32LE(4);
      let req, resp;
      try { req = JSON.parse(k.slice(k.indexOf('\n') + 1)); resp = JSON.parse(ev.subarray(8 + ul).toString()); } catch { continue; }
      if (!Array.isArray(req)) req = [req];
      if (!Array.isArray(resp)) resp = [resp];
      const byId = new Map(resp.map((x) => [x.id, x]));
      for (const q of req) { const a = byId.get(q.id); if (a && a.result !== undefined) replay.set(callKey(q), a.result); }
    }
  }
  if (opts.replay) {
    if (opts.patch) opts.patch(replay, callKey);
    // the finalized head pinned to the window's last block, so a replay asks for what was recorded
    // tamperFin: block N's finalization certificate with one byte of its signature flipped (its fin verdict must be bad)
    if (opts.tamperFin) {
      const fk = callKey({ method: 'consensus_getFinalization', params: [{ height: opts.tamperFin }] });
      const f = replay.get(fk);
      if (!f || !f.certificate) throw new Error('--tamper-fin: no certificate recorded for ' + opts.tamperFin);
      const c = f.certificate, i = c.length - 8;
      replay.set(fk, Object.assign({}, f, { certificate: c.slice(0, i) + (c[i] === '0' ? '1' : '0') + c.slice(i + 1) }));
    }
    const last = replay.get(callKey({ method: 'eth_getBlockByNumber', params: ['0x' + (opts.start + opts.blocks - 1).toString(16), true] }));
    if (last) replay.set(callKey({ method: 'eth_getBlockByNumber', params: ['finalized', false] }), last);
  }
  const step = (kind, buf) => {
    const r = c.step(kind, buf);
    m.steps++;
    if (r.error) { m.rollbacks++; m.errors.push(r.error.slice(0, +(process.env.TF_ERRLEN || 300)) + (c.st.halted !== null ? ' (halt ' + c.st.halted + ')' : '')); if (opts.progress) process.stderr.write('rollback: ' + m.errors[m.errors.length - 1] + '\n'); reboot = true; return null; }
    const ms = Number(r.ns) / 1e6;
    if (ms > m.maxStepMs) m.maxStepMs = ms;
    let reply = null;
    for (const a of r.acts) {
      if (a.kind === TF_ACT_FETCH) fetchOut(Buffer.from(a.bytes));
      else if (a.kind === TF_ACT_ALARM) nextAlarm = Number(a.bytes.readBigUInt64LE(0) / 1000000n);
      else if (a.kind === TF_ACT_REPLY) reply = Buffer.from(a.bytes);
    }
    return reply || true;
  };
  const deliver = (ev, key) => {
    if (recBufs) { const kb = Buffer.from(key); const h1 = Buffer.alloc(4); h1.writeUInt32LE(kb.length); const h2 = Buffer.alloc(4); h2.writeUInt32LE(ev.length); recBufs.push(h1, kb, h2, ev); }
    ready.push(ev);
    if (opts.dup) { ready.push(ev); m.dups++; }
  };
  const fetchOut = (bytes) => {
    const z = bytes.indexOf(0);
    const urlb = Buffer.from(bytes.subarray(0, z)), body = Buffer.from(bytes.subarray(z + 1));
    if (inflight >= 16) { m.fetchDrops++; return; }
    inflight++; m.fetches++; m.upBytes += body.length;
    { const bs = body.toString(); const kind = bs.includes('"finalized"') ? (bs.includes('debug_getRawBlock') ? 'head_window' : 'head_poll') : bs.includes('eth_getProof') ? 'proofs' : 'other'; m.kinds[kind] = (m.kinds[kind] || 0) + 1; }
    const url = urlb.toString();
    const key = url.replace(/#.*/, '') + '\n' + body.toString();
    (async () => {
      let status = 0, b = Buffer.alloc(0);
      if (opts.replay) {
        await sleep(0);
        inflight--;
        let req = JSON.parse(body.toString());
        const one = !Array.isArray(req);
        if (one) req = [req];
        const out = [];
        for (const q of req) {
          const k = callKey(q);
          if (!replay.has(k)) {
            // replayNull: a call past the recording is answered null (the block ingest asks for blocks past the window)
            if (opts.replayNull) { out.push({ jsonrpc: '2.0', id: q.id, result: null }); continue; }
            m.errors.push('replay: no answer for ' + k.slice(0, 200)); return;
          }
          out.push({ jsonrpc: '2.0', id: q.id, result: replay.get(k) });
        }
        status = 200; b = Buffer.from(JSON.stringify(one ? out[0] : out));
      } else {
        for (let tries = 0; tries < 3; tries++) {
          try {
            const r = await fetch(url, body.length ? { method: 'POST', body, headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(30000) } : { signal: AbortSignal.timeout(30000) });
            const got = Buffer.from(await r.arrayBuffer());
            if (8 + urlb.length + got.length > TF_IN_CAP) { status = 1; b = Buffer.alloc(0); } else { status = r.status; b = got; }
            if (status === 200) break;
          } catch (e) { status = 0; }
        }
        inflight--;
      }
      m.downBytes += b.length;
      if (opts.onFetch) opts.onFetch(url, body, b, status);
      if (process.env.TF_FETCH_TRACE) process.stderr.write('fetch ' + url + ' up ' + body.length + ' ' + body.toString().slice(0, +process.env.TF_FETCH_TRACE) + '\n  -> ' + status + ' ' + b.length + ' ' + b.toString().slice(0, +process.env.TF_FETCH_TRACE) + '\n');
      const ev = Buffer.alloc(8 + urlb.length + b.length);
      ev.writeUInt32LE(status, 0); ev.writeUInt32LE(urlb.length, 4); urlb.copy(ev, 8); b.copy(ev, 8 + urlb.length);
      deliver(ev, key);
    })();
  };
  const status = () => { const r = step(TF_EV_RPC, Buffer.from('{"jsonrpc":"2.0","id":1,"method":"tf_status","params":[]}')); if (!r || r === true) return null; return JSON.parse(r.toString()).result; };
  const tick = () => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(Date.now()) * 1000000n); nextAlarm = 0; step(TF_EV_TICK, b); if (!nextAlarm) nextAlarm = Date.now() + 1000; };
  const t0 = Date.now();
  const target = opts.start + opts.blocks - 1;
  let s = status();
  let lastRestartAt = s ? s.height : 0;
  const perBlock = [];
  let mark = { h: s ? s.height : 0, fetches: 0, bytes: 0 };
  let cpu = 0;
  let fetchedSteps = 0;
  const deadline = t0 + (opts.timeoutS || 3600) * 1000;
  tick();
  while (Date.now() < deadline) {
    if (reboot) { reboot = false; m.boots++; if (m.boots > (opts.maxBoots || 20)) break; c = await mk(); nextAlarm = 0; }
    if (ready.length) {
      let i = 0;
      if (opts.shuffle) { if (ready.length < 3 && inflight > 0 && Math.random() < 0.7) { await sleep(5); continue; } i = Math.floor(Math.random() * ready.length); }
      const ev = ready.splice(i, 1)[0];
      const a = Number(c.st.cpuNs);
      step(TF_EV_FETCHED, ev);
      cpu += Number(c.st.cpuNs) - a;
      if (opts.restartSteps && ++fetchedSteps === opts.restartSteps) { c = await mk(); m.restarts++; nextAlarm = 0; if (opts.progress) process.stderr.write('restart after ' + fetchedSteps + ' FETCHED steps\n'); }
    } else if (Date.now() >= nextAlarm) {
      const a = Number(c.st.cpuNs);
      tick();
      cpu += Number(c.st.cpuNs) - a;
    } else {
      await sleep(Math.min(20, Math.max(1, nextAlarm - Date.now())));
      continue;
    }
    const s2 = status();
    if (!s2) continue;
    if (s2.height !== mark.h) {
      const n = s2.height - (mark.h || opts.start - 1);
      for (let k = 0; k < n; k++) perBlock.push({ h: mark.h + k + 1, ms: cpu / 1e6 / n, fetches: (m.fetches - mark.fetches) / n, bytes: (m.downBytes + m.upBytes - mark.bytes) / n });
      if (opts.progress) process.stderr.write('height ' + s2.height + ' ok ' + s2.ok + ' bad ' + s2.bad + ' err ' + s2.err + ' fin_ok ' + s2.fin_ok + ' txs ' + s2.txs + (s2.lag_blocks !== undefined ? ' lag_blocks ' + s2.lag_blocks : '') + ' window ' + n + ' cpu ' + (cpu / 1e6).toFixed(0) + 'ms fetches ' + (m.fetches - mark.fetches) + ' last ' + s2.last + '\n');
      mark = { h: s2.height, fetches: m.fetches, bytes: m.downBytes + m.upBytes };
      cpu = 0;
      if (opts.restartEvery && s2.height - lastRestartAt >= opts.restartEvery && s2.height < target) {
        c = await mk(); m.restarts++; lastRestartAt = s2.height; nextAlarm = 0;
        if (opts.progress) process.stderr.write('restart at ' + s2.height + '\n');
      }
    }
    s = s2;
    if (opts.until ? opts.until(s) : s.height >= target) break;
  }
  if (opts.savePages) fs.writeFileSync(opts.savePages, JSON.stringify(Object.fromEntries([...tables].map(([t, kv]) => [t, Object.fromEntries([...kv].map(([k, v]) => [k, Buffer.from(v).toString('hex')]))]))));
  if (recBufs) { const all = Buffer.concat(recBufs); fs.writeFileSync(opts.record, opts.record.endsWith('.gz') ? zlib.gzipSync(all, { level: 9 }) : all); }
  let mem = null;
  { const r = c.step(TF_EV_RPC, Buffer.from('#mem')); if (r.acts && r.acts.length) mem = r.acts[0].bytes.toString(); }
  const wall = (Date.now() - t0) / 1000;
  const ms = perBlock.map((b) => b.ms);
  return { status: s, m, wall, perBlock, summary: {
    blocks: perBlock.length, wall_s: +wall.toFixed(1), blocks_per_s: +(perBlock.length / wall).toFixed(3),
    cpu_ms_per_block_median: +(qt(ms, 0.5) ?? 0).toFixed(1), cpu_ms_per_block_p99: +(qt(ms, 0.99) ?? 0).toFixed(1),
    max_step_ms: +m.maxStepMs.toFixed(1),
    fetches_per_block: +(m.fetches / Math.max(1, perBlock.length)).toFixed(2), bytes_per_block: Math.round((m.downBytes + m.upBytes) / Math.max(1, perBlock.length)),
    steps: m.steps, rollbacks: m.rollbacks, fetch_drops: m.fetchDrops, restarts: m.restarts, dups: m.dups,
    memory_mib: c.pages * 65536 / 1048576, wasm_bytes: fs.statSync(path).size, fetch_kinds: m.kinds, heap_left_min: m.heapLeftMin, mem_next: mem, reboots: m.boots, errors: m.errors.slice(0, 5) } };
}

async function liveMain() {
  const rpc = opt('--rpc', 'https://rpc.tempo.xyz');
  let start = opt('--start');
  if (!start) { const j = await rpcCall(rpc, { jsonrpc: '2.0', id: 1, method: 'eth_getBlockByNumber', params: ['finalized', false] }); start = Number(j.result.number) - Number(opt('--behind', 50)); }
  const blocks = Number(opt('--blocks', 10));
  const r = await follow(core, { rpc, start: Number(start), blocks, dup: has('--dup'), shuffle: has('--shuffle'), restartEvery: Number(opt('--restart-every', 0)), restartSteps: Number(opt('--restart-steps', 0)), cfg: opt('--cfg'), record: opt('--record'), replay: opt('--replay'), tamperFin: Number(opt('--tamper-fin', 0)), replayNull: has('--replay-null'), pages: opt('--pages'), savePages: opt('--save-pages'), verbose: has('--verbose'), progress: !has('--quiet'), timeoutS: Number(opt('--timeout', 3600)) });
  console.log(JSON.stringify({ start: Number(start), status: r.status, summary: r.summary }, null, 1));
  const st = r.status || {};
  // every block imported with every check ok (fetch errors the core retried, err, are allowed)
  const ok = st.bad === 0 && st.ok >= blocks && st.fin_ok + st.fin_desc >= blocks && r.summary.rollbacks === 0 && st.height >= Number(start) + blocks - 1;
  console.log('follow: ' + (ok ? 'ok' : 'FAILED') + ', blocks ' + Number(start) + '..' + st.height + ', ok ' + st.ok + ' bad ' + st.bad + ' fin_ok ' + st.fin_ok + ' err ' + st.err + ', ' + r.summary.blocks_per_s + ' blocks/s, cpu ms/block median ' + r.summary.cpu_ms_per_block_median + ' p99 ' + r.summary.cpu_ms_per_block_p99 + ', restarts ' + r.summary.restarts + ', dups ' + r.summary.dups + ', rollbacks ' + r.summary.rollbacks);
  process.exit(ok ? 0 : 1);
}

if (process.argv[1] && process.argv[1].endsWith('follow_host.mjs')) {
  if (has('--lines')) await lines(opt('--lines'));
  else if (has('--live') || has('--replay')) await liveMain();
}
