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
  const tables = new Map();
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

if (process.argv[1] && process.argv[1].endsWith('follow_host.mjs')) {
  if (has('--lines')) await lines(opt('--lines'));
}
