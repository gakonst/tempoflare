// tempoflare's host: the only JavaScript (README.md). It runs the tl0
// core (a wasm module, the step machine) on Cloudflare: an Edge Worker
// (JSON-RPC ingress, immutable reads from R2, routing), the Chain DO (the
// single writer: an alarm-driven step loop over the DO's SQLite) and the
// Replica DO (boots from an R2 snapshot, tails the diff log, answers reads).
//
// It imports cloudflare:workers, cloudflare:sockets (the Peer DO's outbound
// TCP) and the two tl0 modules: Workers refuse to compile wasm from bytes at
// run time, so the core (./core.wasm) and tempolang's p2p_fetch (./p2p.wasm)
// come in as CompiledWasm imports. Nothing else, no npm package.
//
// The contract (README.md, "The host ABI" and "The ABI in detail"):
//
//   - one step at a time: an event goes in at tf_in(), tf_step runs inside
//     ctx.storage.transactionSync, and its actions run only if that
//     transaction committed. A trap, halt, broken limit, write after
//     pg_sync or write without pg_sync rolls the step back, drops its
//     actions and drops the instance (its memory may hold the lost writes;
//     the next step boots a fresh one).
//   - actions are at most once: an eviction after the commit can lose any
//     of them, and the host drops a FETCH over TF_FETCH_MAX in flight. The
//     core re-derives outstanding work on TICK, and an alarm is always armed
//     (TF_ALARM_FLOOR_MS), so a TICK always comes.
//   - FETCHED and BLOB events can repeat, come in any order or never; the
//     core makes each idempotent. The host never retries a step.
//   - every committed step that wrote appends its diff to tf_outbox in the
//     same transaction; ship() moves batches of them to R2 and deletes them
//     after R2's acknowledgement, so the diff log never loses a commit. A
//     batch's end is written down before its put, so a re-ship after an
//     eviction writes the same object and a replica never sees a gap.
import { DurableObject } from 'cloudflare:workers';
import { connect } from 'cloudflare:sockets';
import core from './core.wasm';
import p2pcore from './p2p.wasm';

// ---- limits (the same numbers as src-tl/cf/abi.tl; tests/cf/run.sh checks) ----
const TF_IN_CAP = 4194304;
const TF_OUT_CAP = 4194304;
const TF_TABLES = 16;
const TF_KEY_CAP = 1024;
const TF_VAL_CAP = 1048576;
const TF_URL_CAP = 2048;
const TF_ALARM_FLOOR_MS = 1000;
// host-only limits
const TF_FETCH_MAX = 16; // FETCHes in flight per DO; more are dropped (at most once)
const TF_FETCH_TIMEOUT_MS = 30000;
const TF_ACTIONS_MAX = 4096; // action records per step
const TF_DEFER_MAX = 256; // FETCHes held for a free slot or the next alarm; more are dropped (at most once)
const TF_RPC_CALLS_PER_S = 100; // JSON-RPC calls a second sent upstream (rpc.tempo.xyz answers 429 near 130)
const TF_RPC_BURST = 100; // the pacer's bucket at most
const TF_RPC_MIN_PER_S = 10; // the pacer's rate after 429s, at least
const TF_SPLIT_CALLS = 4; // a batch POST over this many calls goes upstream as parts of this many, at once (0: never split)
const TF_429_TRIES = 4; // a 429 is retried by the host this many times, backing off
const TF_429_HINT_TRIES = 12; // as many when it names its wait (hint429), each that long
const TF_LOG_RING = 64; // core log lines kept for /_tf/logs
const TF_PART = 1048576; // outbox row part (DO SQLite rows are at most 2 MB)
const TF_SHIP_MAX = 256; // batches shipped per ship() call
const TF_SHIP_BATCH = 4194304; // bytes of diffs in one R2 object (at least one whole diff)
const TF_SHIP_DELAY_MS = 50; // steps coalesce into one batch for this long
const TF_SHIP_ROWS = 4096; // outbox rows read per batch
const TF_DIFF_CAP = 67108864; // one step's diff
const TF_TAIL_MAX = 256; // diffs applied per replica tail
const TF_SNAP_PART = 8388608; // snapshot object part
const TF_SNAP_MAX = 67108864; // a snapshot is built in memory: refuse above this
const TF_ALARM_BUDGET_MS = 20000; // one alarm drives the core this long (wall), then re-arms
const TF_ALARM_FETCHES = 1000; // FETCHes one alarm may start (each is a subrequest), then it re-arms
const TF_ALARM_TICKS = 10000; // TICKs one alarm runs at most
const TF_DRAIN_MS = TF_FETCH_TIMEOUT_MS + 5000; // an alarm waits this long for its last fetches
const TF_LOOP_MAX = 1000000; // /_tf/loop steps
const TF_SNAP_EVENT = 4194304 - 13; // /_tf/snap: snapshot bytes per "#snap" event (one step each)
const TF_LAG_RING = 16384; // blocks the lag meter keeps (stats.lag)
const TF_PF_WINDOW = 32; // the ingest's blocks a catch-up fetch (src-tl/cf/ingest.tl IG_WMAX)
const TF_PF_BYTES = 1048576; // no prefetch after an answer this big (the isolate's memory)
const TF_STALL_MS = 1500; // a gap between blocks this long is a stall (stats.lag.stalls)

// events and actions
const EV_TICK = 1, EV_FETCHED = 2, EV_BLOB = 3, EV_RPC = 4;
const A_FETCH = 1, A_BLOB_PUT = 2, A_BLOB_GET = 3, A_REPLY = 4, A_ALARM = 5;
// the Validator DO's connections (src-tl/cf/abi.tl TF_EV_CONN_*, TF_ACT_CONN_*)
const EV_CONN_OPEN = 5, EV_CONN_DATA = 6, EV_CONN_CLOSE = 7;
const A_CONN_SEND = 6, A_CONN_CLOSE = 7;

const enc = new TextEncoder();
const dec = new TextDecoder();

class TfError extends Error {}
function assert(ok, what) {
  if (!ok) throw new TfError('tf: ' + what);
}

// A wasm32 address from an i64 (wrapped, as the ABI says), checked.
function span(u8, p, n, what) {
  const a = Number(BigInt.asUintN(32, p));
  const len = Number(BigInt.asUintN(32, n));
  assert(a + len <= u8.length, what + ' out of memory');
  return [a, len];
}

function u32le(b, o, v) {
  b[o] = v & 255; b[o + 1] = (v >>> 8) & 255; b[o + 2] = (v >>> 16) & 255; b[o + 3] = (v >>> 24) & 255;
}
function rd32(b, o) {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}
function u64le(b, o, v) {
  for (let i = 0; i < 8; i++) { b[o + i] = Number(v & 255n); v >>= 8n; }
}
function rd64(b, o) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[o + i]);
  return v;
}
function hex16(n) {
  return n.toString(16).padStart(16, '0');
}
function nowNs() {
  return BigInt(Date.now()) * 1000000n;
}
// A non-negative integer from a wrangler var, or d when unset.
function num(v, d) {
  if (v === undefined || v === null || v === '') return d;
  const n = Number(v);
  assert(Number.isSafeInteger(n) && n >= 0, 'not a count: ' + v);
  return n;
}
// tf_init's config: key=value lines from the friendly vars (TF_RPC, the
// upstream JSON-RPC; TF_START, the first height), then TF_CONFIG's own
// lines, then role= (the host's).
function coreConfig(env, role) {
  let c = '';
  if (env.TF_RPC) c += 'rpc=' + env.TF_RPC + '\n';
  if (env.TF_START) c += 'start=' + env.TF_START + '\n';
  return c + (env.TF_CONFIG || '') + '\nrole=' + role + '\n';
}
// JSON-RPC calls in a FETCH body (upstream rate-limits calls, not POSTs):
// the number of "method" keys, 1 for a GET.
function countCalls(body) {
  if (!body.length) return 1;
  let n = 0;
  for (let i = body.indexOf(0x22); i >= 0 && i + 8 < body.length; i = body.indexOf(0x22, i + 1)) {
    if (body[i + 1] === 0x6d && body[i + 2] === 0x65 && body[i + 3] === 0x74 && body[i + 4] === 0x68 && body[i + 5] === 0x6f && body[i + 6] === 0x64 && body[i + 7] === 0x22) n++;
  }
  return n || 1;
}
// A JSON-RPC batch POST cut into batches of at most n calls, sent at once:
// upstream answers a batch's calls one after another (16 eth_getProof take
// 1 to 2 s), so parts answer sooner. [body] when it is not a batch over n.
function splitBatch(body, n) {
  if (n < 1 || body.length < 2 || body[0] !== 0x5b) return [body];
  let a;
  try { a = JSON.parse(dec.decode(body)); } catch { return [body]; }
  if (!Array.isArray(a) || a.length <= n) return [body];
  const out = [];
  for (let i = 0; i < a.length; i += n) out.push(enc.encode(JSON.stringify(a.slice(i, i + n))));
  return out;
}
// The parts' answers (each a JSON array) as one array, in order; null when
// one is not an array.
function joinBatches(gots) {
  const inner = [];
  for (const g of gots) {
    let s = 0, e = g.length;
    while (s < e && (g[s] === 0x20 || g[s] === 0x0a || g[s] === 0x0d || g[s] === 0x09)) s++;
    while (e > s && (g[e - 1] === 0x20 || g[e - 1] === 0x0a || g[e - 1] === 0x0d || g[e - 1] === 0x09)) e--;
    if (e - s < 2 || g[s] !== 0x5b || g[e - 1] !== 0x5d) return null;
    if (e - s > 2) inner.push(g.subarray(s + 1, e - 1));
  }
  const total = inner.reduce((t, x) => t + x.length, 0) + 2 + Math.max(0, inner.length - 1);
  const out = new Uint8Array(total);
  out[0] = 0x5b;
  let o = 1;
  inner.forEach((x, i) => { if (i) out[o++] = 0x2c; out.set(x, o); o += x.length; });
  out[o] = 0x5d;
  return out;
}
// The ingest's catch-up request for the window after this one: body is
// [eth_blockNumber (id 1), then w pairs of eth_getBlockByNumber("0x<n>",
// true) (id 16 + 2j) and consensus_getFinalization([{"height":n}]) (id 17 +
// 2j)] for consecutive n, as src-tl/cf/ingest.tl's ig_send writes it; the
// same for n + w, or null when body is anything else (another shape, fewer
// than w blocks, or bytes JSON.stringify would not write back the same).
function nextWindow(body, w) {
  let a;
  try { a = JSON.parse(dec.decode(body)); } catch { return null; }
  if (!Array.isArray(a) || a.length !== 1 + 2 * w || JSON.stringify(a) !== dec.decode(body)) return null;
  if (a[0].id !== 1 || a[0].method !== 'eth_blockNumber') return null;
  const n0 = Number(a[1] && a[1].params && a[1].params[0]);
  if (!Number.isSafeInteger(n0)) return null;
  for (let j = 0; j < w; j++) {
    const b = a[1 + 2 * j], f = a[2 + 2 * j], n = n0 + j;
    if (b.id !== 16 + 2 * j || b.method !== 'eth_getBlockByNumber' || b.params.length !== 2 || b.params[0] !== '0x' + n.toString(16) || b.params[1] !== true) return null;
    if (f.id !== 17 + 2 * j || f.method !== 'consensus_getFinalization' || f.params.length !== 1 || f.params[0].height !== n) return null;
    b.params[0] = '0x' + (n + w).toString(16);
    f.params[0].height = n + w;
  }
  return enc.encode(JSON.stringify(a));
}
// The wait a 429's body asks for ("rate limited, try again in 26ms", as
// rpc.tempo.xyz answers; its retry-after header says 1 s), in ms, 1 to
// 5,000; 0 when it names none. Honouring it instead of the header keeps a
// burst's refusals at tens of ms instead of seconds each.
function hint429(got) {
  const m = /try again in (\d{1,4}) ?ms/.exec(dec.decode(got.subarray(0, 512)));
  if (!m) return 0;
  return Math.min(5000, Math.max(1, Number(m[1])));
}
function concat(parts, total) {
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

// Decodes a step's action records, checking every length.
function decodeActions(out) {
  const acts = [];
  let o = 0;
  while (o < out.length) {
    assert(acts.length < TF_ACTIONS_MAX, 'over TF_ACTIONS_MAX actions');
    assert(o + 8 <= out.length, 'action header past the end');
    const kind = rd32(out, o), len = rd32(out, o + 4);
    assert(kind >= A_FETCH && kind <= A_CONN_CLOSE, 'action kind ' + kind);
    assert(o + 8 + len <= out.length, 'action body past the end');
    const bytes = out.subarray(o + 8, o + 8 + len);
    if (kind === A_ALARM) assert(len === 8, 'ALARM is 8 bytes');
    if (kind === A_FETCH || kind === A_BLOB_PUT) assert(bytes.indexOf(0) >= 0, 'no NUL in action ' + kind);
    if (kind === A_FETCH) assert(bytes.indexOf(0) <= TF_URL_CAP, 'url over TF_URL_CAP');
    if (kind === A_BLOB_PUT || kind === A_BLOB_GET) {
      const kl = kind === A_BLOB_GET ? len : bytes.indexOf(0);
      assert(kl > 0 && kl <= TF_KEY_CAP, 'blob key length');
    }
    acts.push({ kind, bytes });
    o += 8 + len;
  }
  return acts;
}

// DO SQLite with the rows each statement read and wrote added up (what
// SQLite-backed Durable Objects bill), read from a cursor once the next
// statement runs or stats ask, when it has been consumed.
class CountedSql {
  constructor(sql) {
    this.raw = sql;
    this.prev = null;
    this.n = { stmts: 0, rows_read: 0, rows_written: 0 };
  }
  exec(...a) {
    this.flush();
    const c = this.raw.exec(...a);
    this.n.stmts++;
    this.prev = c;
    return c;
  }
  flush() {
    if (!this.prev) return;
    this.n.rows_read += this.prev.rowsRead || 0;
    this.n.rows_written += this.prev.rowsWritten || 0;
    this.prev = null;
  }
  counts() {
    this.flush();
    return { ...this.n };
  }
}

// One instance of the core over one DO's SQLite: the imports, the step and
// its transaction, the diff it appends to the outbox.
class Core {
  constructor(ctx, env, role) {
    this.ctx = ctx;
    this.sql = new CountedSql(ctx.storage.sql);
    this.env = env;
    this.role = role; // 'chain' or 'replica'
    // the diff log needs R2 (BLOBS): without the binding a chain commits
    // its steps but keeps no outbox (no replicas can follow it)
    this.difflog = role === 'chain' && !!env.BLOBS;
    this.ex = null;
    this.mem = null; // the host's memory when the core imports tf.memory
    this.st = null; // the running step: {wrote, synced, diff, dlen}
    this.stats = { boots: 0, steps: 0, rollbacks: 0, last_error: '' };
    this.logs = []; // the core's last TF_LOG_RING log lines, for /_tf/logs
    this.tap = null; // the Chain's E2E: sees every step, page access and blk line (timing only)
    this.onLog = null; // the Chain's lag meter (Chain.meterLog)
    this.sql.exec('CREATE TABLE IF NOT EXISTS pg (t INTEGER NOT NULL, k BLOB NOT NULL, v BLOB NOT NULL, PRIMARY KEY (t, k)) WITHOUT ROWID');
    this.sql.exec('CREATE TABLE IF NOT EXISTS tf_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS tf_outbox (seq INTEGER NOT NULL, part INTEGER NOT NULL, d BLOB NOT NULL, PRIMARY KEY (seq, part))');
  }

  // The last rolled-back event (kind, error, wasm stack and its bytes in
  // parts), outside the step's transaction, so /_tf/fail can hand it to an
  // offline repro.
  keepFailure(kind, payload, e) {
    try {
      this.sql.exec('CREATE TABLE IF NOT EXISTS tf_fail (part INTEGER PRIMARY KEY, d BLOB NOT NULL)');
      this.sql.exec('DELETE FROM tf_fail');
      for (let p = 0; p * TF_PART < payload.length; p++) this.sql.exec('INSERT INTO tf_fail (part, d) VALUES (?, ?)', p + 1, payload.slice(p * TF_PART, (p + 1) * TF_PART).buffer);
      const info = JSON.stringify({ at: new Date().toISOString(), kind, len: payload.length, err: String(e && e.message ? e.message : e), stack: String(e && e.stack || '').slice(0, 2000), logs: this.logs.slice(-8) });
      this.sql.exec('INSERT INTO tf_fail (part, d) VALUES (0, ?)', enc.encode(info).buffer);
    } catch (x) {
      console.log('tf: keepFailure: ' + x);
    }
  }
  failure() {
    try {
      const rows = this.sql.exec('SELECT part, d FROM tf_fail ORDER BY part').toArray();
      if (!rows.length) return { none: true };
      const info = JSON.parse(dec.decode(new Uint8Array(rows[0].d)));
      const parts = rows.slice(1).map((r) => new Uint8Array(r.d));
      const b = concat(parts, parts.reduce((s, x) => s + x.length, 0));
      let bin = '';
      for (let i = 0; i < b.length; i += 32768) bin += String.fromCharCode.apply(null, b.subarray(i, i + 32768));
      return { ...info, payload_b64: btoa(bin) };
    } catch {
      return { none: true };
    }
  }

  meta(k) {
    const r = this.sql.exec('SELECT v FROM tf_meta WHERE k = ?', k).toArray();
    return r.length ? r[0].v : null;
  }
  setMeta(k, v) {
    this.sql.exec('INSERT OR REPLACE INTO tf_meta (k, v) VALUES (?, ?)', k, v);
  }

  boot() {
    const self = this;
    const wantsMemory = WebAssembly.Module.imports(core).some((i) => i.module === 'tf' && i.name === 'memory' && i.kind === 'memory');
    const imports = {
      // every import returns an i64 (0 when the ABI gives none): a tl0
      // function always returns u64, so a core may declare a result
      tf: {
        log(p, n) {
          const [a, len] = span(self.u8, p, n, 'log');
          const s = dec.decode(self.u8.subarray(a, a + Math.min(len, 4096)));
          // ig_seen: a block's payload came before its certificate (timing only, not logged)
          if (s.startsWith('ig_seen ')) { if (self.tap) self.tap.onSeen(Number(s.slice(8))); return 0n; }
          if (s.startsWith('txs ') || s.startsWith('txb ') || s.startsWith('txe ') || s.startsWith('stx ')) { if (self.onProbeLog) self.onProbeLog(s); return 0n; }
          console.log('core: ' + s);
          if (self.tap && s.startsWith('blk ')) self.tap.onBlk(s);
          self.logs.push(new Date().toISOString().slice(11, 23) + ' ' + s.slice(0, 300));
          if (self.logs.length > TF_LOG_RING) self.logs.shift();
          if (self.onLog) self.onLog(s);
          if (self.onProbeLog) self.onProbeLog(s); // the block probe (BlockProbe)
          return 0n;
        },
        now() {
          return nowNs();
        },
        rand(p, n) {
          const [a, len] = span(self.u8, p, n, 'rand');
          for (let o = 0; o < len; o += 65536) crypto.getRandomValues(self.u8.subarray(a + o, a + Math.min(len, o + 65536)));
          return 0n;
        },
        pg_get(t, kp, kl, vp, vc) {
          const k = self.key(t, kp, kl);
          const [va, vcap] = span(self.u8, vp, vc, 'pg_get value');
          const r = self.sql.exec('SELECT v FROM pg WHERE t = ? AND k = ?', Number(t), k).toArray();
          if (self.tap) self.tap.onGet(Number(t), r.length ? r[0].v.byteLength : -1);
          if (!r.length) {
            if (self.probe) { self.probe.gets++; probePgGet(self.probe, Number(t), k, -1); }
            return -1n;
          }
          const v = new Uint8Array(r[0].v);
          if (self.probe) { self.probe.gets++; self.probe.hits++; self.probe.get_b += v.length; probePgGet(self.probe, Number(t), k, v.length); }
          self.u8.set(v.length <= vcap ? v : v.subarray(0, vcap), va);
          return BigInt(v.length);
        },
        pg_put(t, kp, kl, vp, vl) {
          const k = self.key(t, kp, kl);
          const [va, vlen] = span(self.u8, vp, vl, 'pg_put value');
          assert(vlen <= TF_VAL_CAP, 'value over TF_VAL_CAP');
          self.write();
          const v = self.u8.slice(va, va + vlen);
          self.sql.exec('INSERT OR REPLACE INTO pg (t, k, v) VALUES (?, ?, ?)', Number(t), k, v.buffer);
          self.record(1, Number(t), k, v);
          if (self.tap) self.tap.onPut(Number(t), vlen);
          if (self.probe) { self.probe.puts++; self.probe.put_b += vlen; probePgPut(self.probe, Number(t), k, vlen); } // the block probe (BlockProbe)
          return 0n;
        },
        pg_del(t, kp, kl) {
          const k = self.key(t, kp, kl);
          self.write();
          self.sql.exec('DELETE FROM pg WHERE t = ? AND k = ?', Number(t), k);
          self.record(2, Number(t), k, null);
          if (self.tap) self.tap.onPut(Number(t), -1);
          if (self.probe) { self.probe.dels++; probePgDel(self.probe, Number(t), k); } // the block probe (BlockProbe)
          return 0n;
        },
        // the ordered read (src-tl/cf/hist.tl): within the key's first pl
        // bytes, the greatest key <= it (dir 0) or the least key > it
        // (dir 1), as u32 key length, key, value
        pg_seek(t, kp, kl, pl, dir, op, oc) {
          return self.seek(t, kp, kl, pl, dir, op, oc);
        },
        pg_sync() {
          assert(self.st, 'pg_sync outside a step');
          assert(!self.st.synced, 'pg_sync twice');
          self.st.synced = true;
          return 0n;
        },
        halt(code) {
          throw new TfError('tf: halt ' + code);
        },
      },
    };
    // The memory: the module's own export, or (when it imports tf.memory)
    // the host's, allocated once at TF_MEMORY_PAGES (min == max) and zeroed
    // and reused on every reboot, so a rollback never holds two memories.
    if (wantsMemory) {
      if (!this.mem) {
        const pages = Number(this.env.TF_MEMORY_PAGES || 0);
        assert(pages > 0 && pages <= 65536, 'TF_MEMORY_PAGES ' + this.env.TF_MEMORY_PAGES);
        this.mem = new WebAssembly.Memory({ initial: pages, maximum: pages });
      } else {
        new Uint8Array(this.mem.buffer).fill(0);
      }
      imports.tf.memory = this.mem;
    }
    const inst = new WebAssembly.Instance(core, imports);
    this.ex = inst.exports;
    this.u8 = new Uint8Array((wantsMemory ? this.mem : this.ex.memory).buffer); // never grows: the view stays valid
    this.inPtr = Number(this.ex.tf_in());
    this.outPtr = Number(this.ex.tf_out());
    assert(this.inPtr + TF_IN_CAP <= this.u8.length, 'tf_in buffer out of memory');
    assert(this.outPtr + TF_OUT_CAP <= this.u8.length, 'tf_out buffer out of memory');
    const cfg = enc.encode(coreConfig(this.env, this.role));
    assert(cfg.length <= TF_IN_CAP, 'config over TF_IN_CAP');
    this.u8.set(cfg, this.inPtr);
    // tf_init may read pages (a reboot starts from them) but not write
    this.initing = true;
    let rc;
    try { rc = this.ex.tf_init(BigInt(this.inPtr), BigInt(cfg.length)); }
    catch (e) { this.ex = null; throw e; }
    finally { this.initing = false; }
    if (rc !== 0n) {
      this.ex = null;
      throw new TfError('tf: tf_init returned ' + rc);
    }
    this.stats.boots++;
  }

  // tf.pg_seek (src-tl/cf/hist.tl's state history): one ordered read of pg
  seek(t, kp, kl, pl, dir, op, oc) {
    const kb = new Uint8Array(this.key(t, kp, kl));
    const pre = kb.slice(0, Math.min(Number(pl), kb.length));
    const [oa, ocap] = span(this.u8, op, oc, 'pg_seek out');
    let r;
    if (dir === 0n) {
      r = this.sql.exec('SELECT k, v FROM pg WHERE t = ? AND k <= ? AND k >= ? ORDER BY k DESC LIMIT 1', Number(t), kb.buffer, pre.buffer).toArray();
    } else {
      let hi = null;
      for (let i = pre.length - 1; i >= 0; i--) if (pre[i] !== 255) { hi = pre.slice(0, i + 1); hi[i]++; break; }
      r = hi ? this.sql.exec('SELECT k, v FROM pg WHERE t = ? AND k > ? AND k < ? ORDER BY k LIMIT 1', Number(t), kb.buffer, hi.buffer).toArray()
        : this.sql.exec('SELECT k, v FROM pg WHERE t = ? AND k > ? ORDER BY k LIMIT 1', Number(t), kb.buffer).toArray();
    }
    if (!r.length) return -1n;
    const k = new Uint8Array(r[0].k), v = new Uint8Array(r[0].v);
    const n = 4 + k.length + v.length;
    const b = new Uint8Array(n);
    u32le(b, 0, k.length); b.set(k, 4); b.set(v, 4 + k.length);
    this.u8.set(n <= ocap ? b : b.subarray(0, ocap), oa);
    return BigInt(n);
  }
  key(t, kp, kl) {
    assert(this.st || this.initing, 'page access outside a step');
    assert(t >= 0n && t < BigInt(TF_TABLES), 'table ' + t);
    const [a, len] = span(this.u8, kp, kl, 'key');
    assert(len <= TF_KEY_CAP, 'key over TF_KEY_CAP');
    return this.u8.slice(a, a + len).buffer;
  }
  write() {
    assert(this.role === 'chain', 'a replica does not write');
    assert(this.st, 'write outside a step');
    assert(!this.st.synced, 'write after pg_sync');
    this.st.wrote = true;
  }
  record(op, t, k, v) {
    // without the diff log nothing reads the step's writes again: keep
    // only the count (a snapshot import step writes about 100,000 rows)
    if (!this.difflog) { this.st.diff.length++; return; }
    const kb = new Uint8Array(k);
    this.st.diff.push({ op, t, k: kb, v });
    this.st.dlen += 13 + kb.length + (v ? v.length : 0);
    assert(this.st.dlen <= TF_DIFF_CAP, 'step diff over TF_DIFF_CAP');
  }

  // The step's diff as one record "TFD1, u64 seq, u32 length, writes", in
  // outbox parts.
  outbox() {
    const seq = (this.meta('seq') || 0) + 1;
    this.setMeta('seq', seq);
    const b = new Uint8Array(this.st.dlen);
    b.set(enc.encode('TFD1'), 0);
    u64le(b, 4, BigInt(seq));
    u32le(b, 12, b.length - 16);
    let o = 16;
    for (const w of this.st.diff) {
      b[o] = w.op;
      u32le(b, o + 1, w.t);
      u32le(b, o + 5, w.k.length);
      b.set(w.k, o + 9);
      o += 9 + w.k.length;
      const vl = w.v ? w.v.length : 0;
      u32le(b, o, vl);
      if (w.v) b.set(w.v, o + 4);
      o += 4 + vl;
    }
    assert(o === b.length, 'diff length');
    for (let p = 0; p * TF_PART < b.length; p++) {
      this.sql.exec('INSERT INTO tf_outbox (seq, part, d) VALUES (?, ?, ?)', seq, p, b.slice(p * TF_PART, (p + 1) * TF_PART).buffer);
    }
    return seq;
  }

  // Runs one event. Returns {ok, actions} once the step committed, or
  // {ok: false, err} after a rollback (no write landed, no action runs).
  step(kind, payload) {
    const tap = this.tap;
    if (tap) tap.begin(kind);
    const res = this.step1(kind, payload);
    if (tap) tap.end(res);
    return res;
  }
  step1(kind, payload) {
    let acts = null;
    let wrote = false;
    try {
      if (!this.ex) this.boot();
      assert(payload.length <= TF_IN_CAP, 'event over TF_IN_CAP');
      this.u8.set(payload, this.inPtr);
      this.st = { wrote: false, synced: false, diff: [], dlen: 16 };
      this.ctx.storage.transactionSync(() => {
        const n = Number(this.ex.tf_step(BigInt(kind), BigInt(payload.length)));
        assert(n >= 0 && n <= TF_OUT_CAP, 'action length ' + n);
        assert(!this.st.wrote || this.st.synced, 'wrote without pg_sync');
        acts = decodeActions(this.u8.slice(this.outPtr, this.outPtr + n));
        if (this.st.diff.length) {
          if (this.difflog) this.outbox();
          else this.setMeta('seq', (this.meta('seq') || 0) + 1);
        }
        wrote = this.st.wrote;
      });
    } catch (e) {
      this.st = null;
      this.ex = null; // the memory may hold what was rolled back
      this.stats.rollbacks++;
      this.stats.last_error = String(e && e.message ? e.message : e);
      console.log('tf: step kind ' + kind + ' rolled back: ' + this.stats.last_error);
      this.keepFailure(kind, payload, e);
      return { ok: false, err: this.stats.last_error };
    }
    this.st = null;
    this.stats.steps++;
    return { ok: true, actions: acts, wrote };
  }
}

function jsonError(id, code, message, status = 200) {
  return new Response(JSON.stringify({ jsonrpc: '2.0', id: id ?? null, error: { code, message } }), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

// ---- e2e: per-block timing (docs/E2E.md) ----
//
// For every block the core executes, from the moment its payload is in
// the Chain DO (the answer's last byte read) to the end of the step that
// executed and checked it ("verified") and to the moment the commit that
// holds its state is durable ("durable": ctx.storage.sync() after that
// step). Workers move Date.now() only across I/O, never inside a
// synchronous step (GET /_tf/clock measures it), so the step's end is
// stamped by the first I/O after it: a GET of TF_PROBE_URL (a Cloudflare
// edge page, about 2 ms) started as the step returns, or the storage sync
// when the step committed, whichever comes first. Everything is in memory
// (an eviction starts over), and none of it reaches the core.
const TF_E2E_RING = 512; // block records kept for /_tf/blocks
const TF_E2E_WINDOW = 256; // blocks the /status percentiles cover
const TF_E2E_COMMITS = 64; // commit records kept
const TF_E2E_PROBES = 2; // probes in flight at most (a step past that has no "verified")
const TF_PROBE_URL = 'https://www.cloudflare.com/cdn-cgi/trace';
const TF_E2E_STAGES = ['fetch', 'upstream', 'cert_wait', 'queue', 'step', 'verified', 'batch_wait', 'commit_step', 'sync', 'durable'];
// the pg tables (src-tl/cf/store.tl CS_T*, cf/full.tl CFX_T, cf/rpc.tl TFR_T, cf/ingest.tl IG_T)
const TF_TABLE = ['t0', 'account', 'slot', 'code', 'trie', 'head', 'import', 'rpc', 'ingest', 't9', 't10', 't11', 't12', 't13', 't14', 't15'];
const TF_CHECKS = ['link', 'hdr', 'body', 'txroot', 'senders', 'exec', 'gas', 'rcpt', 'bloom', 'state', 'fin', 'code'];

function q4(a) {
  const s = a.filter((x) => typeof x === 'number').sort((x, y) => x - y);
  if (!s.length) return null;
  const p = (f) => s[Math.min(s.length - 1, Math.floor(f * s.length))];
  return { n: s.length, p50: p(0.5), p90: p(0.9), p99: p(0.99), max: s[s.length - 1] };
}
function newAcc() {
  return { gets: new Array(16).fill(0), misses: new Array(16).fill(0), get_bytes: 0, puts: new Array(16).fill(0), dels: new Array(16).fill(0), put_bytes: 0 };
}
// {table: count} of the non-zero entries
function byTable(a) {
  const o = {};
  a.forEach((n, t) => { if (n) o[TF_TABLE[t]] = n; });
  return o;
}
function sum(a) {
  return a.reduce((s, x) => s + x, 0);
}

class E2E {
  constructor(chain) {
    this.chain = chain;
    this.ring = []; // block records, oldest first
    this.commits = [];
    this.unc = []; // records executed since the last commit
    this.cur = null; // the running step
    this.next = null; // the FETCHED step about to run: its payload's timing
    this.acc = newAcc();
    this.seen = new Map(); // block number -> the first answer that carried its payload (before its certificate)
    this.probing = 0;
    this.st = { steps: 0, blocks: 0, commits: 0, probes: 0, probe_skips: 0, probe_errors: 0, rolled_back: 0 };
    this.t0 = Date.now();
  }

  // fetchOut: an answer is in (its last byte read now); the FETCHED step follows
  received(t0, rs, bytes, calls) {
    const now = Date.now();
    this.next = {
      recv_at: now,
      fetch_ms: now - t0, // FETCH action to the last byte, the pacer included
      up_ms: Math.max(...rs.map((r) => (r.hdr ?? now) - (r.sent ?? t0))), // the POST to its headers (the slowest part)
      body_ms: Math.max(...rs.map((r) => now - (r.hdr ?? now))), // headers to the last byte (at most: the clock moves only across I/O)
      bytes, calls, parts: rs.length,
    };
  }

  begin(kind) {
    const now = Date.now();
    const f = kind === EV_FETCHED ? this.next : null;
    this.next = null;
    this.acc = newAcc();
    this.cur = { kind, start: now, f, blocks: [], sql0: this.chain.core.sql.counts(), synced: false };
  }
  onGet(t, len) {
    const a = this.acc;
    a.gets[t]++;
    if (len < 0) a.misses[t]++;
    else a.get_bytes += len;
  }
  onPut(t, len) {
    const a = this.acc;
    if (len < 0) a.dels[t]++;
    else { a.puts[t]++; a.put_bytes += len; }
  }
  // ig_seen <n> (src-tl/cf/ingest.tl): block n's payload is in, its certificate not yet
  onSeen(n) {
    const c = this.cur;
    if (!c || !Number.isSafeInteger(n) || this.seen.has(n)) return;
    this.seen.set(n, c.f ? c.f.recv_at : c.start);
    if (this.seen.size > 64) this.seen.delete(this.seen.keys().next().value);
  }

  // a blk line (drivers/node_follow.tl): the block ran and was checked;
  // the reads since the last mark were its own
  onBlk(s) {
    const c = this.cur;
    if (!c) return;
    const w = s.split(' ');
    const n = Number(w[1]);
    if (!Number.isSafeInteger(n)) return;
    const kv = {};
    for (const x of w.slice(2)) { const i = x.indexOf('='); if (i > 0) kv[x.slice(0, i)] = x.slice(i + 1); }
    const bad = TF_CHECKS.filter((k) => kv[k] !== undefined && kv[k] !== 'ok' && !(k === 'fin' && kv[k] === 'desc'));
    const a = this.acc;
    this.acc = newAcc();
    const recv = c.f ? c.f.recv_at : c.start;
    const seen = this.seen.has(n) ? Math.min(this.seen.get(n), recv) : recv;
    this.seen.delete(n);
    c.blocks.push({
      n, hash: w[2] && w[2].startsWith('0x') ? w[2] : null, txs: Number(kv.txs) || 0, ok: bad.length === 0, bad,
      chain_lag_ms: kv.lag_ms !== undefined ? Number(kv.lag_ms) : null, // the core's: its clock at the step's start minus the block's timestamp
      kind: c.kind, seen_at: seen, recv_at: recv, start: c.start, f: c.f,
      reads: { gets: sum(a.gets), misses: sum(a.misses), bytes: a.get_bytes, by_table: byTable(a.gets) },
      verified_at: null, commit: null, durable_at: null, step_blocks: 0, i: c.blocks.length,
    });
  }

  end(res) {
    const c = this.cur;
    this.cur = null;
    if (!c) return;
    this.st.steps++;
    if (!res.ok) { this.st.rolled_back += c.blocks.length; return; } // nothing of it landed
    const sql = this.chain.core.sql.counts();
    const a = this.acc;
    for (const b of c.blocks) b.step_blocks = c.blocks.length;
    let commit = null;
    if (res.wrote) {
      const blocks = this.unc.concat(c.blocks);
      this.unc = [];
      commit = {
        seq: this.chain.core.meta('seq') || 0, at: c.start, kind: c.kind, blocks: blocks.length,
        first: blocks.length ? blocks[0].n : null, last: blocks.length ? blocks[blocks.length - 1].n : null,
        rows_written: sql.rows_written - c.sql0.rows_written, rows_read: sql.rows_read - c.sql0.rows_read, stmts: sql.stmts - c.sql0.stmts,
        puts: sum(a.puts), dels: sum(a.dels), put_bytes: a.put_bytes, by_table: byTable(a.puts.map((p, t) => p + a.dels[t])),
        step_end: null, durable_at: null,
      };
      for (const b of blocks) b.commit = commit;
      this.commits.push(commit);
      if (this.commits.length > TF_E2E_COMMITS) this.commits.shift();
      this.st.commits++;
      // durable: the step's writes acknowledged by storage (replicated)
      this.chain.track(this.chain.ctx.storage.sync().then(() => {
        const t = Date.now();
        commit.durable_at = t;
        for (const b of blocks) b.durable_at = t;
        if (commit.step_end === null) { commit.step_end = t; for (const b of c.blocks) if (b.verified_at === null) b.verified_at = t; }
      }, () => {}));
    } else {
      for (const b of c.blocks) this.unc.push(b);
      if (this.unc.length > 4096) this.unc.splice(0, this.unc.length - 4096);
    }
    for (const b of c.blocks) {
      this.ring.push(b);
      this.st.blocks++;
    }
    if (this.ring.length > TF_E2E_RING) this.ring.splice(0, this.ring.length - TF_E2E_RING);
    if (c.blocks.length || commit) this.probe(c.blocks, commit);
  }

  // The step's end, stamped by the first I/O after it.
  probe(blocks, commit) {
    const b = this.chain.budget;
    if (this.probing >= TF_E2E_PROBES || (b && (b.closed || b.fetches >= b.max))) { this.st.probe_skips++; return; }
    if (b) b.fetches++;
    this.probing++;
    this.st.probes++;
    this.chain.track(fetch(this.chain.env.TF_PROBE_URL || TF_PROBE_URL).then((r) => r.arrayBuffer()).then(() => {
      const t = Date.now();
      for (const x of blocks) if (x.verified_at === null || x.verified_at > t) x.verified_at = t;
      if (commit && (commit.step_end === null || commit.step_end > t)) commit.step_end = t;
    }, () => { this.st.probe_errors++; }).finally(() => { this.probing--; }));
  }

  // One block record as /_tf/blocks shows it (docs/E2E.md).
  view(b) {
    const d = (x, y) => (x === null || y === null || x === undefined || y === undefined ? null : x - y);
    const c = b.commit;
    const bw = c ? d(c.at, b.verified_at) : null;
    return {
      n: b.n, hash: b.hash, txs: b.txs, ok: b.ok, bad: b.bad,
      seen_at: new Date(b.seen_at).toISOString(),
      recv_at: new Date(b.recv_at).toISOString(),
      step: { kind: b.kind === EV_FETCHED ? 'fetched' : b.kind === EV_TICK ? 'tick' : 'rpc', blocks: b.step_blocks, index: b.i },
      ms: {
        fetch: b.f ? b.f.fetch_ms : null,
        upstream: b.f ? b.f.up_ms : null,
        cert_wait: d(b.recv_at, b.seen_at),
        queue: d(b.start, b.recv_at),
        step: d(b.verified_at, b.start),
        verified: d(b.verified_at, b.seen_at),
        batch_wait: bw === null ? null : Math.max(0, bw), // 0: committed by its own step
        commit_step: c ? d(c.step_end, c.at) : null,
        sync: c ? d(c.durable_at, c.step_end) : null,
        durable: d(b.durable_at, b.seen_at),
      },
      fetch: b.f ? { bytes: b.f.bytes, calls: b.f.calls, parts: b.f.parts } : null,
      reads: { chain: b.reads },
      commit: c ? { seq: c.seq, blocks: c.blocks, first: c.first, last: c.last, rows_written: c.rows_written, by_table: c.by_table, durable: c.durable_at !== null } : null,
      chain_lag_ms: b.chain_lag_ms,
    };
  }

  blocks(q) {
    const n = Math.max(1, Math.min(Number(q.n) || 64, TF_E2E_RING));
    const since = Number(q.since) || 0;
    const out = this.ring.filter((b) => b.n > since).slice(-n).map((b) => this.view(b));
    return { at: new Date().toISOString(), chain: this.chain.env.TF_CHAIN || 'chain', head: this.ring.length ? this.ring[this.ring.length - 1].n : null, uncommitted: this.unc.length, blocks: out };
  }

  // /status's e2e: percentiles over the last TF_E2E_WINDOW blocks.
  summary() {
    const w = this.ring.slice(-TF_E2E_WINDOW).map((b) => this.view(b));
    const ms = {};
    for (const k of TF_E2E_STAGES) ms[k] = q4(w.map((b) => b.ms[k]));
    const cs = this.commits.slice(-TF_E2E_WINDOW);
    const last = w.length ? w[w.length - 1] : null;
    return {
      window: w.length, first: w.length ? w[0].n : null, last_n: last ? last.n : null,
      ms,
      reads: { gets: q4(w.map((b) => b.reads.chain.gets)), misses: q4(w.map((b) => b.reads.chain.misses)), bytes: q4(w.map((b) => b.reads.chain.bytes)) },
      commits: {
        n: cs.length, blocks: q4(cs.map((c) => c.blocks)), rows_written: q4(cs.map((c) => c.rows_written)),
        rows_per_block: cs.length ? +(sum(cs.map((c) => c.rows_written)) / Math.max(1, sum(cs.map((c) => c.blocks)))).toFixed(2) : null,
        step_ms: q4(cs.map((c) => (c.step_end === null ? null : c.step_end - c.at))), sync_ms: q4(cs.map((c) => (c.durable_at === null || c.step_end === null ? null : c.durable_at - c.step_end))),
      },
      uncommitted: this.unc.length,
      last: last ? { n: last.n, ...last.ms, step_ms: last.ms.step } : null,
      counts: { ...this.st, since: new Date(this.t0).toISOString() },
    };
  }
}

// ---- the Chain DO: the single writer ----
export class Chain extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.core = new Core(ctx, env, 'chain');
    this.e2e = new E2E(this);
    this.core.tap = this.e2e;
    this.inflight = new Set();
    this.fetching = 0;
    this.deferred = []; // FETCHes waiting for a slot or the next alarm
    this.ftrace = []; // the last fetches: [issued ms mod 1e5, ms to answer, tag, calls, status, bytes, 429 retries]
    this.tokens = TF_RPC_BURST; // the upstream pacer
    this.tokensAt = Date.now();
    this.shipping = false;
    this.nextAlarm = 0;
    this.inAlarm = false; // an alarm is driving the core: ALARM actions only move nextAlarm
    this.budget = null; // the running alarm's {fetches, max, closed}
    this.kick = null; // wakes settle() when a step moves the core's ALARM
    this.meterInit();
    this.hstats = { fetches: 0, fetch_drops: 0, budget_drops: 0, blob_puts: 0, blob_drops: 0, blob_gets: 0, alarms: 0, ticks: 0, shipped: 0, batches: 0, ship_errors: 0, last_alarm: null, fetch_status: {}, calls: 0, subrequests: 0, rate: 0, deferred: 0, retries_429: 0, paced_ms: 0, hedges: 0, hedge_wins: 0, remote_parts: 0, prefetches: 0, prefetch_hits: 0, prefetch_misses: 0, t0: Date.now() };
    ctx.blockConcurrencyWhile(async () => {
      if (!this.paused() && (await ctx.storage.getAlarm()) === null) await ctx.storage.setAlarm(Date.now() + TF_ALARM_FLOOR_MS);
    });
    this.track(this.ship());
    this.probe = new BlockProbe(this); // per-block costs for GET /blocks
  }

  // GET /blocks: the block probe's ring (read-only, no step)
  probeBlocks(since) {
    return this.probe.snapshot(since);
  }

  // /_tf/pause's flag, read from tf_meta once per instance
  paused() {
    if (this.pausedC === undefined) this.pausedC = this.core.meta('paused') === 1;
    return this.pausedC;
  }

  track(p) {
    this.inflight.add(p);
    p.finally(() => this.inflight.delete(p));
    return p;
  }

  // Runs a committed step's actions in record order. Returns the REPLY.
  run(res) {
    if (!res.ok) return null;
    let reply = null;
    let alarm = false;
    for (const a of res.actions) {
      if (a.kind === A_FETCH) {
        const z = a.bytes.indexOf(0);
        this.fetchOut(a.bytes.slice(0, z), a.bytes.slice(z + 1));
      } else if (a.kind === A_BLOB_PUT) {
        const z = a.bytes.indexOf(0);
        const key = dec.decode(a.bytes.subarray(0, z));
        if (!this.env.BLOBS) { this.hstats.blob_drops++; continue; } // no R2: at most once allows it
        this.hstats.blob_puts++;
        this.track(this.env.BLOBS.put(key, a.bytes.slice(z + 1)).catch((e) => console.log('tf: BLOB_PUT ' + key + ': ' + e)));
      } else if (a.kind === A_BLOB_GET) {
        this.track(this.blobGet(a.bytes.slice()));
      } else if (a.kind === A_REPLY) {
        if (reply === null) reply = a.bytes.slice();
      } else if (a.kind === A_ALARM) {
        const ms = Number(rd64(a.bytes, 0) / 1000000n);
        alarm = true;
        this.nextAlarm = ms;
        if (!this.inAlarm) this.track(this.ctx.storage.setAlarm(ms)); // a running alarm re-arms when it ends
        else if (this.kick) this.kick();
      }
    }
    if (res.wrote) this.track(this.ship());
    res.alarm = alarm;
    return reply;
  }

  // A FETCH: sent now when a slot is free and the alarm's budget allows,
  // else held (TF_DEFER_MAX) until a slot frees or the next alarm starts,
  // instead of dropped: the core re-sends a lost fetch only after its own
  // retry time (20 s for the follower). Held fetches live in memory only,
  // so an eviction still loses them (at most once).
  fetchOut(urlb, body) {
    const b = this.budget;
    if (this.fetching >= TF_FETCH_MAX || (b && (b.closed || b.fetches >= b.max))) {
      if (b && b.fetches >= b.max) b.closed = true;
      if (this.deferred.length >= TF_DEFER_MAX) { this.hstats.fetch_drops++; return; }
      this.deferred.push([urlb, body]);
      this.hstats.deferred++;
      return;
    }
    if (b) b.fetches++;
    this.fetching++;
    this.hstats.fetches++;
    const calls = countCalls(body);
    this.hstats.calls += calls;
    const url = dec.decode(urlb);
    const t0 = Date.now();
    const p = (async () => {
      let status = 0;
      let b = new Uint8Array(0);
      try {
        const deadline = Date.now() + num(this.env.TF_FETCH_TIMEOUT_MS, TF_FETCH_TIMEOUT_MS);
        const parts = splitBatch(body, num(this.env.TF_SPLIT_CALLS, TF_SPLIT_CALLS));
        if (this.budget) this.budget.fetches += parts.length - 1; // each part is a subrequest
        this.hstats.subrequests += parts.length;
        const rs = await this.upstream(url, body, calls, deadline, parts);
        const bad = rs.find((r) => r.status !== 200);
        const got = bad ? bad.got : rs.length === 1 ? rs[0].got : joinBatches(rs.map((r) => r.got));
        const st = bad ? bad.status : got ? 200 : 502; // 502: a part answered something other than an array
        if (got && 8 + urlb.length + got.length > TF_IN_CAP) status = 1;
        else { status = st; b = got || new Uint8Array(0); }
        this.ftrace.push([t0 % 100000, Date.now() - t0, url.slice(url.indexOf('#') + 1), calls, status, b.length, rs.reduce((s, r) => s + r.tries, 0), parts.length]);
        this.e2e.received(t0, rs, b.length, calls);
        if (this.ftrace.length > 96) this.ftrace.shift();
      } catch (e) {
        status = 0;
      } finally {
        this.fetching--;
        this.hstats.fetch_status[status] = (this.hstats.fetch_status[status] || 0) + 1;
      }
      const ev = new Uint8Array(8 + urlb.length + b.length);
      u32le(ev, 0, status);
      u32le(ev, 4, urlb.length);
      ev.set(urlb, 8);
      ev.set(b, 8 + urlb.length);
      this.run(this.core.step(EV_FETCHED, ev));
      this.undefer();
    })();
    this.track(p);
  }

  // One POST (or GET) upstream, paced, a 429 retried with back-off while
  // the alarm's budget allows. {status, got, tries}; a network error throws.
  async post(url, body, calls, deadline, stop, paced) {
    for (let t = 0; ; t++) {
      if (!(paced && t === 0)) await this.pace(calls);
      const tmo = AbortSignal.timeout(Math.max(1, deadline - Date.now()));
      const init = { signal: stop ? AbortSignal.any([tmo, stop]) : tmo };
      if (body.length) Object.assign(init, { method: 'POST', body, headers: { 'content-type': 'application/json' } });
      const t1 = Date.now(); // after the pacer: the POST leaves now
      const r = await fetch(url, init);
      const hdr = Date.now(); // the answer's headers are in
      const got = new Uint8Array(await r.arrayBuffer());
      const hint = r.status === 429 ? hint429(got) : 0;
      if (r.status === 429 && t < (hint ? TF_429_HINT_TRIES : TF_429_TRIES) && this.budget && !this.budget.closed && this.budget.fetches < this.budget.max) {
        // back off and try again here: the core would wait a TICK
        this.budget.fetches++;
        this.hstats.retries_429++;
        const ra = Number(r.headers.get('retry-after'));
        const ms = hint ? hint + Math.floor(Math.random() * 25) : ra > 0 && ra < 10 ? ra * 1000 : 200 * 2 ** t + Math.floor(Math.random() * 100);
        this.paceBlock(hint ? 0.9 : 0.7);
        if (Date.now() + ms >= deadline) return { status: 429, got, tries: t + 1 };
        await new Promise((res) => setTimeout(res, ms));
        continue;
      }
      if (r.status === 200) this.paceOk();
      return { status: r.status, got, tries: t, sent: t1, hdr };
    }
  }

  // Held fetches into the free slots, while the alarm's budget allows.
  undefer() {
    const b = this.budget;
    while (this.deferred.length && this.fetching < TF_FETCH_MAX && !(b && (b.closed || b.fetches >= b.max))) {
      const [u, body] = this.deferred.shift();
      this.fetchOut(u, body);
    }
  }

  // The upstream pacer: a token bucket of JSON-RPC calls (TF_RPC_CALLS_PER_S,
  // TF_RPC_BURST), so a phase's burst of batches waits here instead of
  // drawing 429s. A 429 empties the bucket for its back-off.
  // The rate adapts (AIMD): each 429 cuts it by 30% (to TF_RPC_MIN_PER_S at
  // least), each answer adds one call a second back, up to the configured
  // rate; the bucket holds a second's worth (TF_RPC_BURST at most).
  async pace(calls) {
    const max = num(this.env.TF_RPC_CALLS_PER_S, TF_RPC_CALLS_PER_S);
    if (this.rate === undefined) this.rate = max;
    for (let fuel = 0; fuel < 1000; fuel++) {
      const rate = this.rate, cap = Math.max(Math.min(TF_RPC_BURST, rate), calls);
      const now = Date.now();
      this.tokens = Math.min(cap, this.tokens + ((now - this.tokensAt) * rate) / 1000);
      this.tokensAt = now;
      if (this.tokens >= calls) { this.tokens -= calls; return; }
      const ms = Math.ceil(((calls - this.tokens) * 1000) / rate);
      this.hstats.paced_ms += ms;
      await new Promise((r) => setTimeout(r, ms));
    }
  }
  paceBlock(cut = 0.7) {
    this.tokens = Math.min(this.tokens, 0); // refills while the back-off sleeps
    this.rate = Math.max(TF_RPC_MIN_PER_S, (this.rate ?? TF_RPC_CALLS_PER_S) * cut);
  }
  paceOk() {
    this.rate = Math.min(num(this.env.TF_RPC_CALLS_PER_S, TF_RPC_CALLS_PER_S), (this.rate ?? TF_RPC_CALLS_PER_S) + 1);
  }

  // ---- the hedge and the lag meter (low-lag following) ----

  // post(), hedged: a whole FETCH (not a part of a split batch) of at most
  // TF_HEDGE_CALLS calls (default 3: the tip's poll) unanswered after TF_HEDGE_MS (0: never) is sent once
  // more, and the first 200 wins (the other is aborted). A first answer
  // that is not 200, or a network error, sends the hedge at once. An
  // upstream answer's tail (a hung connection, a slow edge) then costs
  // the follower TF_HEDGE_MS instead of the fetch timeout and the core's
  // retry_ms. Each hedge is a subrequest of the alarm's budget.
  async postHedged(url, body, calls, deadline, whole) {
    const hm = num(this.env.TF_HEDGE_MS, 0);
    if (!hm || !whole || calls > num(this.env.TF_HEDGE_CALLS, 3)) return this.post(url, body, calls, deadline);
    await this.pace(calls); // the hedge's clock starts when the request goes out
    return new Promise((resolve, reject) => {
      const stop = new AbortController();
      let running = 0, hedged = false, done = false, last = null, err = null, timer = null;
      const finish = () => {
        done = true;
        clearTimeout(timer);
        stop.abort();
        if (last) resolve(last); else reject(err || new TfError('tf: hedge'));
      };
      const start = (i) => {
        running++;
        this.post(url, body, calls, deadline, stop.signal, i === 0).then((r) => {
          running--;
          if (done) return;
          last = r;
          if (r.status === 200) { if (i) this.hstats.hedge_wins++; finish(); }
          else if (!hedged) hedge();
          else if (!running) finish();
        }, (e) => {
          running--;
          if (done) return;
          err = e;
          if (!hedged) hedge();
          else if (!running) finish();
        });
      };
      const hedge = () => {
        if (hedged || done) return;
        hedged = true;
        const b = this.budget;
        if (Date.now() + 50 >= deadline || (b && (b.closed || b.fetches >= b.max))) { if (!running) finish(); return; }
        if (b) b.fetches++;
        this.hstats.subrequests++;
        this.hstats.hedges++;
        start(1);
      };
      timer = setTimeout(hedge, hm);
      start(0);
    });
  }

  // A FETCH's parts upstream (hedged), or the prefetch's answer when the
  // prefetch asked exactly this request. While behind, a window of
  // TF_PF_WINDOW blocks (the core's IG_WMAX) is answered and executed one
  // after another; the core's next request is then the same calls for the
  // next window, so the host asks for it at once (TF_PREFETCH=1) and the
  // fetch overlaps the execution. A prefetch is used only when the core's
  // request is byte for byte the one it sent (finalized blocks and their
  // certificates do not change; eth_blockNumber's head is only older),
  // and is dropped otherwise or on any answer but 200.
  async upstream(url, body, calls, deadline, parts) {
    const key = url.replace(/#.*$/, '') + ' ' + dec.decode(body);
    const pf = this.pf;
    this.pf = null;
    let rs = null;
    if (pf && pf.key === key) {
      rs = await pf.p;
      if (rs && rs.every((r) => r.status === 200)) this.hstats.prefetch_hits++;
      else rs = null;
    } else if (pf) this.hstats.prefetch_misses++;
    if (!rs) {
      this.prefetch(url, key, body, deadline);
      rs = await this.sendParts(url, body, calls, deadline, parts);
    } else this.prefetch(url, key, body, deadline);
    this.pfLast = rs.reduce((s, r) => s + (r.got ? r.got.length : 0), 0);
    return rs;
  }
  // The parts of one FETCH upstream: a whole small request (the tip's poll)
  // from this object, hedged; the parts of a catch-up window spread over
  // the Fetcher objects TF_FETCHERS names (location hints, such as
  // "enam,weur"; "local" is this object), round robin. Upstream limits
  // calls per source address and every object in one location shares one,
  // so fetchers elsewhere add their own budget; the blocks they bring are
  // checked here like any (hashes, certificate, execution).
  sendParts(url, body, calls, deadline, parts) {
    const fl = parts.length > 1 ? list(this.env.TF_FETCHERS) : new Set();
    if (!fl.size || !this.env.FETCHER) return Promise.all(parts.map((pb) => this.postHedged(url, pb, pb === body ? calls : countCalls(pb), deadline, parts.length === 1)));
    const hs = [...fl];
    return Promise.all(parts.map((pb, i) => {
      const h = hs[(i + (this.fturn = (this.fturn || 0) + 1)) % hs.length];
      if (h === 'local') return this.post(url, pb, countCalls(pb), deadline);
      this.hstats.remote_parts++;
      const f = this.env.FETCHER.get(this.env.FETCHER.idFromName('fetcher-' + h), { locationHint: h });
      return f.post(url, pb, Math.max(1, deadline - Date.now())).catch((e) => ({ status: 0, got: new Uint8Array(0), tries: 0, err: String(e) }));
    }));
  }

  prefetch(url, key, body, deadline) {
    if (num(this.env.TF_PREFETCH, 0) !== 1 || (this.pfLast || 0) > TF_PF_BYTES) return;
    const next = nextWindow(body, TF_PF_WINDOW);
    if (!next) return;
    const parts = splitBatch(next, num(this.env.TF_SPLIT_CALLS, TF_SPLIT_CALLS));
    const b = this.budget;
    if (!b || b.closed || b.fetches + 2 * parts.length >= b.max) return;
    b.fetches += parts.length;
    this.hstats.subrequests += parts.length;
    this.hstats.prefetches++;
    const p = this.sendParts(url, next, 0, deadline + num(this.env.TF_FETCH_TIMEOUT_MS, TF_FETCH_TIMEOUT_MS), parts).catch(() => null);
    this.pf = { key: key.slice(0, key.indexOf(' ') + 1) + dec.decode(next), p };
  }

  // The lag meter, from the core's blk lines (lag_ms= is now minus the
  // block's timestamp when it was imported) and the alarm loop: per
  // instance, the last TF_LAG_RING blocks' lag_ms (median, p99, max), the
  // gaps between blocks over TF_STALL_MS (each with what the fetch and the
  // alarm loop were doing), and the gaps between alarms.
  meterInit() {
    this.lagm = { ring: new Float64Array(TF_LAG_RING), n: 0, t_blk: 0, height: 0, gap_max: 0, gaps: [0, 0, 0, 0, 0], stalls: [], alarm_end: 0, alarm_gap_max: 0, alarm_gaps_1s: 0, t0: Date.now() };
    this.core.onLog = (s) => this.meterLog(s);
  }
  meterLog(s) {
    if (s.charCodeAt(0) !== 98 || !s.startsWith('blk ')) return;
    const m = this.lagm, now = Date.now();
    const h = Number(s.slice(4, s.indexOf(' ', 4)));
    const lm = /lag_ms=(\d+)/.exec(s);
    if (lm) { m.ring[m.n % TF_LAG_RING] = Number(lm[1]); m.n++; }
    if (m.t_blk) {
      const gap = now - m.t_blk;
      if (gap > m.gap_max) m.gap_max = gap;
      m.gaps[gap < 1000 ? 0 : gap < 2000 ? 1 : gap < 5000 ? 2 : gap < 20000 ? 3 : 4]++;
      if (gap >= TF_STALL_MS) {
        const f = this.ftrace.slice(-3).map((x) => x[1] + 'ms/' + x[4] + (x[6] ? '/r' + x[6] : ''));
        m.stalls.push({ at: new Date(m.t_blk).toISOString(), ms: gap, height: h, fetches: f, in_alarm: this.inAlarm, boots: this.core.stats.boots, err: { ...this.hstats.fetch_status } });
        if (m.stalls.length > 16) m.stalls.shift();
      }
    }
    m.t_blk = now;
    m.height = h;
  }
  meterAlarm(t0) {
    const m = this.lagm;
    if (!m.alarm_end) return;
    const gap = t0 - m.alarm_end;
    if (gap > m.alarm_gap_max) m.alarm_gap_max = gap;
    if (gap >= 1000) m.alarm_gaps_1s++;
  }
  meterStats() {
    const m = this.lagm, k = Math.min(m.n, TF_LAG_RING);
    const a = Array.from(m.ring.subarray(0, k)).sort((x, y) => x - y);
    const q = (p) => (k ? a[Math.min(k - 1, Math.floor(p * k))] : null);
    return { blocks: m.n, window: k, lag_ms_p50: q(0.5), lag_ms_p99: q(0.99), lag_ms_max: k ? a[k - 1] : null, over_1s: a.filter((x) => x >= 1000).length, over_2s: a.filter((x) => x >= 2000).length, gap_max_ms: m.gap_max, gaps: { lt1s: m.gaps[0], lt2s: m.gaps[1], lt5s: m.gaps[2], lt20s: m.gaps[3], ge20s: m.gaps[4] }, stalls: m.stalls, alarm_gap_max_ms: m.alarm_gap_max, alarm_gaps_1s: m.alarm_gaps_1s, since: new Date(m.t0).toISOString() };
  }

  async blobGet(keyb) {
    this.hstats.blob_gets++;
    const key = dec.decode(keyb);
    let found = 0;
    let b = new Uint8Array(0);
    try {
      const o = this.env.BLOBS ? await this.env.BLOBS.get(key) : null; // no R2: every key is absent
      if (o) {
        const got = new Uint8Array(await o.arrayBuffer());
        if (8 + keyb.length + got.length > TF_IN_CAP) found = 2;
        else { found = 1; b = got; }
      }
    } catch (e) {
      console.log('tf: BLOB_GET ' + key + ': ' + e);
      return; // no event: the core asks again
    }
    const ev = new Uint8Array(8 + keyb.length + b.length);
    u32le(ev, 0, found);
    u32le(ev, 4, keyb.length);
    ev.set(keyb, 8);
    ev.set(b, 8 + keyb.length);
    this.run(this.core.step(EV_BLOB, ev));
  }

  // The outbox to R2 in batches: diff/<first seq> holds the diffs first..end
  // (whole diffs, about TF_SHIP_BATCH bytes), deleted once R2 has them. The
  // batch's end goes into tf_meta before the put, so after an eviction the
  // same batch is put again byte for byte: a replica that read it looks for
  // diff/<end + 1>, which is where the next batch starts.
  async ship() {
    if (this.shipping || !this.core.difflog) return;
    this.shipping = true;
    try {
      await new Promise((r) => setTimeout(r, TF_SHIP_DELAY_MS));
      const sql = this.ctx.storage.sql;
      for (let fuel = 0; fuel < TF_SHIP_MAX; fuel++) {
        const rows = sql.exec('SELECT seq, length(d) AS n FROM tf_outbox ORDER BY seq, part LIMIT ?', TF_SHIP_ROWS).toArray();
        if (!rows.length) break;
        const first = rows[0].seq;
        let end = this.core.meta('ship_end');
        if (end === null || end < first) {
          // whole diffs up to TF_SHIP_BATCH bytes, at least the first; a
          // diff cut by the row limit waits for the next batch
          end = first;
          let bytes = 0;
          for (let i = 0; i < rows.length; i++) {
            const r = rows[i];
            if (r.seq !== end && (bytes + r.n > TF_SHIP_BATCH || rows.length === TF_SHIP_ROWS && r.seq === rows[rows.length - 1].seq)) break;
            end = r.seq;
            bytes += r.n;
          }
          this.core.setMeta('ship_end', end);
        }
        const parts = sql.exec('SELECT d FROM tf_outbox WHERE seq BETWEEN ? AND ? ORDER BY seq, part', first, end).toArray().map((r) => new Uint8Array(r.d));
        const total = parts.reduce((s, p) => s + p.length, 0);
        await this.env.BLOBS.put('diff/' + hex16(first), concat(parts, total));
        sql.exec('DELETE FROM tf_outbox WHERE seq BETWEEN ? AND ?', first, end);
        this.hstats.shipped += end - first + 1;
        this.hstats.batches++;
      }
    } catch (e) {
      this.hstats.ship_errors++;
      console.log('tf: ship: ' + e);
    } finally {
      this.shipping = false;
    }
  }

  // Waits while work is in flight, until until() (ms, read again whenever
  // a step moved the core's ALARM) at the latest.
  async settle(until) {
    for (let fuel = 0; fuel < 100000 && this.inflight.size; fuel++) {
      const u = until();
      if (Date.now() >= u) break;
      const kick = new Promise((r) => (this.kick = r));
      await Promise.race([Promise.allSettled([...this.inflight]), kick, new Promise((r) => setTimeout(r, Math.max(1, u - Date.now())))]);
      this.kick = null;
    }
  }

  // One alarm drives the core for a budget, then re-arms. It TICKs, lets
  // the answers to that TICK's fetches run as FETCHED steps, and TICKs
  // again when the core's ALARM is due, sleeping until then if that is
  // inside the budget: one invocation follows many blocks. The budget is
  // wall time (TF_ALARM_BUDGET_MS, which bounds CPU time too: Workers bill
  // CPU only while the isolate runs) and fetches started
  // (TF_ALARM_FETCHES, each a subrequest of this invocation). When it is
  // spent, new FETCHes are dropped (at most once: the core re-issues on its
  // next TICK), the last answers get TF_DRAIN_MS, and the alarm is set to
  // the core's ALARM (or TF_ALARM_FLOOR_MS ahead when it set none or a
  // step rolled back). maxTicks = 1 is /_tf/tick: one TICK and its events (the runtime
  // passes an alarm-info object instead, which means no limit).
  async alarm(maxTicks) {
    if (this.paused()) return; // /_tf/pause: no re-arm
    this.hstats.alarms++;
    this.peerKeep();
    const t0 = Date.now();
    this.meterAlarm(t0);
    const end = t0 + num(this.env.TF_ALARM_BUDGET_MS, TF_ALARM_BUDGET_MS);
    const ticks = typeof maxTicks === 'number' ? Math.min(maxTicks, TF_ALARM_TICKS) : TF_ALARM_TICKS;
    const b = { fetches: 0, max: num(this.env.TF_ALARM_FETCHES, TF_ALARM_FETCHES), closed: false };
    this.budget = b;
    this.inAlarm = true;
    this.undefer(); // what the last alarm held
    const steps0 = this.core.stats.steps, rb0 = this.core.stats.rollbacks;
    let n = 0, ok = true;
    try {
      while (n < ticks) {
        this.nextAlarm = 0;
        const ev = new Uint8Array(8);
        u64le(ev, 0, nowNs());
        const res = this.core.step(EV_TICK, ev);
        n++;
        this.hstats.ticks++;
        this.run(res);
        if (!res.ok) { ok = false; break; }
        if (!res.alarm) this.nextAlarm = Date.now() + TF_ALARM_FLOOR_MS;
        // this TICK's events, until the core's next TICK is due
        await this.settle(() => Math.min(end, this.nextAlarm));
        if (b.closed || Date.now() >= end || n >= ticks || this.paused()) break;
        if (this.nextAlarm >= end) break;
        // always a timer, even when the TICK is due now: Workers advance
        // Date.now() only across I/O, and the budget reads it
        await new Promise((r) => setTimeout(r, Math.max(0, this.nextAlarm - Date.now())));
      }
      b.closed = true;
      const drain = Date.now() + TF_DRAIN_MS;
      await this.settle(() => drain);
    } finally {
      this.inAlarm = false;
      this.budget = null;
      if (!ok || !this.nextAlarm) this.nextAlarm = Date.now() + TF_ALARM_FLOOR_MS;
      if (ok && this.deferred.length) this.nextAlarm = Date.now(); // held fetches go out at once
      if (!this.paused()) await this.ctx.storage.setAlarm(Math.max(this.nextAlarm, Date.now()));
      this.lagm.alarm_end = Date.now();
      this.track(this.ship());
      this.hstats.last_alarm = { at: new Date(t0).toISOString(), ms: Date.now() - t0, ticks: n, steps: this.core.stats.steps - steps0, rollbacks: this.core.stats.rollbacks - rb0, fetches: b.fetches, closed_by_budget: b.fetches >= b.max };
    }
  }

  // A "#p2p" event from the Peer DO (src-tl/cf/ingest.tl ig_p2p): one RPC
  // step; its reply is "next=<n> fed=<k> p2p=<total>".
  async p2pIn(body) {
    const res = this.core.step(EV_RPC, enc.encode(body));
    const reply = this.run(res);
    return { reply: reply === null ? null : dec.decode(reply), err: res.ok ? null : res.err };
  }

  // The Peer DO kept running (TF_P2P=1 binds PEER), once an alarm.
  peerKeep() {
    if (!this.env.PEER || this.env.TF_P2P !== '1') return;
    const id = this.env.PEER.idFromName(this.env.TF_CHAIN || 'chain');
    this.track(this.env.PEER.get(id).ensure().catch((e) => { this.hstats.peer_error = String(e).slice(0, 200); }));
  }

  // JSON-RPC from the edge: one request body, one RPC step.
  async rpc(body) {
    const t = timing.begin(this);
    const res = this.core.step(EV_RPC, enc.encode(body));
    const reply = this.run(res);
    if (reply === null) return { status: 500, body: JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32603, message: res.ok ? 'no reply' : res.err } }), timing: timing.end(this, t) };
    return { status: 200, body: dec.decode(reply), timing: timing.end(this, t) };
  }

  stats() {
    const ob = this.core.sql.exec('SELECT COUNT(*) AS n FROM tf_outbox').toArray()[0].n;
    this.hstats.rate = Math.round(this.rate ?? 0);
    return { ...this.core.stats, sql: this.core.sql.counts(), ...this.hstats, lag: this.meterStats(), seq: this.core.meta('seq') || 0, outbox: ob, inflight: this.inflight.size, paused: this.paused(), db_bytes: this.ctx.storage.sql.databaseSize, next_alarm: this.nextAlarm ? new Date(this.nextAlarm).toISOString() : null };
  }

  // GET /status: the core's tf_status (one RPC step) and the host's stats.
  async status() {
    const r = await this.rpc('{"jsonrpc":"2.0","id":1,"method":"tf_status","params":[]}');
    let core = null;
    try { const j = JSON.parse(r.body); core = j.result ?? { error: j.error }; } catch { core = { error: r.body.slice(0, 200) }; }
    return { core, host: this.stats(), e2e: this.e2e.summary() };
  }

  // GET /_tf/blocks (public, read-only): the last block records (docs/E2E.md).
  blocks(q) {
    return this.e2e.blocks(q || {});
  }

  // Admin (TF_ADMIN=1 only; the edge refuses otherwise).
  async admin(path, q, body) {
    if (path === '/_tf/stats') return this.stats();
    if (path === '/_tf/where') return timing.where(this);
    if (path === '/_tf/logs') return { logs: this.core.logs, fetch_status: this.hstats.fetch_status, fetches: this.ftrace };
    if (path === '/_tf/fail') return this.core.failure();
    // a deploy does not replace an object that is never idle (the alarm
    // loop): this drops the instance, and the next request or alarm starts
    // the new code (the alarm stays armed)
    if (path === '/_tf/restart') { setTimeout(() => this.ctx.abort('tf: restart'), 100); return { restarting: true }; }
    if (path === '/_tf/rpc') return this.rpc(body);
    if (path === '/_tf/tick') { await this.alarm(1); return this.stats(); }
    if (path === '/_tf/pause') { this.core.setMeta('paused', 1); this.pausedC = true; await this.ctx.storage.deleteAlarm(); return this.stats(); }
    if (path === '/_tf/resume') { this.core.setMeta('paused', 0); this.pausedC = false; await this.ctx.storage.setAlarm(Date.now()); return this.stats(); }
    if (path === '/_tf/reset') {
      // every page, the meta and the outbox: the core starts again from its config
      await this.ctx.storage.deleteAlarm();
      await this.ctx.storage.deleteAll();
      this.core = new Core(this.ctx, this.env, 'chain');
      this.e2e = new E2E(this);
      this.core.tap = this.e2e;
      this.core.onLog = (s) => this.meterLog(s);
      this.probe.attach(this.core);
      this.pausedC = undefined;
      await this.ctx.storage.setAlarm(Date.now() + TF_ALARM_FLOOR_MS);
      return this.stats();
    }
    if (path === '/_tf/loop') {
      // n steps of the same RPC body back to back (the per-step host cost)
      const n = Math.min(Number(q.n || 1), TF_LOOP_MAX);
      const ev = enc.encode(body);
      let last = null;
      for (let i = 0; i < n; i++) last = this.run(this.core.step(EV_RPC, ev));
      return { n, last: last && dec.decode(last) };
    }
    if (path === '/_tf/r2bench') {
      const n = Math.min(Number(q.n || 10), 10000);
      const size = Math.min(Number(q.size || 1024), TF_IN_CAP);
      const v = new Uint8Array(size);
      crypto.getRandomValues(v.subarray(0, Math.min(size, 65536)));
      let t0 = Date.now();
      for (let i = 0; i < n; i++) await this.env.BLOBS.put('bench/' + i, v);
      const put = Date.now() - t0;
      t0 = Date.now();
      let got = 0;
      for (let i = 0; i < n; i++) got += (await (await this.env.BLOBS.get('bench/' + i)).arrayBuffer()).byteLength;
      const get = Date.now() - t0;
      assert(got === n * size, 'r2bench read back');
      return { n, size, put_ms: put, get_ms: get, put_ms_each: put / n, get_ms_each: get / n };
    }
    if (path === '/_tf/upbench') {
      // n sequential JSON-RPC POSTs to TF_RPC from this DO (body: the request;
      // default eth_blockNumber): the upstream's latency as the core sees it
      // (c at once: c concurrent workers, the statuses and a 429's headers)
      const n = Math.min(Number(q.n || 10), 100), c = Math.max(1, Math.min(Number(q.c || 1), 16));
      const req = body || '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}';
      const ms = [];
      let bytes = 0, status = 0, h429 = null;
      const statuses = {};
      let next = 0;
      const t00 = Date.now();
      await Promise.all(Array.from({ length: c }, async () => {
        while (next < n) {
          next++;
          const t0 = Date.now();
          const r = await fetch(this.env.TF_RPC, { method: 'POST', body: req, headers: { 'content-type': 'application/json' } });
          bytes = (await r.arrayBuffer()).byteLength;
          status = r.status;
          statuses[status] = (statuses[status] || 0) + 1;
          if (status === 429 && !h429) h429 = Object.fromEntries([...r.headers].filter(([k]) => /rate|retry|limit|cf-ray|server/i.test(k)));
          ms.push(Date.now() - t0);
        }
      }));
      const s = [...ms].sort((a, b) => a - b);
      const wall = Date.now() - t00;
      let colo = null; // where this DO runs
      try { colo = /colo=(\w+)/.exec(await (await fetch('https://www.cloudflare.com/cdn-cgi/trace')).text())?.[1] || null; } catch {}
      return { n, c, status, statuses, h429, wall_ms: wall, bytes, ms_median: s[Math.floor(n / 2)], ms_min: s[0], ms_max: s[n - 1], colo };
    }
    if (path === '/_tf/clock') return this.clockProbe(q);
    if (path === '/_tf/snapshot') return this.snapshot();
    if (path === '/_tf/finbench') return this.finbench(q, body);
    if (path === '/_tf/snap') return this.snapIn(Number(q.off), body);
    if (path === '/_tf/sqlbench') {
      // raw DO SQLite, no wasm: n 32-byte upserts in one transactionSync
      // (one), each in its own (each), or autocommitted (auto)
      const n = Math.min(Number(q.n || 1), TF_LOOP_MAX);
      const sql = this.ctx.storage.sql;
      sql.exec('CREATE TABLE IF NOT EXISTS tf_bench (k INTEGER PRIMARY KEY, v BLOB NOT NULL)');
      const v = new Uint8Array(32).buffer;
      if (q.mode === 'one') this.ctx.storage.transactionSync(() => { for (let i = 0; i < n; i++) sql.exec('INSERT OR REPLACE INTO tf_bench (k, v) VALUES (?, ?)', i, v); });
      else if (q.mode === 'each') for (let i = 0; i < n; i++) this.ctx.storage.transactionSync(() => sql.exec('INSERT OR REPLACE INTO tf_bench (k, v) VALUES (?, ?)', i, v));
      else for (let i = 0; i < n; i++) sql.exec('INSERT OR REPLACE INTO tf_bench (k, v) VALUES (?, ?)', i, v);
      return { n, mode: q.mode };
    }
    return { error: 'no admin route ' + path };
  }

  // /_tf/clock?ms=: does the clock move inside synchronous work here? A
  // busy loop of about ms (counted in SQLite statements and hashing), Date.now()
  // and performance.now() read before and after it, then again after one
  // timer turn (Workers advance the clock only across I/O).
  async clockProbe(q) {
    const n = Math.min(Number(q.n || 20000), 1000000);
    // pre=1: one probe first, so the start is a fresh I/O stamp too
    if (q.pre === '1') await fetch(this.env.TF_PROBE_URL || TF_PROBE_URL).then((r) => r.arrayBuffer());
    const d0 = Date.now(), p0 = performance.now();
    let x = 0;
    const sql = this.ctx.storage.sql;
    if (q.mode === 'js') { for (let i = 0; i < n * 1000; i++) x = (x * 1103515245 + i) % 2147483647; }
    else for (let i = 0; i < n; i++) x += sql.exec('SELECT ? AS v', i).toArray()[0].v;
    const d1 = Date.now(), p1 = performance.now();
    const out = { n, x, sync_date_ms: d1 - d0, sync_perf_ms: p1 - p0 };
    const st = this.ctx.storage;
    const probes = { timer: () => new Promise((r) => setTimeout(r, 0)), sync: () => st.sync(), get: () => st.get('tf-clock'), digest: () => crypto.subtle.digest('SHA-256', new Uint8Array(8)), alarm: () => st.getAlarm(), cf: () => fetch(this.env.TF_PROBE_URL || TF_PROBE_URL).then((r) => r.arrayBuffer()) };
    for (const k of String(q.p || 'timer,sync,sync,get,digest,alarm').split(',')) {
      const a = Date.now();
      await probes[k]();
      out[k + '_' + Object.keys(out).length] = [Date.now() - d0, Date.now() - a];
    }
    return out;
  }

  // POST /_tf/finbench?k=&reps= with body {"number", "hash", "certificate"} (a
  // block's, as consensus_getFinalization answers): the core's certificate
  // check k times in one RPC step ("#fin", src-tl/cf/ingest.tl). Date.now()
  // moves only across I/O here, so each step is bracketed by an awaited
  // scheduler.wait(1), and the same step with k = 0 is the baseline.
  async finbench(q, body) {
    const k = Math.max(1, Math.min(Number(q.k || 100), 10000)), reps = Math.max(1, Math.min(Number(q.reps || 3), 20));
    const o = JSON.parse(body);
    const one = async (n) => {
      await scheduler.wait(1);
      const t0 = Date.now();
      const r = this.run(this.core.step(EV_RPC, enc.encode('#fin\n' + JSON.stringify({ number: o.number, hash: o.hash, certificate: o.certificate, k: n }))));
      await scheduler.wait(1);
      return { ms: Date.now() - t0, reply: r && dec.decode(r) };
    };
    const base = [], ms = [];
    let reply = null;
    for (let i = 0; i < reps; i++) { base.push((await one(0)).ms); const r = await one(k); ms.push(r.ms); reply = r.reply; }
    const med = (a) => [...a].sort((x, y) => x - y)[a.length >> 1];
    return { k, reps, base_ms: base, k_ms: ms, reply, us_per_check: Math.round((med(ms) - med(base)) * 1000 / k) };
  }

  // POST /_tf/snap?off=N: bytes [N, N + body) of a TLSNAP02 snapshot into
  // the full-state core (src-tl/cf/full.tl), each TF_SNAP_EVENT of them a
  // "#snap" event (u64 offset, bytes) in its own step and transaction.
  // The core answers {next, phase, ...}: next is the offset it wants
  // (an offset already in is skipped, one past it refused), phase 2 once
  // the last chunk checked the header's state root, 3 when the snapshot
  // was refused. A client sends chunks at next until phase is 2.
  snapIn(off, body) {
    assert(Number.isSafeInteger(off) && off >= 0, 'off');
    const b = body instanceof Uint8Array ? body : new Uint8Array(body || 0);
    let last = null;
    const t0 = Date.now();
    let steps = 0;
    for (let o = 0; o < b.length || steps === 0; ) {
      const n = Math.min(TF_SNAP_EVENT, b.length - o);
      const ev = new Uint8Array(13 + n);
      ev.set(enc.encode('#snap'), 0);
      u64le(ev, 5, BigInt(off + o));
      ev.set(b.subarray(o, o + n), 13);
      const res = this.core.step(EV_RPC, ev);
      steps++;
      const reply = this.run(res);
      if (reply === null) return { error: res.ok ? 'no reply' : res.err, at: off + o, steps };
      last = JSON.parse(dec.decode(reply));
      if (last.phase === 2 || last.phase === 3 || n === 0) break;
      // the core wants another offset (a resend, or a gap): stop, the client resends from next
      if (last.next !== off + o + n) break;
      o += n;
    }
    return { ...last, steps, ms: Date.now() - t0 };
  }

  // A snapshot at the last committed seq: every page, read synchronously
  // (so no step interleaves), then written to R2 as snap/<seq>/<part> and
  // snap/latest. Bounded by TF_SNAP_MAX: mainnet needs a streamed one.
  async snapshot() {
    const seq = this.core.meta('seq') || 0;
    const parts = [];
    let cur = [], len = 16, total = 0;
    const flush = () => {
      const b = new Uint8Array(len);
      b.set(enc.encode('TFD1'), 0);
      u64le(b, 4, BigInt(seq));
      u32le(b, 12, len - 16);
      let o = 16;
      for (const r of cur) {
        b[o] = 1; u32le(b, o + 1, r.t); u32le(b, o + 5, r.k.length); b.set(r.k, o + 9); o += 9 + r.k.length;
        u32le(b, o, r.v.length); b.set(r.v, o + 4); o += 4 + r.v.length;
      }
      parts.push(b);
      cur = []; len = 16;
    };
    for (const r of this.ctx.storage.sql.exec('SELECT t, k, v FROM pg ORDER BY t, k')) {
      const w = { t: r.t, k: new Uint8Array(r.k), v: new Uint8Array(r.v) };
      const sz = 13 + w.k.length + w.v.length;
      total += sz;
      assert(total <= TF_SNAP_MAX, 'snapshot over TF_SNAP_MAX');
      if (len + sz > TF_SNAP_PART && cur.length) flush();
      cur.push(w);
      len += sz;
    }
    flush();
    for (let i = 0; i < parts.length; i++) await this.env.BLOBS.put('snap/' + hex16(seq) + '/' + i, parts[i]);
    await this.env.BLOBS.put('snap/latest', JSON.stringify({ seq, parts: parts.length }));
    return { seq, parts: parts.length, bytes: total };
  }
}

// ---- the Fetcher DO: upstream requests from another location ----
// A catch-up window's parts (Chain.sendParts) sent from where this object
// lives (a location hint at its first use), paced to TF_RPC_CALLS_PER_S of
// its own and retrying a 429 after the wait it names (hint429). It holds no
// state and checks nothing: the Chain checks every block it is given.
export class Fetcher extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.tokens = TF_RPC_BURST;
    this.tokensAt = Date.now();
  }
  async post(url, body, ms) {
    const deadline = Date.now() + Math.min(ms, TF_FETCH_TIMEOUT_MS);
    const calls = countCalls(body);
    const max = num(this.env.TF_RPC_CALLS_PER_S, TF_RPC_CALLS_PER_S);
    for (let t = 0; ; t++) {
      for (let fuel = 0; fuel < 1000; fuel++) {
        const now = Date.now();
        this.tokens = Math.min(Math.max(TF_RPC_BURST, calls), this.tokens + ((now - this.tokensAt) * max) / 1000);
        this.tokensAt = now;
        if (this.tokens >= calls) { this.tokens -= calls; break; }
        await new Promise((r) => setTimeout(r, Math.ceil(((calls - this.tokens) * 1000) / max)));
      }
      try {
        const r = await fetch(url, { method: 'POST', body, headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(Math.max(1, deadline - Date.now())) });
        const got = new Uint8Array(await r.arrayBuffer());
        const hint = r.status === 429 ? hint429(got) : 0;
        if (hint && t < TF_429_HINT_TRIES && Date.now() + hint < deadline) {
          this.tokens = Math.min(this.tokens, 0);
          await new Promise((res) => setTimeout(res, hint + Math.floor(Math.random() * 25)));
          continue;
        }
        return { status: r.status, got, tries: t };
      } catch (e) {
        return { status: 0, got: new Uint8Array(0), tries: t };
      }
    }
  }
}

// The TFD1 records of an R2 object (a diff batch or a snapshot part):
// [{seq, at, end}] with the writes of each in b[at..end).
function records(b) {
  const out = [];
  let o = 0;
  for (let fuel = 0; o < b.length; fuel++) {
    assert(fuel < 1000000, 'records fuel');
    assert(o + 16 <= b.length && dec.decode(b.subarray(o, o + 4)) === 'TFD1', 'not a TFD1 record');
    const len = rd32(b, o + 12);
    assert(o + 16 + len <= b.length, 'TFD1 record length');
    out.push({ seq: Number(rd64(b, o + 4)), at: o + 16, end: o + 16 + len });
    o += 16 + len;
  }
  return out;
}

// Applies the writes b[o..end) of one TFD1 record to a DO's pages.
function applyDiff(sql, b, o, end) {
  let n = 0;
  while (o < end) {
    assert(o + 13 <= end, 'diff record header');
    const op = b[o], t = rd32(b, o + 1), kl = rd32(b, o + 5);
    assert(op === 1 || op === 2, 'diff op ' + op);
    assert(t < TF_TABLES && kl <= TF_KEY_CAP && o + 9 + kl + 4 <= end, 'diff record');
    const k = b.slice(o + 9, o + 9 + kl).buffer;
    o += 9 + kl;
    const vl = rd32(b, o);
    assert(o + 4 + vl <= end, 'diff value');
    if (op === 1) sql.exec('INSERT OR REPLACE INTO pg (t, k, v) VALUES (?, ?, ?)', t, k, b.slice(o + 4, o + 4 + vl).buffer);
    else sql.exec('DELETE FROM pg WHERE t = ? AND k = ?', t, k);
    o += 4 + vl;
    n++;
  }
  return n;
}

// ---- the Replica DO: read mode over a snapshot and the diff log ----
export class Replica extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.core = new Core(ctx, env, 'replica');
    this.tailing = null;
    this.rstats = { diffs: 0, snapshot: null };
  }

  // Boots from snap/latest once, then applies diff/<applied + 1>... until
  // one is missing. Each diff lands in its own transaction with the seq.
  async tail() {
    let applied = this.core.meta('applied');
    if (applied === null) {
      applied = 0;
      const latest = await this.env.BLOBS.get('snap/latest');
      if (latest) {
        const s = JSON.parse(await latest.text());
        const parts = [];
        for (let i = 0; i < s.parts; i++) parts.push(new Uint8Array(await (await this.env.BLOBS.get('snap/' + hex16(s.seq) + '/' + i)).arrayBuffer()));
        this.ctx.storage.transactionSync(() => {
          for (const p of parts) for (const r of records(p)) applyDiff(this.ctx.storage.sql, p, r.at, r.end);
          this.core.setMeta('applied', s.seq);
        });
        applied = s.seq;
        this.rstats.snapshot = s.seq;
      } else {
        this.core.setMeta('applied', 0);
      }
    }
    let changed = false;
    for (let fuel = 0; fuel < TF_TAIL_MAX; fuel++) {
      const o = await this.env.BLOBS.get('diff/' + hex16(applied + 1));
      if (!o) break;
      const b = new Uint8Array(await o.arrayBuffer());
      const rs = records(b);
      assert(rs.length && rs[0].seq === applied + 1, 'diff batch starts at ' + (applied + 1));
      this.ctx.storage.transactionSync(() => {
        for (const r of rs) {
          assert(r.seq === applied + 1, 'diff seq ' + r.seq + ' after ' + applied);
          applyDiff(this.ctx.storage.sql, b, r.at, r.end);
          applied = r.seq;
        }
        this.core.setMeta('applied', applied);
      });
      this.rstats.diffs += rs.length;
      this.rstats.batches = (this.rstats.batches || 0) + 1;
      changed = true;
    }
    // the core may cache pages in its memory: a fresh instance sees the diffs
    if (changed) this.core.ex = null;
    return applied;
  }

  async rpc(body) {
    if (!this.tailing) this.tailing = this.tail().finally(() => (this.tailing = null));
    await this.tailing;
    const res = this.core.step(EV_RPC, enc.encode(body));
    if (!res.ok) return { status: 500, body: JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32603, message: res.err } }) };
    const r = res.actions.find((a) => a.kind === A_REPLY);
    if (!r) return { status: 500, body: JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32603, message: 'no reply' } }) };
    return { status: 200, body: dec.decode(r.bytes) };
  }

  async admin(path) {
    if (path === '/_tf/replica/stats') return { applied: this.core.meta('applied'), ...this.rstats, ...this.core.stats };
    return { error: 'no admin route ' + path };
  }
}

// ---- the block probe: what each block cost on Cloudflare (GET /blocks) ----
//
// Read-only and cheap: it wraps the Chain DO's core.step and counts what the
// core's imports already do (pg_get hits and bytes, pg_put, pg_del), the
// rows SQLite reports, and the fetch the step answered (the host's ftrace).
// Blocks come from the core's own "blk" log lines (one per executed block:
// every check's verdict, txs, lag). Workers move Date.now() only when I/O
// completes (not during synchronous work, not in a timer), so a step is
// timed as a whole: Date.now() when ctx.storage.sync() resolves after it,
// minus Date.now() when it began (the fetch's answer); for a committing
// step that includes the commit's durability. Rings are fixed
// (TF_PROBE_*); nothing is written to storage.
const TF_PROBE_BLOCKS = 256; // blocks kept for GET /blocks
const TF_PROBE_COMMITS = 32;
const TF_PROBE_ALARMS = 32;
const TF_PROBE_WINDOW = 2048; // samples per stage for the percentiles
// stamp() GETs TF_PROBE_URL (declared with the e2e timing; env.TF_PROBE_URL overrides)
const TF_PROBE_INFLIGHT = 2; // stamps in flight at most
const TF_PROBE_RTT_EVERY = 8; // every 8th stamp also measures the round trip
const TF_PROBE_CHECKS = ['link', 'hdr', 'body', 'txroot', 'senders', 'exec', 'gas', 'rcpt', 'bloom', 'state', 'fin', 'code'];

// A "blk <n> <hash> txs=.. link=ok ... us=.. lag_ms=.." line, or null.
function probeBlk(s) {
  if (!s.startsWith('blk ')) return null;
  const w = s.split(' ');
  const b = { n: Number(w[1]), hash: w[2] || '', txs: 0, ok: true, checks: {}, lag_ms: null };
  for (let i = 3; i < w.length; i++) {
    const e = w[i].indexOf('=');
    if (e < 0) continue;
    const k = w[i].slice(0, e), v = w[i].slice(e + 1);
    if (k === 'txs') b.txs = Number(v) || 0;
    else if (k === 'lag_ms') b.lag_ms = Number(v);
    else if (k === 'us') b.core_us = Number(v);
    else if (TF_PROBE_CHECKS.includes(k)) {
      b.checks[k] = v;
      // link=anchor (the first block of a boot) and fin=desc are not failures
      if (!(v === 'ok' || (k === 'link' && v === 'anchor') || (k === 'fin' && v === 'desc') || k === 'code')) b.ok = false;
    }
  }
  return Number.isSafeInteger(b.n) ? b : null;
}

function probeQ(a) {
  if (!a.length) return null;
  const s = [...a].sort((x, y) => x - y);
  const q = (p) => s[Math.min(s.length - 1, Math.floor(p * s.length))];
  return { p50: q(0.5), p90: q(0.9), p99: q(0.99), max: s[s.length - 1], n: s.length };
}

const TF_PROBE_TX_KEEP = 64;

function probeTbl(t, k) {
  if (t === 1) return 'A';
  if (t === 2) return 'S';
  if (t === 3) return 'C';
  if (t === 4) {
    if (k && k.length >= 36) {
      let z = 0;
      for (let i = 0; i < 36; i++) z |= k[i];
      return z === 0 ? 'Na' : 'Ns';
    }
    return 'Na';
  }
  if (t === 5) return 'M';
  if (t === 6) return 'X';
  if (t === 7) return 'R';
  if (t === 8) return 'I';
  if (t === 9) return 'Ha';
  if (t === 10) return 'Hs';
  if (t === 11) return 'Rx';
  return 't' + t;
}

function probeHexPrefix(k, n) {
  if (!k || !k.length) return '';
  const m = Math.min(k.length, n);
  let out = '';
  for (let i = 0; i < m; i++) out += k[i].toString(16).padStart(2, '0');
  return out;
}

function probeDbRow(db, tb) {
  let r = db[tb];
  if (!r) r = db[tb] = { g: 0, h: 0, gb: 0, p: 0, pb: 0, d: 0 };
  return r;
}

function probePgGet(p, t, k, vlen) {
  const tb = probeTbl(t, k);
  const r = probeDbRow(p.db, tb);
  r.g++;
  if (vlen >= 0) { r.h++; r.gb += vlen; }
  if (p.curTx >= 0) {
    let io = p.txIo[p.curTx];
    if (!io) io = p.txIo[p.curTx] = { g: 0, h: 0, gb: 0, byT: {}, ops: [] };
    io.g++;
    if (vlen >= 0) { io.h++; io.gb += vlen; }
    io.byT[tb] = (io.byT[tb] || 0) + 1;
    if (io.ops.length < 16) io.ops.push([tb, probeHexPrefix(k, 8), vlen]);
  }
}

function probePgPut(p, t, k, vlen) {
  const tb = probeTbl(t, k);
  const r = probeDbRow(p.db, tb);
  r.p++;
  r.pb += vlen;
}

function probePgDel(p, t, k) {
  const tb = probeTbl(t, k);
  probeDbRow(p.db, tb).d++;
}

function probeLogLine(p, s) {
  if (s.startsWith('txs ')) {
    p.curTx = -1;
    p.txs = [];
    p.txIo = Object.create(null);
    p.stx = null;
    return;
  }
  if (s.startsWith('txb ')) {
    p.curTx = Number(s.slice(4));
    return;
  }
  if (s.startsWith('txe ')) {
    const a = s.split(' ');
    if (a.length >= 13) {
      const k = Number(a[1]);
      if (p.txs.length < 64) {
        p.txs.push({
          k,
          ok: a[2] === '1',
          gas: Number(a[3]),
          ty: Number(a[4]),
          from: a[5].length === 40 ? '0x' + a[5] : a[5],
          ah: Number(a[6]),
          am: Number(a[7]),
          sh: Number(a[8]),
          sm: Number(a[9]),
          se: Number(a[10]),
          ch: Number(a[11]),
          cm: Number(a[12]),
          io: p.txIo[k] || null,
        });
      }
    }
    p.curTx = -1;
    return;
  }
  if (s.startsWith('stx ')) {
    const a = s.split(' ');
    if (a.length >= 20) {
      p.stx = {
        ah: Number(a[2]), am: Number(a[3]),
        sh: Number(a[4]), sm: Number(a[5]), se: Number(a[6]),
        ch: Number(a[7]), cm: Number(a[8]),
        nh: Number(a[9]), nm: Number(a[10]), nw: Number(a[11]), nu: Number(a[12]),
        aw: Number(a[13]), sw: Number(a[14]), sd: Number(a[15]),
        tr: Number(a[16]),
        ea: Number(a[17]), es: Number(a[18]), en: Number(a[19]),
      };
    }
    return;
  }
  const b = probeBlk(s);
  if (b) {
    b._txl = p.txs.length ? p.txs : null;
    b._stx = p.stx;
    b._db = Object.keys(p.db).length ? p.db : null;
    p.txs = [];
    p.txIo = Object.create(null);
    p.stx = null;
    p.db = Object.create(null);
    p.curTx = -1;
    p.blk.push(b);
  }
}

class BlockProbe {
  constructor(chain) {
    this.chain = chain;
    this.blocks = [];
    this.commits = [];
    this.alarms = [];
    this.pending = []; // blocks executed since the last commit
    this.win = {}; // stage -> samples
    this.alarmN = -1;
    this.commitN = 0;
    this.colo = null;
    this.errors = 0; // the probe's own failures (never the step's)
    this.stamping = 0;
    this.rtt = []; // stamp round trips (ms)
    this.t0 = Date.now();
    this.tot = { steps: 0, ticks: 0, fetched: 0, rpc: 0, other: 0, rollbacks: 0, blocks: 0, bad: 0, gets: 0, hits: 0, get_b: 0, puts: 0, put_b: 0, dels: 0, rows_read: 0, rows_written: 0, in_b: 0, out_b: 0, commits: 0, stamps: 0, stamp_skips: 0 };
    this.attach(chain.core);
  }

  attach(core) {
    if (core.tfProbe === this) return;
    core.tfProbe = this;
    const step = core.step.bind(core);
    // the probe never changes a step: its own failures are only counted
    core.onProbeLog = (s) => { try { if (core.probe) probeLogLine(core.probe, s); } catch { this.errors++; } };
    core.step = (kind, payload) => {
      let s = null;
      try { s = this.begin(kind, payload, core); } catch { this.errors++; }
      core.probe = s;
      let res;
      try { res = step(kind, payload); } finally { core.probe = null; }
      if (s) try { this.end(s, res, core); } catch { this.errors++; }
      return res;
    };
  }

  sample(stage, v) {
    if (typeof v !== 'number' || !Number.isFinite(v)) return;
    const a = this.win[stage] || (this.win[stage] = []);
    a.push(v);
    if (a.length > TF_PROBE_WINDOW) a.shift();
  }

  // The fetch a FETCHED event answers: its url's tag in the host's ftrace.
  fetchOf(payload) {
    if (payload.length < 8) return null;
    const status = rd32(payload, 0), ul = rd32(payload, 4);
    if (8 + ul > payload.length) return null;
    const url = dec.decode(payload.subarray(8, 8 + ul));
    const tag = url.slice(url.indexOf('#') + 1);
    const host = (() => { try { return new URL(url).host; } catch { return ''; } })();
    const f = { kind: 'rpc', host, tag, status, bytes: payload.length - 8 - ul, ms: null, calls: null, parts: null, tries: null };
    const tr = this.chain.ftrace;
    for (let i = tr.length - 1; i >= 0 && i >= tr.length - 32; i--) {
      if (tr[i][2] === tag) { f.ms = tr[i][1]; f.calls = tr[i][3]; f.tries = tr[i][6]; f.parts = tr[i][7]; break; }
    }
    return f;
  }

  begin(kind, payload, core) {
    const h = this.chain.hstats;
    if (h.alarms !== this.alarmN) {
      // a new alarm: the last one's totals are in hstats.last_alarm
      const prev = this.alarms[this.alarms.length - 1];
      if (prev && h.last_alarm) Object.assign(prev, { ms: h.last_alarm.ms, ticks: h.last_alarm.ticks, steps: h.last_alarm.steps, fetches: h.last_alarm.fetches });
      this.alarmN = h.alarms;
      this.alarms.push({ id: h.alarms, at: Date.now(), ms: null, ticks: 0, steps: 0, fetches: 0, blocks: 0 });
      if (this.alarms.length > TF_PROBE_ALARMS) this.alarms.shift();
    }
    return { kind, t: Date.now(), in_b: payload.length, gets: 0, hits: 0, get_b: 0, puts: 0, put_b: 0, dels: 0, db: Object.create(null), curTx: -1, txs: [], txIo: Object.create(null), stx: null, blk: [], sql: core.sql.counts(), fetch: kind === EV_FETCHED ? this.fetchOf(payload) : null, alarm: this.alarmN };
  }

  end(s, res, core) {
    const c = core.sql.counts();
    const T = this.tot;
    const rows_read = c.rows_read - s.sql.rows_read, rows_written = c.rows_written - s.sql.rows_written;
    T.steps++;
    if (s.kind === EV_TICK) T.ticks++; else if (s.kind === EV_FETCHED) T.fetched++; else if (s.kind === EV_RPC) T.rpc++; else T.other++;
    T.gets += s.gets; T.hits += s.hits; T.get_b += s.get_b; T.puts += s.puts; T.put_b += s.put_b; T.dels += s.dels;
    T.rows_read += rows_read; T.rows_written += rows_written; T.in_b += s.in_b;
    if (!res || !res.ok) { T.rollbacks++; return; }
    let out_b = 0;
    for (const a of res.actions) out_b += 8 + a.bytes.length;
    T.out_b += out_b;
    const wrote = !!res.wrote;
    if (!s.blk.length && !wrote) return; // TICKs, RPC reads and empty polls: totals only
    const st = { kind: s.kind, k: s.blk.length, in_b: s.in_b, out_b, gets: s.gets, hits: s.hits, get_b: s.get_b, puts: s.puts, put_b: s.put_b, dels: s.dels, rows_read, rows_written, wrote, ms: null, raw_ms: null, rtt_ms: null };
    const al = this.alarms[this.alarms.length - 1];
    if (al) al.blocks += s.blk.length;
    // ms: the e2e stages, named as /status's e2e.ms (host/README.md)
    const bs = s.blk.map((b, i) => {
      const { _txl, _stx, _db, ...rest } = b;
      const tailDb = i === s.blk.length - 1 && Object.keys(s.db).length ? s.db : null;
      const mergedDb = _db && tailDb ? (() => {
        const m = { ..._db };
        for (const [k, v] of Object.entries(tailDb)) {
          const prev = m[k];
          m[k] = prev ? { g: prev.g + v.g, h: prev.h + v.h, gb: prev.gb + v.gb, p: prev.p + v.p, pb: prev.pb + v.pb, d: prev.d + v.d } : v;
        }
        return m;
      })() : (_db || tailDb);
      return { ...rest, t: s.t, i, alarm: s.alarm, src: s.fetch, step: st, db: mergedDb, stx: _stx || (i === s.blk.length - 1 ? s.stx : null), txl: _txl || (i === s.blk.length - 1 && s.txs.length ? s.txs : null), commit: null, ms: { fetch: s.fetch ? s.fetch.ms : null, step: null, verified: null, batch_wait: null, commit_step: null, durable: null } };
    });
    for (const b of bs) {
      T.blocks++;
      if (!b.ok) T.bad++;
      this.blocks.push(b);
      this.pending.push(b);
      this.sample('fetch', b.ms.fetch);
    }
    while (this.blocks.length > TF_PROBE_BLOCKS) this.blocks.shift();
    if (this.blocks.length > TF_PROBE_TX_KEEP) {
      const cut = this.blocks.length - TF_PROBE_TX_KEEP;
      for (let i = 0; i < cut; i++) {
        if (this.blocks[i].txl) this.blocks[i].txl = null;
      }
    }
    let cm = null;
    if (wrote) {
      T.commits++;
      const from = this.pending.length ? this.pending[0].n : null, to = this.pending.length ? this.pending[this.pending.length - 1].n : null;
      cm = { seq: ++this.commitN, t: s.t, from, to, blocks: this.pending.length, rows_written, puts: s.puts, put_b: s.put_b, dels: s.dels, step_ms: null };
      this.commits.push(cm);
      if (this.commits.length > TF_PROBE_COMMITS) this.commits.shift();
    }
    const batch = cm ? this.pending : null;
    if (cm) this.pending = [];
    // Workers move Date.now() only when I/O completes: not inside the
    // step, not in a timer, and not for a storage.sync() or getAlarm() with
    // nothing to write (both read 0 ms after real steps on Cloudflare). A
    // committing step is timed when ctx.storage.sync() resolves (its writes
    // durable: the time includes the durability, so its blocks get it as
    // commit_step, not step); any other block step by stamp().
    if (cm) {
      core.ctx.storage.sync().then(() => {
        const done = Date.now();
        st.ms = done - s.t;
        cm.step_ms = st.ms;
        this.sample('commit_step', st.ms);
        for (const b of bs) { b.ms.verified = st.ms; this.sample('verified', st.ms); }
        for (const b of batch) {
          b.commit = cm.seq;
          b.ms.batch_wait = Math.max(0, s.t - b.t - (b.ms.step || 0));
          b.ms.commit_step = st.ms;
          b.ms.durable = done - b.t;
          this.sample('batch_wait', b.ms.batch_wait);
          this.sample('durable', b.ms.durable);
        }
      }).catch(() => { this.errors++; });
    } else if (bs.length) {
      this.stamp(s.t, st, bs);
    }
  }

  // A block step's end, by the first real I/O after it: a GET of
  // TF_PROBE_URL (a small Cloudflare edge page). Its round trip is
  // measured now and then by a second GET right after the first (the clock
  // is fresh then) and its median subtracted; st.raw_ms keeps the stamp.
  // Each GET is a subrequest, counted in the alarm's fetch budget; at most
  // TF_PROBE_INFLIGHT at once, a step past that keeps ms null.
  stamp(t0, st, bs) {
    const b = this.chain.budget;
    if (this.stamping >= TF_PROBE_INFLIGHT || (b && (b.closed || b.fetches + 2 > b.max))) { this.tot.stamp_skips++; return; }
    if (b) b.fetches += 2;
    this.stamping++;
    const url = this.chain.env.TF_PROBE_URL || TF_PROBE_URL;
    const rtt = this.tot.stamps++ % TF_PROBE_RTT_EVERY === 0 || this.rtt.length < 3;
    const get = () => fetch(url, { signal: AbortSignal.timeout(5000) }).then((r) => r.arrayBuffer());
    get().then(() => {
      const t1 = Date.now();
      st.raw_ms = t1 - t0;
      if (!rtt) return t1;
      return get().then(() => { this.rtt.push(Date.now() - t1); if (this.rtt.length > 64) this.rtt.shift(); return t1; });
    }).then(() => {
      const q = probeQ(this.rtt);
      st.rtt_ms = q ? q.p50 : 0;
      st.ms = Math.max(0, st.raw_ms - st.rtt_ms);
      for (const x of bs) {
        x.ms.step = st.ms / Math.max(1, bs.length);
        x.ms.verified = st.ms;
        this.sample('step', x.ms.step);
        this.sample('verified', st.ms);
      }
    }).catch(() => { this.errors++; }).finally(() => { this.stamping--; });
  }

  // The DO's colo, once per instance (one subrequest).
  async where() {
    if (this.colo !== null) return this.colo;
    this.colo = '';
    try { this.colo = /colo=(\w+)/.exec(await (await fetch('https://www.cloudflare.com/cdn-cgi/trace', { signal: AbortSignal.timeout(3000) })).text())?.[1] || ''; } catch {}
    return this.colo;
  }

  async snapshot(since) {
    this.attach(this.chain.core);
    const h = this.chain.hstats, cs = this.chain.core.stats;
    const lo = Number.isSafeInteger(Number(since)) ? Number(since) : -1;
    const stages = {};
    for (const k of ['fetch', 'step', 'verified', 'batch_wait', 'commit_step', 'durable']) stages[k] = probeQ(this.win[k] || []);
    let db = null;
    try { db = this.chain.ctx.storage.sql.databaseSize; } catch {}
    return {
      v: 1,
      at: Date.now(),
      chain: this.chain.env.TF_CHAIN || 'chain',
      colo: await this.where(),
      since_ms: Date.now() - this.t0,
      db_bytes: db,
      r2: !!this.chain.env.BLOBS,
      replicas: 0,
      commit_blocks: Number((/(?:^|\n)commit_blocks=(\d+)/.exec(this.chain.env.TF_CONFIG || '') || [])[1] || 1),
      host: { boots: cs.boots, steps: cs.steps, rollbacks: cs.rollbacks, last_error: cs.last_error, alarms: h.alarms, ticks: h.ticks, fetches: h.fetches, subrequests: h.subrequests, calls: h.calls, fetch_status: h.fetch_status, retries_429: h.retries_429, paced_ms: h.paced_ms, inflight: this.chain.inflight.size, next_alarm: this.chain.nextAlarm || null, last_alarm: h.last_alarm },
      totals: this.tot,
      pending: this.pending.length,
      probe_errors: this.errors,
      e2e: { window: (this.win.verified || []).length, ms: stages },
      blocks: this.blocks.filter((b) => b.n > lo),
      commits: this.commits,
      alarms: this.alarms,
    };
  }
}

// GET /blocks?since=N: the Chain DO's probe, with the edge's colo.
async function blocksRoute(env, req, url) {
  const out = await chain(env).probeBlocks(url.searchParams.get('since'));
  out.edge_colo = (req.cf && req.cf.colo) || null;
  return new Response(JSON.stringify(out), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'access-control-allow-origin': '*' } });
}

// GET / and the UI's files: the static assets (host/ui, built by
// scripts/ui-build.sh) when the worker has an ASSETS binding.
function uiRoute(env, req, url) {
  if (!env.ASSETS || req.method !== 'GET') return null;
  if (url.pathname === '/' || url.pathname === '/index.html' || url.pathname.startsWith('/ui/')) return env.ASSETS.fetch(req);
  return null;
}

// ---- the Edge Worker ----
function list(s) {
  return new Set((s || '').split(',').map((x) => x.trim()).filter(Boolean));
}

// The Chain DO (TF_CHAIN names it, so a new name starts a fresh chain).
function chain(env, name) {
  return env.CHAIN.get(env.CHAIN.idFromName(name || env.TF_CHAIN || 'chain'));
}

// A height from a core's or upstream's JSON: a number, "0x..." or decimal.
// ---- the Peer DO: blocks and certificates from Tempo's p2p network ----
//
// tempolang's p2p_fetch (net/p2p_fetch.tl, built by scripts/cf-p2p-core.sh
// with tlc build0 wasm) dials Tempo nodes over RLPx and speaks eth/68 and
// tempo/1: each NewFinalization a peer gossips names a block, whose header
// and body it fetches, and it prints node/fetch.sh lines (B, Z, R). Its
// syscalls are this shim's, on cloudflare:sockets (outbound TCP): the
// blocking ones (connect, poll, read, nanosleep) return promises, which
// JSPI (WebAssembly.Suspending / promising) waits on, so the blocking tl0
// client runs unchanged. Each block with its own certificate goes to the
// Chain DO as a "#p2p" event (src-tl/cf/ingest.tl ig_p2p), which feeds it
// to the follower only when it is the next block: every block is still
// executed and checked there, and the RPC poll stays as the fallback.
// The Peer DO runs in its own worker (deploy.sh TF_P2P=1: <name>-peer), so
// its 64 MiB module never shares an isolate with the Chain DO's 120 MiB.
const TP_HOLD = 256;               // blocks held for the Chain DO
const TP_PUSH_BYTES = 3500000;     // one "#p2p" event at most (under TF_IN_CAP)
const TP_ALARM_MS = 10000;         // the watchdog
const TP_CONNECT_MS = 4000;        // a dial's TCP connect
const TP_TIMES = 512;              // per-block timings kept
const TP_LOG = 64;
const TP_PEERS_ARG = 4000;         // p2p_fetch reads at most 4095 bytes of PEERS
const TP_BEHIND = 64;              // p2p_fetch this far behind the Chain DO: restarted at its next
const TP_PROBE_PAR = 6;            // Workers: 6 connections open at once per invocation
const TP_PROBE_MS = 2500;
const TP_PROBE_TTL_MS = 3600000;
const TP_WATCH_N = 4;              // heights one watch poll asks
const TP_SCORE_N = 24;             // blocks a session is scored over
const TP_EXPLORE_MS = 1800000;     // the open peers are tried this long
const TP_SWITCH_MS = 50;           // a scored peer this much faster is switched to
const TP_BACKOFF_MS = 60000;       // no dial this long after every peer refused twice (doubling)
const TP_BACKOFF_MAX_MS = 3600000;

class TpExit { constructor(c) { this.code = c; } }

// One run of p2p_fetch: its instance, sockets and output lines.
class P2pRun {
  constructor(args, onLine, onErr) {
    this.argv = args.map((a) => enc.encode(a));
    this.onLine = onLine;
    this.onErr = onErr;
    this.socks = new Map();
    this.nextFd = 10;
    this.out = '';
    this.err = '';
    this.mem = null;
    this.stats = { connects: 0, connect_fail: 0, tx_bytes: 0, rx_bytes: 0, polls: 0, suspends: 0 };
  }
  u8() { return new Uint8Array(this.mem.buffer); }
  dv() { return new DataView(this.mem.buffer); }
  wait(s, ms) {
    if (s.q.length || s.closed) return true;
    this.stats.suspends++;
    return new Promise((res) => {
      const to = ms >= 0 ? setTimeout(() => { s.w = null; res(false); }, ms) : null;
      s.w = () => { if (to) clearTimeout(to); s.w = null; res(true); };
    });
  }
  async pump(s) {
    try {
      const rd = s.so.readable.getReader();
      for (;;) {
        const { value, done } = await rd.read();
        if (done) break;
        if (value && value.length) { s.q.push(value); this.stats.rx_bytes += value.length; if (s.w) s.w(); }
      }
    } catch {}
    s.closed = true;
    if (s.w) s.w();
  }
  connect(s, host, port) {
    this.stats.connects++;
    return new Promise((res) => {
      let so;
      try { so = connect({ hostname: host, port }); } catch { this.stats.connect_fail++; res(-111n); return; }
      const to = setTimeout(() => { this.stats.connect_fail++; try { so.close(); } catch {} res(-110n); }, TP_CONNECT_MS);
      so.opened.then(() => {
        clearTimeout(to);
        s.so = so;
        s.wr = so.writable.getWriter();
        this.pump(s);
        res(0n);
      }, () => { clearTimeout(to); this.stats.connect_fail++; res(-111n); });
    });
  }
  lines(buf, txt, cb) {
    buf += txt;
    for (let i = buf.indexOf('\n'); i >= 0; i = buf.indexOf('\n')) { cb(buf.slice(0, i)); buf = buf.slice(i + 1); }
    return buf;
  }
  // Linux x86-64 syscall numbers, as net/sock.tl and rt.tl make them.
  sys(n, a, b, c) {
    if (this.kill) throw new TpExit(99); // Peer.stop(): the run ends at its next syscall
    switch (Number(n)) {
      case 41: { const fd = this.nextFd++; this.socks.set(fd, { q: [], closed: false, w: null }); return BigInt(fd); }
      case 42: {
        const s = this.socks.get(Number(a)); if (!s) return -9n;
        const m = this.u8(), p = Number(b);
        return this.connect(s, m[p + 4] + '.' + m[p + 5] + '.' + m[p + 6] + '.' + m[p + 7], (m[p + 2] << 8) | m[p + 3]);
      }
      case 44: {
        const s = this.socks.get(Number(a));
        if (!s || !s.wr || s.closed) return -32n;
        const k = Number(c);
        this.stats.tx_bytes += k;
        s.wr.write(this.u8().slice(Number(b), Number(b) + k)).catch(() => { s.closed = true; if (s.w) s.w(); });
        return c;
      }
      case 7: {
        this.stats.polls++;
        const p = Number(a), s = this.socks.get(this.dv().getInt32(p, true));
        if (!s) return -9n;
        const done = (ok) => { if (!ok) return 0n; this.dv().setInt16(p + 6, 1, true); return 1n; };
        const r = this.wait(s, Number(BigInt.asIntN(64, c)));
        return r === true ? done(true) : r.then(done);
      }
      case 0: {
        const fd = Number(a);
        if (fd === 0) return 0n;
        const s = this.socks.get(fd); if (!s) return -9n;
        const take = () => {
          const m = this.u8(), cap = Number(c);
          let k = 0;
          while (s.q.length && k < cap) {
            const x = s.q[0], t = Math.min(x.length, cap - k);
            m.set(x.subarray(0, t), Number(b) + k);
            k += t;
            if (t === x.length) s.q.shift(); else s.q[0] = x.subarray(t);
          }
          return BigInt(k);
        };
        if (s.q.length || s.closed) return take();
        const r = this.wait(s, -1);
        return r === true ? take() : r.then(take);
      }
      case 1: {
        const txt = dec.decode(this.u8().subarray(Number(b), Number(b) + Number(c)));
        if (Number(a) === 1) this.out = this.lines(this.out, txt, this.onLine);
        else this.err = this.lines(this.err, txt, this.onErr);
        return c;
      }
      case 3: {
        const s = this.socks.get(Number(a));
        if (s) { s.closed = true; try { if (s.so) s.so.close(); } catch {} this.socks.delete(Number(a)); }
        return 0n;
      }
      case 228: {
        const t = BigInt(Date.now()) * 1000000n;
        this.dv().setBigUint64(Number(b), t / 1000000000n, true);
        this.dv().setBigUint64(Number(b) + 8, t % 1000000000n, true);
        return 0n;
      }
      case 318: {
        const m = this.u8();
        for (let o = 0; o < Number(b); o += 65536) crypto.getRandomValues(m.subarray(Number(a) + o, Number(a) + Math.min(Number(b), o + 65536)));
        return b;
      }
      case 35: {
        const p = Number(a), ms = Number(this.dv().getBigUint64(p, true)) * 1000 + Number(this.dv().getBigUint64(p + 8, true)) / 1e6;
        return new Promise((r) => setTimeout(() => r(0n), ms));
      }
      case 60: case 231: throw new TpExit(Number(a & 255n));
      case 1000: case 1002: case 1003: case 1004: case 13: case 14: case 72: return 0n;
      default: return -38n;
    }
  }
  async run() {
    const self = this;
    const imports = { sys: {
      syscall6: new WebAssembly.Suspending((n, a, b, c) => self.sys(n, a, b, c)),
      argc: () => BigInt(self.argv.length),
      argv: (i, dest, cap) => {
        const s = self.argv[Number(i)];
        if (!s || s.length > Number(cap)) return -1n;
        self.u8().set(s, Number(dest));
        return BigInt(s.length);
      },
      rdtsc: () => BigInt(Date.now()) * 1000000n,
    } };
    const inst = await WebAssembly.instantiate(p2pcore, imports);
    this.mem = inst.exports.memory;
    try { return Number((await WebAssembly.promising(inst.exports._start)()) & 255n); }
    catch (e) { if (e instanceof TpExit) return e.code; throw e; }
    finally { for (const s of this.socks.values()) { try { if (s.so) s.so.close(); } catch {} } this.socks.clear(); }
  }
}

// A block's timestamp in ms from its raw RLP (an R line's hex): Tempo's
// header is [general gas limit, shared gas limit, millis part, [the
// Ethereum header: ..., timestamp at 11, ...], ...]. 0 when malformed.
function rawTsMs(hex) {
  const b = (i) => parseInt(hex.substr(2 + 2 * i, 2), 16);
  // [offset of the payload, its length] of the item at i
  const item = (i) => {
    const c = b(i);
    if (c < 0x80) return [i, 1];
    if (c < 0xb8) return [i + 1, c - 0x80];
    if (c < 0xc0) { const l = c - 0xb7; let n = 0; for (let k = 1; k <= l; k++) n = n * 256 + b(i + k); return [i + 1 + l, n]; }
    if (c < 0xf8) return [i + 1, c - 0xc0];
    const l = c - 0xf7; let n = 0; for (let k = 1; k <= l; k++) n = n * 256 + b(i + k); return [i + 1 + l, n];
  };
  const uint = (i) => { const [o, n] = item(i); let v = 0; for (let k = 0; k < n; k++) v = v * 256 + b(o + k); return v; };
  const next = (i) => { const [o, n] = item(i); return o + n; };
  try {
    let p = item(0)[0];            // the block list
    p = item(p)[0];                // the Tempo header list
    const p1 = next(p), p2 = next(p1);
    const millis = uint(p2);
    let q = item(next(p2))[0];     // the Ethereum header list
    for (let k = 0; k < 11; k++) q = next(q);
    const v = uint(q) * 1000 + millis;
    return Number.isFinite(v) ? v : 0;
  } catch { return 0; }
}

// enode://<128 hex>@a.b.c.d:port (IPv4 only, as p2p_fetch takes them)
function enodes(list) {
  return list.map((e) => String(e).replace(/\?.*$/, '')).filter((e) => /^enode:\/\/[0-9a-f]{128}@\d+\.\d+\.\d+\.\d+:\d+$/.test(e));
}

export class Peer extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.runP = null;
    this.run = null;
    this.blocks = new Map();      // n -> {lines, t}
    this.times = new Map();       // n -> {ts, rpc, p2p, fed} (seen())
    this.logs = [];
    this.cur = null;              // the block being read: {n, lines}
    this.chainNext = 0;
    this.pushing = false;
    this.again = false;
    this.peers = [];              // this run's PEERS, in order
    this.st = { runs: 0, exits: [], last_n: 0, blocks: 0, with_cert: 0, pushes: 0, push_ms: 0, fed: 0, skipped: 0, push_errors: 0, ups: 0, drops: 0, last_error: null, started: null, t0: Date.now() };
    ctx.blockConcurrencyWhile(async () => {
      if ((await ctx.storage.getAlarm()) === null) await ctx.storage.setAlarm(Date.now() + 1000);
    });
  }
  chain() { return this.env.CHAIN.get(this.env.CHAIN.idFromName(this.env.TF_CHAIN || 'chain')); }
  log(s) { this.logs.push(new Date().toISOString().slice(11, 23) + ' ' + s); if (this.logs.length > TP_LOG) this.logs.shift(); }

  // The peers to dial: peers.tempo.xyz's list (TF_P2P_PEERS_URL) or
  // TF_P2P_PEERS, the ones that came up before first. TF_P2P_PROBE=1 also
  // puts first those that answered a TCP connect (probed at most once an
  // hour, TP_PROBE_PAR at a time); off by default: to a reth node a connect
  // closed without an auth is a failed session.
  async peerList() {
    let list = enodes((this.env.TF_P2P_PEERS || '').split(',').filter(Boolean));
    if (!list.length && this.env.TF_P2P_PEERS_URL) {
      try {
        const j = await (await fetch(this.env.TF_P2P_PEERS_URL, { signal: AbortSignal.timeout(10000) })).json();
        list = enodes(j[this.env.TF_P2P_NET || '4217'] || []);
      } catch (e) { this.log('peers: ' + e); }
    }
    const good = (await this.ctx.storage.get('good')) || [];
    let probe = (await this.ctx.storage.get('probe')) || { at: 0, ms: 0, of: list.length, open: [], rtt: [] };
    if (this.env.TF_P2P_PROBE === '1' && (Date.now() - probe.at > TP_PROBE_TTL_MS || !probe.open.length)) {
      const open = [], t0 = Date.now();
      const q = list.slice();
      await Promise.all(Array.from({ length: TP_PROBE_PAR }, async () => {
        for (let e = q.shift(); e; e = q.shift()) {
          const [h, p] = e.slice(137).split(':');
          const t = Date.now();
          try {
            const so = connect({ hostname: h, port: Number(p) });
            const ok = await Promise.race([so.opened.then(() => true, () => false), new Promise((r) => setTimeout(() => r(false), TP_PROBE_MS))]);
            try { so.close(); } catch {}
            if (ok) open.push([e, Date.now() - t]);
          } catch {}
        }
      }));
      open.sort((a, b) => a[1] - b[1]);
      probe = { at: Date.now(), ms: Date.now() - t0, of: list.length, open: open.map((x) => x[0]), rtt: open.map((x) => x[1]) };
      await this.ctx.storage.put('probe', probe);
      this.log('probe: ' + open.length + ' of ' + list.length + ' open in ' + probe.ms + ' ms');
    }
    const scores = (await this.ctx.storage.get('scores')) || {};
    const ranked = Object.keys(scores).sort((a, b) => scores[a] - scores[b]);
    const out = [];
    let bytes = 0;
    for (const e of [...(this.prefer ? [this.prefer] : []), ...ranked, ...good, ...probe.open, ...list]) {
      if (out.includes(e) || out.length >= 32 || bytes + e.length + 1 > TP_PEERS_ARG) continue;
      out.push(e);
      bytes += e.length + 1;
    }
    return out;
  }

  async start() {
    if (this.runP || (this.until && Date.now() < this.until)) return;
    this.runP = (async () => {
      try {
        const r = await this.chain().p2pIn('#p2p\n');
        const m = /next=(\d+)/.exec(r.reply || '');
        if (m) this.chainNext = Number(m[1]);
        // A Chain DO not ready (importing its snapshot): the peers are
        // still followed from upstream's finalized head, to time them,
        // and a Chain DO still catching up (over the RPC: tempo/1 gossips only
        // new certificates, and the ingest takes no block without its own)
        // has the peers followed from the head, so their blocks are there
        // when it arrives
        let first = this.chainNext;
        let head = 0;
        for (let k = 0; k < 3 && !head; k++) {
          head = (await this.rpcHead()) || this.rpcN || 0;
          if (!head) await new Promise((r) => setTimeout(r, 1000));
        }
        if (!first || head > first + TP_BEHIND) first = head;
        if (!first) { this.log('no start: chain ' + (r.reply || r.err)); return; }
        this.peers = await this.peerList();
        if (!this.peers.length) { this.log('no peers'); return; }
        const args = ['p2p_fetch', (this.env.TF_P2P_GENESIS || '-').replace(/^0x/, ''), this.env.TF_P2P_NET || '4217', this.env.TF_P2P_FORKS || '-', String(first), this.peers.join(','), '0', '0', this.env.TF_P2P_BATCH || '16'];
        this.st.runs++;
        this.st.started = new Date().toISOString();
        this.fails = 0;
        this.run = new P2pRun(args, (l) => this.line(l), (l) => this.note(l));
        this.log('run ' + this.st.runs + ' from ' + first + ' over ' + this.peers.length + ' peers');
        const code = await this.run.run();
        this.st.exits.push(code);
        this.log('exit ' + code);
      } catch (e) {
        this.st.last_error = String(e && e.stack ? e.stack : e).slice(0, 500);
        this.log('run: ' + this.st.last_error.slice(0, 200));
      } finally {
        if (this.st.exits.length > 16) this.st.exits.shift();
        this.run = null;
        this.runP = null;
        this.sess = null;
        if (this.again2) { this.again2 = false; setTimeout(() => this.start(), 50); }
      }
    })();
  }

  // p2p_fetch's notes (stderr): the peers that came up are kept for next time.
  note(l) {
    const up = /^p2p: up peer=(\d+)/.exec(l);
    if (up) {
      this.st.ups++;
      this.fails = 0;
      this.backoff = 0;
      const e = this.peers[Number(up[1])];
      this.sess = { e, lags: [], at: Date.now() };
      // the peer tried did not come up (another one did): the next one now
      if (this.prefer && e !== this.prefer) {
        (this.failed = this.failed || new Set()).add(this.prefer);
        this.prefer = null;
        this.choose(true);
      }
      if (e) this.ctx.storage.get('good').then((g) => { g = (g || []).filter((x) => x !== e); g.unshift(e); return this.ctx.storage.put('good', g.slice(0, 16)); }).catch(() => {});
    }
    if (l.startsWith('p2p: drop')) {
      this.st.drops++;
      // every peer refused in turn, twice: the run stops and the next waits
      // (TP_BACKOFF_MS, doubling to TP_BACKOFF_MAX_MS), since reth nodes
      // count failed sessions against the address that makes them
      this.fails = (this.fails || 0) + 1;
      if (this.fails >= 2 * Math.max(1, this.peers.length) && this.run) {
        this.backoff = Math.min(TP_BACKOFF_MAX_MS, (this.backoff || TP_BACKOFF_MS / 2) * 2);
        this.until = Date.now() + this.backoff;
        this.st.backoffs = (this.st.backoffs || 0) + 1;
        this.log('every peer refused twice: no dial for ' + this.backoff + ' ms');
        this.stop();
      }
    }
    this.log(l);
  }

  // Its blocks (stdout): B, then Z when it holds the block's own
  // certificate, then R.
  line(l) {
    const c = l.charCodeAt(0);
    if (c === 66) { this.cur = { n: Number(l.split(' ')[1]), lines: [l], z: false }; this.st.last_n = this.cur.n; return; }
    if (!this.cur) return;
    this.cur.lines.push(l);
    if (c === 90) this.cur.z = true;
    if (c !== 82) return;
    const b = this.cur;
    this.cur = null;
    this.st.blocks++;
    if (!b.z) return; // only blocks with their own certificate go to the Chain DO (it would skip the rest)
    this.st.with_cert++;
    b.t = Date.now();
    const x = this.seen(b.n);
    x.p2p = b.t;
    const r = b.lines[b.lines.length - 1];
    if (!x.ts) x.ts = rawTsMs(r.slice(2));
    if (this.sess && x.ts) this.sess.lags.push(b.t - x.ts);
    this.blocks.set(b.n, b);
    for (const k of this.blocks.keys()) { if (this.blocks.size <= TP_HOLD) break; this.blocks.delete(k); }
    this.push();
  }

  // The held blocks from the Chain DO's next on, one event at a time.
  async push() {
    if (this.pushing) { this.again = true; return; }
    this.pushing = true;
    try {
      for (let fuel = 0; fuel < 64; fuel++) {
        this.again = false;
        for (const k of this.blocks.keys()) if (k < this.chainNext) this.blocks.delete(k);
        const send = [];
        let bytes = 5;
        for (let n = this.chainNext; this.blocks.has(n); n++) {
          const b = this.blocks.get(n), sz = b.lines.reduce((s, x) => s + x.length + 1, 0);
          if (send.length && bytes + sz > TP_PUSH_BYTES) break;
          send.push(b);
          bytes += sz;
        }
        if (!send.length) break;
        const t0 = Date.now();
        const r = await this.chain().p2pIn('#p2p\n' + send.map((b) => b.lines.join('\n')).join('\n') + '\n');
        const t1 = Date.now();
        this.st.pushes++;
        this.st.push_ms += t1 - t0;
        const m = /next=(\d+) fed=(\d+)/.exec(r.reply || '');
        if (!m) { this.st.push_errors++; this.log('push: ' + (r.err || r.reply)); break; }
        const next = Number(m[1]), fed = Number(m[2]);
        this.st.fed += fed;
        this.st.skipped += send.length - fed;
        for (const b of send) if (b.n < next && fed > 0) this.seen(b.n).fed = t1;
        this.chainNext = next;
        if (!fed && !this.again) break;
      }
    } catch (e) {
      this.st.push_errors++;
      this.log('push: ' + e);
    } finally {
      this.pushing = false;
    }
  }

  // Per block: its timestamp (ms), when upstream's JSON-RPC first named it
  // finalized (rpc), when p2p_fetch had it whole with its own certificate
  // (p2p) and when the Chain DO answered the push that fed it (fed), all
  // on this DO's clock.
  seen(n) {
    let x = this.times.get(n);
    if (!x) {
      x = { ts: 0, rpc: 0, rpcu: 0, p2p: 0, fed: 0 };
      this.times.set(n, x);
      for (const k of this.times.keys()) { if (this.times.size <= TP_TIMES) break; this.times.delete(k); }
    }
    return x;
  }
  // Upstream's finalized head (TF_RPC), its number; its timestamp noted.
  async rpcHead() {
    if (!this.env.TF_RPC) return 0;
    try {
      const r = await fetch(this.env.TF_RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["finalized",false]}', signal: AbortSignal.timeout(3000) });
      const b = (await r.json()).result;
      const n = Number(b.number), t = Date.now();
      for (let k = Math.max(this.rpcN || n, n - 32) + 1; k < n; k++) if (!this.seen(k).rpc) this.seen(k).rpc = t;
      const x = this.seen(n);
      if (!x.rpc) x.rpc = t;
      x.ts = Number(b.timestamp) * 1000 + Number(b.timestampMillisPart || 0);
      this.rpcN = Math.max(this.rpcN || 0, n);
      this.st.rpc_polls = (this.st.rpc_polls || 0) + 1;
      return n;
    } catch (e) { this.st.rpc_errors = (this.st.rpc_errors || 0) + 1; this.st.rpc_error = String(e).slice(0, 120); return 0; }
  }
  // TF_P2P_WATCH_MS > 0: what the RPC poll could see, timed on this DO's
  // clock: consensus_getFinalization for the block after the last one it
  // answered, asked that often for an alarm's span (the ingest's own poll
  // asks the same, src-tl/cf/ingest.tl ig_send), so each block's rpc time
  // is when upstream first served its certificate, to within that period.
  async watch(ms) {
    const every = num(this.env.TF_P2P_WATCH_MS, 0);
    if (!every || !this.env.TF_RPC) return;
    if (!this.rpcN) this.rpcN = (await this.rpcHead()) || 0;
    for (const end = Date.now() + ms; this.rpcN && Date.now() < end;) {
      const t = Date.now(), n = this.rpcN + 1;
      try {
        // the next TP_WATCH_N heights at once, so a slow answer never leaves it behind
        const body = JSON.stringify(Array.from({ length: TP_WATCH_N }, (_, k) => ({ jsonrpc: '2.0', id: k, method: 'consensus_getFinalization', params: [{ height: n + k }] })));
        const r = await fetch(this.env.TF_RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body, signal: AbortSignal.timeout(3000) });
        const a = await r.json();
        const now = Date.now();
        this.st.rpc_polls = (this.st.rpc_polls || 0) + 1;
        let top = 0;
        // the certificate came after the previous poll's answer: rpcu bounds how late this saw it
        for (const x of Array.isArray(a) ? a : []) if (x && x.result) { const h = n + Number(x.id); const y = this.seen(h); if (!y.rpc) { y.rpc = now; y.rpcu = now - (this.lastPoll || 0); } top = Math.max(top, h); }
        this.lastPoll = now;
        if (top) { this.rpcN = top; continue; } // the next ones at once
      } catch (e) { this.st.rpc_errors = (this.st.rpc_errors || 0) + 1; this.st.rpc_error = String(e).slice(0, 120); }
      await new Promise((r) => setTimeout(r, Math.max(1, every - (Date.now() - t))));
    }
  }

  // Peer choice: tempo/1 has one session's certificates, so how late they
  // come is the peer's (a validator's own, or a follower's after it
  // imported). Each session's median of (block whole here - its timestamp)
  // over TP_SCORE_N blocks is the peer's score. With TF_P2P_EXPLORE=1,
  // while peers the probe found open are unscored (TP_EXPLORE_MS from the
  // first run), the next one is tried; the run moves to a scored peer
  // TP_SWITCH_MS faster. Off by default: each try is a session dropped,
  // and reth nodes stopped accepting this node's sessions after about 50.
  async choose(force) {
    const s = this.sess;
    const scores = (await this.ctx.storage.get('scores')) || {};
    let v = null;
    if (s && s.lags.length >= TP_SCORE_N) {
      v = s.lags.slice().sort((a, b) => a - b)[s.lags.length >> 1];
      scores[s.e] = v;
      await this.ctx.storage.put('scores', scores);
    } else if (!force) return;
    const probe = (await this.ctx.storage.get('probe')) || { open: [] };
    this.exploreT0 = this.exploreT0 || Date.now();
    this.failed = this.failed || new Set();
    const todo = probe.open.filter((e) => !(e in scores) && !this.failed.has(e) && (!s || e !== s.e));
    const best = Object.keys(scores).sort((a, b) => scores[a] - scores[b])[0];
    let to = null;
    if (todo.length && this.env.TF_P2P_EXPLORE === '1' && Date.now() - this.exploreT0 < TP_EXPLORE_MS) to = todo[0];
    else if (best && s && best !== s.e && v !== null && scores[best] + TP_SWITCH_MS < v) to = best;
    if (!to) return;
    this.prefer = to;
    this.log((s ? 'peer ' + s.e.slice(137) + (v !== null ? ' median ' + v + ' ms' : '') + ': ' : '') + 'try ' + to.slice(137) + (to === best ? ' (best, ' + scores[best] + ' ms)' : ''));
    this.stop(true);
  }

  // The watchdog, every TP_ALARM_MS: p2p_fetch running and not far behind
  // the Chain DO (which the RPC fallback may have moved past it).
  async alarm() {
    const t0 = Date.now();
    try {
      if (this.env.TF_P2P !== '0') {
        if (this.run) {
          const r = await this.chain().p2pIn('#p2p\n');
          const m = /next=(\d+)/.exec(r.reply || '');
          if (m) this.chainNext = Number(m[1]);
          if (this.st.last_n && this.st.last_n + TP_BEHIND < this.chainNext) { this.log('behind ' + this.st.last_n + ': restart at ' + this.chainNext); this.stop(); }
          else await this.choose();
        }
        await this.start();
        this.push();
        await this.watch(TP_ALARM_MS - 500);
      }
    } finally {
      // from this alarm's start: the watch spans the alarm, so the next one follows it at once
      await this.ctx.storage.setAlarm(Math.max(Date.now() + 100, t0 + TP_ALARM_MS));
    }
  }
  stop(again) {
    if (!this.run) return;
    this.again2 = !!again;
    this.run.kill = true;
    for (const s of this.run.socks.values()) { s.closed = true; try { if (s.so) s.so.close(); } catch {} if (s.w) s.w(); }
  }

  // From the Chain DO's alarm: the run kept alive.
  async ensure() {
    if (this.env.TF_P2P !== '0') await this.start();
    return { running: !!this.run, chain_next: this.chainNext };
  }

  // /_tf/p2p: the run's counters, its sockets' bytes and (times=1) the
  // per-block timings [n, timestamp, rpc, p2p, fed, rpcu] (seen()).
  async stats(q) {
    const probe = await this.ctx.storage.get('probe');
    const out = { ...this.st, running: !!this.run, chain_next: this.chainNext, held: this.blocks.size, peers: this.peers.length, sock: this.run ? this.run.stats : null, probe: probe ? { at: new Date(probe.at).toISOString(), ms: probe.ms, of: probe.of, open: probe.open.length, rtt_ms: probe.rtt.slice(0, 8) } : null, good: ((await this.ctx.storage.get('good')) || []).length, failed: this.failed ? this.failed.size : 0, session: this.sess ? { peer: this.sess.e.slice(137), blocks: this.sess.lags.length } : null, scores: Object.fromEntries(Object.entries((await this.ctx.storage.get('scores')) || {}).map(([e, v]) => [e.slice(137), v])), logs: this.logs };
    if (q && q.times) out.times = [...this.times].map(([n, x]) => [n, x.ts, x.rpc, x.p2p, x.fed, x.rpcu]);
    if (q && q.restart) this.stop();
    // forget=1: the probe, the peers' scores and the ones that came up
    if (q && q.forget) { await this.ctx.storage.delete(['probe', 'scores', 'good']); this.failed = new Set(); this.exploreT0 = 0; }
    // abort=1: the instance dropped (a deploy does not replace an object
    // its own alarm keeps busy); the next alarm starts the new code
    if (q && q.abort) setTimeout(() => this.ctx.abort('tf: peer restart'), 100);
    return out;
  }
}


function height(v) {
  if (typeof v === 'number' && Number.isSafeInteger(v)) return v;
  if (typeof v === 'string' && /^(0x[0-9a-fA-F]{1,15}|[0-9]{1,15})$/.test(v)) return Number(v);
  return null;
}

// Upstream's latest and finalized heights (one batch, one subrequest).
async function upstreamHeads(env) {
  if (!env.TF_RPC) return null;
  try {
    const r = await fetch(env.TF_RPC, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '[{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]},{"jsonrpc":"2.0","id":2,"method":"eth_getBlockByNumber","params":["finalized",false]}]',
      signal: AbortSignal.timeout(5000),
    });
    const j = await r.json();
    const by = Object.fromEntries((Array.isArray(j) ? j : []).map((x) => [x.id, x.result]));
    return { latest: height(by[1]), finalized: height(by[2] && by[2].number) };
  } catch (e) {
    return { error: String(e && e.message ? e.message : e) };
  }
}

// GET /status: where the follower is against upstream, and the host's stats.
async function status(env) {
  const t = Date.now();
  // a Chain that throws (reset, overloaded) is reported, not a 1101
  const [s, up] = await Promise.all([chain(env).status().catch((e) => ({ core: null, host: { error: String(e && e.message ? e.message : e) } })), upstreamHeads(env)]);
  const h = s.core ? height(s.core.height) : null;
  const out = { at: new Date(t).toISOString(), ...s.core, height: h, upstream: up };
  if (h !== null && up && up.finalized != null) out.lag_finalized = up.finalized - h;
  if (h !== null && up && up.latest != null) out.lag_latest = up.latest - h;
  // the core's clock does not move inside a step (Workers advance it only
  // across I/O), so its import_us is 0: the host's measured step time instead
  if (s.e2e && s.e2e.last && s.e2e.last.step_ms != null) out.import_us = s.e2e.last.step_ms * 1000;
  out.e2e = s.e2e;
  out.host = s.host;
  return out;
}

// /_tf/* when TF_ADMIN is 1 (dev) or the request carries the
// TF_ADMIN_TOKEN secret in x-tf-admin (a deployed worker).
function admin(env, req) {
  if (env.TF_ADMIN === '1') return true;
  const t = env.TF_ADMIN_TOKEN, h = req.headers.get('x-tf-admin');
  if (!t || !h || t.length < 16 || h.length !== t.length) return false;
  let d = 0;
  for (let i = 0; i < t.length; i++) d |= t.charCodeAt(i) ^ h.charCodeAt(i);
  return d === 0;
}

async function route(env, req, obj, raw) {
  if (!obj || typeof obj !== 'object' || typeof obj.method !== 'string') {
    return { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request' } }), src: 'edge' };
  }
  if (env.TF_EDGE_CACHE !== '0' && edgeCache.key(obj)) return edgeCache.route(env, req, obj, raw);
  return route1(env, req, obj, raw);
}

// The edge's cache of immutable answers (Cache API, per colo): a request
// whose answer cannot change once the node has it (a block, transaction,
// receipt or log by number or hash, state at an explicit block number or
// hash: every block the node serves is finalized) is answered from the
// colo's cache when it was asked before, else from the Chain DO and kept
// when the answer is a result (not null, not an error). Tags (latest,
// pending, safe, finalized, earliest) and missing block arguments (which
// mean latest) are never kept. TF_EDGE_CACHE=0 turns it off.
const edgeCache = {
  // the block argument's position for state methods (absent: latest)
  at: { eth_getBalance: 1, eth_getTransactionCount: 1, eth_getCode: 1, eth_getStorageAt: 2, eth_call: 1, eth_estimateGas: 1, eth_createAccessList: 1, eth_getAccount: 1, eth_getAccountInfo: 1, eth_getProof: 2, eth_getStorageValues: 1 },
  byId: new Set(['eth_getBlockByNumber', 'eth_getBlockByHash', 'eth_getHeaderByNumber', 'eth_getHeaderByHash', 'eth_getBlockReceipts', 'eth_getBlockTransactionCountByNumber', 'eth_getBlockTransactionCountByHash', 'eth_getUncleCountByBlockNumber', 'eth_getUncleCountByBlockHash', 'eth_getTransactionByBlockNumberAndIndex', 'eth_getTransactionByBlockHashAndIndex', 'eth_getRawTransactionByBlockNumberAndIndex', 'eth_getRawTransactionByBlockHashAndIndex', 'debug_getRawBlock', 'debug_getRawHeader', 'debug_getRawReceipts']),
  byTx: new Set(['eth_getTransactionByHash', 'eth_getTransactionReceipt', 'eth_getRawTransactionByHash', 'debug_getRawTransaction']),
  constant: new Set(['eth_chainId', 'net_version']),
  tag: /"(latest|pending|safe|finalized|earliest)"/,
  key(obj) {
    const m = obj.method, p = obj.params ?? [];
    if (!Array.isArray(p)) return null;
    const ps = JSON.stringify(p);
    if (this.tag.test(ps)) return null;
    let ok = this.constant.has(m) || this.byTx.has(m) || (this.byId.has(m) && p.length >= 1);
    if (m in this.at) ok = p.length > this.at[m] && p[this.at[m]] !== null;
    if (m === 'eth_getLogs') ok = p.length === 1 && p[0] && (p[0].blockHash || (p[0].fromBlock && p[0].toBlock));
    if (m === 'eth_feeHistory') ok = p.length >= 2;
    if (!ok) return null;
    return 'https://tf-cache.invalid/' + m + '/' + encodeURIComponent(ps);
  },
  // this isolate's own copies first (the Cache API is a no-op on
  // workers.dev): at most TF_EDGE_MEMO results of at most 64 KiB, oldest out
  memo: new Map(),
  remember(key, text) {
    if (text.length > 65536) return;
    this.memo.delete(key);
    this.memo.set(key, text);
    while (this.memo.size > 4096) this.memo.delete(this.memo.keys().next().value);
  },
  async route(env, req, obj, raw) {
    const key = this.key(obj);
    const id = JSON.stringify(obj.id ?? null);
    const mine = this.memo.get(key);
    if (mine !== undefined) return { status: 200, body: '{"jsonrpc":"2.0","id":' + id + ',"result":' + mine + '}', src: 'edge-memo' };
    const k = new Request(key);
    const c = caches.default;
    const hit = await c.match(k);
    if (hit) { const t = await hit.text(); this.remember(key, t); return { status: 200, body: '{"jsonrpc":"2.0","id":' + id + ',"result":' + t + '}', src: 'edge-cache' }; }
    const r = await route1(env, req, obj, raw);
    if (r.status === 200) {
      let j = null;
      try { j = JSON.parse(r.body); } catch {}
      if (j && !Array.isArray(j) && 'result' in j && j.result !== null) {
        this.remember(key, JSON.stringify(j.result));
        const put = c.put(k, new Response(JSON.stringify(j.result), { headers: { 'cache-control': 'public, max-age=86400' } }));
        await put;
      }
    }
    return r;
  },
};

async function route1(env, req, obj, raw) {
  // subscriptions need a socket: over HTTP the reference answers -32603,
  // and the core's subscription table does not fit its memory (rw_init's
  // mapping traps), so the edge answers them
  if (obj.method === 'eth_subscribe' || obj.method === 'eth_unsubscribe') {
    return { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: obj.id ?? null, error: { code: -32603, message: 'Internal error' } }), src: 'edge' };
  }
  const m = obj.method;
  if (env.BLOBS && list(env.TF_IMMUTABLE_METHODS).has(m)) {
    const o = await env.BLOBS.get('rpc/' + m + '/' + JSON.stringify(obj.params ?? []));
    if (o) return { status: 200, body: '{"jsonrpc":"2.0","id":' + JSON.stringify(obj.id ?? null) + ',"result":' + (await o.text()) + '}', src: 'r2' };
  }
  const upstream = env.TF_UPSTREAM_RPC || env.TF_RPC;
  if ((m === 'eth_sendRawTransaction' || m === 'eth_sendRawTransactionSync') && upstream) {
    const r = await fetch(upstream, { method: 'POST', body: raw, headers: { 'content-type': 'application/json' } });
    return { status: r.status, body: await r.text(), src: 'upstream' };
  }
  if (env.BLOBS && list(env.TF_REPLICA_METHODS).has(m)) { // replicas follow the diff log in R2
    const region = (req.cf && req.cf.continent) || 'local';
    const name = (env.TF_ADMIN === '1' && req.headers.get('x-tf-replica')) || 'replica-' + region;
    const r = await env.REPLICA.get(env.REPLICA.idFromName(name)).rpc(raw);
    return { ...r, src: 'replica' };
  }
  if (m === 'eth_getStorageValues') return storageValues(env, obj);
  const t0 = Date.now();
  const r = await chain(env).rpc(raw);
  return { ...r, src: 'chain', do_ms: Date.now() - t0 };
}

// eth_getStorageValues({address: [slot, ...]}, block): one batch of
// eth_getStorageAt to the Chain DO (one step), its answers regrouped.
async function storageValues(env, obj) {
  const id = JSON.stringify(obj.id ?? null);
  const p = Array.isArray(obj.params) ? obj.params : [];
  const want = p[0] && typeof p[0] === 'object' ? p[0] : null;
  const bad = () => ({ status: 200, body: '{"jsonrpc":"2.0","id":' + id + ',"error":{"code":-32602,"message":"Invalid params"}}', src: 'edge' });
  if (!want) return bad();
  const reqs = [];
  for (const [a, slots] of Object.entries(want)) {
    if (!Array.isArray(slots)) return bad();
    for (const k of slots) reqs.push({ jsonrpc: '2.0', id: reqs.length, method: 'eth_getStorageAt', params: [a, k, p[1] ?? 'latest'] });
  }
  if (reqs.length > 1000) return bad();
  const r = reqs.length ? await chain(env).rpc(JSON.stringify(reqs)) : { body: '[]' };
  const got = JSON.parse(r.body);
  const byId = new Map((Array.isArray(got) ? got : [got]).map((x) => [x.id, x]));
  const out = {};
  let i = 0;
  for (const [a, slots] of Object.entries(want)) {
    out[a] = [];
    for (const _ of slots) {
      const x = byId.get(i++);
      if (!x || x.error) return { status: 200, body: JSON.stringify({ jsonrpc: '2.0', id: obj.id ?? null, error: x ? x.error : { code: -32603, message: 'no answer' } }), src: 'chain' };
      out[a].push(x.result);
    }
  }
  return { status: 200, body: '{"jsonrpc":"2.0","id":' + id + ',"result":' + JSON.stringify(out) + '}', src: 'chain' };
}

// Where an RPC's time goes (server-timing on every answer): the edge's
// wall time, the Durable Object call's (network to the object, its input
// queue and the step), and inside the object the step's rows read and
// written and whether the instance booted for it. Workers freeze the clock
// during synchronous code, so a step's own CPU shows only as the call's
// time less the network (/_tf/where measures that round trip with nothing
// in the queue).
const timing = {
  begin(o) {
    return { t: Date.now(), boots: o.core.stats.boots, sql: o.core.sql.counts(), steps_since: o.hstats.steps_in_alarm ?? 0 };
  },
  end(o, b) {
    const c = o.core.sql.counts();
    return { rr: c.rows_read - b.sql.rows_read, rw: c.rows_written - b.sql.rows_written, boot: o.core.stats.boots - b.boots, in_alarm: o.inAlarm ? 1 : 0, ms: Date.now() - b.t };
  },
  async where(o) {
    const t0 = Date.now();
    let colo = null;
    try { const r = await fetch('https://www.cloudflare.com/cdn-cgi/trace'); const tx = await r.text(); colo = (tx.match(/colo=(\w+)/) || [])[1] || null; } catch {}
    return { do_colo: colo, trace_ms: Date.now() - t0, in_alarm: o.inAlarm ? 1 : 0 };
  },
  header(r, edgeMs) {
    const t = r.timing || {};
    return 'edge;dur=' + edgeMs + (r.do_ms !== undefined ? ', do;dur=' + r.do_ms : '') + (t.rr !== undefined ? ', rows;desc="r' + t.rr + ' w' + t.rw + ' boot' + t.boot + ' alarm' + t.in_alarm + '"' : '');
  },
};

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'GET' && url.pathname === '/status') {
      return new Response(JSON.stringify(await status(env), null, 1), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
    }
    if (req.method === 'GET' && url.pathname === '/_tf/blocks') {
      const q = Object.fromEntries(url.searchParams);
      return new Response(JSON.stringify(await chain(env).blocks(q)), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'access-control-allow-origin': '*' } });
    }
    if (req.method === 'GET' && url.pathname === '/blocks') return blocksRoute(env, req, url);
    const ui = uiRoute(env, req, url);
    if (ui) return ui;
    if (req.method === 'GET' && url.pathname === '/') {
      return new Response('tempoflare: a Tempo node on Cloudflare. POST JSON-RPC here; GET /status.\n', { headers: { 'content-type': 'text/plain' } });
    }
    if (req.method === 'GET' && url.pathname.startsWith('/blob/')) {
      if (!env.BLOBS) return new Response('not found', { status: 404 });
      const o = await env.BLOBS.get(decodeURIComponent(url.pathname.slice(6)));
      if (!o) return new Response('not found', { status: 404 });
      return new Response(o.body, { headers: { 'cache-control': 'public, max-age=31536000, immutable', etag: o.httpEtag } });
    }
    if (url.pathname.startsWith('/_tf/val/') && env.VALIDATOR) {
      if (!admin(env, req)) return new Response('not found', { status: 404 });
      return env.VALIDATOR.get(env.VALIDATOR.idFromName(url.searchParams.get('name') || env.TF_CHAIN || 'validator')).fetch(req);
    }
    if (url.pathname.startsWith('/_tf/')) {
      if (!admin(env, req)) return new Response('not found', { status: 404 });
      if (url.pathname === '/_tf/edge-where') {
        // the edge's colo and its round trip to the Chain DO with an empty request
        const t0 = Date.now();
        const w = await chain(env, url.searchParams.get('chain')).admin('/_tf/where', {}, '');
        return Response.json({ edge_colo: req.cf && req.cf.colo, do_call_ms: Date.now() - t0, ...w });
      }
      // /_tf/snap carries snapshot bytes: binary, not text
      const body = req.method !== 'POST' ? '' : url.pathname === '/_tf/snap' ? new Uint8Array(await req.arrayBuffer()) : await req.text();
      let out;
      if (url.pathname === '/_tf/p2p') {
        if (!env.PEER) return new Response('no PEER binding', { status: 404 });
        out = await env.PEER.get(env.PEER.idFromName(env.TF_CHAIN || 'chain')).stats(Object.fromEntries(url.searchParams));
      } else if (url.pathname.startsWith('/_tf/replica/')) {
        out = await env.REPLICA.get(env.REPLICA.idFromName(url.searchParams.get('name') || 'replica-local')).admin(url.pathname);
      } else {
        out = await chain(env, url.searchParams.get('chain')).admin(url.pathname, Object.fromEntries(url.searchParams), body);
      }
      if (out && typeof out.status === 'number' && typeof out.body === 'string') return new Response(out.body, { status: out.status, headers: { 'content-type': 'application/json' } });
      return Response.json(out);
    }
    if (req.method !== 'POST') return new Response('tempoflare: POST JSON-RPC', { status: 405 });
    const tEdge = Date.now();
    const raw = await req.text();
    assert(raw.length <= TF_IN_CAP, 'request over TF_IN_CAP');
    let obj;
    try {
      obj = JSON.parse(raw);
    } catch {
      return jsonError(null, -32700, 'parse error');
    }
    if (Array.isArray(obj)) {
      if (obj.length > 100) return jsonError(null, -32600, 'batch over 100');
      const rs = await Promise.all(obj.map((o) => route(env, req, o, JSON.stringify(o))));
      return new Response('[' + rs.map((r) => r.body).join(',') + ']', { headers: { 'content-type': 'application/json' } });
    }
    const r = await route(env, req, obj, raw);
    return new Response(r.body, { status: r.status, headers: { 'content-type': 'application/json', 'x-tf-source': r.src, 'server-timing': timing.header(r, Date.now() - tEdge) } });
  },
};

// ---- the Validator DO: a Simplex validator (scripts/cf-val-core.sh) ----
//
// The core is tempolang's voting validator (drivers/sx_validator.tl) as a
// step machine over connections (src-tl/cf/peers_cf.tl): a Durable Object
// cannot accept TCP, so each TCP connection of a peer reaches it as one
// WebSocket of a tunnel (tests/cf/valnet/bridge.mjs) at /_tf/val/conn.
// Every WebSocket is a connection id: CONN_OPEN, a CONN_DATA per message,
// CONN_CLOSE; the core's CONN_SEND and CONN_CLOSE actions go back on it.
// The core's ALARM is its loop's next turn (tick_ms, 50 ms): a setTimeout
// while the object is awake, with a storage alarm a few seconds on as the
// watchdog that wakes it. The validator's keys come from the secret
// TF_VAL_CONFIG (tf_init's key=value lines), never from vars.
const VAL_WATCHDOG_MS = 5000;
const VAL_RING = 4096; // step and timer samples kept for /_tf/val/status
function valQuantiles(a) {
  if (!a.length) return null;
  const s = [...a].sort((x, y) => x - y);
  const q = (p) => s[Math.min(s.length - 1, Math.floor(p * s.length))];
  return { n: s.length, p50: +q(0.5).toFixed(3), p90: +q(0.9).toFixed(3), p99: +q(0.99).toFixed(3), max: +s[s.length - 1].toFixed(3) };
}
export class Validator extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.core = new Core(ctx, { ...env, TF_CONFIG: env.TF_VAL_CONFIG || '' }, 'chain');
    this.conns = new Map();
    this.next = 1;
    this.timer = null;
    this.due = 0;
    this.watch = 0;
    this.samples = { step: {}, late: [], alarm_late: [] };
    this.boot_at = Date.now();
    // the core's vote and finalization lines ("V <kind> <view> w=<ms>",
    // "F <view> <digest>"), kept for /_tf/val/votes beside the log ring
    this.votes = [];
    const logs = [], votes = this.votes;
    this.core.logs = {
      push(x) { const t = x.slice(13); if (t.startsWith('V ') || t.startsWith('F ')) { votes.push(Date.now() + ' ' + t.trim()); if (votes.length > VAL_RING) votes.shift(); } return logs.push(x); },
      shift() { return logs.shift(); },
      slice(a, b) { return logs.slice(a, b); },
      get length() { return logs.length; },
    };
  }
  keep(a, v) { a.push(v); if (a.length > VAL_RING) a.shift(); }
  run(kind, payload) {
    const t0 = Date.now();
    const r = this.core.step(kind, payload);
    const st = (this.samples.step[kind] ||= []);
    this.keep(st, Date.now() - t0);
    if (!r.ok) { this.arm(Date.now() + 1000); return null; }
    let reply = null, alarm = null;
    for (const a of r.actions) {
      if (a.kind === A_CONN_SEND) {
        const ws = this.conns.get(rd32(a.bytes, 0));
        if (ws) { try { ws.send(a.bytes.slice(4)); } catch { this.drop(rd32(a.bytes, 0), false); } }
      } else if (a.kind === A_CONN_CLOSE) {
        this.drop(rd32(a.bytes, 0), false);
      } else if (a.kind === A_ALARM) {
        alarm = Number(rd64(a.bytes, 0) / 1000000n);
      } else if (a.kind === A_REPLY) {
        reply = dec.decode(a.bytes);
      }
    }
    if (alarm !== null) this.arm(alarm);
    return reply;
  }
  arm(at) {
    if (this.timer) clearTimeout(this.timer);
    this.due = at;
    this.timer = setTimeout(() => this.tick(), Math.max(0, at - Date.now()));
    const now = Date.now();
    if (now > this.watch - VAL_WATCHDOG_MS / 2) {
      this.watch = now + VAL_WATCHDOG_MS;
      this.ctx.storage.setAlarm(this.watch);
    }
  }
  tick() {
    this.timer = null;
    if (this.due) this.keep(this.samples.late, Date.now() - this.due);
    const b = new Uint8Array(8);
    u64le(b, 0, nowNs());
    this.run(EV_TICK, b);
  }
  async alarm() {
    if (this.watch) this.keep(this.samples.alarm_late, Date.now() - this.watch);
    this.watch = 0;
    this.tick();
  }
  conn(kind, id, data) {
    const b = new Uint8Array(4 + (data ? data.length : 0));
    u32le(b, 0, id);
    if (data) b.set(data, 4);
    this.run(kind, b);
  }
  drop(id, tell) {
    const ws = this.conns.get(id);
    if (!ws) return;
    this.conns.delete(id);
    try { ws.close(1000, 'closed'); } catch {}
    if (tell) this.conn(EV_CONN_CLOSE, id, null);
  }
  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === '/_tf/val/conn') {
      if (req.headers.get('upgrade') !== 'websocket') return new Response('websocket only', { status: 426 });
      const [client, server] = Object.values(new WebSocketPair());
      server.accept();
      const id = this.next++;
      this.conns.set(id, server);
      // the connection opens in the core at its first bytes: a tunnel keeps
      // WebSockets open ahead of the TCP connections they will carry (a
      // WebSocket to a Durable Object takes about 0.9 s to open, longer
      // than a dialing validator waits for the handshake)
      let opened = false;
      server.addEventListener('message', (e) => {
        const d = typeof e.data === 'string' ? enc.encode(e.data) : new Uint8Array(e.data);
        if (!opened) { opened = true; this.conn(EV_CONN_OPEN, id, null); }
        for (let o = 0; o < d.length; o += TF_IN_CAP - 4) this.conn(EV_CONN_DATA, id, d.subarray(o, o + TF_IN_CAP - 4));
      });
      const gone = () => { if (this.conns.delete(id) && opened) this.conn(EV_CONN_CLOSE, id, null); };
      server.addEventListener('close', gone);
      server.addEventListener('error', gone);
      return new Response(null, { status: 101, webSocket: client });
    }
    if (url.pathname === '/_tf/val/status') {
      if (!this.core.ex) this.tick();
      const core = this.run(EV_RPC, enc.encode('{"jsonrpc":"2.0","id":1,"method":"tfv_status"}'));
      const step = {};
      for (const [k, a] of Object.entries(this.samples.step)) step[k] = valQuantiles(a);
      return Response.json({
        at: new Date().toISOString(), up_s: Math.round((Date.now() - this.boot_at) / 1000), conns: this.conns.size,
        core: core ? JSON.parse(core) : null, host: this.core.stats, step_ms: step,
        tick_late_ms: valQuantiles(this.samples.late), alarm_late_ms: valQuantiles(this.samples.alarm_late),
        logs: this.core.logs.slice(-24),
      });
    }
    if (url.pathname === '/_tf/val/votes') return Response.json(this.votes);
    if (url.pathname === '/_tf/val/reset') {
      // a fresh core (a new devnet run): every connection dropped, the
      // validator booted again from tf_init alone
      for (const id of [...this.conns.keys()]) this.drop(id, false);
      this.core.ex = null;
      this.samples = { step: {}, late: [], alarm_late: [] };
      this.votes.length = 0;
      this.boot_at = Date.now();
      this.tick();
      return Response.json({ ok: !!this.core.ex, host: this.core.stats });
    }
    if (url.pathname === '/_tf/val/start') {
      if (!this.core.ex) this.tick();
      return Response.json({ ok: !!this.core.ex, host: this.core.stats });
    }
    return new Response('not found', { status: 404 });
  }
}

