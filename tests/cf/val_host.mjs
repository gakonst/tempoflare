// tests/cf/val_host.mjs CORE.wasm --cfg FILE [--listen PORT] [--secs N]:
// the Validator DO's core (scripts/cf-val-core.sh) under node, as the
// Validator DO runs it (host/worker.js): one step at a time, each TCP
// connection accepted on 127.0.0.1:PORT one connection id (CONN_OPEN, a
// CONN_DATA per chunk, CONN_CLOSE), CONN_SEND and CONN_CLOSE actions
// written back, the last ALARM of a step as the next TICK. Prints the core's
// log lines, a status line every 10 s (the core's tfv_status), and at the
// end the step times (wall, per event kind: count, median, p99, max ms).
import fs from 'node:fs';
import net from 'node:net';
import crypto from 'node:crypto';

const args = process.argv.slice(2);
const wasm = args[0];
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const cfg = fs.readFileSync(opt('--cfg'), 'utf8');
const port = Number(opt('--listen', '8600'));
const secs = Number(opt('--secs', '60'));
const mod = new WebAssembly.Module(fs.readFileSync(wasm));
const memImp = WebAssembly.Module.imports(mod).find((i) => i.module === 'tf' && i.name === 'memory');
let u8;
const pg = new Map();
const logs = [];
const imports = { tf: {
  log(p, n) { const a = Number(BigInt.asUintN(32, p)); const s = Buffer.from(u8.subarray(a, a + Number(n))).toString(); for (const l of s.split('\n')) if (l) { console.log('core: ' + l); } return 0n; },
  now() { return BigInt(Date.now()) * 1000000n; },
  rand(p, n) { const a = Number(BigInt.asUintN(32, p)); crypto.getRandomValues(u8.subarray(a, a + Number(n))); return 0n; },
  halt(c) { throw new Error('halt ' + c); },
  pg_get() { return -1n; }, pg_put() { return 0n; }, pg_del() { return 0n; }, pg_sync() { return 0n; },
} };
let mem = null;
if (memImp) {
  const pages = Number(process.env.CF_MEM_MIB || 96) * 16;
  mem = new WebAssembly.Memory({ initial: pages, maximum: pages });
  imports.tf.memory = mem;
}
const inst = new WebAssembly.Instance(mod, imports);
const ex = inst.exports;
u8 = new Uint8Array((mem || ex.memory).buffer);
const inP = Number(ex.tf_in()), outP = Number(ex.tf_out());
const cb = Buffer.from(cfg);
u8.set(cb, inP);
const rc = ex.tf_init(BigInt(inP), BigInt(cb.length));
if (rc !== 0n) throw new Error('tf_init ' + rc);

const conns = new Map();
let nextConn = 1;
let timer = null;
const times = {};
function step(kind, payload) {
  u8.set(payload, inP);
  const t0 = process.hrtime.bigint();
  const n = Number(ex.tf_step(BigInt(kind), BigInt(payload.length)));
  const dt = Number(process.hrtime.bigint() - t0) / 1e6;
  (times[kind] ||= []).push(dt);
  const out = Buffer.from(u8.subarray(outP, outP + n));
  let o = 0, alarm = null, reply = null;
  while (o < n) {
    const k = out.readUInt32LE(o), len = out.readUInt32LE(o + 4);
    const b = out.subarray(o + 8, o + 8 + len);
    if (k === 6) { const s = conns.get(b.readUInt32LE(0)); if (s) s.write(Buffer.from(b.subarray(4))); }
    else if (k === 7) { const id = b.readUInt32LE(0); const s = conns.get(id); if (s) { conns.delete(id); s.destroy(); } }
    else if (k === 5) alarm = Number(b.readBigUInt64LE(0) / 1000000n);
    else if (k === 4) reply = b.toString();
    o += 8 + len;
  }
  if (alarm !== null) { if (timer) clearTimeout(timer); timer = setTimeout(tick, Math.max(0, alarm - Date.now())); }
  return reply;
}
function tick() { timer = null; const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(Date.now()) * 1000000n); step(1, b); }
function ev(kind, id, data) { const b = Buffer.alloc(4 + (data ? data.length : 0)); b.writeUInt32LE(id, 0); if (data) data.copy(b, 4); step(kind, b); }
const srv = net.createServer((s) => {
  const id = nextConn++;
  conns.set(id, s);
  s.setNoDelay(true);
  ev(5, id, null);
  s.on('data', (d) => { for (let o = 0; o < d.length; o += 1 << 20) ev(6, id, d.subarray(o, o + (1 << 20))); });
  s.on('close', () => { if (conns.delete(id)) ev(7, id, null); });
  s.on('error', () => {});
});
srv.listen(port, '127.0.0.1');
tick();
const status = () => console.log('status ' + step(4, Buffer.from('{"jsonrpc":"2.0","id":1,"method":"tfv_status"}')));
const si = setInterval(status, 10000);
setTimeout(() => {
  status();
  clearInterval(si);
  const q = (a, p) => a[Math.min(a.length - 1, Math.floor(p * a.length))];
  for (const [k, a] of Object.entries(times)) { a.sort((x, y) => x - y); console.log('steps kind ' + k + ' n ' + a.length + ' median_ms ' + q(a, 0.5).toFixed(3) + ' p99_ms ' + q(a, 0.99).toFixed(3) + ' max_ms ' + a[a.length - 1].toFixed(3)); }
  process.exit(0);
}, secs * 1000);
