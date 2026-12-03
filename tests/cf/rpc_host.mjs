// tests/cf/rpc_host.mjs: the JSON-RPC of a core built with CF_RPC=1
// (scripts/cf-rpc-core.sh) under tests/cf/follow_host.mjs's host (pg_* in
// Maps, one pg_sync a step): vector lines in through the "#lines" test feed,
// then each request as its own RPC event, its REPLY printed as an
// "rpc <json>" line (tests/cf/rpc_compare.mjs cmp --answers reads them).
//
//   node tests/cf/rpc_host.mjs CORE.wasm --lines FILE[.gz] --reqs FILE [--restart]
//
// --restart: the requests go to a fresh instance over the same tables (a
// Durable Object's reboot), so the blocks it serves are the ones it read
// back from SQLite. Stats on stderr: steps, the RPC steps' core time
// (median, p99, max), the RPC table's rows and bytes, the heap left.
import fs from 'node:fs';
import zlib from 'node:zlib';
import { makeCore } from './follow_host.mjs';

const TF_EV_RPC = 4, TF_ACT_REPLY = 4;
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const core = args[0];
const tables = new Map();
const mk = async () => {
  const c = await makeCore(core, { tables, log: (s) => { if (process.env.TF_TRACE) process.stderr.write('log: ' + s + '\n'); } });
  if (c.init('start=0\nrole=chain\n') !== 0) throw new Error('tf_init failed');
  return c;
};
let c = await mk();
let b = fs.readFileSync(opt('--lines'));
if (opt('--lines').endsWith('.gz')) b = zlib.gunzipSync(b);
const all = b.toString().split('\n').filter((l) => l && !l.startsWith('C '));
let chunk = [], size = 0, blk = 0, bad = 0;
const send = () => {
  const r = c.step(TF_EV_RPC, Buffer.from('#lines\n' + chunk.join('\n') + '\n'));
  if (r.error) { console.error('lines: ' + r.error + (c.st.halted !== null ? ' (halt ' + c.st.halted + ')' : '')); process.exit(1); }
  for (const a of r.acts) if (a.kind === TF_ACT_REPLY) for (const l of a.bytes.toString().split('\n')) {
    if (l.startsWith('blk ')) { blk++; if (!/ exec=ok gas=ok rcpt=ok bloom=ok state=ok| genesis=ok/.test(l)) { bad++; console.error(l.slice(0, 300)); } }
  }
  chunk = []; size = 0;
};
for (const l of all) {
  if (size + l.length + 1 > 3000000) send();
  chunk.push(l); size += l.length + 1;
}
if (chunk.length) send();
console.error('lines: ' + blk + ' blk lines, ' + bad + ' not ok');
if (bad > 0 || blk === 0) process.exitCode = 1;
if (args.includes('--restart')) c = await mk();
const reqs = fs.readFileSync(opt('--reqs'), 'utf8').split('\n').filter(Boolean);
const ns = [];
let id = 0;
for (const q of reqs) {
  const o = JSON.parse(q);
  const body = JSON.stringify({ jsonrpc: '2.0', id: ++id, method: o.method, params: o.params });
  const r = c.step(TF_EV_RPC, Buffer.from(body));
  if (r.error) { process.stdout.write('rpc {"jsonrpc":"2.0","id":' + id + ',"error":{"code":-1,"message":"step: ' + r.error.replace(/"/g, "'").slice(0, 200) + '"}}\n'); continue; }
  ns.push(Number(r.ns));
  const rep = r.acts.find((a) => a.kind === TF_ACT_REPLY);
  process.stdout.write('rpc ' + (rep ? rep.bytes.toString() : '{"error":{"code":-2,"message":"no reply"}}') + '\n');
}
ns.sort((x, y) => x - y);
const q = (p) => ns.length ? (ns[Math.min(ns.length - 1, Math.floor(p * ns.length))] / 1e6).toFixed(3) : '-';
const t7 = tables.get(7) || new Map();
let bytes = 0;
for (const [k, v] of t7) bytes += k.length / 2 + v.length;
const m = c.step(TF_EV_RPC, Buffer.from('#mem'));
console.error('rpc: ' + ns.length + ' requests, core ms median ' + q(0.5) + ' p99 ' + q(0.99) + ' max ' + q(1) +
  '; table 7: ' + t7.size + ' rows, ' + bytes + ' bytes; heap next ' + (m.acts.length ? m.acts[0].bytes.toString() : '?') +
  '; memory ' + (c.pages * 65536 / 1048576) + ' MiB' + (args.includes('--restart') ? '; after a restart' : ''));
