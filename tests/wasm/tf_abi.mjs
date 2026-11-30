// The host ABI's shape, checked on a module tlc build0 wasm-tf wrote
// (tests/wasm/tf_abi.tl): its imports are exactly module tf's (functions
// and tf.memory, min == max), its exports exactly memory and the four tf_
// functions (and _start), and one RPC step and one TICK step run against a
// host stand-in. Node built-ins only.
//
//   node tests/wasm/tf_abi.mjs core.wasm
import fs from 'node:fs';

const bytes = fs.readFileSync(process.argv[2]);
const mod = new WebAssembly.Module(bytes);
const imps = WebAssembly.Module.imports(mod);
const exps = WebAssembly.Module.exports(mod);
let ok = 0, bad = 0;
const check = (c, what) => { if (c) ok++; else { bad++; console.log('FAIL ' + what); } };
check(imps.every((i) => i.module === 'tf'), 'every import is module tf: ' + JSON.stringify(imps));
const mi = imps.find((i) => i.kind === 'memory');
check(mi && mi.name === 'memory', 'the memory is the import tf.memory');
for (const n of ['tf_init', 'tf_in', 'tf_step', 'tf_out']) check(exps.some((e) => e.name === n && e.kind === 'function'), 'export ' + n);
check(exps.some((e) => e.name === 'memory' && e.kind === 'memory'), 'export memory');
// the memory's pages: the module's import says min == max (read from its bytes)
let pages = 0;
{
  let p = 8;
  const uleb = () => { let r = 0, s = 0; for (;;) { const c = bytes[p++]; r += (c & 127) * 2 ** s; s += 7; if (!(c & 128)) return r; } };
  while (p < bytes.length) {
    const id = bytes[p++]; const n = uleb(); const end = p + n;
    if (id === 2) {
      const k = uleb();
      for (let i = 0; i < k; i++) {
        const ml = uleb(); p += ml; const fl = uleb(); p += fl; const kind = bytes[p++];
        if (kind === 0) uleb(); else if (kind === 2) { const f = bytes[p++]; const mn = uleb(); const mx = f & 1 ? uleb() : -1; check(mn === mx, 'tf.memory min == max (' + mn + ', ' + mx + ')'); pages = mn; }
      }
    }
    p = end;
  }
}
const memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
const u8 = () => new Uint8Array(memory.buffer);
const store = new Map();
const logs = [];
const key = (t, p, n) => t + ':' + Buffer.from(u8().subarray(Number(p), Number(p + n))).toString('hex');
const tf = {
  memory,
  log: (p, n) => { logs.push(Buffer.from(u8().subarray(Number(p), Number(p + n))).toString()); return 0n; },
  now: () => 7n,
  rand: () => 0n,
  halt: (c) => { throw new Error('halt ' + c); },
  pg_get: (t, kp, kl, vp, vc) => { const v = store.get(key(t, kp, kl)); if (!v) return -1n; if (v.length > Number(vc)) return -1n; u8().set(v, Number(vp)); return BigInt(v.length); },
  pg_put: (t, kp, kl, vp, vl) => { store.set(key(t, kp, kl), Buffer.from(u8().slice(Number(vp), Number(vp + vl)))); return 0n; },
  pg_del: (t, kp, kl) => { store.delete(key(t, kp, kl)); return 0n; },
  pg_sync: () => 0n,
};
const inst = new WebAssembly.Instance(mod, { tf });
const x = inst.exports;
check(x.memory.buffer === memory.buffer, 'the exported memory is the host\'s');
const inp = Number(x.tf_in());
u8().set(Buffer.from('cfg'), inp);
check(x.tf_init(BigInt(inp), 3n) === 0n, 'tf_init');
const body = Buffer.from('{"jsonrpc":"2.0"}');
u8().set(body, inp);
const n = Number(x.tf_step(4n, BigInt(body.length)));
const out = Number(x.tf_out());
const dv = new DataView(memory.buffer);
check(n === 8 + body.length && dv.getUint32(out, true) === 4 && dv.getUint32(out + 4, true) === body.length, 'RPC step: one REPLY record');
check(Buffer.from(u8().subarray(out + 8, out + 8 + body.length)).toString() === Buffer.from(body).reverse().toString(), 'REPLY holds the body reversed (pg_put, pg_get round trip)');
const m = Number(x.tf_step(1n, 0n));
check(m === 16 && dv.getUint32(out, true) === 5 && dv.getBigUint64(out + 8, true) === 1000000007n, 'TICK step: ALARM at now + 1 s');
check(logs.length === 2 && logs[0] === 'tf_step', 'tf.log lines');
console.log('tf_abi: ' + ok + ' passed, ' + bad + ' failed (' + bytes.length + ' bytes, ' + pages + ' pages)');
process.exitCode = bad ? 1 : 0;
