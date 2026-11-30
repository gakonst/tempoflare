// A minimal wasm module writer for host tests, node built-ins only (no wabt,
// no binaryen). It exists so host/worker.js can be tested before tl0c's
// wasm backend lands: tests/cf/toycore.mjs writes a toy core with it.
//
// Every value is i64, as in the host ABI (TEMPOFLARE.md). Expressions are
// nested byte arrays, so a body reads like a tree:
//
//   L.set('x', add(L.get('x'), i64(1)))
//
// Conditions (eq, ltu, ...) leave an i32, the rest an i64.

export function uleb(n) {
  n = BigInt(n);
  const out = [];
  do {
    let b = Number(n & 0x7fn);
    n >>= 7n;
    if (n !== 0n) b |= 0x80;
    out.push(b);
  } while (n !== 0n);
  return out;
}

export function sleb(n) {
  n = BigInt.asIntN(64, BigInt(n));
  const out = [];
  for (;;) {
    const b = Number(n & 0x7fn);
    n >>= 7n;
    const done = (n === 0n && (b & 0x40) === 0) || (n === -1n && (b & 0x40) !== 0);
    out.push(done ? b : b | 0x80);
    if (done) return out;
  }
}

const flat = (xs) => xs.flat(Infinity);
const str = (s) => [...uleb(Buffer.byteLength(s)), ...Buffer.from(s)];
const vec = (items) => [...uleb(items.length), ...flat(items)];
const section = (id, bytes) => (bytes.length ? [id, ...uleb(bytes.length), ...bytes] : []);

// The module: imports (all i64), functions, one memory with min == max (it
// never grows), globals, exports, data. Names resolve in emit(), so a body
// may call any function declared before or after it.
export class Module {
  constructor() {
    this.imports = []; // {mod, name, np, res}
    this.funcs = []; // {name, params, locals, res, f, exp}
    this.globals = []; // {name, init}
    this.data = []; // {addr, bytes}
    this.pages = 1;
    this.memImport = null; // [module, name]: the memory is imported, not defined
    this.fidx = new Map();
    this.gidx = new Map();
  }
  import(mod, name, np, res) {
    if (this.funcs.length) throw new Error('imports go first');
    this.fidx.set(name, this.imports.length);
    this.imports.push({ mod, name, np, res });
  }
  global(name, init = 0) {
    this.gidx.set(name, this.globals.length);
    this.globals.push({ name, init });
  }
  // f(L) returns the body; L (scope()) resolves locals, globals and calls.
  func(name, params, locals, res, f, exp = false) {
    this.fidx.set(name, this.imports.length + this.funcs.length);
    this.funcs.push({ name, params, locals, res, f, exp });
  }
  bytes(addr, b) {
    this.data.push({ addr, bytes: [...b] });
  }
  emit() {
    const types = [];
    const tkey = (np, res) => {
      const k = np + ':' + res;
      let i = types.findIndex((t) => t.k === k);
      if (i < 0) {
        i = types.length;
        types.push({ k, np, res });
      }
      return i;
    };
    const imp = this.imports.map((m) => [...str(m.mod), ...str(m.name), 0x00, ...uleb(tkey(m.np, m.res))]);
    if (this.memImport) imp.push([...str(this.memImport[0]), ...str(this.memImport[1]), 0x02, 0x01, ...uleb(this.pages), ...uleb(this.pages)]);
    const fns = this.funcs.map((f) => uleb(tkey(f.params.length, f.res)));
    const codes = this.funcs.map((f) => {
      const names = [...f.params, ...f.locals];
      const S = {
        l: (n) => {
          const i = names.indexOf(n);
          if (i < 0) throw new Error(f.name + ': no local ' + n);
          return i;
        },
        g: (n) => {
          if (!this.gidx.has(n)) throw new Error('no global ' + n);
          return this.gidx.get(n);
        },
        f: (n) => {
          if (!this.fidx.has(n)) throw new Error('no function ' + n);
          return this.fidx.get(n);
        },
      };
      const body = flat(f.f(scope(S)));
      const loc = f.locals.length ? [1, ...uleb(f.locals.length), 0x7e] : [0];
      const code = [...loc, ...body, 0x0b];
      return [...uleb(code.length), ...code];
    });
    const typeSec = vec(types.map((t) => [0x60, ...uleb(t.np), ...Array(t.np).fill(0x7e), ...(t.res ? [1, 0x7e] : [0])]));
    const memSec = vec([[0x01, ...uleb(this.pages), ...uleb(this.pages)]]);
    const globSec = vec(this.globals.map((g) => [0x7e, 0x01, 0x42, ...sleb(g.init), 0x0b]));
    const exps = this.memImport ? [] : [[...str('memory'), 0x02, 0x00]];
    this.funcs.forEach((f) => f.exp && exps.push([...str(f.name), 0x00, ...uleb(this.fidx.get(f.name))]));
    const dataSec = vec(this.data.map((d) => [0x00, 0x41, ...sleb(d.addr), 0x0b, ...uleb(d.bytes.length), ...d.bytes]));
    return Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, typeSec),
      ...section(2, vec(imp)),
      ...section(3, vec(fns)),
      ...section(5, this.memImport ? [] : memSec),
      ...section(6, this.globals.length ? globSec : []),
      ...section(7, vec(exps)),
      ...section(10, vec(codes)),
      ...section(11, this.data.length ? dataSec : []),
    ]);
  }
}

// Expression helpers.
export const i64 = (n) => [0x42, ...sleb(n)];
const bin = (op) => (a, b) => [a, b, op];
export const add = bin(0x7c), sub = bin(0x7d), mul = bin(0x7e), divu = bin(0x80), remu = bin(0x82);
export const and = bin(0x83), or = bin(0x84), xor = bin(0x85), shl = bin(0x86), shru = bin(0x88);
export const eq = bin(0x51), ne = bin(0x52), ltu = bin(0x54), gtu = bin(0x56), leu = bin(0x58), geu = bin(0x5a);
export const lts = bin(0x53);
export const eqz = (a) => [a, 0x50];
export const andc = (a, b) => [a, b, 0x71]; // i32.and of two conditions
export const orc = (a, b) => [a, b, 0x72]; // i32.or
const addr = (a) => [a, 0xa7]; // i32.wrap_i64
export const load8 = (a) => [addr(a), 0x31, 0, 0];
export const load32 = (a) => [addr(a), 0x35, 0, 0];
export const load64 = (a) => [addr(a), 0x29, 0, 0];
export const store8 = (a, v) => [addr(a), v, 0x3c, 0, 0];
export const store32 = (a, v) => [addr(a), v, 0x3e, 0, 0];
export const store64 = (a, v) => [addr(a), v, 0x37, 0, 0];
export const memcopy = (d, s, n) => [addr(d), addr(s), addr(n), 0xfc, 0x0a, 0, 0];
export const memfill = (d, v, n) => [addr(d), addr(v), addr(n), 0xfc, 0x0b, 0];
export const memsize = () => [0x3f, 0x00, 0xad]; // pages, as i64
export const drop = (e) => [e, 0x1a];
export const ret = (e = []) => [e, 0x0f];
export const trap = () => [0x00];
export const if_ = (c, t, e) => (e ? [c, 0x04, 0x40, t, 0x05, e, 0x0b] : [c, 0x04, 0x40, t, 0x0b]);
// while (c) { body }; brk(1) inside body (at its top level) leaves the loop.
export const while_ = (c, body) => [0x02, 0x40, 0x03, 0x40, c, 0x45, 0x0d, 1, body, 0x0c, 0, 0x0b, 0x0b];
export const brk = (depth) => [0x0c, ...uleb(depth)];
export function scope(S) {
  return {
    get: (n) => [0x20, ...uleb(S.l(n))],
    set: (n, e) => [e, 0x21, ...uleb(S.l(n))],
    gget: (n) => [0x23, ...uleb(S.g(n))],
    gset: (n, e) => [e, 0x24, ...uleb(S.g(n))],
    call: (n, ...args) => [args, 0x10, ...uleb(S.f(n))],
  };
}
