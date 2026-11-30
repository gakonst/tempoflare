// The wasm test host (test-only): runs a module tlc build0 wasm wrote under
// node, with a minimal Linux-like shim behind its sys imports, so the tl0
// test programs and drivers run unchanged. Node built-ins only.
//
//   node tests/wasm/run.mjs prog.wasm [args...]     (stdin, stdout, stderr: the process's)
//
// The exit status is the program's: main's result, exit(n), 132 for a
// trap (unreachable, a call stack overflow), the status a shell gives an
// x86 build's ud2 (SIGILL), or 139 for an access past the memory (x86's
// SIGSEGV). TL_WASM_TRACE=1 prints
// the trap and every unknown syscall on stderr; TL_WASM_TRACE=2 also every
// mapping of 1 MiB or more with the functions that asked for it.
import fs from 'node:fs';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const [, , path, ...rest] = process.argv;
const trace = process.env.TL_WASM_TRACE === '1' || process.env.TL_WASM_TRACE === '2';
const trace2 = process.env.TL_WASM_TRACE === '2';
const argvs = [path, ...rest].map((a) => Buffer.from(a + '\0'));
let mem = null;
const u8 = () => new Uint8Array(mem.buffer);
class Exit { constructor(code) { this.code = code; } }
const ENOSYS = -38n;
// open's flag 0x40000000 (unused by Linux): the file's gunzipped bytes as a
// virtual fd (crypto/drivers/ci_lib.tl, which forks gzip -dc on x86)
const GZ = 0x40000000;
const vfd = new Map();
let nextv = 100000;

function cstr(a) {
  const m = u8();
  let e = Number(a);
  while (m[e] !== 0) e++;
  return Buffer.from(m.subarray(Number(a), e)).toString();
}

function errno(e) {
  const map = { ENOENT: 2, EBADF: 9, EAGAIN: 11, EACCES: 13, EEXIST: 17, ENOTDIR: 20, EISDIR: 21, EINVAL: 22, ENOSPC: 28, EPIPE: 32 };
  return -BigInt(map[e.code] ?? 5);
}

function sys6(n, a, b, c, d, e, f) {
  switch (Number(n)) {
    case 0: // read(fd, buf, len)
      if (vfd.has(Number(a))) {
        const v = vfd.get(Number(a));
        const k = Math.min(Number(c), v.buf.length - v.pos);
        u8().set(v.buf.subarray(v.pos, v.pos + k), Number(b));
        v.pos += k;
        return BigInt(k);
      }
      try { return BigInt(fs.readSync(Number(a), u8(), Number(b), Number(c), null)); }
      catch (x) { if (x.code === 'EOF') return 0n; return errno(x); }
    case 1: // write(fd, buf, len)
      try { return BigInt(fs.writeSync(Number(a), u8(), Number(b), Number(c))); }
      catch (x) { return errno(x); }
    case 2: // open(path, flags, mode)
      if (Number(b) & GZ) {
        try { const fd = nextv++; vfd.set(fd, { buf: zlib.gunzipSync(fs.readFileSync(cstr(a))), pos: 0 }); return BigInt(fd); }
        catch (x) { return errno(x); }
      }
      try { return BigInt(fs.openSync(cstr(a), Number(b), Number(c))); }
      catch (x) { return errno(x); }
    case 257: // openat(dirfd, path, flags, mode), AT_FDCWD only
      try { return BigInt(fs.openSync(cstr(b), Number(c), Number(d))); }
      catch (x) { return errno(x); }
    case 3: // close
      if (vfd.delete(Number(a))) return 0n;
      try { fs.closeSync(Number(a)); return 0n; } catch (x) { return errno(x); }
    case 17: // pread64(fd, buf, len, off)
      try { return BigInt(fs.readSync(Number(a), u8(), Number(b), Number(c), Number(d))); }
      catch (x) { return errno(x); }
    case 18: // pwrite64(fd, buf, len, off)
      try { return BigInt(fs.writeSync(Number(a), u8(), Number(b), Number(c), Number(d))); }
      catch (x) { return errno(x); }
    case 8: { // lseek(fd, off, whence): SEEK_END only through fstat
      if (Number(c) === 2) { try { return BigInt(fs.fstatSync(Number(a)).size) + b; } catch (x) { return errno(x); } }
      return ENOSYS;
    }
    case 5: { // fstat(fd, statbuf): st_size at 48, st_mode at 24
      try {
        const st = fs.fstatSync(Number(a));
        const v = new DataView(mem.buffer);
        v.setUint32(Number(b) + 24, st.mode, true);
        v.setBigUint64(Number(b) + 48, BigInt(st.size), true);
        return 0n;
      } catch (x) { return errno(x); }
    }
    case 82: try { fs.renameSync(cstr(a), cstr(b)); return 0n; } catch (x) { return errno(x); }
    case 87: try { fs.unlinkSync(cstr(a)); return 0n; } catch (x) { return errno(x); }
    case 83: try { fs.mkdirSync(cstr(a), Number(b)); return 0n; } catch (x) { return errno(x); }
    case 84: try { fs.rmdirSync(cstr(a)); return 0n; } catch (x) { return errno(x); }
    case 74: case 75: try { fs.fsyncSync(Number(a)); return 0n; } catch (x) { return errno(x); }
    case 77: try { fs.ftruncateSync(Number(a), Number(b)); return 0n; } catch (x) { return errno(x); }
    case 4: case 6: { // stat / lstat(path, statbuf)
      try {
        const st = (Number(n) === 4 ? fs.statSync : fs.lstatSync)(cstr(a));
        const v = new DataView(mem.buffer);
        v.setUint32(Number(b) + 24, st.mode, true);
        v.setBigUint64(Number(b) + 48, BigInt(st.size), true);
        return 0n;
      } catch (x) { return errno(x); }
    }
    case 1000: // the module's heap is exhausted (tl0c/wasm.tl w_nomem): a, the bytes asked; b, the bytes left
      if (trace) process.stderr.write('wasm: mmap of ' + a + ' bytes, ' + b + ' left in the static heap\n');
      return 0n;
    case 1002: case 1003: // an mmap / the arena carved (tl0c/wasm.tl w_note): a its bytes, b what is left
      if (trace2 && a >= 1048576n) {
        const fr = (new Error().stack || '').split('\n').filter((l) => l.includes('wasm://') && !/wasm-function\[\d+\]/.test(l.split(' (')[0])).slice(0, 3).map((l) => l.trim().split(' ')[1]);
        process.stderr.write('wasm: ' + (n === 1003n ? 'arena' : 'mmap') + ' ' + a + ' left ' + b + ' ' + fr.join(' < ') + '\n');
      }
      return 0n;
    case 7: return 1n; // poll: ready
    case 13: case 14: case 35: case 72: return 0n; // sigaction, sigprocmask, nanosleep, fcntl
    case 39: return BigInt(process.pid);
    case 60: case 231:
      if (trace && a !== 0n) process.stderr.write('wasm: exit ' + a + '\n' + new Error().stack + '\n');
      throw new Exit(Number(a & 255n));
    case 228: { // clock_gettime(clk, ts)
      const t = process.hrtime.bigint();
      const v = new DataView(mem.buffer);
      v.setBigUint64(Number(b), t / 1000000000n, true);
      v.setBigUint64(Number(b) + 8, t % 1000000000n, true);
      return 0n;
    }
    case 318: // getrandom(buf, len, flags)
      crypto.randomFillSync(u8(), Number(a), Number(b));
      return b;
    default:
      if (trace) process.stderr.write('wasm: syscall ' + n + ' not in the shim\n');
      return ENOSYS;
  }
}

const imports = {
  sys: {
    syscall6: sys6,
    argc: () => BigInt(argvs.length),
    argv: (i, dest, cap) => {
      const k = Number(i);
      if (k >= argvs.length) return -1n;
      const s = argvs[k];
      const n = s.length - 1;
      if (n > Number(cap)) return -1n;
      u8().set(s.subarray(0, n), Number(dest));
      return BigInt(n);
    },
    rdtsc: () => process.hrtime.bigint(),
  },
};

let code = 0;
try {
  const { instance } = await WebAssembly.instantiate(fs.readFileSync(path), imports);
  mem = instance.exports.memory;
  code = Number(instance.exports._start() & 255n);
} catch (x) {
  if (x instanceof Exit) code = x.code;
  else if (x instanceof WebAssembly.RuntimeError || x instanceof RangeError) {
    if (trace) process.stderr.write('wasm: trap: ' + x.message + '\n' + (x.stack || '') + '\n');
    // an access past the memory is x86's SIGSEGV (139), the rest SIGILL
    code = /out of bounds memory/.test(x.message) ? 139 : 132;
  } else { throw x; }
}
process.exitCode = code;
