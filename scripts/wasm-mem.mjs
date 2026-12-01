// scripts/wasm-mem.mjs CORE.wasm: prints the page count (64 KiB) of the
// core's memory, the tf.memory import's (min == max, required) or its own
// exported memory's minimum, for TF_MEMORY_PAGES. Node built-ins only.
import { readFileSync } from 'node:fs';

const b = readFileSync(process.argv[2]);
const fail = (m) => { console.error('wasm-mem: ' + m); process.exit(1); };
if (b.length < 8 || b.readUInt32LE(0) !== 0x6d736100 || b.readUInt32LE(4) !== 1) fail('not a wasm module');
let o = 8;
const leb = () => { let v = 0, s = 0, x; do { x = b[o++]; v += (x & 127) * 2 ** s; s += 7; } while (x & 128 && s < 64); return v; };
const name = () => { const n = leb(); const s = b.toString('utf8', o, o + n); o += n; return s; };
const limits = () => { const f = leb(); const min = leb(); const max = f & 1 ? leb() : null; return { min, max }; };
for (let fuel = 0; o < b.length && fuel < 64; fuel++) {
  const id = b[o++], size = leb(), end = o + size;
  if (id === 2) {
    const n = leb();
    for (let i = 0; i < n; i++) {
      const m = name(), f = name(), kind = b[o++];
      if (kind === 0) leb();
      else if (kind === 1) { o++; limits(); }
      else if (kind === 2) {
        const l = limits();
        if (m !== 'tf' || f !== 'memory') fail('memory import ' + m + '.' + f);
        if (l.max !== l.min) fail('tf.memory min ' + l.min + ' != max ' + l.max + ' (the memory must not grow)');
        console.log(l.min);
        process.exit(0);
      } else if (kind === 3) { o += 2; }
      else fail('import kind ' + kind);
    }
  } else if (id === 5) {
    leb();
    const l = limits();
    console.log(l.min);
    process.exit(0);
  }
  o = end;
}
fail('no memory');
