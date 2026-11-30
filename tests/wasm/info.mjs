// The layout of a module tlc build0 wasm wrote: its sections' sizes, its
// memory (pages, fixed), and where the heap starts (the global after the
// data), so a budget is read off the module, not guessed.
//
//   node tests/wasm/info.mjs prog.wasm
import fs from 'node:fs';

const b = fs.readFileSync(process.argv[2]);
let p = 8;
function uleb() { let r = 0n, s = 0n; for (;;) { const c = b[p++]; r |= BigInt(c & 127) << s; s += 7n; if (!(c & 128)) return r; } }
function sleb() { let r = 0n, s = 0n, c; do { c = b[p++]; r |= BigInt(c & 127) << s; s += 7n; } while (c & 128); if (c & 64) r -= 1n << s; return r; }
const names = { 0: 'custom', 1: 'type', 2: 'import', 3: 'function', 5: 'memory', 6: 'global', 7: 'export', 10: 'code', 11: 'data' };
const out = [];
while (p < b.length) {
  const id = b[p++];
  const n = Number(uleb());
  const end = p + n;
  if (id === 5) { uleb(); uleb(); const min = uleb(); out.push('memory ' + min + ' pages (' + (Number(min) * 65536 / 1048576) + ' MiB), min = max'); }
  if (id === 6) {
    const k = Number(uleb()); const g = [];
    for (let i = 0; i < k; i++) { p += 2; p++; g.push(sleb()); p++; }
    out.push('heap start ' + g[2] + ' (' + (Number(g[2]) / 1048576).toFixed(1) + ' MiB: code data + globals), heap top ' + g[3]);
  }
  if (id === 3) { const k = uleb(); out.push('functions ' + k); }
  out.push('section ' + (names[id] || id) + ' ' + n + ' bytes');
  p = end;
}
console.log('module ' + b.length + ' bytes');
for (const l of out) console.log(l);
