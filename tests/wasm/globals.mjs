// The largest globals of a tl0 program (a static memory budget's ledger):
// every var's size from its type, consts folded, structs summed, largest
// first, with the total. An estimate of tl0c/parse.tl's layout (alignment
// ignored), for sizing a wasm build's static memory.
//
//   node tests/wasm/globals.mjs FILE.tl ... [-n 40]
import fs from 'node:fs';

const args = process.argv.slice(2);
let top = 40;
const files = [];
for (let i = 0; i < args.length; i++) { if (args[i] === '-n') top = Number(args[++i]); else files.push(args[i]); }
const consts = new Map([['TL_WASM', 1n]]);
const structs = new Map();
const vars = [];
function ev(e) {
  const src = e.replace(/\/\/.*$/, '').trim();
  const out = src.replace(/0x[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_.]*|\d+/g, (m) => {
    if (/^0x/.test(m) || /^\d/.test(m)) return m + 'n';
    if (!consts.has(m)) throw new Error('no const ' + m);
    return '(' + consts.get(m) + 'n)';
  });
  return BigInt(Function('return (' + out + ')')());
}
function size(t) {
  t = t.trim();
  if (t === 'u8') return 1n;
  if (t === 'u64') return 8n;
  const m = t.match(/^\[(.*);([^;\]]*)\]$/s);
  if (m) return size(m[1]) * ev(m[2]);
  if (structs.has(t)) return structs.get(t);
  return 8n;
}
for (const f of files) {
  if (!fs.existsSync(f)) continue;
  const src = fs.readFileSync(f, 'utf8');
  for (const m of src.matchAll(/^\s*(?:priv\s+)?const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);/gm)) {
    try { consts.set(m[1], ev(m[2])); } catch (x) { /* enum or later const */ }
  }
  for (const m of src.matchAll(/^\s*(?:priv\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}/gm)) {
    let s = 0n;
    for (const fm of m[2].matchAll(/([a-z_A-Z0-9]+)\s*:\s*(\[[^\]]*\]|[A-Za-z0-9_]+)/g)) { try { s += size(fm[2]); } catch (x) { s += 8n; } }
    structs.set(m[1], s);
  }
  for (const m of src.matchAll(/^(?:@[^\n]*?\s)?\s*(?:priv\s+)?var\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(\[[^"\n]*\]|[A-Za-z0-9_]+)/gm)) {
    try { vars.push([m[1], size(m[2]), f]); } catch (x) { vars.push([m[1], -1n, f + ' (' + x.message + ')']); }
  }
}
for (const v of vars) if (v[1] < 0n) console.log('unsized ' + v[0] + ' ' + v[2]);
vars.sort((a, b) => (b[1] > a[1] ? 1 : b[1] < a[1] ? -1 : 0));
let tot = 0n;
for (const v of vars) if (v[1] > 0n) tot += v[1];
console.log('globals ' + vars.length + ' total ' + tot + ' bytes (' + (Number(tot) / 1048576).toFixed(1) + ' MiB, est.)');
for (const v of vars.slice(0, top)) console.log((Number(v[1]) / 1048576).toFixed(2).padStart(10) + ' MiB  ' + v[0] + '  ' + v[2]);
