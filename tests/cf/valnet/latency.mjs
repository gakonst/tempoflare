// tests/cf/valnet/latency.mjs OUT: what a tests/cf/valnet/cf.sh run
// measured, from the native validators' lines (OUT/o2..o5: "P <view>
// <number> <digest> ... w=<ms>" when a leader proposed, "F <view> <digest>
// ... n=<height> ... w=<ms>" when a validator finalized) and the Validator
// DO's own vote lines (OUT/votes.json: "<host ms> V <kind> <view> w=<core
// ms>", kind 0 notarize, 1 nullify, 2 finalize). Wall clocks: the natives'
// (this host) and the DO's (Cloudflare's) are different machines.
import fs from 'node:fs';
const out = process.argv[2];
const q = (a, p) => { if (!a.length) return null; const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.floor(p * s.length))]; };
const st = (a) => a.length ? { n: a.length, p50: q(a, 0.5), p90: q(a, 0.9), p99: q(a, 0.99), max: Math.max(...a) } : null;
const prop = new Map(); // view -> {w, digest}
const fin = new Map();  // view -> [w per native]
let heights = 0, t0 = Infinity, t1 = 0;
for (const i of [2, 3, 4, 5]) {
  let txt = '';
  try { txt = fs.readFileSync(out + '/o' + i, 'utf8'); } catch { continue; }
  // views start again at 1 in each epoch: a view far below the last one
  // seen is the next epoch's (keys are epoch:view)
  let ep = 0, last = 0;
  for (const l of txt.split('\n')) {
    const w = Number((l.match(/ w=(\d{13})/) || [])[1]);
    if (!w) continue;
    const f = l.split(' ');
    if (f[0] !== 'P' && f[0] !== 'F') continue;
    const vv = Number(f[1]);
    if (vv + 5 < last) ep++;
    last = vv;
    const key = ep + ':' + vv;
    if (f[0] === 'P' && /^\d+$/.test(f[2] || '')) prop.set(key, { w, d: f[3] });
    if (f[0] === 'F' && l.includes(' n=')) {
      const v = key;
      (fin.get(v) || fin.set(v, []).get(v)).push(w);
      const n = Number(l.match(/ n=(\d+)/)[1]);
      if (n > heights) heights = n;
      t0 = Math.min(t0, w); t1 = Math.max(t1, w);
    }
  }
}
let votes = [];
try { votes = JSON.parse(fs.readFileSync(out + '/votes.json', 'utf8')); } catch {}
const dv = new Map(); // view -> {kind: w}
let vep = 0, vlast = 0;
for (const l of votes) {
  const m = l.match(/^\d+ V (\d) (\d+)(?: r)? w=(\d+)/);
  if (!m || l.includes(' r ')) continue;
  const k = Number(m[1]), vv = Number(m[2]), w = Number(m[3]);
  if (vv + 5 < vlast) vep++;
  vlast = vv;
  const v = vep + ':' + vv;
  const e = dv.get(v) || dv.set(v, {}).get(v);
  if (e[k] === undefined) e[k] = w;
}
const p2f = [], p2n = [], n2f = [];
for (const [v, p] of prop) {
  const f = fin.get(v);
  if (f) for (const w of f) p2f.push(w - p.w);
  const d = dv.get(v);
  if (d && d[0] !== undefined && d[2] !== undefined) n2f.push(d[2] - d[0]);
}
const views = [...dv.keys()];
const nullified = views.filter((v) => dv.get(v)[1] !== undefined).length;
console.log(JSON.stringify({
  finalized_height: heights,
  finalize_span_s: t1 > t0 ? +((t1 - t0) / 1000).toFixed(1) : null,
  blocks_per_min: t1 > t0 ? +(heights / ((t1 - t0) / 60000)).toFixed(1) : null,
  proposals: prop.size,
  do_views_voted: views.length,
  do_views_nullified: nullified,
  propose_to_finalized_at_natives_ms: st(p2f),
  do_notarize_to_finalize_vote_ms: st(n2f),
}, null, 1));
