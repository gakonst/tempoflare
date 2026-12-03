// tests/cf/ingest_id.mjs: the block ingest's network identity
// (src-tl/cf/ingest.tl, "the identity") offline, in its test core
// (scripts/cf-ingest-core.sh), over recorded answers of rpc.tempo.xyz
// (tests/cf/fetch_ids.mjs: the boundary blocks of epochs 2042..2405 and
// their certificates; follow_host.mjs --record: the 24-block window).
//
//   node tests/cf/ingest_id.mjs CORE IDS BLOCKS START N     the gate
//   node tests/cf/ingest_id.mjs walk CORE IDS START PAGES   the walk alone; its pages into PAGES
//
// The gate: (1) from the anchor (epoch 2042) every boundary up to START's
// epoch is proven (header hash, certificate) and learned, in order, and
// committed; (2) a boot over those pages proves none again and follows the
// window, every certificate ok against the learned identity; (3) a
// boundary whose extra data was changed (its header no longer hashes to
// its hash), (4) one whose certificate was changed and (5) a boundary
// checked against a different key (a record whose identity is another G2
// point: the boundary was signed by a key the node does not trust) are
// each refused, retried after a backoff and never learned.
import fs from 'node:fs';
import { follow } from './follow_host.mjs';

const EPOCH = 21600, ANCHOR = 2042;
const args = process.argv.slice(2);
const walkOnly = args[0] === 'walk';
const [core, ids, a3, a4, a5] = walkOnly ? args.slice(1) : args;
const fail = (m) => { console.error('ingest_id: ' + m); process.exit(1); };
const bnd = (e) => (e + 1) * EPOCH - 1;
const gbn = (b) => 'eth_getBlockByNumber ' + JSON.stringify(['0x' + b.toString(16), false]);
const gfin = (b) => 'consensus_getFinalization ' + JSON.stringify([{ height: b }]);

// a run: its status, the identities the follower logged, the walk's calls and the fetch errors
async function run(o) {
  const logs = [];
  let walkCalls = 0;
  const r = await follow(core, Object.assign({ rpc: 'https://rpc.tempo.xyz', replayNull: true, cfg: 'stop_bad=0', timeoutS: 120,
    onLog: (s) => logs.push(s),
    onFetch: (url, body) => { const q = JSON.parse(body.toString()); for (const c of [].concat(q)) if (c.id >= 200000) walkCalls++; } }, o));
  const learned = logs.filter((l) => l.startsWith('fin_identity'));
  return { s: r.status || {}, r, logs, learned, walkCalls, errs: logs.filter((l) => l.startsWith('ig_err')) };
}
const tablesOf = (pages) => new Map(Object.entries(JSON.parse(fs.readFileSync(pages, 'utf8'))).map(([t, kv]) => [+t, new Map(Object.entries(kv).map(([k, v]) => [k, Buffer.from(v, 'hex')]))]));

if (walkOnly) {
  const start = +a3, ep = Math.floor(start / EPOCH);
  const w = await run({ replay: ids, start, blocks: 1, until: (s) => s.id_epoch >= ep || s.id_bad > 0, savePages: a4 });
  if (w.s.id_epoch !== ep || w.s.id_bad !== 0 || w.s.id_source !== 'chain') fail('walk: id_epoch ' + w.s.id_epoch + ' id_bad ' + w.s.id_bad + ' ' + w.errs.slice(0, 3).join('; '));
  console.log('ingest_id walk: epochs ' + ANCHOR + '..' + ep + ' proven, ' + w.s.id_verified + ' boundaries, pages in ' + a4);
  process.exit(0);
}

const blocks = a3, start = +a4, n = +a5, ep = Math.floor(start / EPOCH);
const out = [];
// (1) the walk from the anchor
const pages = '/tmp/ingest_id_' + process.pid + '.json';
const w = await run({ replay: ids, start, blocks: 1, until: (s) => s.id_epoch >= ep || s.id_bad > 0, savePages: pages });
try {
  if (w.s.id_epoch !== ep || w.s.id_verified !== ep - ANCHOR || w.s.id_bad !== 0 || w.s.id_source !== 'chain') fail('walk: ' + JSON.stringify({ id_epoch: w.s.id_epoch, id_verified: w.s.id_verified, id_bad: w.s.id_bad, errs: w.errs.slice(0, 3) }));
  if (w.learned.length !== ep - ANCHOR) fail('walk: ' + w.learned.length + ' identities learned, not ' + (ep - ANCHOR));
  for (let k = 0; k < w.learned.length; k++) if (!new RegExp('^fin_identity 0 epoch=' + (ANCHOR + 1 + k) + ' kind=(new|reshare|full)$').test(w.learned[k])) fail('walk: learned ' + w.learned[k] + ' at ' + k);
  if (w.s.blocks !== 0 || w.walkCalls !== 2 * (ep - ANCHOR)) fail('walk: blocks ' + w.s.blocks + ', walk calls ' + w.walkCalls);
  out.push('walk ' + ANCHOR + '..' + ep + ': ' + w.s.id_verified + ' boundaries proven and learned in order, ' + w.walkCalls + ' calls, certificate check avg ' + w.s.id_us_avg + ' us');

  // (2) a boot over the committed pages: no boundary again, the window followed with the learned identity
  const b = await run({ replay: blocks, start, blocks: n, tables: tablesOf(pages) });
  const f = b.s.bad_fields || {};
  if (b.walkCalls !== 0 || b.learned.length !== 0) fail('boot: ' + b.walkCalls + ' walk calls, ' + b.learned.length + ' learned');
  if (!(b.s.height >= start + n - 1) || b.s.fin_ok !== b.s.blocks || f.fin !== 0 || f.hdr !== 0 || b.s.err !== 0) fail('boot: ' + JSON.stringify({ height: b.s.height, fin_ok: b.s.fin_ok, blocks: b.s.blocks, f, err: b.s.err }));
  if (b.s.id_epoch !== ep || b.s.id_verified !== ep - ANCHOR || b.s.id_source !== 'chain') fail('boot: id ' + b.s.id_epoch + ' ' + b.s.id_verified + ' ' + b.s.id_source);
  out.push('boot: 0 boundaries again, ' + b.s.blocks + ' blocks, fin_ok ' + b.s.fin_ok + ', fin_us_avg ' + b.s.fin_us_avg);
} finally { fs.rmSync(pages, { force: true }); }

// a refused boundary: never learned, counted, retried; the boundaries before it learned
const refused = async (what, o, upTo, errWhy) => {
  const x = await run(Object.assign({ replay: ids, start, blocks: 1, timeoutS: 6, until: () => false }, o));
  const s = x.s;
  const ok = s.id_epoch === upTo && s.id_verified === (o.tables ? 0 : upTo - ANCHOR) && s.id_bad >= 2 && s.blocks === 0 && x.learned.length === (o.tables ? 0 : upTo - ANCHOR) && x.errs.some((l) => l.startsWith('ig_err ' + errWhy));
  if (!ok) fail(what + ': ' + JSON.stringify({ id_epoch: s.id_epoch, id_verified: s.id_verified, id_bad: s.id_bad, blocks: s.blocks, learned: x.learned.length, errs: x.errs.slice(0, 3) }));
  out.push(what + ': refused ' + s.id_bad + ' times (ig_err ' + errWhy + '), identity stays epoch ' + s.id_epoch + ' (' + s.id_source + '), ' + x.learned.length + ' learned');
};
const at = ANCHOR + 2;                 // the third boundary: two proven before it
// (3) its extra data changed (one digit of the identity): the header does not hash to the block's hash
await refused('extra data changed', { patch: (rp, ck) => { const k = gbn(bnd(at)); const v = rp.get(k); const x = v.extraData, i = 120; rp.set(k, Object.assign({}, v, { extraData: x.slice(0, i) + (x[i] === '0' ? '1' : '0') + x.slice(i + 1) })); } }, at, 8);
// (4) its certificate changed (one byte of the seed signature)
await refused('certificate changed', { patch: (rp, ck) => { const k = gfin(bnd(at)); const v = rp.get(k); const c = v.certificate, i = c.length - 8; rp.set(k, Object.assign({}, v, { certificate: c.slice(0, i) + (c[i] === '0' ? '1' : '0') + c.slice(i + 1) })); } }, at, 9);
// (5) a different key: the record's identity for the anchor's epoch is another G2 point (the second
// coefficient of epoch 2043's public polynomial), so the boundary, signed under the real key, is refused
{
  const fx = new Map();
  await follow(core, { rpc: 'x', start, blocks: 1, replay: ids, replayNull: true, timeoutS: 1, until: () => true, patch: (rp) => { for (const [k, v] of rp) fx.set(k, v); } });
  const x = Buffer.from(fx.get(gbn(bnd(ANCHOR))).extraData.slice(2), 'hex');
  let p = 0; while (x[p] & 128) p++; p++;              // epoch (UInt)
  p += 32 + 5;                                         // summary, mode and total
  let c = 0, s = 0; for (;;) { const b = x[p++]; c |= (b & 127) << s; s += 7; if (!(b & 128)) break; }
  if (c < 2) fail('different key: the polynomial has ' + c + ' coefficients');
  const other = x.subarray(p + 96, p + 192);
  const rec = Buffer.alloc(504);
  rec.writeBigUInt64LE(BigInt(ANCHOR), 376); rec.writeBigUInt64LE(1n, 392); other.copy(rec, 408);
  await refused('different key', { tables: new Map([[8, new Map([['69', rec]])]]) }, ANCHOR, 9);
}
for (const l of out) console.log('ingest_id ' + l);
console.log('ingest_id: ok (walk, boot, 3 refusals)');
