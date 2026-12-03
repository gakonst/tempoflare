// tests/cf/p2p_feed.mjs CORE.wasm FIXTURE IDS: the ingest's "#p2p" feed
// (src-tl/cf/ingest.tl ig_p2p) in the block ingest's test core
// (scripts/cf-ingest-core.sh, no state: header, body, transactions root,
// senders and the certificate are checked, execution is not). FIXTURE
// (tests/cf/fixtures/p2p_<first>_<n>.txt.gz) is tempolang's p2p_fetch
// output for n mainnet blocks, recorded from Tempo's p2p network (B, Z when
// the block's own certificate was gossiped, R) after a "K" line (the
// epoch's boundary block's extra data, unused since the identity walk);
// IDS the recorded boundary blocks (tests/cf/fetch_ids.mjs, comma
// separated) that prove the identity from the anchor to their epoch.
// Checks:
//   - before the epoch's identity is proven, nothing is fed
//   - once it is (the walk's pages), every block with its own
//     certificate is fed in order, all checked with fin=ok, p2p counts them
//   - a block again, one ahead of the next and one without a certificate
//     are skipped; the poll in flight when a block is fed is dropped
//   - a block whose raw bytes were changed is fed and counted bad
// Node built-ins only.
import fs from 'node:fs';
import zlib from 'node:zlib';
import { makeCore, follow } from './follow_host.mjs';

const TF_EV_TICK = 1, TF_EV_FETCHED = 2, TF_EV_RPC = 4;
const TF_ACT_FETCH = 1, TF_ACT_REPLY = 4;
const [core, fixture, ids] = process.argv.slice(2);
const all = zlib.gunzipSync(fs.readFileSync(fixture)).toString().split('\n').filter(Boolean);
// the blocks: {n, lines, z}
const blocks = [];
for (const l of all.filter((x) => x[0] !== 'K')) {
  if (l[0] === 'B') blocks.push({ n: Number(l.split(' ')[1]), lines: [l], z: false });
  else { blocks[blocks.length - 1].lines.push(l); if (l[0] === 'Z') blocks[blocks.length - 1].z = true; }
}
// the longest run of consecutive blocks with their own certificates (a
// block without one stops the feed until the poll brings it)
let run = [];
for (let i = 0, j; i < blocks.length; i = j + 1) {
  for (j = i; j < blocks.length && blocks[j].z; j++);
  if (j - i > run.length) run = blocks.slice(i, j);
}
let fails = 0;
const ok = (what, c, detail) => { console.log((c ? 'ok   ' : 'FAIL ') + what + (detail ? ': ' + detail : '')); if (!c) fails++; };
const tick = (c) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(Date.now()) * 1000000n); return c.step(TF_EV_TICK, b); };
const rpc = (c, s) => { const r = c.step(TF_EV_RPC, Buffer.from(s)); if (r.error) throw new Error(r.error); const a = r.acts.find((x) => x.kind === TF_ACT_REPLY); return a ? a.bytes.toString() : null; };
const p2p = (c, bs) => rpc(c, '#p2p\n' + bs.map((b) => b.lines.join('\n')).join('\n') + '\n');
const status = (c) => JSON.parse(rpc(c, '{"jsonrpc":"2.0","id":1,"method":"tf_status","params":[]}')).result;
const fed = (r) => Number((/fed=(\d+)/.exec(r || '') || [])[1]);
// The poll's FETCH answered: the head, no block yet (null results: not available).
function answer(c, f) {
  const z = f.bytes.indexOf(0);
  const url = f.bytes.subarray(0, z), req = JSON.parse(f.bytes.subarray(z + 1).toString());
  const out = req.map((q) => ({ jsonrpc: '2.0', id: q.id, result: q.id === 1 ? '0x' + (run[run.length - 1].n).toString(16) : null }));
  const body = Buffer.from(JSON.stringify(out));
  const ev = Buffer.alloc(8 + url.length + body.length);
  ev.writeUInt32LE(200, 0); ev.writeUInt32LE(url.length, 4); url.copy(ev, 8); body.copy(ev, 8 + url.length);
  return c.step(TF_EV_FETCHED, ev);
}
// The identity walk from the anchor to the blocks' epoch, its pages kept.
const ep = Math.floor(run[0].n / 21600);
const pages = '/tmp/p2p_feed_' + process.pid + '.json';
const w = await follow(core, { rpc: 'https://rpc.tempo.xyz', replay: ids, replayNull: true, cfg: 'stop_bad=0', timeoutS: 120, start: run[0].n, blocks: 1, until: (s) => s.id_epoch >= ep || s.id_bad > 0, savePages: pages });
const tables = new Map(Object.entries(JSON.parse(fs.readFileSync(pages, 'utf8'))).map(([t, kv]) => [+t, new Map(Object.entries(kv).map(([k, v]) => [k, Buffer.from(v, 'hex')]))]));
fs.rmSync(pages, { force: true });
ok('identity', (w.status || {}).id_epoch === ep && (w.status || {}).id_bad === 0, 'walk to epoch ' + ep + ': id_epoch ' + (w.status || {}).id_epoch);
async function boot(cfg, proven) {
  const c = await makeCore(core, proven ? { tables: new Map([...tables].map(([t, m]) => [t, new Map(m)])) } : {});
  if (c.init('rpc=http://upstream.invalid\nstart=' + run[0].n + '\n' + (cfg || '') + 'role=chain\n') !== 0) throw new Error('tf_init');
  return c;
}

{
  const c = await boot('stop_bad=0\n', false);
  tick(c);
  ok('no identity: skipped', fed(p2p(c, run.slice(0, 1))) === 0, 'a block of epoch ' + ep + ' before its identity is proven');
}
{
  const c = await boot('stop_bad=0\n', true);
  const t = tick(c);
  const f = t.acts.find((a) => a.kind === TF_ACT_FETCH);
  ok('poll', !!f, 'the TICK sent the poll');
  const r1 = p2p(c, run.slice(0, 1));
  ok('first block fed', fed(r1) === 1, r1);
  const f2 = tick(c).acts.find((a) => a.kind === TF_ACT_FETCH);
  const r2 = p2p(c, run.slice(1, 2));
  ok('second block fed', fed(r2) === 1, r2);
  if (f2) answer(c, f2);
  ok('stale poll dropped', status(c).err === 0, 'the poll sent before block 2 came answered after it: err ' + status(c).err);
  ok('again: skipped', fed(p2p(c, run.slice(0, 2))) === 0);
  ok('ahead: skipped', fed(p2p(c, run.slice(3, 4))) === 0, 'block ' + run[3].n + ' while next is ' + run[2].n);
  const nz = { ...run[2], lines: run[2].lines.filter((l) => l[0] !== 'Z') };
  ok('no certificate: skipped', fed(p2p(c, [nz])) === 0);
  // the rest in events of 5 blocks
  let n = 2;
  for (let i = 2; i < run.length; i += 5) n += fed(p2p(c, run.slice(i, i + 5)));
  const s = status(c);
  ok('all fed', n === run.length && s.p2p === run.length, n + ' of ' + run.length + ' blocks, p2p=' + s.p2p);
  // no state in this core: exec, gas, rcpt, bloom and state are na, so
  // the checks are the ones it makes (tests/cf/ingest_check.mjs's)
  const bfs = s.bad_fields || {};
  const bf = ['hdr', 'body', 'txroot', 'senders', 'fin'].filter((k) => bfs[k] !== 0);
  ok('all checked', !bf.length && s.fin_ok === run.length && s.height === run[run.length - 1].n && s.err === 0, 'hdr body txroot senders fin ok in every block' + (bf.length ? ' but ' + bf : '') + ', fin_ok ' + s.fin_ok + ', height ' + s.height);
}
{
  const c = await boot('stop_bad=0\n', true);
  tick(c);
  const b = run[0];
  const r = b.lines.find((l) => l[0] === 'R');
  const i = r.length - 10;
  const bad = { ...b, lines: b.lines.map((l) => (l[0] === 'R' ? l.slice(0, i) + (l[i] === '0' ? '1' : '0') + l.slice(i + 1) : l)) };
  const rb = p2p(c, [bad]);
  const s = status(c);
  const f = s.bad_fields || {};
  ok('changed block: caught', fed(rb) === 1 && (f.hdr > 0 || f.body > 0 || f.txroot > 0 || f.senders > 0), rb + ', bad fields ' + JSON.stringify(f));
}
if (fails) { console.error('p2p_feed: ' + fails + ' failed'); process.exit(1); }
console.log('p2p_feed: ' + run.length + ' p2p blocks from ' + run[0].n + ' fed, all ok with their certificates; skips and a changed block checked');
