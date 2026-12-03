// tests/cf/e2e_timing.mjs: host/worker.js's per-block timing (class E2E,
// docs/E2E.md) on node alone, with a fake Chain whose storage.sync() and
// probe fetch resolve when the test says: a FETCHED step's blocks get the
// payload's receive time, their own reads, the probe's "verified" stamp;
// steps between commits stay uncommitted; the committing step attributes
// its rows to every block since the last commit and their "durable" time
// to the sync; a rolled-back step leaves no record; the ring and the
// /status summary keep their bounds and shape. Node built-ins only.
import fs from 'node:fs';
import assert from 'node:assert/strict';
const src = fs.readFileSync(new URL('../../host/worker.js', import.meta.url), 'utf8');
const body = src.slice(src.indexOf('const TF_E2E_RING'), src.indexOf('// ---- the Chain DO'));
let now = 1000;
const waits = []; // pending I/O: [resolve, what]
const io = (what) => new Promise((r) => waits.push([r, what]));
const fakeFetch = () => io('probe').then(() => ({ arrayBuffer: async () => new ArrayBuffer(0) }));
const { E2E, q4 } = new Function('EV_FETCHED', 'EV_TICK', 'Date', 'fetch', body + 'return { E2E, q4 };')(2, 1, class extends Date { static now() { return now; } }, fakeFetch);
let seq = 0;
const sql = { rows_written: 0, rows_read: 0, stmts: 0 };
const chain = {
  env: { TF_CHAIN: 'test' }, budget: null,
  track: (p) => p,
  ctx: { storage: { sync: () => io('sync') } },
  core: { sql: { counts: () => ({ ...sql }) }, meta: () => seq },
};
const e = new E2E(chain);
const settle = async (what) => { await new Promise((r) => setTimeout(r, 0)); const i = waits.findIndex((w) => w[1] === what); assert.ok(i >= 0, 'no pending ' + what); const [r] = waits.splice(i, 1)[0]; r(); await new Promise((r) => setTimeout(r, 0)); };
const blk = (n) => 'blk ' + n + ' 0x' + 'ab'.repeat(32) + ' txs=2 link=ok hdr=ok body=ok txroot=ok senders=ok exec=ok gas=ok rcpt=ok bloom=ok state=ok fin=ok code=ok us=0 lag_ms=600';
// one FETCHED step with blocks ns, committing when wrote
async function step(ns, wrote, ok = true, t = {}) {
  e.received(now - (t.fetch ?? 120), [{ sent: now - 100, hdr: now - 5 }], 5000, 3);
  e.begin(2);
  for (const n of ns) { e.onGet(4, 300); e.onGet(2, -1); e.onBlk(n === 'bad' ? blk(103).replace('state=ok', 'state=bad') : blk(n)); }
  if (wrote) { seq++; e.onPut(4, 400); e.onPut(1, 100); e.onPut(2, -1); sql.rows_written += 3; }
  e.end({ ok, wrote });
}
// three steps of one block, the third commits
for (let i = 0; i < 3; i++) {
  await step([100 + i], i === 2);
  now += 30; // the step's CPU, seen only by the probe
  await settle('probe');
  if (i === 2) { now += 8; await settle('sync'); }
  now += 500;
}
let r = e.blocks({}).blocks;
assert.equal(r.length, 3);
assert.deepEqual(r.map((b) => b.n), [100, 101, 102]);
for (const b of r) {
  assert.equal(b.ms.fetch, 120);
  assert.equal(b.ms.queue, 0);
  assert.equal(b.ms.step, 30);
  assert.equal(b.ms.verified, 30);
  assert.deepEqual(b.reads.chain, { gets: 2, misses: 1, bytes: 300, by_table: { slot: 1, trie: 1 } });
  assert.equal(b.commit.seq, 1);
  assert.equal(b.commit.blocks, 3);
  assert.equal(b.commit.rows_written, 3);
}
assert.equal(r[0].ms.batch_wait, 1030); // verified at +30, the commit step started at +1060
assert.equal(r[2].ms.batch_wait, 0);
assert.equal(r[2].ms.sync, 8);
assert.equal(r[2].ms.durable, 38);
assert.equal(r[0].ms.durable, 38 + 2 * 530);
assert.deepEqual(r[0].commit.by_table, { account: 1, slot: 1, trie: 1 });
// a rolled-back step leaves nothing; a bad block is recorded as bad
await step([103], false, false);
assert.equal(e.blocks({}).blocks.length, 3);
await step(['bad'], false);
now += 20; await settle('probe');
r = e.blocks({ since: 102 }).blocks;
assert.equal(r.length, 1);
assert.equal(r[0].ok, false);
assert.deepEqual(r[0].bad, ['state']);
assert.equal(r[0].commit, null);
assert.equal(r[0].ms.durable, null);
// a 32-block step: one receive, one stamp, each block its own reads
await step(Array.from({ length: 32 }, (_, i) => 200 + i), true);
now += 400; await settle('probe'); now += 5; await settle('sync');
r = e.blocks({ since: 199 }).blocks;
assert.equal(r.length, 32);
assert.ok(r.every((b) => b.step.blocks === 32 && b.ms.verified === 400 && b.ms.durable === 405 && b.reads.chain.gets === 2));
assert.equal(r[31].commit.blocks, 33); // the bad block's step had not committed
// the ring and the window stay bounded
for (let i = 0; i < 40; i++) { await step(Array.from({ length: 16 }, (_, j) => 1000 + 16 * i + j), i % 4 === 3); now += 10; await settle('probe'); if (i % 4 === 3) await settle('sync'); }
assert.equal(e.ring.length, 512);
assert.equal(e.blocks({ n: 9999 }).blocks.length, 512);
const s = e.summary();
assert.equal(s.window, 256);
for (const k of ['fetch', 'upstream', 'cert_wait', 'queue', 'step', 'verified', 'batch_wait', 'commit_step', 'sync', 'durable']) assert.ok(k in s.ms, k);
assert.deepEqual(Object.keys(s.ms.verified), ['n', 'p50', 'p90', 'p99', 'max']);
assert.ok(s.commits.rows_per_block > 0 && s.last.n === 1639);
assert.deepEqual(q4([3, 1, 2, null]), { n: 3, p50: 2, p90: 3, p99: 3, max: 3 });
// a payload seen before its certificate: timed from the first answer
e.received(now - 50, [{ sent: now - 40, hdr: now - 2 }], 900, 3);
e.begin(2); e.onSeen(4000); e.onSeen(4000); e.end({ ok: true, wrote: false });
now += 250;
await step([4000], false);
now += 25; await settle('probe');
r = e.blocks({ since: 3999 }).blocks;
assert.equal(r[0].ms.cert_wait, 250);
assert.equal(r[0].ms.verified, 275);
assert.equal(r[0].ms.step, 25);
assert.equal(e.seen.size, 0);
// at most TF_E2E_PROBES in flight: a third step has no stamp
await step([5000], false); await step([5001], false); await step([5002], false);
assert.equal(e.st.probe_skips, 1);
console.log('ok   e2e_timing  first payload, certificate wait, receive, verified, batch wait, sync and durable per block; reads per table; rollback and bad blocks; bounded ring and window');
