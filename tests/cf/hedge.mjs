// tests/cf/hedge.mjs: host/worker.js's hedged upstream request
// (Chain.postHedged) and lag meter (meterLog, meterStats) on node alone,
// with fetch stubbed: a hung first request is hedged after TF_HEDGE_MS and
// the hedge's 200 wins (the hung one aborted); a fast 200 sends no hedge; a
// refusal sends the hedge at once; two refusals give the last one back; a
// request over TF_HEDGE_CALLS or with TF_HEDGE_MS unset is never hedged;
// the meter counts blocks' lag_ms and records a gap over TF_STALL_MS as a
// stall. Node built-ins only.
import fs from 'node:fs';
import assert from 'node:assert/strict';
let src = fs.readFileSync(new URL('../../host/worker.js', import.meta.url), 'utf8');
src = src.replace("import { DurableObject } from 'cloudflare:workers';", 'class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }');
// every import stubbed: modules node has not (cloudflare:*) and the wasm cores
src = src.replace(/^import (\w+) from '\.\/[\w-]+\.wasm';$/gm, 'const $1 = null;');
src = src.replace(/^import \{ (\w+) \} from 'cloudflare:[\w]+';$/gm, (m, n) => (n === 'DurableObject' ? '' : 'const ' + n + ' = null;'));
assert.ok(!/^import /m.test(src), 'imports stubbed');
src = src.replace('\nexport class Chain', '\nexport { nextWindow, splitBatch, hint429 };\nexport class Chain');
const { Chain, nextWindow, splitBatch, hint429 } = await import('data:text/javascript,' + encodeURIComponent(src));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// a Chain without a DO: only what postHedged, post, pace and the meter read
function chain(env) {
  const c = Object.create(Chain.prototype);
  c.env = env;
  c.budget = null;
  c.tokens = 100;
  c.tokensAt = Date.now();
  c.ftrace = [];
  c.inAlarm = true;
  c.core = { stats: { boots: 1 } };
  c.hstats = { subrequests: 0, hedges: 0, hedge_wins: 0, retries_429: 0, paced_ms: 0, fetch_status: {} };
  c.meterInit();
  return c;
}
// fetch answers from a script: each call takes the next {ms, status} (ms
// Infinity: hangs until aborted); aborted calls are counted
let script = [], calls = 0, aborted = 0;
globalThis.fetch = (url, init) => {
  const s = script[calls++] || { ms: 0, status: 200 };
  return new Promise((resolve, reject) => {
    let done = false;
    const t = s.ms === Infinity ? null : setTimeout(() => { done = true; resolve(new Response('[{"id":' + calls + '}]', { status: s.status })); }, s.ms);
    init.signal.addEventListener('abort', () => { if (done) return; clearTimeout(t); aborted++; reject(new Error('aborted')); });
  });
};
async function run(env, sc, ncalls = 3) {
  script = sc; calls = 0; aborted = 0;
  const c = chain(env);
  const t0 = Date.now();
  const r = await c.postHedged('https://up', new TextEncoder().encode('[{"method":"x"}]'), ncalls, Date.now() + 2000, true);
  await sleep(5);
  return { r, ms: Date.now() - t0, calls, aborted, h: c.hstats };
}
const env = { TF_HEDGE_MS: '100' };
let x = await run(env, [{ ms: Infinity }, { ms: 10, status: 200 }]);
assert.equal(x.r.status, 200); assert.equal(x.calls, 2); assert.equal(x.aborted, 1);
assert.equal(x.h.hedges, 1); assert.equal(x.h.hedge_wins, 1);
assert.ok(x.ms >= 100 && x.ms < 1000, 'hung: answered after the hedge, ' + x.ms + ' ms');
x = await run(env, [{ ms: 10, status: 200 }]);
assert.equal(x.r.status, 200); assert.equal(x.calls, 1); assert.equal(x.h.hedges, 0);
x = await run(env, [{ ms: 5, status: 502 }, { ms: 5, status: 200 }]);
assert.equal(x.r.status, 200); assert.equal(x.calls, 2); assert.ok(x.ms < 100, 'a refusal hedges at once, ' + x.ms + ' ms');
x = await run(env, [{ ms: 5, status: 502 }, { ms: 5, status: 503 }]);
assert.equal(x.r.status, 503); assert.equal(x.calls, 2);
// (node's AbortSignal.timeout does not hold the event loop: a timer does)
const keep = setTimeout(() => {}, 5000);
await assert.rejects(run(env, [{ ms: Infinity }, { ms: Infinity }]), 'both hung: the deadline aborts both');
clearTimeout(keep);
x = await run(env, [{ ms: 300, status: 200 }], 65);
assert.equal(x.calls, 1); assert.equal(x.h.hedges, 0);
x = await run({}, [{ ms: 300, status: 200 }]);
assert.equal(x.calls, 1); assert.equal(x.h.hedges, 0);
console.log('ok   hedge  hung first request hedged at TF_HEDGE_MS and aborted; fast 200 not hedged; refusal hedged at once; big or unset not hedged');

// the prefetch's next window: the ingest's catch-up request (ig_send's bytes) for n + w
const win = (n, w) => '[{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' + Array.from({ length: w }, (_, j) =>
  ',{"jsonrpc":"2.0","id":' + (16 + 2 * j) + ',"method":"eth_getBlockByNumber","params":["0x' + (n + j).toString(16) + '",true]}' +
  ',{"jsonrpc":"2.0","id":' + (17 + 2 * j) + ',"method":"consensus_getFinalization","params":[{"height":' + (n + j) + '}]}').join('') + ']';
const te = new TextEncoder(), td = new TextDecoder();
assert.equal(td.decode(nextWindow(te.encode(win(51970606, 32)), 32)), win(51970638, 32));
assert.equal(td.decode(nextWindow(te.encode(win(15, 32)), 32)), win(47, 32));
assert.equal(nextWindow(te.encode(win(51970606, 3)), 32), null);
assert.equal(nextWindow(te.encode(win(51970606, 32).replace(',"id":16,', ', "id":16,')), 32), null);
assert.equal(nextWindow(te.encode(win(51970606, 32).replace('"height":51970607', '"height":51970609')), 32), null);
assert.equal(nextWindow(te.encode('{"a":1}'), 32), null);
{
  // upstream(): the second window comes from the prefetch, no new request
  script = []; calls = 0;
  const c = chain({ TF_PREFETCH: '1', TF_SPLIT_CALLS: '4', TF_RPC_CALLS_PER_S: '100000' });
  c.hstats.prefetches = 0; c.hstats.prefetch_hits = 0; c.hstats.prefetch_misses = 0;
  c.budget = { fetches: 0, max: 1000, closed: false };
  const go = (n) => { const b = te.encode(win(n, 32)); return c.upstream('https://up#1.1.0', b, 65, Date.now() + 2000, splitBatch(b, 4)); };
  const r1 = await go(100);
  assert.equal(r1.length, 17); assert.equal(c.hstats.prefetches, 1);
  await sleep(20);
  const n1 = calls;
  assert.equal(n1, 34, 'the window and its prefetch: 17 parts each');
  const r2 = await go(132);
  assert.ok(r2.every((x) => x.status === 200)); assert.equal(c.hstats.prefetch_hits, 1);
  await sleep(20);
  assert.equal(calls, n1 + 17, 'a hit sends only the next prefetch');
  await go(500);
  assert.equal(c.hstats.prefetch_misses, 1);
}
console.log('ok   window the catch-up request for the next 32 blocks, byte for byte; other shapes none');

// a 429's own wait
assert.equal(hint429(te.encode('{"jsonrpc":"2.0","id":null,"error":{"code":-32005,"message":"rate limited, try again in 26ms"}}')), 26);
assert.equal(hint429(te.encode('{"error":{"message":"rate limited"}}')), 0);
assert.equal(hint429(te.encode('try again in 9999ms')), 5000);
console.log('ok   429    the wait a refusal names, capped; none when it names none');

// the meter: blocks at 0.5 s, then a 3 s gap
const c = chain(env);
const real = Date.now;
let now = 1e12;
Date.now = () => now;
for (let i = 0; i < 10; i++) { c.meterLog('blk ' + (100 + i) + ' 0xab txs=0 link=ok lag_ms=' + (600 + i)); now += 500; }
now += 2500;
c.meterLog('blk 110 0xab txs=0 lag_ms=3100');
Date.now = real;
const s = c.meterStats();
assert.equal(s.blocks, 11); assert.equal(s.lag_ms_max, 3100); assert.equal(s.lag_ms_p50, 605);
assert.equal(s.over_2s, 1); assert.equal(s.gap_max_ms, 3000); assert.equal(s.stalls.length, 1);
assert.equal(s.stalls[0].height, 110); assert.equal(s.gaps.lt1s, 9); assert.equal(s.gaps.lt5s, 1);
c.meterLog('summary blocks=1');
assert.equal(c.meterStats().blocks, 11);
console.log('ok   meter  lag_ms p50/max, a 3 s gap recorded as a stall, non-blk lines ignored');
