// The host's end-to-end test under wrangler dev (workerd, local R2, local
// DO SQLite), node built-ins only. It runs host/worker.js with the toy core
// (tests/cf/toycore.mjs) against a mock upstream and checks the contract:
//
//   rpc        RPC -> edge -> Chain DO -> wasm step -> reply
//   rollback   halt, a write without pg_sync and a write after pg_sync roll
//              back: no write lands, no action runs
//   follow     the alarm loop fetches blocks from the upstream (with a 500
//              and a slow answer, so FETCHED repeats) and the running hash
//              matches the one computed here
//   r2         BLOB_PUT lands in local R2 and the edge serves it as an
//              immutable read (x-tf-source: r2) and under /blob/
//   blob_get   BLOB_GET comes back as a BLOB event
//   replica    a Replica DO tails the diff log to the chain's state, and a
//              second boots from a snapshot
//   alarm      ticks advance
//   restart    every wrangler dev process is SIGKILLed while the follower
//              is mid-way, then starts on the same state: everything
//              committed is there and the follower carries on to the same
//              hash
//   blocks     GET /blocks (the block probe) answers without the admin token
//   imports    worker.js imports cloudflare:workers, cloudflare:sockets, ./core.wasm and ./p2p.wasm only
//
//   node tests/cf/e2e.mjs            (PORT=8821 by default)
//   TF_CORE=core.wasm node tests/cf/e2e.mjs
//
// With TF_CORE (a tl0c-built src-tl/cf/toy.tl) the checks that need the JS
// toy's extra methods (tf_count, the rollback canaries, tick counts) are
// skipped; BLOB_GET is checked through the tl0 toy's own archive pointer.
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { rmSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fnvChain } from './toycore.mjs';

const root = new URL('../..', import.meta.url).pathname;
const PORT = Number(process.env.PORT || 8821);
const state = root + 'target/cf/e2e-state';
const app = root + 'target/cf/e2e-app';
const base = 'http://127.0.0.1:' + PORT;
const TL = !!process.env.TF_CORE; // a tl0 core, not tests/cf/toycore.mjs
const skip = (name, why) => console.log('skip ' + name + '  ' + why);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let fails = 0;
const ok = (name, cond, detail = '') => {
  console.log((cond ? 'ok   ' : 'FAIL ') + name + (detail ? '  ' + detail : ''));
  if (!cond) fails++;
};

// ---- the mock upstream: block n is deterministic JSON, 80..380 bytes ----
let limit = 20;
const hits = new Map();
function block(n) {
  const pad = createHash('sha256').update('block ' + n).digest('hex').repeat(6).slice(0, 40 + ((n * 37) % 300));
  return Buffer.from(JSON.stringify({ number: n, pad }));
}
const up = createServer((req, res) => {
  const m = /^\/block\/(\d+)$/.exec(req.url);
  const n = m ? Number(m[1]) : -1;
  const h = (hits.get(n) || 0) + 1;
  hits.set(n, h);
  if (n < 1 || n > limit) { res.writeHead(404); res.end(); return; }
  if (n === 7 && h === 1) { res.writeHead(500); res.end('flaky'); return; } // the core must ask again
  const send = () => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(block(n)); };
  if (n === 11 && h === 1) setTimeout(send, 1500); // slow: a TICK re-issues it, FETCHED repeats
  else if (n > 20) setTimeout(send, 300); // slow enough to be killed mid-way
  else send();
});
await new Promise((r) => up.listen(0, '127.0.0.1', r));
const upPort = up.address().port;

// ---- wrangler dev ----
let dev = null;
async function start(extra = {}) {
  const t0 = Date.now();
  dev = spawn('sh', [root + 'scripts/cf-dev.sh'], {
    cwd: root,
    detached: true,
    env: { ...process.env, PORT: String(PORT), TF_STATE: state, TF_APP: app, ...extra, TF_CONFIG: 'up=http://127.0.0.1:' + upPort + '\nwindow=4\nperiod_ms=250' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let log = '';
  const onData = (d) => { log += d; if (process.env.VERBOSE) process.stderr.write(d); };
  dev.stdout.on('data', onData);
  dev.stderr.on('data', onData);
  for (let i = 0; i < 600 && !log.includes('Ready on'); i++) await sleep(100);
  if (!log.includes('Ready on')) { console.log(log); throw new Error('wrangler dev did not start'); }
  return Date.now() - t0;
}
async function stop(sig = 'SIGTERM') {
  if (!dev) return;
  const d = dev;
  dev = null;
  const done = new Promise((r) => d.on('exit', r));
  try { process.kill(-d.pid, sig); } catch {}
  await Promise.race([done, sleep(5000)]);
  try { process.kill(-d.pid, 'SIGKILL'); } catch {}
  for (let i = 0; i < 50; i++) { // the port is free again
    try { await fetch(base + '/', { signal: AbortSignal.timeout(200) }); await sleep(100); } catch { break; }
  }
}

async function post(path, obj, headers = {}) {
  const r = await fetch(base + path, { method: 'POST', body: JSON.stringify(obj), headers });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, src: r.headers.get('x-tf-source'), json, text };
}
const call = (method, params, path = '/', headers) => post(path, { jsonrpc: '2.0', id: 1, method, ...(params ? { params } : {}) }, headers);
const chainStatus = async () => (await call('tf_status', null, '/_tf/rpc')).json.result;
async function until(what, f, ms = 30000) {
  const end = Date.now() + ms;
  let last;
  while (Date.now() < end) {
    last = await f();
    if (last) return last;
    await sleep(200);
  }
  return last;
}
const hex = (v) => '0x' + BigInt(v).toString(16);
const expectHash = (n) => hex(fnvChain(Array.from({ length: n }, (_, i) => block(i + 1))));

try {
  // worker.js imports cloudflare:workers, cloudflare:sockets and the two tl0 modules, nothing else
  const src = readFileSync(root + 'host/worker.js', 'utf8');
  const imps = [...src.matchAll(/^\s*import\s.*?from\s+'([^']+)'/gm)].map((m) => m[1]);
  ok('imports', imps.join(',') === 'cloudflare:workers,cloudflare:sockets,./core.wasm,./p2p.wasm' && !/\brequire\(|\bimport\(/.test(src), 'worker.js imports ' + imps.join(', '));
  rmSync(state, { recursive: true, force: true });
  console.log('e2e: wrangler dev up in ' + (await start()) + ' ms (port ' + PORT + ', upstream ' + upPort + ')');

  if (TL) {
    const u = await post('/', { jsonrpc: '2.0', id: 42, method: 'tf_unknown' });
    const s = await call('tf_status', null, '/_tf/rpc');
    ok('rpc', u.src === 'chain' && u.json?.id === 42 && u.json?.error?.code === -32601 && typeof s.json?.result?.height === 'string', 'unknown method answered by the core via ' + u.src + ', tf_status ' + JSON.stringify(s.json?.result));
    skip('rollback', 'the tl0 toy has no canary methods (the DST covers rollback)');
  } else {
    // rpc
    const c1 = await call('tf_count');
    const c2 = await call('tf_count');
    ok('rpc', c1.json?.result === '0x1' && c2.json?.result === '0x2' && c1.src === 'chain', 'tf_count 0x1 then 0x2 via ' + c1.src);

    // rollback
    const bad = [];
    for (const m of ['tf_halt', 'tf_nosync', 'tf_late']) bad.push((await call(m)).status);
    const c3 = await call('tf_count');
    ok('rollback', bad.every((s) => s === 500) && c3.json?.result === '0x3', 'statuses ' + bad.join(',') + ', counter then 0x3 (not 0x3e8)');
  }

  // follow
  const t0 = Date.now();
  const s20 = await until('height 20', async () => { const s = await chainStatus(); return s.height === hex(20) && s; });
  const followMs = Date.now() - t0;
  ok('follow', s20 && s20.hash === expectHash(20), 'height ' + s20?.height + ' in ' + followMs + ' ms, hash ' + s20?.hash + ' (expected ' + expectHash(20) + ')');
  ok('follow.faults', (hits.get(7) || 0) >= 2 && (hits.get(11) || 0) >= 2, 'block 7 fetched ' + hits.get(7) + 'x (first 500), block 11 ' + hits.get(11) + 'x (first slow)');

  // r2
  const b5 = await call('tf_getBlock', [5]);
  ok('r2.edge', b5.src === 'r2' && JSON.stringify(b5.json?.result) === block(5).toString(), 'tf_getBlock [5] via ' + b5.src);
  const g = await fetch(base + '/blob/' + encodeURIComponent('rpc/tf_getBlock/[5]'));
  const gb = Buffer.from(await g.arrayBuffer());
  ok('r2.blob', g.status === 200 && gb.equals(block(5)) && /immutable/.test(g.headers.get('cache-control') || ''), 'GET /blob/ ' + g.status + ' ' + gb.length + ' bytes');

  // blob_get
  if (TL) {
    // the tl0 toy reads its blocks back from R2 (BLOB_GET) and advances archived
    const sa = await until('archived', async () => { const s = await chainStatus(); return s.archived === hex(20) && s; }, 15000);
    ok('blob_get', !!sa, 'archived ' + (sa ? sa.archived : 'stuck') + ': every block read back from R2 with its bytes');
  } else {
    await call('tf_blob');
    const want = hex((1n << 32n) | BigInt(block(1).length));
    const sb = await until('blob', async () => { const s = await chainStatus(); return s.blob === want && s; }, 10000);
    ok('blob_get', !!sb, 'BLOB event recorded ' + (sb ? sb.blob : 'nothing') + ' (found 1, ' + block(1).length + ' bytes)');
  }

  // replica
  const sr = await until('replica', async () => {
    const r = await call('tf_status');
    const c = await chainStatus();
    return r.src === 'replica' && r.json?.result?.height === c.height && r.json.result.hash === c.hash && r.json.result;
  }, 15000);
  ok('replica.tail', !!sr, 'replica at height ' + sr?.height);
  const snap = await (await fetch(base + '/_tf/snapshot')).json();
  const ss = await until('snap replica', async () => {
    const r = await call('tf_status', null, '/', { 'x-tf-replica': 'snap-test' });
    const c = await chainStatus();
    return r.json?.result?.hash === c.hash && r.json.result;
  }, 15000);
  const st = await (await fetch(base + '/_tf/replica/stats?name=snap-test')).json();
  ok('replica.snapshot', !!ss && st.snapshot === snap.seq, 'snapshot seq ' + snap.seq + ' (' + snap.bytes + ' bytes, ' + snap.parts + ' part), replica booted from it, applied to ' + st.applied);

  // alarm
  // GET /status: the core's tf_status as JSON, heights as numbers, and the host's stats
  const gs = await (await fetch(base + '/status')).json();
  const cs = await chainStatus();
  ok('status', gs.height === Number(cs.height) && gs.hash === cs.hash && typeof gs.host?.ticks === 'number' && gs.host.rollbacks >= 0, 'GET /status height ' + gs.height + ', host ticks ' + gs.host?.ticks + ', last alarm ' + JSON.stringify(gs.host?.last_alarm));

  // GET /blocks: the block probe (public, read-only), its totals following
  // the host's steps, and GET / without the UI's assets still answers
  const pb = await (await fetch(base + '/blocks')).json();
  ok('blocks', pb.v === 1 && pb.totals.steps > 0 && pb.totals.steps === pb.host.steps + pb.host.rollbacks && pb.totals.rollbacks === pb.host.rollbacks && Array.isArray(pb.blocks) && pb.probe_errors === 0 && pb.e2e && typeof pb.e2e.stages === 'object', 'GET /blocks probe steps ' + pb.totals?.steps + ' = host ' + pb.host?.steps + ' + rollbacks ' + pb.host?.rollbacks + ', fetched ' + pb.totals?.fetched + ', rows read ' + pb.totals?.rows_read + ', probe errors ' + pb.probe_errors);

  // (one alarm TICKs many times within its budget: the host counts TICKs)
  const a1 = (await (await fetch(base + '/_tf/stats')).json()).ticks;
  await sleep(1500);
  const a2 = (await (await fetch(base + '/_tf/stats')).json()).ticks;
  if (TL) ok('alarm', a2 > a1, 'TICKs ' + a1 + ' -> ' + a2 + ' in 1.5 s');
  else {
    const t1 = BigInt((await chainStatus()).ticks);
    await sleep(1500);
    const t2 = BigInt((await chainStatus()).ticks);
    ok('alarm', t2 > t1 && a2 > a1, 'ticks ' + t1 + ' -> ' + t2 + ' in 1.5 s, host TICKs ' + a1 + ' -> ' + a2);
  }

  // restart: SIGKILL every process of wrangler dev while the follower is
  // mid-way to 30 (an eviction at any point of a step or its actions)
  limit = 30;
  const mid = await until('height 23', async () => { const s = await chainStatus(); return BigInt(s.height) >= 23n && s; }, 15000);
  const before = await chainStatus();
  await stop('SIGKILL');
  console.log('e2e: SIGKILL at height ' + mid.height);
  const ms = await start({ TF_ALARM_FETCHES: '3' }); // after the restart, a small alarm budget
  const after = await chainStatus();
  ok('restart.state', after.count === before.count && BigInt(after.height) >= BigInt(before.height) && after.blob === before.blob, 'restarted in ' + ms + ' ms; count ' + after.count + ', height ' + before.height + ' -> ' + after.height);
  const g2 = await fetch(base + '/blob/' + encodeURIComponent('rpc/tf_getBlock/[5]'));
  ok('restart.r2', g2.status === 200 && Buffer.from(await g2.arrayBuffer()).equals(block(5)), 'R2 object survives');
  const s30 = await until('height 30', async () => { const s = await chainStatus(); return s.height === hex(30) && s; });
  ok('restart.follow', s30 && s30.hash === expectHash(30) && (TL || BigInt(s30.ticks) > BigInt(before.ticks)), 'height ' + s30?.height + ', hash matches' + (TL ? '' : ', ticks ' + before.ticks + ' -> ' + s30?.ticks));
  const stats = await (await fetch(base + '/_tf/stats')).json();
  console.log('e2e: chain stats after restart ' + JSON.stringify(stats));
  // TF_ALARM_FETCHES=3 after the restart: an alarm that spent its fetches
  // held the rest for the next one, which carried on (the follow reached 30)
  ok('budget', stats.deferred > 0 && stats.last_alarm && stats.last_alarm.fetches <= 3 && !!s30, 'after the restart ' + stats.deferred + ' FETCHes held past the budget of 3 an alarm, follow still reached 30');
} catch (e) {
  console.log('FAIL e2e: ' + (e.stack || e));
  fails++;
} finally {
  await stop();
  up.close();
}
console.log(fails ? 'e2e: FAIL (' + fails + ')' : 'e2e: PASS');
process.exit(fails ? 1 : 0);
