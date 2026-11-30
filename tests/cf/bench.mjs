// Host costs inside workerd (wrangler dev, local: not production numbers),
// node built-ins only. Workers freeze Date.now() while JavaScript runs
// synchronously, so a cost inside one step is measured from outside: the
// client times a request doing n operations and one doing none, and
// (t(n) - t(0)) / n is the cost of one (median of REPS runs each).
//
//   node tests/cf/bench.mjs           (PORT=8831)
//
// It reports: per-step host overhead (a no-op step, and a step with one
// write: commit, diff and outbox), now() from wasm, pg_put inside one
// transactionSync with 32-byte and 4 KiB values, pg_get from wasm, R2 put
// and get, and the workerd process's resident memory with the core's
// memory declared at 64 MiB and at 100 MiB (min == max), before and after
// every page of it is written.
import { spawn } from 'node:child_process';
import { rmSync, readFileSync, readdirSync } from 'node:fs';

const root = new URL('../..', import.meta.url).pathname;
const PORT = Number(process.env.PORT || 8831);
const REPS = Number(process.env.REPS || 5);
const base = 'http://127.0.0.1:' + PORT;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const median = (xs) => [...xs].sort((a, b) => a - b)[xs.length >> 1];

let dev = null;
async function start(pages) {
  const state = root + 'target/cf/bench-state-' + pages;
  rmSync(state, { recursive: true, force: true });
  dev = spawn('sh', [root + 'scripts/cf-dev.sh'], {
    cwd: root, detached: true, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, PORT: String(PORT), PAGES: String(pages), TF_STATE: state, TF_APP: root + 'target/cf/bench-app', TF_CONFIG: '', LOG_LEVEL: 'warn' },
  });
  let log = '';
  dev.stdout.on('data', (d) => (log += d));
  dev.stderr.on('data', (d) => (log += d));
  for (let i = 0; i < 600; i++) {
    try { await fetch(base + '/blob/none'); return; } catch { await sleep(100); }
  }
  throw new Error('wrangler dev did not start: ' + log);
}
async function stop() {
  const d = dev;
  dev = null;
  const done = new Promise((r) => d.on('exit', r));
  try { process.kill(-d.pid, 'SIGTERM'); } catch {}
  await Promise.race([done, sleep(5000)]);
  try { process.kill(-d.pid, 'SIGKILL'); } catch {}
  await sleep(500);
}
// The workerd process that runs the worker: wrangler starts two, a proxy
// on PORT and the user worker on an ephemeral port (entry=127.0.0.1:0),
// both under our wrangler. Its resident set in MiB.
function workerdPid() {
  const kids = new Map();
  for (const p of readdirSync('/proc')) {
    if (!/^\d+$/.test(p)) continue;
    try {
      const ppid = Number(readFileSync('/proc/' + p + '/stat', 'utf8').split(') ')[1].split(' ')[1]);
      if (!kids.has(ppid)) kids.set(ppid, []);
      kids.get(ppid).push(Number(p));
    } catch {}
  }
  const todo = [dev.pid];
  for (let fuel = 0; todo.length && fuel < 1000; fuel++) {
    const p = todo.pop();
    try {
      const c = readFileSync('/proc/' + p + '/cmdline', 'utf8');
      if (c.includes('workerd') && c.includes('entry=127.0.0.1:0')) return p;
    } catch {}
    todo.push(...(kids.get(p) || []));
  }
  throw new Error('no workerd under wrangler ' + dev.pid);
}
function rssMiB() {
  const p = workerdPid();
  const m = /VmRSS:\s+(\d+) kB/.exec(readFileSync('/proc/' + p + '/status', 'utf8'));
  return Number(m[1]) / 1024;
}

async function req(path, body = undefined) {
  const t0 = performance.now();
  const r = await fetch(base + path, body === undefined ? {} : { method: 'POST', body: JSON.stringify(body) });
  const text = await r.text();
  const ms = performance.now() - t0;
  if (r.status !== 200) throw new Error(path + ' ' + r.status + ' ' + text);
  return { ms, text };
}
async function quiet() { // the outbox shipped, nothing in flight
  for (let i = 0; i < 600; i++) {
    const s = JSON.parse((await req('/_tf/stats')).text);
    if (s.outbox === 0 && s.inflight === 0) return;
    await sleep(50);
  }
}
// median ms of a request doing n ops minus one doing none, per op in us
async function perOp(name, mk, n) {
  const z = [], w = [];
  for (let i = 0; i < REPS; i++) {
    z.push((await req(...mk(0))).ms);
    await quiet();
    w.push((await req(...mk(n))).ms);
    await quiet();
  }
  const us = ((median(w) - median(z)) * 1000) / n;
  console.log(name.padEnd(44) + (us.toFixed(2) + ' us').padStart(12) + '   (n ' + n + ', ' + median(w).toFixed(1) + ' ms vs ' + median(z).toFixed(1) + ' ms, median of ' + REPS + ')');
  return us;
}
const bench = (op, n, v) => ['/_tf/rpc', { jsonrpc: '2.0', id: 1, method: 'tf_bench', op, n, v }];
const loop = (method) => (n) => ['/_tf/loop?n=' + n, { jsonrpc: '2.0', id: 1, method }];

const loopTo = (method, path) => (n) => ['/_tf/loop?n=' + n, { jsonrpc: '2.0', id: 1, method }];
if (process.env.TF_CORE) {
  // a tl0c-built core: only what every core answers (tf_status)
  console.log('bench: host/worker.js + ' + process.env.TF_CORE + ' under wrangler dev (local, not production)');
  await start(1024);
  try {
    await perOp('step, tf_status (3 pg_get, JSON reply)', loopTo('tf_status'), 20000);
    await perOp('step, unknown method (error reply)', loopTo('tf_unknown'), 20000);
  } finally {
    await stop();
  }
  process.exit(0);
}
console.log('bench: host/worker.js + toy core under wrangler dev (workerd, local DO SQLite, local R2); local is not production');
await start(1024);
try {
  await req('/_tf/rpc', { jsonrpc: '2.0', id: 1, method: 'tf_noop' });
  await perOp('raw SQLite upsert, no wasm, one transactionSync', (n) => ['/_tf/sqlbench?mode=one&n=' + n], 20000);
  await perOp('raw SQLite upsert, no wasm, transactionSync each', (n) => ['/_tf/sqlbench?mode=each&n=' + n], 5000);
  await perOp('step, no-op (RPC event, REPLY)', loop('tf_noop'), 20000);
  await perOp('step, one pg_put + pg_sync (commit, diff)', loop('tf_count'), 2000);
  await perOp('step, tf_status (5 pg_get, JSON reply)', loop('tf_status'), 20000);
  await perOp('now() from wasm', (n) => bench(3, n, 0), 1000000);
  const p32 = await perOp('pg_put 32 B in one transactionSync', (n) => bench(1, n, 32), 20000);
  await perOp('pg_get 32 B (hit) from wasm', (n) => bench(2, n, 20000), 200000);
  const p4k = await perOp('pg_put 4 KiB in one transactionSync', (n) => bench(1, n, 4096), 5000);
  await perOp('pg_get 4 KiB (hit) from wasm', (n) => bench(2, n, 5000), 100000);
  console.log('pg_put rate'.padEnd(44) + ('32 B: ' + Math.round(1e6 / p32) + '/s, 4 KiB: ' + Math.round(1e6 / p4k) + '/s (' + (4096 / p4k).toFixed(0) + ' MB/s)').padStart(12));
  for (const [n, size] of [[200, 4096], [20, 1048576]]) {
    const r = JSON.parse((await req('/_tf/r2bench?n=' + n + '&size=' + size)).text);
    console.log(('R2 put / get ' + size + ' B').padEnd(44) + (r.put_ms_each.toFixed(2) + ' / ' + r.get_ms_each.toFixed(2) + ' ms').padStart(12) + '   (n ' + n + ', sequential, Date.now across awaits)');
  }
} finally {
  await stop();
}
// Memory: the user worker's workerd process before the core boots, after,
// after every wasm page is written, and after a rollback (tf_halt) and a
// reboot that writes every page again: with an exported memory the reboot
// allocates a second one while the first waits for GC; with tf.memory
// imported the host zeroes and reuses its one memory.
const rpc = (method, extra = {}) => req('/_tf/rpc', { jsonrpc: '2.0', id: 1, method, ...extra });
for (const [pages, mode] of [[1024, 'export'], [1600, 'export'], [1600, 'import']]) {
  process.env.TOY_MEMORY = mode;
  await start(pages);
  try {
    const idle = rssMiB();
    await rpc('tf_noop');
    const booted = rssMiB();
    await rpc('tf_bench', { op: 4, n: 0, v: 0 });
    const touched = rssMiB();
    try { await rpc('tf_halt'); } catch {}
    await rpc('tf_bench', { op: 4, n: 0, v: 0 });
    const again = rssMiB();
    const mib = (pages * 65536) / 1048576;
    console.log(('memory ' + mib + ' MiB, ' + mode + 'ed').padEnd(44) + ('rss ' + [idle, booted, touched, again].map((x) => x.toFixed(0)).join(' -> ') + ' MiB').padStart(12) + '   (idle, booted, every page written, after a rollback and reboot)');
  } finally {
    await stop();
  }
}
