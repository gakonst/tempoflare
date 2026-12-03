// scripts/e2e.mjs URL [minutes] [every_s]: per-block timing of a deployed
// tempoflare from outside (docs/E2E.md). Polls GET URL/_tf/blocks?since=
// (public) every every_s seconds (default 20) for minutes (default 10),
// keeps each block's latest record (a block's durable time arrives with
// its commit, up to commit_blocks later), then prints per stage the
// percentiles over the blocks that have it, the blocks per step, the
// commits' rows and the blocks that were not ok. Node built-ins only.
//   node scripts/e2e.mjs https://tempoflare.<sub>.workers.dev 10 20
const url = process.argv[2];
const minutes = Number(process.argv[3] || 10);
const every = Number(process.argv[4] || 20) * 1000;
if (!url) { console.error('usage: node scripts/e2e.mjs URL [minutes] [every_s]'); process.exit(2); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const q = (a) => { const s = a.filter((x) => typeof x === 'number').sort((x, y) => x - y); if (!s.length) return null; const p = (f) => s[Math.min(s.length - 1, Math.floor(f * s.length))]; return { n: s.length, p50: p(0.5), p90: p(0.9), p99: p(0.99), max: s[s.length - 1], mean: +(s.reduce((a, b) => a + b, 0) / s.length).toFixed(1) }; };
const blocks = new Map();
let first = null, errors = 0;
const end = Date.now() + minutes * 60000;
for (; Date.now() < end; ) {
  const t = Date.now();
  try {
    // re-read the last 512 so blocks committed since the last poll get their durable time
    const r = await fetch(url + '/_tf/blocks?n=512', { signal: AbortSignal.timeout(20000) });
    const j = await r.json();
    for (const b of j.blocks) { if (first === null) first = b.n; if (b.n >= first) blocks.set(b.n, b); }
    const last = j.blocks[j.blocks.length - 1];
    console.log(new Date(t).toISOString() + ' head ' + j.head + ' kept ' + blocks.size + ' uncommitted ' + j.uncommitted + (last ? ' last verified ' + last.ms.verified + ' ms step ' + last.ms.step + ' ms' : ''));
  } catch (e) { errors++; console.log('poll error ' + String(e.message || e).slice(0, 100)); }
  await sleep(Math.max(0, t + every - Date.now()));
}
// blocks still uncommitted at the end have no durable time: wait one more commit for them
const all = [...blocks.values()].sort((a, b) => a.n - b.n);
const stages = ['fetch', 'upstream', 'cert_wait', 'queue', 'step', 'verified', 'batch_wait', 'commit_step', 'sync', 'durable'];
const out = { url, minutes, polls_failed: errors, blocks: all.length, first: all.length ? all[0].n : null, last: all.length ? all[all.length - 1].n : null,
  not_ok: all.filter((b) => !b.ok).map((b) => b.n), ms: {}, step_blocks: q(all.map((b) => b.step.blocks)), txs: q(all.map((b) => b.txs)),
  reads_gets: q(all.map((b) => b.reads.chain.gets)), reads_misses: q(all.map((b) => b.reads.chain.misses)) };
for (const k of stages) out.ms[k] = q(all.map((b) => b.ms[k]));
const cs = new Map();
for (const b of all) if (b.commit) cs.set(b.commit.seq, b.commit);
const cl = [...cs.values()];
out.commits = { n: cl.length, blocks: q(cl.map((c) => c.blocks)), rows_written: q(cl.map((c) => c.rows_written)), rows_per_block: cl.length ? +(cl.reduce((s, c) => s + c.rows_written, 0) / cl.reduce((s, c) => s + c.blocks, 0)).toFixed(2) : null };
console.log('e2e: ' + JSON.stringify(out));
