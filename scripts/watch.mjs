// scripts/watch.mjs URL [minutes] [every_s]: watches a deployed tempoflare
// from outside. Polls GET URL/status (default every 10 s for 30 minutes)
// and prints one line a poll, then a summary: blocks followed and their
// rate, lag behind upstream's finalized head (median, p99, max, from
// /status's lag_finalized, which the worker reads from upstream in the same
// request), the core's ok/bad counts, rollbacks and errors. Node built-ins only.
//   node scripts/watch.mjs https://tempoflare.<sub>.workers.dev 30 10
const url = process.argv[2];
const minutes = Number(process.argv[3] || 30);
const every = Number(process.argv[4] || 10) * 1000;
if (!url) { console.error('usage: node scripts/watch.mjs URL [minutes] [every_s]'); process.exit(2); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const q = (a, p) => { const s = [...a].sort((x, y) => x - y); return s.length ? s[Math.min(s.length - 1, Math.floor(p * s.length))] : null; };
const polls = [];
let errors = 0;
const errs = new Map();
const end = Date.now() + minutes * 60000;
for (let i = 0; Date.now() < end; i++) {
  const t = Date.now();
  try {
    const r = await fetch(url + '/status', { signal: AbortSignal.timeout(20000) });
    const text = await r.text();
    if (r.status !== 200) throw new Error('HTTP ' + r.status + ' ' + text.slice(0, 80));
    const j = JSON.parse(text);
    const p = { t, height: j.height, lag: j.lag_finalized ?? null, ok: j.ok ?? null, bad: j.bad ?? null, rollbacks: j.host?.rollbacks ?? null, err: j.err || j.host?.last_error || '' };
    polls.push(p);
    console.log(new Date(t).toISOString() + ' height ' + p.height + ' lag ' + p.lag + ' ok ' + p.ok + ' bad ' + p.bad + ' rollbacks ' + p.rollbacks + (p.err ? ' err ' + String(p.err).slice(0, 100) : ''));
  } catch (e) {
    errors++;
    const m = String(e.message || e).slice(0, 100);
    errs.set(m, (errs.get(m) || 0) + 1);
    console.log(new Date(t).toISOString() + ' poll error ' + m);
  }
  await sleep(Math.max(0, t + every - Date.now()));
}
const a = polls[0], z = polls[polls.length - 1];
const lags = polls.map((p) => p.lag).filter((x) => typeof x === 'number');
const s = {
  polls: polls.length, poll_errors: errors, errors: Object.fromEntries(errs),
  minutes: a && z ? +((z.t - a.t) / 60000).toFixed(1) : 0,
  height: a && z ? [a.height, z.height] : null,
  blocks: a && z ? z.height - a.height : 0,
  blocks_per_s: a && z && z.t > a.t ? +((z.height - a.height) / ((z.t - a.t) / 1000)).toFixed(3) : null,
  lag_median: q(lags, 0.5), lag_p99: q(lags, 0.99), lag_max: lags.length ? Math.max(...lags) : null,
  ok: a && z ? [a.ok, z.ok] : null, bad: a && z ? [a.bad, z.bad] : null,
  rollbacks: a && z ? [a.rollbacks, z.rollbacks] : null,
  height_never_moved_back: polls.every((p, i) => i === 0 || p.height >= polls[i - 1].height),
};
console.log('watch: ' + JSON.stringify(s));
