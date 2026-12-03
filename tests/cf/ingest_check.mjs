// tests/cf/ingest_check.mjs OUT START N [MINRAW]: tests/cf/ingest_replay.sh's verdict
// over follow_host.mjs's output for the block ingest's test core
// (scripts/cf-ingest-core.sh: no state, so exec, gas, rcpt, bloom and state
// are na by construction). Every block from START to START + N - 1 must be
// imported with its header, body, transactions root, senders and
// finalization certificate ok, no rollback, and at least MINRAW
// transactions fetched raw.
import fs from 'node:fs';
const [file, start, n, minRaw] = process.argv.slice(2);
const t = fs.readFileSync(file, 'utf8');
const j = JSON.parse(t.slice(0, t.lastIndexOf('\n}') + 2));
const s = j.status || {}, f = s.bad_fields || {};
const last = +start + +n - 1;
const errs = [];
if (!(s.height >= last)) errs.push('height ' + s.height + ' < ' + last);
for (const k of ['hdr', 'body', 'txroot', 'senders', 'fin']) if (f[k] !== 0) errs.push(k + ' not ok in ' + f[k] + ' blocks');
if (s.fin_ok !== s.blocks) errs.push('fin_ok ' + s.fin_ok + ' of ' + s.blocks);
if (s.err !== 0) errs.push('err ' + s.err);
if (j.summary.rollbacks !== 0) errs.push('rollbacks ' + j.summary.rollbacks);
if (!(s.raw_txs >= +(minRaw || 0))) errs.push('raw_txs ' + s.raw_txs);
if (errs.length) { console.error('ingest_check: ' + errs.join('; ') + ' (last ' + s.last + ')'); process.exit(1); }
console.log('ingest_check: blocks ' + start + '..' + s.height + ' (' + s.blocks + ' imported), hdr body txroot senders fin ok in every one, fin_ok ' + s.fin_ok + ', raw txs ' + s.raw_txs + ', posts ' + s.posts + ', calls ' + s.calls + ', restarts ' + j.summary.restarts);
