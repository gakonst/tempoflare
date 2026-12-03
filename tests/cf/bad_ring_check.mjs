// tests/cf/bad_ring_check.mjs OUT N BAD: tests/cf/bad_ring.sh's verdict over
// follow_host.mjs's output (its JSON, then its summary line).
import fs from 'node:fs';
const t = fs.readFileSync(process.argv[2], 'utf8');
const j = JSON.parse(t.slice(0, t.lastIndexOf('\n}') + 2));
const s = j.status, n = +process.argv[3], bad = +process.argv[4];
const want = { hdr: 0, body: 0, txroot: 0, senders: 0, exec: 0, gas: 0, rcpt: 0, bloom: 0, state: 0, fin: 1 };
const errs = [];
if (!s) errs.push('no status');
else {
  if (s.bad !== 1 || s.ok !== n - 1) errs.push('ok ' + s.ok + ' bad ' + s.bad + ' (want ' + (n - 1) + ' and 1)');
  if (JSON.stringify(s.bad_fields) !== JSON.stringify(want)) errs.push('bad_fields ' + JSON.stringify(s.bad_fields));
  if (JSON.stringify(s.bad_last) !== JSON.stringify([{ n: bad, f: 'fin=bad' }])) errs.push('bad_last ' + JSON.stringify(s.bad_last));
  if (j.summary.restarts < 2) errs.push('restarts ' + j.summary.restarts);
}
if (errs.length) { console.error('bad_ring: ' + errs.join('; ')); process.exit(1); }
console.log('bad_ring: block ' + bad + ' of ' + n + ' counted bad, bad_fields fin=1, bad_last ' + JSON.stringify(s.bad_last) + ' across ' + j.summary.restarts + ' restarts');
