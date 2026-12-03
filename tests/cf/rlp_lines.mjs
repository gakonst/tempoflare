// tests/cf/rlp_lines.mjs FILE: concatenated block RLPs (the file tempo import
// reads, scripts/node-replay/fetch.sh) as the follower's "R <hex>" lines,
// which feed the JSON-RPC's block store (a Y line imports without it).
import { readFileSync } from 'node:fs';
const b = readFileSync(process.argv[2]);
let o = 0;
const out = [];
while (o < b.length) {
  const t = b[o];
  if (t < 0xf8 || t > 0xff) throw new Error('rlp_lines: not a long list at ' + o);
  const ll = t - 0xf7;
  let n = 0;
  for (let i = 0; i < ll; i++) n = n * 256 + b[o + 1 + i];
  const e = o + 1 + ll + n;
  out.push('R ' + b.subarray(o, e).toString('hex'));
  o = e;
}
process.stdout.write(out.join('\n') + '\n');
