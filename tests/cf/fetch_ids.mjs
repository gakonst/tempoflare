// tests/cf/fetch_ids.mjs FROM TO OUT [RPC]: the boundary blocks of epochs
// FROM .. TO - 1 (block (e + 1) * 21600 - 1, whose extra data holds epoch
// e + 1's DKG outcome) and their finalization certificates, as the block
// ingest's identity walk asks for them (eth_getBlockByNumber(b, false),
// consensus_getFinalization({height: b})), recorded in follow_host.mjs's
// --record format for its --replay (tests/cf/ingest_id.sh). The
// certificate answers keep epoch, view, digest and certificate (their
// "block" is dropped: the ingest reads only the certificate). Only those
// two methods are called. Node built-ins only.
import fs from 'node:fs';
import zlib from 'node:zlib';

const [from, to, out, rpc0] = process.argv.slice(2);
const rpc = rpc0 || 'https://rpc.tempo.xyz';
if (!from || !to || !out) { console.error('usage: fetch_ids.mjs FROM TO OUT [RPC]'); process.exit(2); }
const EPOCH = 21600;
const bufs = [];
let n = 0;
for (let e = +from; e < +to; e += 16) {
  const req = [];
  for (let k = 0; k < 16 && e + k < +to; k++) {
    const b = (e + k + 1) * EPOCH - 1;
    req.push({ jsonrpc: '2.0', id: 2 * k, method: 'eth_getBlockByNumber', params: ['0x' + b.toString(16), false] });
    req.push({ jsonrpc: '2.0', id: 2 * k + 1, method: 'consensus_getFinalization', params: [{ height: b }] });
  }
  let resp;
  for (let t = 0; ; t++) {
    const r = await fetch(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(req) });
    if (r.status === 200) { resp = await r.json(); break; }
    if (t >= 5) throw new Error('status ' + r.status);
    await new Promise((s) => setTimeout(s, 2000 * (t + 1)));
  }
  for (const a of resp) {
    if (a.result == null) throw new Error('no answer for ' + JSON.stringify(req.find((q) => q.id === a.id)));
    if (a.result.certificate !== undefined) { const { epoch, view, digest, certificate } = a.result; a.result = { epoch, view, digest, certificate }; }
  }
  const key = Buffer.from(rpc + '\n' + JSON.stringify(req));
  const body = Buffer.from(JSON.stringify(resp));
  const url = Buffer.from(rpc);
  const ev = Buffer.alloc(8 + url.length + body.length);
  ev.writeUInt32LE(200, 0); ev.writeUInt32LE(url.length, 4); url.copy(ev, 8); body.copy(ev, 8 + url.length);
  const h1 = Buffer.alloc(4); h1.writeUInt32LE(key.length);
  const h2 = Buffer.alloc(4); h2.writeUInt32LE(ev.length);
  bufs.push(h1, key, h2, ev);
  n += req.length / 2;
}
const all = Buffer.concat(bufs);
fs.writeFileSync(out, out.endsWith('.gz') ? zlib.gzipSync(all, { level: 9 }) : all);
console.log('fetch_ids: ' + n + ' boundary blocks of epochs ' + from + '..' + (+to - 1) + ' into ' + out + ' (' + fs.statSync(out).size + ' bytes)');
