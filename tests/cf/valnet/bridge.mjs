// tests/cf/valnet/bridge.mjs URL [--listen PORT] [--token FILE] [--pool N]:
// the tunnel between TCP peers and the Validator DO. Each TCP connection
// accepted on 127.0.0.1:PORT (the validator's registered consensus address,
// 8600 for tests/cf/valnet/run.sh's slot 6) is carried by one WebSocket to
// URL/_tf/val/conn (x-tf-admin from FILE, default ~/.tempoflare-admin-token),
// bytes piped both ways, either side's close closing the other. N WebSockets
// (default 2) are kept open ahead: opening one to a Durable Object takes
// about 0.9 s, longer than a dialing validator waits for the handshake's
// answer (net/peers.tl NP_CONN_MS, 1 s); the host opens a connection in the
// core only at its first bytes. It carries bytes only: the handshake
// (SAKE), the records (CUPS) and the keys are the core's, inside the
// Durable Object. Prints a line per connection and a count line every 10 s.
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';

const args = process.argv.slice(2);
const base = args[0].replace(/\/$/, '');
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const port = Number(opt('--listen', '8600'));
const poolN = Number(opt('--pool', '2'));
const token = fs.readFileSync(opt('--token', os.homedir() + '/.tempoflare-admin-token'), 'utf8').trim();
const wsUrl = base.replace(/^http/, 'ws') + '/_tf/val/conn';
let open = 0, total = 0, bin = 0, bout = 0, fails = 0, cold = 0;
const opens = [];
const pool = [];
function dial() {
  const t0 = Date.now();
  const ws = new WebSocket(wsUrl, { headers: { 'x-tf-admin': token } });
  ws.binaryType = 'arraybuffer';
  ws.ready = new Promise((res) => {
    ws.onopen = () => { opens.push(Date.now() - t0); res(true); };
    ws.onerror = () => { fails++; res(false); };
  });
  return ws;
}
function refill() { while (pool.length < poolN) pool.push(dial()); }
function take() {
  for (let i = 0; i < pool.length; i++) if (pool[i].readyState === 1) { const w = pool.splice(i, 1)[0]; refill(); return w; }
  cold++;
  refill();
  return dial();
}
const srv = net.createServer((s) => {
  total++;
  s.setNoDelay(true);
  const id = total;
  const q = [];
  const ws = take();
  const warm = ws.readyState === 1;
  const flush = () => { open++; console.log('bridge: conn ' + id + (warm ? ' warm' : ' cold')); for (const b of q) ws.send(b); q.length = 0; };
  if (warm) flush(); else ws.ready.then((ok) => { if (ok) flush(); else s.destroy(); });
  ws.onmessage = (e) => { const b = Buffer.from(e.data); bin += b.length; s.write(b); };
  ws.onclose = (e) => { open = Math.max(0, open - 1); console.log('bridge: conn ' + id + ' ws closed ' + e.code); s.destroy(); };
  s.on('data', (d) => { bout += d.length; if (ws.readyState === 1) ws.send(d); else q.push(Buffer.from(d)); });
  s.on('close', () => { try { ws.close(); } catch {} });
  s.on('error', () => {});
});
refill();
srv.listen(port, '127.0.0.1', () => console.log('bridge: 127.0.0.1:' + port + ' -> ' + wsUrl));
setInterval(() => {
  const o = [...opens].sort((x, y) => x - y);
  console.log('bridge: open ' + open + ' total ' + total + ' cold ' + cold + ' fails ' + fails + ' bytes to_do ' + bout + ' from_do ' + bin + ' ws_open_ms p50 ' + (o[Math.floor(o.length / 2)] ?? '-') + ' max ' + (o[o.length - 1] ?? '-'));
}, 10000);
