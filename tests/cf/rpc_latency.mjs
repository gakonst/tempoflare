// tests/cf/rpc_latency.mjs URL [N]: per method, N single JSON-RPC requests on one
// kept-alive connection: the client's total time (p50, p99) and, from the
// node's server-timing header, the edge's Durable Object call time and how
// many ran while the alarm loop was running; x-tf-source counts (chain,
// edge-cache). Historical cases ask 300 blocks below the head.

const U = process.argv[2], N = Number(process.argv[3] || 15);
const head = Number((await (await fetch(U, {method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'eth_blockNumber',params:[]})})).json()).result);
const hb = '0x' + (head - 300).toString(16);
const T = '0x20c0000000000000000000000000000000000000';
const cases = [['eth_chainId',[]],['eth_blockNumber',[]],['eth_getBlockByNumber',['latest',false]],['eth_getBalance',[T,'latest']],['eth_call',[{to:T,data:'0x18160ddd'},'latest']],
 ['eth_getBlockByNumber@hist',[hb,false]],['eth_call@hist',[{to:T,data:'0x18160ddd'},hb]],['eth_getStorageAt@hist',[T,'0x0',hb]],['eth_getLogs@hist',[{fromBlock:hb,toBlock:hb}]]];
const q=(a,p)=>{const s=[...a].sort((x,y)=>x-y);return +s[Math.min(s.length-1,Math.floor(p*s.length))].toFixed(1);};
const out = {};
for (const [name, params] of cases) {
  const method = name.split('@')[0];
  const tot=[], edo=[], src={}, alarm=[];
  for (let i=0;i<N;i++){
    const t0=performance.now();
    const r = await fetch(U,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:i,method,params})});
    await r.text(); tot.push(performance.now()-t0);
    const st = r.headers.get('server-timing')||''; const m = /do;dur=(\d+)/.exec(st); if (m) edo.push(+m[1]);
    const a=/alarm(\d)/.exec(st); if(a) alarm.push(+a[1]);
    const s=r.headers.get('x-tf-source')||'?'; src[s]=(src[s]||0)+1;
  }
  out[name]={total_p50:q(tot,.5),total_p99:q(tot,.99),do_p50:edo.length?q(edo,.5):null,do_p99:edo.length?q(edo,.99):null,in_alarm:alarm.reduce((a,b)=>a+b,0)+'/'+alarm.length,src};
}
console.log(JSON.stringify(out,null,0));
