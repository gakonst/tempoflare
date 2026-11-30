#!/usr/bin/env python3
import json, re, statistics, sys
rows=[json.loads(l) for l in open(sys.argv[1])]
def group(r):
    n=r['run']; arm='disk3' if 'disk3' in n else 'rust'
    pre=n.split('-')[0]
    if pre=='smoke': h='smoke(old harness, us-east-1)'
    elif re.match(r'r[0-9]$',pre): h='A: old harness tempolang-bench-test, us-east-1, tip20'
    elif re.match(r't[0-9]$',pre): h='B: tuned verify/aws-tuned, us-east-1, tip20'
    elif re.match(r'w[0-9]$',pre): h='C: tuned verify/aws-tuned, us-west-2, tip20'
    elif pre.startswith('pmw'): h='D: tuned, us-west-2, public-mix 80k offered'
    elif pre.startswith('pm6k'): h='E: tuned, us-west-2, public-mix 6k offered'
    elif pre.startswith('hl'): h='F: raised load'
    else: h=pre
    return (h,arm)
G={}
for r in rows: G.setdefault(group(r),[]).append(r)
keys=['included_tps','mgas_per_s','sent_per_s','accepted_per_s','refused','incl_p50_ms','incl_p99_ms','block_p50_ms','tx_per_block','rpc_p99_ms']
out={}
for g,rs in sorted(G.items()):
    d={'phases':len(rs),'runs':sorted({r['run'] for r in rs})}
    for k in keys:
        v=[r[k] for r in rs if r.get(k) is not None]
        if v: d[k]={'median':statistics.median(v),'min':min(v),'max':max(v)}
    d['all_4_validators_agree_every_height']=all(r.get('chain_disagree')==0 and r.get('chain_validators')==4 for r in rs)
    out[' | '.join(g)]=d
print(json.dumps(out,indent=1))
