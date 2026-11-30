#!/usr/bin/env python3
"""Block delivery per phase of an AWS netbench run with TL_RX3=1: joins each
receiver's rx3 line (first bytes read, read time, wait to handle) with the
proposer's P line (w = send done, send_us): send start -> first bytes, split by
whether the receiver is the next block's proposer.

  python3 scripts/netbench/rx3.py <gh run download dir>
"""
import json,re,sys,statistics as st,bisect
run=sys.argv[1]; R=f'{run}/tempo-bench-e2e-multi-region-results'
for ph,name in ((1,'baseline-1'),(2,'feature-1')):
    d=json.load(open(f'{R}/{name}/txgen-report.json')); m=d['metadata']
    t0=int(m['measurement_start_unix_ms']); t1=int(m['measurement_end_unix_ms'])
    P=[]; RX={}
    for v in range(4):
        p=0
        for line in open(f'{R}/cloud-artifacts/us-east-1/validator-{v}/tempo-node.log',errors='replace'):
            if 'Started tempo-node.service' in line: p+=1
            if p!=ph: continue
            i=line.find(']: '); s=line[i+3:]
            if s.startswith('P ') and ' t=' in s:
                kv=dict(x.split('=',1) for x in s.split()[4:] if '=' in x)
                P.append((int(kv['w']),v,int(kv['t']),int(kv.get('send_us',0)),int(s.split()[2])))
            mm=re.search(r'rx3 from=(\d+) bytes=(\d+) first=(\d+) rd_us=(\d+) q_us=(\d+)',s)
            if mm: RX.setdefault(v,[]).append(tuple(int(x) for x in mm.groups()))
    P.sort(); W=[x[0] for x in P]
    lat=[];rd=[];q=[];big=[];latL=[];latO=[]
    for v,L in RX.items():
        for frm,b,first,r,qq in L:
            if not (t0<=first<=t1) or b<100000: continue
            k=bisect.bisect_left(W,first)
            cands=[P[j] for j in (k-2,k-1,k,k+1) if 0<=j<len(P) and P[j][1]!=v]
            if not cands: continue
            w,pv,t,su,num=min(cands,key=lambda x:abs(x[0]-first))
            if abs(first-w)>200: continue
            nxt=[x for x in P if x[4]==num+1]
            isnl = bool(nxt) and nxt[0][1]==v
            (latL if isnl else latO).append(first-(w-su/1000))
            lat.append(first-(w-su/1000)); rd.append(r/1000); q.append(qq/1000); big.append(b)
    def s(x): x=sorted(x); return f"mean {st.mean(x):.1f} p50 {x[len(x)//2]:.1f} p90 {x[int(.9*len(x))]:.1f} max {x[-1]:.1f}"
    print(name,'blocks seen',len(lat),'mean bytes',int(st.mean(big)))
    print('  send start -> first bytes read (ms):',s(lat))
    print('  next leader: send start -> first bytes:',s(latL) if latL else None,'n',len(latL))
    print('  others     : send start -> first bytes:',s(latO) if latO else None,'n',len(latO))
    print('  reading the record (ms):',s(rd))
    print('  read done -> handled (ms):',s(q))
    print('  proposer send_us (ms):', s([x[3]/1000 for x in P if t0<=x[0]<=t1]))
