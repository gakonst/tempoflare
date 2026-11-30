#!/usr/bin/env python3
# pm_table.py: one row per run tag from $R/<tag>.jsonl (load.sh) + <tag>.vf.json (vf_sum.py), plus Rust replay results
import json, glob, os, statistics as st, sys
R='/data/storage/results'; RR='/data/storage/rr'
rows=[]
for f in sorted(glob.glob(R+'/*.vf.json')):
    tag=os.path.basename(f)[:-8]
    try: v=json.load(open(f))
    except Exception as e: rows.append({'tag':tag,'err':str(e)}); continue
    m={}
    if os.path.exists(R+'/'+tag+'.jsonl'):
        for l in open(R+'/'+tag+'.jsonl'):
            try: d=json.loads(l)
            except: continue
            m[d['axis']+'.'+d['metric']]=d['value']
    c=v.get('cold',{})
    rr=None
    p=RR+'/'+tag+'/result.json'
    if os.path.exists(p):
        try:
            j=json.load(open(p)); rr='%s/%s %s'%(j.get('accepted'),j.get('blocks'),'all_ok' if j.get('all_ok') else 'FIRST_BAD %s %s'%(j.get('first_bad'),j.get('field')))
        except Exception as e: rr='?'
    sent=m.get('load_cold.sent'); inc=c.get('all_txs_in_phase_blocks')
    rows.append({'tag':tag,'load_sum_tps':m.get('load_cold.tps'),'busy_tps':c.get('busy_tps'),'offered_tps':m.get('load_cold.offered_tps'),'sent':sent,
      'chain_txs':inc,'incl_over_sent':round(inc/sent,4) if sent and inc else None,
      'cpu_us_tx_window':c.get('harness_cpu_us_per_tx'),'cpu_us_tx_busy':c.get('node_cpu_us_per_tx'),'cores_busy':c.get('node_cores_busy'),
      'block_p50_ms':m.get('load_cold.block_p50_ms'),'block_p99_ms':m.get('load_cold.block_p99_ms'),'busy_p50':c.get('busy_block_p50_ms'),'busy_p99':c.get('busy_block_p99_ms'),
      'mgas_s':m.get('load_cold.mgas_s'),'cg_peak_GB':round((m.get('load.cgroup_peak_bytes') or 0)/1e9,2),'oom':m.get('load.oom'),'send_failed':m.get('load_cold.send_failed'),
      'funding_failures':m.get('load_cold.funding_failures'),'pipes_died':m.get('load_cold.pipes_died'),'commit':m.get('load.commit') or None,'rr':rr})
json.dump(rows, open(R+'/pm_table.json','w'), indent=1)
def grp(t):
    p=t.split('-'); return (p[0], p[-1]) if len(p)>=3 else (t,'')
g={}
for r in rows:
    if r['tag'].startswith(('pm1-','pmr-')): g.setdefault(grp(r['tag']),[]).append(r)
print('| tag | load_sum tps | busy tps | offered | incl/sent | cpu us/tx (window) | p50/p99 ms | cgroup peak GB | oom | Rust replay |')
print('|---|---|---|---|---|---|---|---|---|---|')
for r in rows:
    print('| %s | %s | %s | %s | %s | %s | %s/%s | %s | %s | %s |'%(r['tag'],r.get('load_sum_tps'),r.get('busy_tps'),r.get('offered_tps'),r.get('incl_over_sent'),r.get('cpu_us_tx_window'),r.get('block_p50_ms'),r.get('block_p99_ms'),r.get('cg_peak_GB'),r.get('oom'),r.get('rr')))
print()
print('| budget | arm | n | load_sum tps median (min-max) | busy tps median | cpu us/tx median | p50/p99 median | cg peak max GB |')
print('|---|---|---|---|---|---|---|---|')
for (b,a),rs in sorted(g.items()):
    def md(k):
        xs=[float(r[k]) for r in rs if r.get(k) is not None]
        return (round(st.median(xs),1), round(min(xs),1), round(max(xs),1)) if xs else (None,None,None)
    t=md('load_sum_tps'); bt=md('busy_tps'); cu=md('cpu_us_tx_window'); p5=md('block_p50_ms'); p9=md('block_p99_ms')
    print('| %s | %s | %d | %s (%s-%s) | %s | %s | %s/%s | %s |'%('24G CPUS=0-7' if b=='pm1' else 'REF 0-7,16-23 60G',a,len(rs),t[0],t[1],t[2],bt[0],cu[0],p5[0],p9[0],max((r['cg_peak_GB'] for r in rs),default=None)))
