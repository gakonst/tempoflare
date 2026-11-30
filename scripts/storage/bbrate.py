
import glob,re,statistics as st,sys
res={}
for f in sorted(glob.glob('/data/storage/logs/buildbench-tempolang@*-bloat10gf-*.log.d/blocks')):
    arm=re.search(r'@(\w+)-bloat',f).group(1)
    rows=[]
    for l in open(f):
        if not l.startswith('P '): continue
        m=re.search(r' t=(\d+)',l); w=re.search(r' w=(\d+)',l); pre=re.search(r' pre=(\d+)',l)
        if not w: continue
        rows.append((int(m.group(1)) if m else 0,int(w.group(1)),pre.group(1) if pre else '?'))
    us=[];tx=0;ms=0;npre=0;nfull=0
    for (t0,w0,_),(t1,w1,p1) in zip(rows,rows[1:]):
        if t0>=1000 and t1>=1000:
            us.append((w1-w0)*1000/t1); tx+=t1; ms+=w1-w0; nfull+=1; npre+= (p1=='3')
    res.setdefault(arm,[]).append((st.median(us),tx*1000/ms,nfull,npre))
for a,v in res.items():
    for x in v: print(a,'median_us_per_tx=%.1f'%x[0],'tx_per_s=%.0f'%x[1],'pairs=%d'%x[2],'pre3=%d'%x[3])
    print(a,'MEAN tx/s %.0f sd %.0f'%(st.mean([x[1] for x in v]),st.stdev([x[1] for x in v])), 'us/tx med-of-runs %.1f'%st.mean([x[0] for x in v]))
