import json,sys,re,collections
for d in sys.argv[1:]:
  for ph in ['baseline-1','feature-1']:
    try: r=json.load(open(f'{d}/results/{ph}/txgen-report.json'))
    except Exception: continue
    c=collections.Counter()
    for k in r['block_composition']['summary']['kinds']:
      n=re.sub(r'_\d+$','',k['input'] or 'setup/none'); c[n]+=k['tx_count']
    tot=sum(c.values()); print(d.split('/')[-1],ph,tot,{k:round(100*v/tot,2) for k,v in sorted(c.items())})
