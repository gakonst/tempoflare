import json,sys,re,collections
for d in sys.argv[1:]:
  r=json.load(open(d+'/results/baseline-1/txgen-report.json'))
  g=collections.defaultdict(list)
  for m in r['receipt_metrics']:
    inp=(m['labels'].get('input') or '')
    k=re.sub(r'_\d+$','',inp)
    if k.startswith('vault') or k.startswith('zone'):
      gu=m['gas_used']; g[k].append((gu['count'],gu['min'],gu['p50'],gu.get('p99',0)))
  print(d)
  for k,v in g.items():
    n=sum(x[0] for x in v); mins=sorted(set(x[1] for x in v))[:4]; p50=collections.Counter(x[2] for x in v).most_common(3); mx=max(x[3] for x in v)
    print(' ',k,'n',n,'min',mins,'p50 common',p50,'max',mx)
