#!/usr/bin/env python3
# xp_sum.py LOG...: xe's XP lines over a run: hot vs general transactions (x3_hot, x3_gen), slow, and the x3_why / xe_why reasons
import sys, collections
for f in sys.argv[1:]:
    hot = gen = slow = n = blocks = 0; why = collections.Counter(); xwhy = collections.Counter()
    for l in open(f, errors='replace'):
        if not l.startswith('XP '): continue
        kv = dict(t.split('=', 1) for t in l.split()[3:] if '=' in t)
        blocks += 1
        hot += int(kv.get('x3_hot', 0)); gen += int(kv.get('x3_gen', 0)); slow += int(kv.get('slow', 0)); n += int(kv.get('n', 0))
        for k, c in ((kv.get('x3_why', '-'), why), (kv.get('xe_why', '-'), xwhy)):
            if k != '-':
                for p in k.split(','):
                    if ':' in p: a, b = p.split(':', 1); c[a] += int(b)
    tot = hot + gen
    print(f, 'blocks', blocks, 'n', n, 'x3_hot', hot, 'x3_gen', gen, 'hot_share', round(hot / tot, 4) if tot else None, 'slow', slow, 'x3_why', dict(why), 'xe_why', dict(xwhy))
