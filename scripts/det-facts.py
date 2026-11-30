#!/usr/bin/env python3
# det-facts.py PROGRAM FN...: for each FN, the determinism reach tl0c/det.tl checks
# (direct calls, stopping at world seams and @nondeterministic escapes) and what it
# depends on: the seams it reaches by capability, escapes, indirect calls (call2),
# and the globals the reach reads and writes. PROGRAM is a build input (files
# joined by 0x1c, as KEEP_SRC= writes it). It reads the source lexically, not
# the checker, so it is a listing; the checker is what proves the reach clean.
import sys, re
src = open(sys.argv[1], encoding='latin1').read()
# strip comments and strings
src = re.sub(r'//[^\n]*', '', src)
src = re.sub(r'"(?:[^"\\]|\\.)*"', '""', src)
fns = {}      # name -> (attrs text, body)
gvars = set()
seams = {}    # name -> cap
esc = set()
for m in re.finditer(r'world\s+\w+\s*\{(.*?)\}', src, re.S):
    for cl in m.group(1).split(';'):
        if ':' not in cl: continue
        cap, names = cl.split(':', 1)
        for n in names.split(','):
            n = n.strip()
            if n: seams.setdefault(n, cap.strip())
for m in re.finditer(r'^var\s+(\w+)', src, re.M): gvars.add(m.group(1))
for m in re.finditer(r'^[ \t]*@?[^\n]*?\bvar\s+(\w+)\s*:', src, re.M): gvars.add(m.group(1))
# functions: find "fn NAME(" at line start (after attributes), then the body by brace matching
for m in re.finditer(r'^((?:@[^\n]*?\s)?)\s*fn\s+(\w+)\s*\(', src, re.M):
    name = m.group(2); attrs = m.group(1)
    i = src.find('{', m.end())
    d = 0; j = i
    while j < len(src):
        c = src[j]
        if c == '{': d += 1
        elif c == '}':
            d -= 1
            if d == 0: break
        j += 1
    # attributes may be on previous lines
    k = m.start(); pre = src[max(0, k-600):k]
    lastblank = pre.rfind('\n\n'); pre = pre[lastblank+2:] if lastblank >= 0 else pre
    full_attrs = pre + attrs
    if name not in fns:
        fns[name] = (full_attrs, src[i:j+1], src[m.end():i])
        if re.search(r'@nondeterministic\s*\(', full_attrs + attrs) and 'fn ' not in (full_attrs.split('@nondeterministic')[-1]): esc.add(name)
callre = re.compile(r'\b(\w+)\s*\(')
idre = re.compile(r'\b([A-Za-z_]\w*)\b(\s*(?:\[[^\]]*\])?\s*=(?!=))?')
for root in sys.argv[2:]:
    if root not in fns: print(root, 'not defined'); continue
    seen = set([root]); q = [root]; hit_seam = {}; hit_esc = set(); c2 = 0; rd = set(); wr = set()
    while q:
        f = q.pop()
        body = fns[f][1]
        for cm in callre.finditer(body):
            g = cm.group(1)
            if g == 'call2': c2 += 1
            if g not in fns: continue
            if g in seams: hit_seam.setdefault(seams[g], set()).add(g); continue
            if g in esc: hit_esc.add(g); continue
            if g not in seen: seen.add(g); q.append(g)
        for im in idre.finditer(body):
            n = im.group(1)
            if n in gvars:
                (wr if im.group(2) else rd).add(n)
    print('== %s: reach %d functions; seams %s; escapes %s; call2 sites %d; globals read %d, written %d' % (
        root, len(seen), {k: sorted(v) for k, v in hit_seam.items()} or 'none', sorted(hit_esc) or 'none', c2, len(rd), len(wr)))
    print('   writes:', ' '.join(sorted(wr))[:1500])
