#!/usr/bin/env python3
"""tests/hillclimb/facts_fuzz.py: fuzz tlc facts and the facts clauses.

Three checks, each over a list of tl-ledger programs (docs/HILLCLIMB.md,
"Implemented: facts"):

  roundtrip  every op's facts as tlc facts prints them, spliced back into
             the program as its facts clauses: tlc check accepts it.
  mutants    each fact of each op weakened one way at a time (a footprint
             cell dropped, the depth lowered, a class lowered, a window
             dropped, changed or added, a cost component lowered, a width
             narrowed): tlc check rejects every one with error[facts] on
             that op. A survivor is a claim the verifier does not check.
  commute    the semantic check of the algebra: for op pairs whose facts
             say they commute (on every state both touch, both are delta or
             guard-only reads, or neither writes it), random reachable
             states (the interpreter's own generator, tlc run g) and random
             arguments: when A;B and B;A both complete, their final states
             are equal. Pairs the facts do not clear are run too, and
             counted when the orders differ: the oracle's own control.
  garble     random edits inside a program's facts clauses (bytes cut,
             duplicated or replaced, fact words, cells and numbers
             inserted): tlc check exits 0 or 1, never on a signal, and
             every diagnostic line has a kind (error[...]).

usage: python3 -I tests/hillclimb/facts_fuzz.py TLC [--seed S] [--trials N]
       [--only roundtrip,mutants,commute,garble] PROGRAM...
Exits 1 on a roundtrip failure, a surviving mutant or a commutation
counterexample. Outside the build: it only runs TLC.
"""
import os, random, re, subprocess, sys, tempfile

BQ = chr(96)

def run(args, inp=None):
    r = subprocess.run(args, input=inp, capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr

def facts_text(tlc, prog):
    code, out, err = run([tlc, 'facts', prog])
    if code != 0:
        raise SystemExit('facts: %s rejected: %s' % (prog, (out + err)[-400:]))
    return out

def facts_of(text):
    ops = []
    for m in re.finditer(r'^op (\w+) facts \{\n(.*?)^\}\n', text, re.M | re.S):
        lines = [l.strip() for l in m.group(2).splitlines() if l.strip() and not l.strip().startswith('//')]
        ops.append((m.group(1), lines, '// incomplete' in m.group(2)))
    return ops

def strip_comments(s):
    return re.sub(r'//[^\n]*', lambda m: ' ' * len(m.group(0)), s)

def params_end(src, name):
    """The offset just past op name's parameter list (a facts clause goes there)."""
    plain = strip_comments(src)
    m = re.search(r'^op %s\(' % re.escape(name), plain, re.M)
    i = m.end()
    depth = 1
    while depth:
        depth += {'(': 1, ')': -1}.get(plain[i], 0)
        i += 1
    return i

def splice(src, clauses):
    """src with every op's facts clause replaced by clauses[name]."""
    src = re.sub(r'\n[ \t]*facts \{[^{}]*\n[ \t]*\}(?=[ \t]*\n| \{)', '', src)
    for name, lines in clauses.items():
        j = params_end(src, name)
        block = '\n    facts {\n' + ''.join('        %s\n' % l for l in lines) + '    }'
        src = src[:j] + block + src[j:]
    return src

def check(tlc, text, tmp):
    p = os.path.join(tmp, 'p.tl')
    open(p, 'w').write(text)
    return run([tlc, 'check', p])

LOWER = {'exact': 'order', 'order': 'delta', 'delta': 'read'}

def mutants(line):
    """Weakened versions of one fact line, each a claim the op breaks."""
    out = []
    m = re.match(r'footprint depth (\S+?)(?:: (.*))?;$', line)
    if m:
        d, cells = m.group(1), (m.group(2) or '')
        cells = [c for c in re.split(r', (?![^\[]*\])', cells) if c]
        if d == 'unbounded':
            out.append(line.replace('depth unbounded', 'depth 999', 1))
        elif int(d) > 0:
            out.append(line.replace('depth %s' % d, 'depth %d' % (int(d) - 1), 1))
        for i in range(len(cells)):
            rest = cells[:i] + cells[i + 1:]
            out.append('footprint depth %s%s;' % (d, (': ' + ', '.join(rest)) if rest else ''))
        return out
    m = re.match(r'algebra (\S+) (read|delta|order|exact)(.*);$', line)
    if m:
        cell, cls, wins = m.group(1), m.group(2), m.group(3)
        ws = re.findall(r'(?:^|,) (window|cap) ([^,]*)', wins)
        if cls in LOWER:
            low = LOWER[cls]
            out.append('algebra %s %s%s;' % (cell, low, wins if low == 'delta' else ''))
        if cls == 'delta':
            for i in range(len(ws)):
                out.append('algebra %s delta%s;' % (cell, ','.join(' %s %s' % w for j, w in enumerate(ws) if j != i)))
            out.append('algebra %s delta%s%s window 7;' % (cell, wins, ',' if ws else ''))
        if cls in ('delta', 'read'):
            for i in range(len(ws)):
                out.append('algebra %s %s%s;' % (cell, cls, ','.join(' %s %s' % ((w[0], w[1] + ' + 1') if j == i else w) for j, w in enumerate(ws))))
        return out
    m = re.match(r'cost (.*);$', line)
    if m:
        parts = re.findall(r'(sload|sstore|keccak) (\d+)', m.group(1))
        for i, (k, n) in enumerate(parts):
            if int(n) > 0:
                out.append('cost %s;' % ', '.join('%s %s' % (kk, int(nn) - 1 if j == i else nn) for j, (kk, nn) in enumerate(parts)))
        return out
    m = re.match(r'width (\S+) u(\d+);$', line)
    if m and int(m.group(2)) > 64:
        out.append('width %s u%d;' % (m.group(1), 64 if m.group(2) == '128' else 128))
    return out

def roundtrip_and_mutants(tlc, prog, do_mut, tmp, stats):
    src = open(prog).read()
    ops = facts_of(facts_text(tlc, prog))
    clauses = {name: lines for name, lines, inc in ops if not inc}
    base = splice(src, clauses)
    code, out, err = check(tlc, base, tmp)
    if code != 0:
        print('FAIL roundtrip %s: %s' % (prog, (out + err)[-600:]))
        stats['fail'] += 1
        return
    stats['roundtrip'] += 1
    print('PASS roundtrip %s (%d ops)' % (prog, len(clauses)), flush=True)
    if not do_mut:
        return
    killed = survived = 0
    for name, lines in clauses.items():
        for i, line in enumerate(lines):
            for mline in mutants(line):
                c2 = dict(clauses)
                c2[name] = lines[:i] + [mline] + lines[i + 1:]
                code, out, err = check(tlc, splice(src, c2), tmp)
                if code != 0 and ('error[facts]: op %s%s%s' % (BQ, name, BQ)) in err:
                    killed += 1
                else:
                    survived += 1
                    print('SURVIVED %s %s: %s  (was: %s)' % (prog, name, mline, line))
    stats['killed'] += killed
    stats['survived'] += survived
    print('%s mutants %s: %d killed, %d survived' % ('PASS' if not survived else 'FAIL', prog, killed, survived), flush=True)

# ---- commute: the interpreter as the oracle ----

def sigs(src):
    out = []
    for m in re.finditer(r'^op (\w+)\(([^)]*)\)', strip_comments(src), re.M):
        ps = []
        for p in m.group(2).split(','):
            if p.strip():
                n, t = [x.strip() for x in p.split(':')]
                ps.append((n, t))
        out.append((m.group(1), ps))
    return out

def consts(src):
    return [int(v, 0) for v in re.findall(r'^const \w+: (?:bytes32|u64|u256|address) = (0x[0-9a-fA-F]+|\d+);', src, re.M)]

def limbs(v):
    return ' '.join(str((v >> (64 * i)) & (2 ** 64 - 1)) for i in range(4))

def arg(rng, t, cs):
    if t == 'address':
        return rng.choice([1, 2, 3, 4, 0x20c0000000000000000000000000000000000001])
    if t == 'bytes32':
        return rng.choice([0, 1, 2] + cs)
    if t == 'u64':
        return rng.choice([0, 1, 2, 3, 5, rng.randrange(2 ** 64)])
    big = [0, 1, 2, 3, 10, 1000, 10 ** 6, 10 ** 18, 2 ** 64 - 1, 2 ** 128 - 1, 2 ** 256 - 1]
    v = rng.choice(big + [rng.randrange(1, 10 ** 6)] * 4)
    if t == 'u128':
        v &= 2 ** 128 - 1
    return v

def classes(lines):
    cl = {}
    for l in lines:
        m = re.match(r'algebra ([A-Za-z_0-9]+)\S* (read|delta|order|exact)(.*);$', l)
        if m:
            k = {'read': 'W' if m.group(3) else 'R', 'delta': 'D', 'order': 'O', 'exact': 'E'}[m.group(2)]
            cl.setdefault(m.group(1), set()).add(k)
    return cl

def cleared(ca, cb):
    for s in set(ca) & set(cb):
        a, b = ca[s], cb[s]
        if a | b <= {'D', 'W'}:
            continue
        if a | b <= {'R', 'W'}:
            continue
        return False
    return True

def interp(tlc, prog, cmds):
    code, out, err = run([tlc, 'run', prog], cmds)
    return out.splitlines()

def commute(tlc, prog, rng, trials, stats):
    src = open(prog).read()
    text = facts_text(tlc, prog)
    ops = facts_of(text)
    ghosts = set(re.findall(r'// ghost \(a word of the module, not storage\): (\w+)', text))
    states = [m.group(1) for m in re.finditer(r'^(?:state|extern) (\w+)', strip_comments(src), re.M)]
    gidx = {i for i, s in enumerate(states) if s in ghosts}
    sg = sigs(src)
    cs = consts(src)
    cl = {name: classes(lines) for name, lines, inc in ops}
    usable = [i for i, (n, ps) in enumerate(sg) if all('[' not in t for _, t in ps)]
    agree = ok_both = diff_ctrl = ctrl = 0
    for trial in range(trials):
        # a reachable state: the interpreter's random ops from empty
        out = interp(tlc, prog, 'g %d %d\nd\n' % (rng.randrange(2 ** 32), rng.choice([5, 20, 60])))
        cells = [l[5:] for l in out if l.startswith('cell ')]
        setup = 'r\n' + ''.join('x %s\n' % c for c in cells)
        cmds = ''
        pairs = []
        for _ in range(32):
            a, b = rng.choice(usable), rng.choice(usable)
            na, pa = sg[a]
            nb, pb = sg[b]
            oa = 'o %d %s\n' % (a, ' '.join(limbs(arg(rng, t, cs)) for _, t in pa))
            ob = 'o %d %s\n' % (b, ' '.join(limbs(arg(rng, t, cs)) for _, t in pb))
            cmds += setup + oa + ob + 'd\n' + setup + ob + oa + 'd\n'
            pairs.append((na, nb, cleared(cl[na], cl[nb]), oa, ob))
        out = interp(tlc, prog, cmds)
        k = 0
        for na, nb, ok, oa, ob in pairs:
            res = []
            for _ in range(2):
                o1, o2 = out[k], out[k + 1]
                k += 2
                dump = []
                while out[k] != 'end':
                    f = out[k].split()
                    if int(f[1]) not in gidx:
                        dump.append(out[k])
                    k += 1
                k += 1
                res.append((o1.startswith('ok'), o2.startswith('ok'), sorted(dump)))
            (a1, b1, d1), (b2, a2, d2) = res
            if not (a1 and b1 and a2 and b2):
                continue
            if ok:
                ok_both += 1
                if d1 == d2:
                    agree += 1
                else:
                    stats['fail'] += 1
                    print('FAIL commute %s: %s;%s and %s;%s differ:\n  %s  %s' % (prog, na, nb, nb, na, oa.strip(), ob.strip()))
            else:
                ctrl += 1
                diff_ctrl += d1 != d2
    stats['commute'] += agree
    print('%s commute %s: %d pairs the facts clear commuted in both orders (of %d run), %d of %d other pairs differed' % (
        'PASS' if agree == ok_both else 'FAIL', prog, agree, ok_both, diff_ctrl, ctrl), flush=True)

WORDS = ['footprint', 'depth', 'unbounded', 'algebra', 'read', 'delta', 'order', 'exact', 'window', 'cap',
         'cost', 'sload', 'sstore', 'keccak', 'width', 'u64', 'u128', 'u256', 'max_u256', ';', ',', ':', '[', ']',
         '{', '}', '(', ')', '+', '-', '*', '0', '1', '99999999999999999999999999', 'balance', 'balance[from]',
         'balance[balance[from]]', 'x', 'facts', '//', chr(10)]

def garble(tlc, prog, rng, trials, tmp, stats):
    src = open(prog).read()
    spans = [(m.start(), m.end()) for m in re.finditer(r'facts {[^{}]*}', src)]
    if not spans:
        print('SKIP garble %s: no facts clause' % prog)
        return
    bad = 0
    for _ in range(trials):
        s = src
        a, b = rng.choice(spans)
        for _ in range(rng.randint(1, 4)):
            i = rng.randrange(a, b)
            j = min(b, i + rng.randint(0, 12))
            k = rng.randrange(4)
            if k == 0:
                s = s[:i] + s[j:]
            elif k == 1:
                s = s[:i] + s[i:j] + s[i:j] + s[j:]
            elif k == 2:
                s = s[:i] + ' ' + rng.choice(WORDS) + ' ' + s[i:]
            else:
                s = s[:i] + chr(rng.randrange(32, 127)) + s[i + 1:]
        p = os.path.join(tmp, 'g.tl')
        open(p, 'w').write(s)
        try:
            r = subprocess.run([tlc, 'check', p], capture_output=True, text=True, timeout=120)
        except subprocess.TimeoutExpired:
            bad += 1
            print('FAIL garble %s: timeout' % prog)
            continue
        ok = r.returncode in (0, 1)
        for line in (r.stdout + r.stderr).splitlines():
            if ': error' in line and not re.search(r': error\[[a-z_]+\]: \S', line):
                ok = False
        if not ok:
            bad += 1
            open(os.path.join(tmp, 'fail-%d.tl' % bad), 'w').write(s)
            print('FAIL garble %s: exit %d: %s' % (prog, r.returncode, (r.stdout + r.stderr)[-300:]))
    stats['fail'] += bad
    stats['garble'] += trials - bad
    print('%s garble %s: %d of %d edited programs exited 0 or 1 with kinds' % ('PASS' if not bad else 'FAIL', prog, trials - bad, trials), flush=True)

def main(argv):
    seed, trials, only, progs, tlc = 1, 20, 'roundtrip,mutants,commute,garble', [], None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == '--seed':
            seed = int(argv[i + 1], 0); i += 2; continue
        if a == '--trials':
            trials = int(argv[i + 1]); i += 2; continue
        if a == '--only':
            only = argv[i + 1]; i += 2; continue
        if tlc is None:
            tlc = os.path.abspath(a)
        else:
            progs.append(a)
        i += 1
    rng = random.Random(seed)
    stats = {'fail': 0, 'roundtrip': 0, 'killed': 0, 'survived': 0, 'commute': 0, 'garble': 0}
    with tempfile.TemporaryDirectory() as tmp:
        for p in progs:
            if 'roundtrip' in only or 'mutants' in only:
                roundtrip_and_mutants(tlc, p, 'mutants' in only, tmp, stats)
            if 'commute' in only:
                commute(tlc, p, rng, trials, stats)
            if 'garble' in only:
                garble(tlc, p, rng, trials * 10, tmp, stats)
    print('facts_fuzz: %d roundtrips, %d mutants killed, %d survived, %d commuting pairs agreed, %d garbled programs ok, %d failures' % (
        stats['roundtrip'], stats['killed'], stats['survived'], stats['commute'], stats['garble'], stats['fail']))
    return 1 if stats['fail'] or stats['survived'] else 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
