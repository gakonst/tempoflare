#!/usr/bin/env python3
"""tests/hillclimb/facts_mutate.py: mutation testing of the facts code.

Each mutant is one edit at one site of the facts code (check.tl's fx_*
recording and tlc.tl's fx_* printing and clause checks, docs/HILLCLIMB.md
"Implemented: facts"): a comparison or logical operator swapped, + and -
swapped, a literal moved by one, an if's condition forced, a statement
dropped. tlc is rebuilt from the mutated copy with the seed, then the
facts tests run: src-tl/tests/hillclimb_facts.run's lines (the goldens,
fast programs only unless --all) and tests/hillclimb/facts_fuzz.py on the
fast programs. KILLED when a test fails, SURVIVED when all pass, UNBUILT
when the mutant does not compile.

usage: python3 -I tests/hillclimb/facts_mutate.py [--n N] [--seed S] [--all] [--jobs J]
Run from the repository root; it works in a temporary copy of src-tl.
"""
import os, random, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = os.getcwd()
FAST = ['examples/tip20_core.tl', 'examples/tip20.tl', 'examples/precompiles/nonce.tl',
        'examples/precompiles/storage_credits.tl', 'examples/precompiles/address_registry.tl']

def fx_ranges(path, start_marker):
    lines = open(path).read().split('\n')
    on = False
    out = []
    for i, l in enumerate(lines):
        if start_marker in l:
            on = True
        if on and l.startswith('@legacy;'):
            on = False
        if on:
            out.append(i)
    return lines, set(out)

OPS = [(' == ', ' != '), (' != ', ' == '), (' < ', ' <= '), (' <= ', ' < '), (' > ', ' >= '), (' >= ', ' > '),
       (' && ', ' || '), (' || ', ' && '), (' + ', ' - '), (' - ', ' + ')]

def sites(path, marker):
    lines, rng = fx_ranges(path, marker)
    out = []
    for i in sorted(rng):
        l = lines[i]
        s = l.strip()
        if not s or s.startswith('//') or s.startswith('var ') or s.startswith('const ') or 'fuel' in l and s.startswith('while'):
            if not (s.startswith('while') and 'fuel' in l):
                continue
        if s.startswith('fn ') or s.startswith('@') or s.startswith('}') or s == '{':
            continue
        if 'fail(K_LIMIT' in l or '>= MAX_' in l and 'fail' in lines[i + 1]:
            continue
        for a, b in OPS:
            if a in l and not s.startswith('while'):
                out.append((path, i, l.replace(a, b, 1), a.strip() + '>' + b.strip()))
        m = re.match(r'(\s*)if (.*) \{$', l)
        if m and 'fail' not in lines[i + 1] and 'MAX_' not in l:
            out.append((path, i, '%sif 0 {' % m.group(1), 'if0'))
            out.append((path, i, '%sif 1 {' % m.group(1), 'if1'))
        if re.match(r'\s*(fx_\w+|c_fx\w+\[.*\]|fx_\w+\[.*\]|fx_\w+) ?(=|\()', l) and l.rstrip().endswith(';') and not s.startswith('return') and not s.startswith('let'):
            out.append((path, i, '', 'del'))
        for m in re.finditer(r'(?<![\w])(\d+)(?![\w])', l):
            v = int(m.group(1))
            if v < 100 and 'fx_say' not in l and '[' not in l[m.start() - 1:m.start()]:
                out.append((path, i, l[:m.start()] + str(v + 1) + l[m.end():], 'lit+1'))
    return out

def build(tree, out):
    files = [os.path.join(tree, 'src-tl', f.strip()) for f in open(os.path.join(ROOT, 'src-tl/tlc.files')) if f.strip()]
    src = b''.join(open(f, 'rb').read() + b'\n\x1c' for f in files)
    r = subprocess.run([os.path.join(ROOT, 'seed/tlc'), 'build0'], input=src, capture_output=True)
    if r.returncode != 0:
        return False
    open(out, 'wb').write(r.stdout)
    os.chmod(out, 0o755)
    return True

def tests(tlc, every):
    runs = open(os.path.join(ROOT, 'src-tl/tests/hillclimb_facts.run')).read().splitlines()
    for line in runs:
        if not line or line.startswith('#'):
            continue
        want = 0
        if line.startswith('!'):
            want = int(line.split()[0][1:]); line = line.split(' ', 1)[1]
        args, gold = line.split(' => ')
        args = args.split()
        if not every and args[0] == 'facts' and args[1].startswith('examples/') and args[1] not in FAST:
            continue
        r = subprocess.run([tlc] + args, capture_output=True, cwd=ROOT, timeout=900)
        got = r.stdout + (r.stderr if want else b'')
        if r.returncode != want or got != open(os.path.join(ROOT, gold), 'rb').read():
            return 'golden ' + ' '.join(args)
    r = subprocess.run([sys.executable, '-I', 'tests/hillclimb/facts_fuzz.py', tlc, '--trials', '6', 'examples/tip20_core.tl',
                        'tests/hillclimb/facts_ok_holder_cap.tl', 'tests/hillclimb/facts_ok_ring.tl', 'tests/hillclimb/facts_ok_alias.tl'],
                       capture_output=True, cwd=ROOT, timeout=900)
    if r.returncode != 0:
        return 'facts_fuzz'
    return None

def one(k, site, every, tmp):
    path, i, new, op = site
    tree = os.path.join(tmp, 'm%d' % k)
    shutil.copytree(os.path.join(ROOT, 'src-tl'), os.path.join(tree, 'src-tl'))
    rel = os.path.relpath(path, ROOT)
    p = os.path.join(tree, rel)
    lines = open(p).read().split('\n')
    lines[i] = new
    open(p, 'w').write('\n'.join(lines))
    exe = os.path.join(tree, 'tlc')
    if not build(tree, exe):
        res = 'UNBUILT'
        why = ''
    else:
        why = tests(exe, every)
        res = 'KILLED' if why else 'SURVIVED'
    shutil.rmtree(tree)
    return '%s %s:%d %s %s' % (res, rel, i + 1, op, why or '')

def main(argv):
    n, seed, every, jobs = 40, 1, False, 2
    i = 0
    while i < len(argv):
        if argv[i] == '--n':
            n = int(argv[i + 1]); i += 2
        elif argv[i] == '--seed':
            seed = int(argv[i + 1]); i += 2
        elif argv[i] == '--jobs':
            jobs = int(argv[i + 1]); i += 2
        elif argv[i] == '--all':
            every = True; i += 1
        else:
            raise SystemExit(__doc__)
    all_sites = sites(os.path.join(ROOT, 'src-tl/check.tl'), '---- hillclimb facts: the recording') + \
        sites(os.path.join(ROOT, 'src-tl/tlc.tl'), '---- hillclimb facts (docs/HILLCLIMB.md')
    rng = random.Random(seed)
    pick = rng.sample(all_sites, min(n, len(all_sites)))
    print('facts_mutate: %d sites, %d sampled' % (len(all_sites), len(pick)), flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        with ThreadPoolExecutor(jobs) as ex:
            res = list(ex.map(lambda kv: one(kv[0], kv[1], every, tmp), enumerate(pick)))
    for r in res:
        print(r)
    c = {w: sum(r.startswith(w) for r in res) for w in ('KILLED', 'SURVIVED', 'UNBUILT')}
    print('facts_mutate: %(KILLED)d killed, %(SURVIVED)d survived, %(UNBUILT)d unbuilt' % c)
    return 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
