#!/usr/bin/env python3
# Differential fuzz of tl0c's per-generation memos and caches (src-tl/tl0c/
# gens.tl, docs/HILLCLIMB.md "Implemented: gens"): random programs over a
# grow-only table (a generation whose ender empties it) call @pure_in
# lookups of 0 to 3 chain/block-stage arguments (memoised: an entry stub
# per argument count, register order and stack alignment), nested, in
# loops and across the ender, and keep results in @cache vars. Each is built
# twice, with the annotations and with them stripped (the ender then
# empties the caches by hand), and both must exit with the same checksum.
# The programs are checked by default: sums and products wrap (wadd, wmul).
#   tests/gens/fuzz_memo.py TLC [N [SEED]]
import os, random, subprocess, sys, tempfile

PRE = '''gen Tg ends by t_reset grows by t_put protects t_key, t_n;
unit TEnt@Tg;
var t_key: [u64; 64];
@capacity(64, fatal) var t_n: u64;
var acc: u64;
@cache(Tg) var c1: TEnt;
@cache(Tg) var c4: [TEnt; 4];

fn t_reset() -> u64 {
    t_n = 0;
    CLEAR
    return 0;
}

fn t_put(k: u64) -> u64 {
    let n = t_n;
    if n >= 64 {
        return 0;
    }
    t_key[n] = k;
    t_n = n + 1;
    return n;
}

@pure_in(Tg) @stage(k: block) fn t_find(k: u64) -> TEnt {
    let i = 0;
    while i < t_n && i < 64 fuel 64 {
        if t_key[i] == k {
            return i + 1;
        }
        i = i + 1;
    }
    return 0;
}

@pure_in(Tg) fn f0() -> TEnt {
    return t_find(3);
}

@pure_in(Tg) @stage(a: block, b: fork) fn f2(a: u64, b: u64) -> TEnt {
    return t_find(wadd(wmul(a, 3), b) & 7);
}

@pure_in(Tg) @stage(a: block, b: chain, c: const) fn f3(a: u64, b: u64, c: u64) -> TEnt {
    let x = t_find(a & 7);
    if x == 0 {
        return t_find(wadd(b, c) & 7);
    }
    return wadd(wadd(x, wmul(b, 2)), c);
}

fn mix(v: u64) -> u64 {
    acc = wadd(wmul(acc ^ v, 1099511628211), 1);
    return 0;
}
'''

def expr(r, d):
    k = r.randrange(8)
    if d > 0 and r.random() < 0.3:
        return '(%s & 7)' % expr(r, d - 1)
    if r.random() < 0.3:
        return 'i'
    return str(k)

def call(r, d):
    c = r.randrange(5)
    if c == 0: return 't_find(%s)' % expr(r, d)
    if c == 1: return 'f0()'
    if c == 2: return 'f2(%s, %s)' % (expr(r, d), expr(r, d))
    if c == 3: return 'f3(%s, %s, %s)' % (expr(r, d), expr(r, d), expr(r, d))
    if d > 0: return 't_find(%s & 7)' % call(r, d - 1)
    return 't_find(%s)' % expr(r, d)

def stmt(r, ind):
    c = r.randrange(10)
    sp = '    ' * ind
    if c < 2: return sp + 't_put(%s);' % expr(r, 1)
    if c == 2 and r.random() < 0.5: return sp + 't_reset();'
    if c == 3: return sp + 'c1 = %s;' % call(r, 2)
    if c == 4: return sp + 'c4[%d] = %s;' % (r.randrange(4), call(r, 2))
    if c == 5: return sp + 'mix(wadd(c1, wmul(c4[%d], 7)));' % r.randrange(4)
    return sp + 'mix(%s);' % call(r, 2)

def prog(r, plain):
    body = []
    for _ in range(r.randrange(10, 40)):
        if r.random() < 0.15:
            body.append('    i = 0;')
            body.append('    while i < %d fuel 8 {' % r.randrange(1, 8))
            for _ in range(r.randrange(1, 5)):
                body.append(stmt(r, 2).replace('t_reset();', 'mix(1);'))
            body.append('        i = i + 1;')
            body.append('    }')
        else:
            body.append(stmt(r, 1))
    src = PRE + 'fn main() -> u64 {\n    let i = 0;\n' + '\n'.join(body) + '\n    mix(t_n);\n    return acc % 251;\n}\n'
    if plain:
        for a in ['@pure_in(Tg) ', '@stage(k: block) ', '@stage(a: block, b: fork) ', '@stage(a: block, b: chain, c: const) ', '@cache(Tg) ']:
            src = src.replace(a, '')
        src = src.replace('gen Tg ends by t_reset grows by t_put protects t_key, t_n;\n', '').replace('unit TEnt@Tg;\n', 'unit TEnt;\n')
        src = src.replace('CLEAR', 'c1 = 0;\n    c4[0] = 0;\n    c4[1] = 0;\n    c4[2] = 0;\n    c4[3] = 0;')
    else:
        src = src.replace('    CLEAR\n', '')
    return src

def run(tlc, src, d, tag):
    p = os.path.join(d, tag)
    with open(p + '.tl', 'w') as f: f.write(src)
    with open(p + '.tl') as fi, open(p, 'wb') as fo:
        b = subprocess.run([tlc, 'build0'], stdin=fi, stdout=fo, stderr=subprocess.PIPE)
    if b.returncode != 0:
        return 'build ' + b.stderr.decode().strip()
    os.chmod(p, 0o755)
    return subprocess.run([p]).returncode

def main():
    tlc = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 100
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    bad = 0
    with tempfile.TemporaryDirectory() as d:
        for i in range(n):
            r = random.Random(seed * 100003 + i)
            a = run(tlc, prog(random.Random(seed * 100003 + i), False), d, 'm')
            b = run(tlc, prog(random.Random(seed * 100003 + i), True), d, 'p')
            if a != b or isinstance(a, str):
                bad += 1
                print('FAIL case %d seed %d: memo %s plain %s' % (i, seed, a, b))
                if bad == 1:
                    os.system('cp %s/m.tl /tmp/fuzz_memo_fail.tl' % d)
    print('fuzz_memo: %d cases, %d differ' % (n, bad))
    return 1 if bad else 0

sys.exit(main())
