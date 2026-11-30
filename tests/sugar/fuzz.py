#!/usr/bin/env python3
"""Sugar fuzz (docs/HILLCLIMB.md, "Implemented: sugar"): rewrite real
programs into the sugar forms (tests/sugar/sugarize.py) and require the
compiler's output for the rewrite to be byte-identical to the original's.

    python3 -I tests/sugar/fuzz.py TLC [--node] [--heavy] [--only ledger,self,tests,node]

  ledger  examples/*.tl and examples/precompiles/*.tl: tlc gen (listing and
          code), gen0's node module (programs with node bindings) and tlc check
          (account_keychain and tip403_registry, minutes each, with --heavy)
  self    the compiler: src-tl/*.tl and src-tl/tl0c/*.tl of tlc.files
          rewritten, tlc built from them equals tlc built from the originals
  tests   tests/safety, gens, session, units programs: build0 bytes and
          check0 output, each alone
  node    (--node) every tl0 file under src-tl/node, exec, crypto, store,
          lib and net rewritten; the validator and the follower
          (scripts/node-devnet/build-validator.sh, STATE_FILES=full
          scripts/node-follow/build.sh) built from them equal the originals
Prints each mismatch and the rewrite counts; exits 1 on a mismatch.
"""
import json, os, re, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.dont_write_bytecode = True  # no __pycache__ in the checkout
sys.path.insert(0, os.path.join(ROOT, 'tests', 'sugar'))
import sugarize  # noqa: E402

TLC = os.path.abspath(sys.argv[1])
ARGS = sys.argv[2:]
ONLY = None
for i, a in enumerate(ARGS):
    if a == '--only':
        ONLY = ARGS[i + 1].split(',')
HEAVY = '--heavy' in ARGS
NODE = '--node' in ARGS or (ONLY and 'node' in ONLY)
SLOW = ('account_keychain.tl', 'tip403_registry.tl')
total = {}
files = {'ledger': 0, 'self': 0, 'tests': 0, 'node': 0}
bad = []


def add(cnt):
    for k, v in cnt.items():
        total[k] = total.get(k, 0) + v


def run(cmd, inp=None, cwd=None):
    p = subprocess.run(cmd, input=inp, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout, p.stderr


def want(part):
    return ONLY is None or part in ONLY


T = tempfile.mkdtemp(prefix='tlsugarfuzz.')
try:
    # ---- tl-ledger ----
    if want('ledger'):
        gen0 = os.path.join(T, 'gen0')
        # gen0's build list (tests/gen0/run.sh, scripts/meter.sh)
        srcs = ['rt.tl', 'sys.tl', 'u256.tl', 'num.tl', 'lex.tl', 'parse.tl', 'prover.tl', 'check.tl', 'x86.tl', 'flow.tl', 'errs.tl', 'gen0.tl', 'drivers/gen0.tl']
        prog = b''.join(open(os.path.join(ROOT, 'src-tl', f), 'rb').read() + b'\n\x1c' for f in srcs)
        c, out, err = run([TLC, 'build0'], prog)
        if c != 0:
            sys.exit('fuzz: gen0 build failed: ' + err.decode()[:300])
        open(gen0, 'wb').write(out)
        os.chmod(gen0, 0o755)
        ex = sorted(os.path.join('examples', f) for f in os.listdir(os.path.join(ROOT, 'examples')) if f.endswith('.tl'))
        ex += sorted(os.path.join('examples', 'precompiles', f) for f in os.listdir(os.path.join(ROOT, 'examples', 'precompiles')) if f.endswith('.tl'))
        for rel in ex:
            name = os.path.basename(rel)
            orig = open(os.path.join(ROOT, rel), encoding='latin-1').read()
            sug, cnt = sugarize.sugar_ledger(orig)
            add(cnt)
            files['ledger'] += 1
            outs = {}
            for v, text in (('orig', orig), ('sugar', sug)):
                d = os.path.join(T, 'led_' + v)
                os.makedirs(d, exist_ok=True)
                open(os.path.join(d, name), 'w', encoding='latin-1').write(text)
                r = {}
                slow = name in SLOW and not HEAVY
                if not slow:
                    r['check'] = run([TLC, 'check', name], cwd=d)
                    c, o, e = run([TLC, 'gen', name, name + '.bin'], cwd=d)
                    b = open(os.path.join(d, name + '.bin'), 'rb').read() if os.path.exists(os.path.join(d, name + '.bin')) else None
                    r['gen'] = (c, o, e, b)
                    if os.path.exists(os.path.join(d, name + '.bin')):
                        os.remove(os.path.join(d, name + '.bin'))
                if 'node ' in orig:
                    r['gen0'] = run([gen0, name, 'np_fz_'], cwd=d)
                r['parse'] = run([TLC, 'desugar', name], cwd=d)[0]
                outs[v] = r
            diffs = [k for k in outs['orig'] if k != 'parse' and outs['orig'][k] != outs['sugar'].get(k)]
            if outs['sugar']['parse'] != 0:
                diffs.append('desugar')
            if diffs:
                bad.append('ledger %s: %s differ' % (rel, ','.join(diffs)))
            print('ledger %-48s %s %s' % (rel, 'DIFF ' + ','.join(diffs) if diffs else 'same', ' '.join(sorted(outs['orig'].keys() - {'parse'}))), flush=True)

    # ---- tl0: a copy of the tree with files rewritten ----
    def tree(sel):
        """A copy of src-tl, scripts and tests/crypto with each src-tl file
        sel(rel) chooses rewritten; returns (root, files rewritten)."""
        r = os.path.join(T, 'tree%d' % len(os.listdir(T)))
        shutil.copytree(os.path.join(ROOT, 'src-tl'), os.path.join(r, 'src-tl'))
        shutil.copytree(os.path.join(ROOT, 'scripts'), os.path.join(r, 'scripts'))
        shutil.copytree(os.path.join(ROOT, 'tests', 'crypto'), os.path.join(r, 'tests', 'crypto'), ignore=shutil.ignore_patterns('*.bin', '*.json', 'vectors*'))
        shutil.copytree(os.path.join(ROOT, 'seed'), os.path.join(r, 'seed'))
        n = 0
        for dp, _, fs in os.walk(os.path.join(r, 'src-tl')):
            for f in fs:
                if not f.endswith('.tl'):
                    continue
                p = os.path.join(dp, f)
                rel = os.path.relpath(p, os.path.join(r, 'src-tl'))
                if not sel(rel):
                    continue
                s = open(p, encoding='latin-1').read()
                o, cnt = sugarize.sugar_tl0(s)
                add(cnt)
                if o != s:
                    open(p, 'w', encoding='latin-1').write(o)
                    n += 1
        return r, n

    if want('self'):
        listed = [l.strip() for l in open(os.path.join(ROOT, 'src-tl', 'tlc.files')) if l.strip()]
        r, n = tree(lambda rel: rel in listed)
        files['self'] += n
        progs = []
        for root in (ROOT, r):
            prog = b''.join(open(os.path.join(root, 'src-tl', f), 'rb').read() + b'\n\x1c' for f in listed)
            progs.append(run([TLC, 'build0'], prog))
        same = progs[0] == progs[1] and progs[0][0] == 0
        if not same:
            bad.append('self: tlc from the rewritten sources differs (%s)' % progs[1][2].decode()[:200])
        print('self   tlc from %d rewritten compiler files: %s (%d bytes)' % (n, 'same' if same else 'DIFF', len(progs[0][1])), flush=True)

    if want('tests'):
        corpus = []
        for d in ('safety', 'gens', 'session', 'units'):
            dd = os.path.join(ROOT, 'tests', d)
            corpus += sorted(os.path.join(dd, f) for f in os.listdir(dd) if f.endswith('.tl'))
        nd = 0
        for p in corpus:
            s = open(p, encoding='latin-1').read()
            o, cnt = sugarize.sugar_tl0(s)
            add(cnt)
            files['tests'] += 1
            res = []
            for text in (s, o):
                b = text.encode('latin-1')
                c1, elf, e1 = run([TLC, 'build0'], b)
                c2, o2, e2 = run([TLC, 'check0'], b)
                # a rewrite may move a token to another line (a for loop's
                # let and step, a ? test): diagnostics compare without lines
                strip = lambda x: re.sub(rb'(line|site) [0-9]+', rb'\1 #', x)
                res.append((c1, elf, strip(e1), c2, strip(o2), strip(e2)))
            if res[0] != res[1]:
                nd += 1
                bad.append('tests %s: build0/check0 differ' % os.path.relpath(p, ROOT))
                print('tests  %s DIFF' % os.path.relpath(p, ROOT), flush=True)
        print('tests  %d programs: %d differ' % (len(corpus), nd), flush=True)

    if NODE:
        dirs = ('node/', 'exec/', 'crypto/', 'store/', 'lib/', 'net/')
        r, n = tree(lambda rel: rel.startswith(dirs))
        files['node'] += n
        shas = []
        for root in (ROOT, r):
            o = os.path.join(T, 'node_%d' % len(shas))
            os.makedirs(o)
            env = dict(os.environ, TL0C=TLC, STATE_FILES='full')
            c1 = subprocess.run(['sh', 'scripts/node-devnet/build-validator.sh', TLC, os.path.join(o, 'validator')], cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            c2 = subprocess.run(['sh', 'scripts/node-follow/build.sh', 'tests/crypto/tlc.sh', os.path.join(o, 'follower')], cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            sh = []
            for b, c in (('validator', c1), ('follower', c2)):
                p = os.path.join(o, b)
                sh.append(subprocess.run(['sha256sum', p], stdout=subprocess.PIPE).stdout.split()[0].decode() if os.path.exists(p) else 'FAILED: ' + c.stdout.decode()[-300:])
            shas.append(sh)
        same = shas[0] == shas[1] and not shas[0][0].startswith('FAILED')
        if not same:
            bad.append('node: %s vs %s' % (shas[0], shas[1]))
        print('node   %d rewritten files: validator %s follower %s: %s' % (n, shas[1][0][:16], shas[1][1][:16], 'same' if same else 'DIFF %s' % shas), flush=True)
finally:
    shutil.rmtree(T, ignore_errors=True)

print('files rewritten: ' + json.dumps(files))
print('rewrites: ' + json.dumps(total, sort_keys=True))
print('mismatches: %d' % len(bad))
for b in bad:
    print('  ' + b)
sys.exit(1 if bad else 0)
