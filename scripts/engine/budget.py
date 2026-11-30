#!/usr/bin/env python3
# The serial thread's per-block stage budgets (docs/engine/budgets.md): each
# budgeted stage function carries the tl0c attribute
#   @budget(stage=<name>, us_tx=<target>, ratchet=<current>, field=<expr>, per=<LINE.key>)
# on a line of its own directly above it (grammar below; tl0c checks it,
# src-tl/tl0c/effects.tl), and this reads those from the binary's syms file
# (--syms: tlc build0 syms' "budget" lines, which build-validator.sh writes
# with TL_SYMS=1) or else from src-tl, measures each stage's
# us per included transaction from node logs (scripts/storage/buildbench.sh's
# and load.sh's: the P, PP, PD and F lines) and fails when a stage's median
# is over its ratchet.
#   python3 -I scripts/engine/budget.py [--syms FILE | --src DIR] [--skip N]
#       [--min-txs N] [--min-n N] [--gap] [--strict] LOG...   check (exit 1 over a ratchet)
#   python3 -I scripts/engine/budget.py --list [--syms FILE | --src DIR]   the budgets
#   python3 -I scripts/engine/budget.py --trim [--from N] [--to N] LOG
#       the P/PP/PD/F lines of blocks N..M (a fixture, tests/node/pipe_budget)
# Grammar (one attribute per line; several stacked lines may precede one fn;
# nothing but other @budget lines between them and the fn's line):
#   line   := ws "@budget(" kv { "," ws kv } ")" ws
# A syms file's line: "budget <fn> <start> <end> stage=.. us_tx=.. ratchet=..
# field=.. per=.." (the function's address range in the ELF).
#   kv     := "stage=" name | "us_tx=" num | "ratchet=" num | "field=" expr | "per=" ref
#   name   := [a-z_]+ [ "." [a-z_]+ ]     (a.b: a part of stage a, not in the total)
#   num    := digits [ "." digits ]
#   expr   := sum { "|" sum }             (the first sum whose fields the record has)
#   sum    := term { ("+" | "-") term }
#   term   := ref [ "*" num ]
#   ref    := line "." key ; line := "P" | "PP" | "PD" | "F" ; key := [a-z_0-9]+
# Records: one per P line (block number), joined with the PP and PD lines of
# that number (PD's counters are running totals: each record holds the
# difference from the previous PD line; names below), or one per F line
# (F.fin_us, F.txs: the transactions of the blocks it committed, F.n). A
# record counts when its block number is over --skip (20: r3's warm-up), its
# per is at least --min-txs (1000: full blocks) and, for P records, its call
# was piped (PP piped=1), or it is an xe node's (an XP line for its block,
# src-tl/xe/xe_glue.tl: each block's stages are its own call's). A log with
# neither PP nor XP lines is not the pipelined node: skipped. Each stage's measured value is the median over every counted
# record of every log, with N and sd.
import os, re, statistics, sys

PD_NAMES = {'defer': 2, 'refuse': 3, 'attach': 4, 'keep_n': 5, 'settle': 6, 'drop': 7,
            'wait_n': 8, 'wait_us': 9, 'kfin': 10, 'restart': 11, 'keep_us': 12, 'commit_us': 13}
LINE_RE = re.compile(r'^\s*@budget\b')
ATTR_RE = re.compile(r'^\s*@budget\((.*)\)\s*$')
SYMS_RE = re.compile(r'^budget (\S+) ([0-9a-f]{16}) ([0-9a-f]{16}) stage=(\S+) us_tx=(\S+) ratchet=(\S+) field=(\S+) per=(\S+)$')
FN_RE = re.compile(r'^\s*(?:@[A-Za-z_]\w*(?:\(.*\))?\s+)*fn\s+([A-Za-z_]\w*)\s*\(')
NAME_RE = re.compile(r'^[a-z_]+(\.[a-z_]+)?$')
NUM_RE = re.compile(r'^\d+(\.\d+)?$')
REF_RE = re.compile(r'^(P|PP|PD|F)\.([a-z_0-9]+)$')
KEYS = ('stage', 'us_tx', 'ratchet', 'field', 'per')


class BudgetError(Exception):
    pass


def parse_ref(s, where):
    m = REF_RE.match(s)
    if not m:
        raise BudgetError('%s: bad field reference %r' % (where, s))
    return (m.group(1), m.group(2))


def parse_expr(s, where):
    alts = []
    for alt in s.split('|'):
        terms = []
        for sign, body in re.findall(r'([+-]?)([^+-]+)', alt.replace(' ', '')):
            if '*' in body:
                ref, k = body.split('*', 1)
                if not NUM_RE.match(k):
                    raise BudgetError('%s: bad factor %r' % (where, k))
                k = float(k)
            else:
                ref, k = body, 1.0
            terms.append((-k if sign == '-' else k, parse_ref(ref, where)))
        if not terms or not re.match(r'^[^+-]', alt.replace(' ', '')):
            raise BudgetError('%s: bad field expression %r' % (where, s))
        alts.append(terms)
    return alts


def parse_attr(text, where):
    m = ATTR_RE.match(text)
    if not m:
        raise BudgetError('%s: malformed @budget line' % where)
    b = {}
    for part in m.group(1).split(','):
        part = part.strip()
        if '=' not in part:
            raise BudgetError('%s: @budget item %r is not key=value' % (where, part))
        k, v = part.split('=', 1)
        if k not in KEYS:
            raise BudgetError('%s: unknown @budget key %r' % (where, k))
        if k in b:
            raise BudgetError('%s: @budget key %r twice' % (where, k))
        b[k] = v
    for k in KEYS:
        if k not in b:
            raise BudgetError('%s: @budget without %s=' % (where, k))
    if not NAME_RE.match(b['stage']):
        raise BudgetError('%s: bad stage name %r' % (where, b['stage']))
    for k in ('us_tx', 'ratchet'):
        if not NUM_RE.match(b[k]):
            raise BudgetError('%s: %s=%r is not a number' % (where, k, b[k]))
        b[k] = float(b[k])
    b['expr'] = parse_expr(b['field'], where)
    b['per_ref'] = parse_ref(b['per'], where)
    fam = set('F' if ln == 'F' else 'P' for alt in b['expr'] for _, (ln, _) in alt)
    fam.add('F' if b['per_ref'][0] == 'F' else 'P')
    if len(fam) != 1:
        raise BudgetError('%s: field and per mix F with P/PP/PD lines' % where)
    b['family'] = fam.pop()
    return b


def extract(src):
    out = []
    for dp, dn, fn in os.walk(src):
        dn.sort()
        for f in sorted(fn):
            if not f.endswith('.tl'):
                continue
            path = os.path.join(dp, f)
            with open(path, errors='replace') as fh:
                lines = fh.read().split('\n')
            rel = os.path.relpath(path, os.path.dirname(os.path.abspath(src)))
            pend = []
            for i, l in enumerate(lines):
                where = '%s:%d' % (rel, i + 1)
                if LINE_RE.match(l):
                    b = parse_attr(l, where)
                    b['where'] = where
                    pend.append(b)
                    continue
                if pend:
                    m = FN_RE.match(l)
                    if not m:
                        raise BudgetError('%s: @budget not directly above a fn' % pend[0]['where'])
                    for b in pend:
                        b['fn'] = m.group(1)
                        out.append(b)
                    pend = []
            if pend:
                raise BudgetError('%s: @budget not directly above a fn' % pend[0]['where'])
    seen = {}
    for b in out:
        if b['stage'] in seen:
            raise BudgetError('%s: stage %s already budgeted at %s' % (b['where'], b['stage'], seen[b['stage']]))
        seen[b['stage']] = b['where']
    for b in out:
        if '.' in b['stage'] and b['stage'].split('.')[0] not in seen:
            raise BudgetError('%s: part %s of no budgeted stage' % (b['where'], b['stage']))
    return out


def extract_syms(path):
    out = []
    with open(path, errors='replace') as fh:
        for i, l in enumerate(fh):
            if not l.startswith('budget '):
                continue
            where = '%s:%d' % (os.path.basename(path), i + 1)
            m = SYMS_RE.match(l.rstrip('\n'))
            if not m:
                raise BudgetError('%s: malformed budget line' % where)
            b = parse_attr('@budget(stage=%s, us_tx=%s, ratchet=%s, field=%s, per=%s)' % m.groups()[3:], where)
            b['where'] = where
            b['fn'] = m.group(1)
            b['addr'] = (int(m.group(2), 16), int(m.group(3), 16))
            out.append(b)
    if not out:
        raise BudgetError('%s: no budget lines (built with TL_SYMS=1 from a tree with @budget?)' % path)
    return out


def kv(toks):
    d = {}
    for x in toks:
        if '=' in x:
            k, v = x.split('=', 1)
            try:
                d[k] = float(v)
            except ValueError:
                pass
    return d


def pipeline(b):
    # Two pipelines carry budgets: the pipelined propose (node/pipe*.tl,
    # val_glue.tl; its logs have PP lines) and xe's (src-tl/xe, stages named
    # xe_*; its logs have XP lines). Each one's targets sum to at most the
    # 10 us/tx serial step on its own, and a log measures only its pipeline.
    return 'xe' if b['stage'].startswith('xe_') else 'pp'


def parse_log(path):
    P, PP, PD, F, XP = {}, {}, {}, [], {}
    prev = None
    with open(path, errors='replace') as fh:
        for l in fh:
            tk = l.split()
            if len(tk) < 2:
                continue
            try:
                if tk[0] == 'P' and len(tk) > 3 and tk[2].isdigit():
                    d = kv(tk[4:])
                    d.setdefault('t', 0.0)
                    P[int(tk[2])] = d
                elif tk[0] == 'PP' and len(tk) > 2 and tk[2].isdigit():
                    PP[int(tk[2])] = kv(tk[3:])
                elif tk[0] == 'XP' and len(tk) > 2 and tk[2].isdigit():
                    XP[int(tk[2])] = kv(tk[3:])
                elif tk[0] == 'PD':
                    v = [int(x) for x in tk[1:]]
                    cur = {k: v[i - 1] for k, i in PD_NAMES.items() if i - 1 < len(v)}
                    PD[v[0]] = {k: float(cur[k] - (prev.get(k, 0) if prev else 0)) for k in cur}
                    prev = cur
                elif tk[0] == 'F':
                    d = kv(tk[3:])
                    if 'n' in d:
                        F.append(d)
            except ValueError:
                continue
    recs_p = []
    for n in sorted(P):
        recs_p.append({'n': n, 'P': P[n], 'PP': PP.get(n), 'PD': PD.get(n, {}), 'XP': XP.get(n)})
    recs_f = []
    last = None
    for d in F:
        n = int(d['n'])
        if last is not None and n > last:
            rng = range(last + 1, n + 1)
            if all(i in P for i in rng):
                d = dict(d)
                d['txs'] = sum(P[i]['t'] for i in rng)
                recs_f.append({'n': n, 'F': d})
        if last is None or n > last:
            last = n
    return {'piped': bool(PP) or bool(XP), 'pipes': ({'pp'} if PP else set()) | ({'xe'} if XP else set()), 'p': recs_p, 'f': recs_f}


def value(alts, rec):
    for terms in alts:
        s = 0.0
        for k, (ln, key) in terms:
            src = rec.get(ln)
            if src is None or key not in src:
                break
            s += k * src[key]
        else:
            return s
    return None


def measure(b, logs, skip, min_txs):
    vals = []
    for lg in logs:
        if pipeline(b) not in lg['pipes']:
            continue
        if b['family'] == 'F':
            recs = lg['f']
        else:
            recs = [r for r in lg['p'] if (r['PP'] is not None and r['PP'].get('piped') == 1) or r['XP'] is not None]
        for r in recs:
            if r['n'] <= skip:
                continue
            per = value([[(1.0, b['per_ref'])]], r)
            if per is None or per < min_txs:
                continue
            x = value(b['expr'], r)
            if x is None:
                continue
            vals.append(x / per)
    return vals


def fmt(x, w=8):
    return ('%*.2f' % (w, x)) if x is not None else ('%*s' % (w, '-'))


def main(argv):
    a = {'src': None, 'syms': None, 'skip': 20, 'min_txs': 1000, 'min_n': 5, 'gap': False, 'strict': False,
         'list': False, 'trim': False, 'from': 0, 'to': 1 << 62}
    files = []
    it = iter(argv)
    for x in it:
        if x in ('--src', '--syms', '--skip', '--min-txs', '--min-n', '--from', '--to'):
            v = next(it, None)
            if v is None:
                print('budget: %s needs a value' % x, file=sys.stderr)
                return 2
            k = x[2:].replace('-', '_')
            a[k] = v if k in ('src', 'syms') else int(v)
        elif x in ('--gap', '--strict', '--list', '--trim'):
            a[x[2:]] = True
        elif x.startswith('--'):
            print('budget: unknown option %s' % x, file=sys.stderr)
            return 2
        else:
            files.append(x)
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    src = a['src'] or os.path.join(root, 'src-tl')
    if a['trim']:
        for f in files:
            with open(f, errors='replace') as fh:
                for l in fh:
                    tk = l.split()
                    if len(tk) < 3 or tk[0] not in ('P', 'PP', 'PD', 'F', 'XP'):
                        continue
                    if tk[0] == 'F':
                        m = re.search(r' n=(\d+)', l)
                        n = int(m.group(1)) if m else -1
                    elif tk[0] == 'PD':
                        n = int(tk[1]) if tk[1].isdigit() else -1
                    else:
                        n = int(tk[2]) if tk[2].isdigit() else -1
                    if a['from'] <= n <= a['to']:
                        sys.stdout.write(l)
        return 0
    try:
        budgets = extract_syms(a['syms']) if a['syms'] else extract(src)
    except BudgetError as e:
        print('budget: FAIL: %s' % e, file=sys.stderr)
        return 2
    if not budgets:
        print('budget: FAIL: no @budget in %s' % src, file=sys.stderr)
        return 2
    if a['list']:
        print('%-16s %-22s %7s %8s  %-28s %s' % ('stage', 'function', 'target', 'ratchet', 'where', 'field / per'))
        for b in budgets:
            print('%-16s %-22s %7.2f %8.2f  %-28s %s / %s' % (b['stage'], b['fn'], b['us_tx'], b['ratchet'], b['where'], b['field'], b['per']))
        for pl, name in (('pp', 'total'), ('xe', 'total.xe')):
            sel = [b for b in budgets if pipeline(b) == pl]
            if sel or pl == 'pp':
                tot = sum(b['us_tx'] for b in sel if '.' not in b['stage'])
                print('%-16s %-22s %7.2f' % (name, '(stages, not parts)', tot))
        return 0
    if not files:
        print('budget: no logs (usage: budget.py [--gap] LOG...)', file=sys.stderr)
        return 2
    logs = []
    for f in files:
        try:
            lg = parse_log(f)
        except OSError as e:
            print('budget: FAIL: %s' % e, file=sys.stderr)
            return 2
        if not lg['piped']:
            print('budget: %s: no PP lines (not the pipelined node), skipped' % f)
            continue
        logs.append(lg)
    if not logs:
        print('budget: FAIL: no pipelined log among %d' % len(files), file=sys.stderr)
        return 2
    present = set()
    for lg in logs:
        present |= lg['pipes']
    budgets = [b for b in budgets if pipeline(b) in present]
    print('budget: %d pipelined run(s), blocks over %d, full blocks (per >= %d), median us per transaction'
          % (len(logs), a['skip'], a['min_txs']))
    if a['gap']:
        print('%-16s %-20s %8s %8s %8s %6s %7s' % ('stage', 'function', 'target', 'measured', 'gap', 'x', 'N'))
    else:
        print('%-16s %-20s %8s %8s %8s %6s %7s  %s' % ('stage', 'function', 'target', 'ratchet', 'measured', 'N', 'sd', 'verdict'))
    over = []
    nodata = []
    tt = tm = 0.0
    for b in budgets:
        v = measure(b, logs, a['skip'], a['min_txs'])
        n = len(v)
        med = statistics.median(v) if v else None
        sd = statistics.stdev(v) if n > 1 else 0.0
        if n < a['min_n']:
            verdict = 'n/a (N<%d)' % a['min_n']
            nodata.append(b['stage'])
        elif med > b['ratchet']:
            verdict = 'FAIL'
            over.append(b['stage'])
        else:
            verdict = 'ok'
        if '.' not in b['stage']:
            tt += b['us_tx']
            if med is not None and n >= a['min_n']:
                tm += med
        if a['gap']:
            gap = (med - b['us_tx']) if med is not None else None
            x = ('%6.1f' % (med / b['us_tx'])) if (med is not None and b['us_tx'] > 0) else '%6s' % '-'
            print('%-16s %-20s %s %s %s %s %7d' % (b['stage'], b['fn'], fmt(b['us_tx']), fmt(med), fmt(gap), x, n))
        else:
            print('%-16s %-20s %s %s %s %6d %s  %s' % (b['stage'], b['fn'], fmt(b['us_tx']), fmt(b['ratchet']), fmt(med), n, fmt(sd, 7), verdict))
    if a['gap']:
        print('%-16s %-20s %s %s %s %6.1f' % ('total', '(stages)', fmt(tt), fmt(tm), fmt(tm - tt), tm / tt if tt else 0))
        return 0
    print('%-16s %-20s %s %8s %s' % ('total', '(stages)', fmt(tt), '', fmt(tm)))
    if over:
        print('budget: FAIL: over the ratchet: %s' % ' '.join(over))
        return 1
    if a['strict'] and nodata:
        print('budget: FAIL: no measurement (--strict): %s' % ' '.join(nodata))
        return 1
    print('budget: PASS (%d stages within their ratchets%s)'
          % (len(budgets) - len(nodata), ', %d without data' % len(nodata) if nodata else ''))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
