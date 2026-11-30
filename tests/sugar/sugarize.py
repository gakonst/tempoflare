#!/usr/bin/env python3
"""Rewrite plain tl0 or tl-ledger sources into the Rust-style sugar forms
(docs/HILLCLIMB.md, "Implemented: sugar"), for tests/sugar/fuzz.sh: the
compiler must give the rewritten program exactly the original's output.

    sugarize.py tl0|ledger IN OUT [--no-mut]   prints the rewrite counts as JSON

tl0: @attr -> #[attr], @legacy; -> #![legacy], unit U@G -> unit U<'G>,
@pure_in(G..)/@cache(G) -> #[pure_in('G..)]/#[cache('G)], gen G -> gen 'G,
"let V = A; while V < B fuel F { S V = V + 1; }" -> for V in A..B [fuel F] { S },
"let t = E; if t == 0 { return 0; }" -> let t = E?;, x = x op E -> x op= E,
let -> let mut (and #![mut_checked]) where the function assigns the name,
numbers with _ separators and u64 suffixes, 18446744073709551615 -> u64::MAX,
-> u64 of a function whose body starts with exit(..) -> -> !.
ledger: op -> fn, map[K] V -> Map<K, V>, list[T; <= N] -> Vec<T, N>,
address/u256/.. in types -> Address/U256/.., require C else E; -> require!(C, E);,
runs of state lines -> state { .. }, facts/rollback/cost clauses -> #[..].
"""
import json, re, sys

P2_TL0 = ['->', '==', '!=', '<=', '>=', '<<', '>>', '&&', '||', '+=', '-=', '*=', '&=', '|=', '^=', '..', '::']
P3_TL0 = ['<<=', '>>=', '..=']
PREC = {'||': 1, '&&': 2, '==': 3, '!=': 3, '<': 3, '<=': 3, '>': 3, '>=': 3,
        '|': 4, '^': 5, '&': 6, '<<': 7, '>>': 7, '+': 8, '-': 8, '*': 9, '/': 9, '%': 9}


class Tok:
    __slots__ = ('k', 's', 'e', 't', 'm')

    def __init__(self, k, s, e, t):
        self.k, self.s, self.e, self.t, self.m = k, s, e, t, None


def is_word(c):
    return c.isalnum() or c == '_'


def lex_tl0(src):
    toks, i, n = [], 0, len(src)
    while True:
        while i < n:
            c = src[i]
            if c in ' \t\r\n':
                i += 1
            elif c == '/' and src[i + 1:i + 2] == '/':
                while i < n and src[i] != '\n':
                    i += 1
            else:
                break
        if i >= n:
            break
        c, s = src[i], i
        if c.isalpha() or c == '_':
            while i < n and is_word(src[i]):
                i += 1
            k = 'id'
        elif c.isdigit():
            while i < n and is_word(src[i]):
                i += 1
            k = 'num'
        elif c == '\x1c':
            i += 1
            k = 'fs'
        elif c == "'":
            b1, b2, b3 = src[i + 1:i + 2], src[i + 2:i + 3], src[i + 3:i + 4]
            if b1 == '\\' and b2 and b3 == "'":
                i += 4
                k = 'chr'
            elif b1 and b2 == "'":
                i += 3
                k = 'chr'
            elif b1 and (b1.isalpha() or b1 == '_'):
                i += 1
                while i < n and is_word(src[i]):
                    i += 1
                k = 'lt'
            else:
                i += 1
                k = 'p'
        elif c == '"':
            i += 1
            while i < n and src[i] not in '"\n':
                if src[i] == '\\' and i + 1 < n and src[i + 1] != '\n':
                    i += 1
                i += 1
            if i < n and src[i] == '"':
                i += 1
            k = 'str'
        else:
            if src[i:i + 3] in P3_TL0:
                i += 3
            elif src[i:i + 2] in P2_TL0:
                i += 2
            else:
                i += 1
            k = 'p'
        toks.append(Tok(k, s, i, src[s:i]))
    match(toks)
    return toks


def lex_ledger(src):
    toks, i, n = [], 0, len(src)
    while True:
        while i < n:
            c = src[i]
            if c in ' \t\r\n':
                i += 1
            elif c == '/' and src[i + 1:i + 2] == '/':
                while i < n and src[i] != '\n':
                    i += 1
            else:
                break
        if i >= n:
            break
        c, s = src[i], i
        if c.isalpha() or c == '_':
            while i < n and is_word(src[i]):
                i += 1
            k = 'id'
        elif c.isdigit():
            while i < n and is_word(src[i]):
                i += 1
            k = 'num'
        else:
            i += 2 if src[i:i + 2] in ('+=', '-=', '==', '!=', '<=', '>=', '&&') else 1
            k = 'p'
        toks.append(Tok(k, s, i, src[s:i]))
    match(toks)
    return toks


def match(toks):
    st = []
    for i, t in enumerate(toks):
        if t.k == 'fs':
            st = []
        elif t.k == 'p' and t.t in '([{':
            st.append(i)
        elif t.k == 'p' and t.t in ')]}' and st:
            o = st[-1]
            if toks[o].t + t.t in ('()', '[]', '{}'):
                toks[o].m, t.m = i, o
                st.pop()


def apply(src, edits):
    edits.sort(key=lambda e: e[0])
    out, pos = [], 0
    for s, e, r in edits:
        if s < pos:
            raise ValueError('overlapping edits')
        out.append(src[pos:s])
        out.append(r)
        pos = e
    out.append(src[pos:])
    return ''.join(out)


def nls(src, s, e):
    return '\n' * src.count('\n', s, e)


def loose(toks, a, b, p):
    """An operator outside brackets in toks[a:b] binding at most as tightly as p."""
    i = a
    while i < b:
        t = toks[i]
        if t.k == 'p' and t.t in '([' and t.m is not None:
            i = t.m + 1
            continue
        if t.k == 'p' and i > a and t.t in PREC and PREC[t.t] <= p:
            return True
        i += 1
    return False


def stmt_end(toks, i):
    """The ';' ending the statement at i (brackets skipped), or None at a brace."""
    while i < len(toks):
        t = toks[i]
        if t.k == 'fs' or (t.k == 'p' and t.t in '{}'):
            return None
        if t.k == 'p' and t.t == ';':
            return i
        if t.k == 'p' and t.t in '([' and t.m is not None:
            i = t.m
        i += 1
    return None


def functions(toks):
    """(fn token, body '{', body '}', result kind) of each top-level fn:
    kind 0 no result, 1 u64 or a named type, 2 another type."""
    out, d = [], 0
    for i, t in enumerate(toks):
        if t.k == 'fs':
            d = 0
        elif t.k == 'p' and t.t == '{':
            d += 1
        elif t.k == 'p' and t.t == '}':
            d = max(0, d - 1)
        elif d == 0 and t.k == 'id' and t.t == 'fn' and i + 2 < len(toks) and toks[i + 1].k == 'id' and toks[i + 2].t == '(' and toks[i + 2].m:
            p = toks[i + 2].m
            kind = 0
            if p + 1 < len(toks) and toks[p + 1].t == '->':
                r = toks[p + 2]
                kind = 2 if (r.t == 'u8' or r.t == '[' or r.k != 'id' or r.t == '!') else 1
            j = p + 1
            while j < len(toks) and not (toks[j].k == 'p' and toks[j].t in '{;'):
                if toks[j].t in '([' and toks[j].m:
                    j = toks[j].m
                j += 1
            if j < len(toks) and toks[j].t == '{' and toks[j].m:
                out.append((i, j, toks[j].m, kind))
    return out


def stmt_starts(toks, b, e):
    """Token indexes in (b, e) that start a statement."""
    for i in range(b + 1, e):
        pv = toks[i - 1]
        if pv.k == 'p' and pv.t in (';', '{', '}'):
            yield i


# ---- tl0 passes ----

def tl0_loops(src, cnt, mutck):
    toks = lex_tl0(src)
    edits, used = [], set()
    for (_, fb, fe, _) in functions(toks):
        for i in stmt_starts(toks, fb, fe):
            t = toks[i]
            if not (t.k == 'id' and t.t == 'let' and toks[i + 1].k == 'id' and toks[i + 2].t == '='):
                continue
            v = toks[i + 1].t
            semi = stmt_end(toks, i)
            if semi is None or semi + 1 >= fe:
                continue
            w = semi + 1
            if not (toks[w].t == 'while' and toks[w + 1].t == v and toks[w + 2].t == '<'):
                continue
            j = w + 3
            while j < fe and toks[j].t not in ('fuel', '{', ';', '}'):
                if toks[j].t in '([' and toks[j].m:
                    j = toks[j].m
                j += 1
            if toks[j].t != 'fuel' or j == w + 3 or loose(toks, w + 3, j, 3):
                continue
            f = j + 1
            bi = f + 1
            if not (toks[bi].t == '{' and toks[bi].m) or toks[f].k not in ('num', 'id'):
                continue
            close = toks[bi].m
            # the body ends with V = V + 1;
            if close - 7 <= bi or [x.t for x in toks[close - 6:close]] != [v, '=', v, '+', '1', ';']:
                continue
            body = toks[bi + 1:close - 6]
            if any(x.t == 'continue' for x in body):
                continue
            if mutck and any(body[k].t == v and k + 1 < len(body) and body[k + 1].t in ('=', '+=', '-=', '*=', '&=', '|=', '^=', '<<=', '>>=') and (k == 0 or body[k - 1].t in (';', '{', '}')) for k in range(len(body))):
                continue
            if any(k in used for k in range(i, close + 1)):
                continue
            a = src[toks[i + 3].s:toks[semi - 1].e]
            b = src[toks[w + 3].s:toks[j - 1].e]
            fuel = toks[f].t
            canon = a == '0' and j == w + 4 and fuel == b
            hdr = 'for %s in %s..%s' % (v, a, b) + ('' if canon else ' fuel %s' % fuel)
            edits.append((toks[i].s, toks[bi].s, hdr + nls(src, toks[i].s, toks[bi].s) + ' '))
            edits.append((toks[close - 6].s, toks[close - 1].e, nls(src, toks[close - 6].s, toks[close - 1].e)))
            used.update(range(i, bi + 1))
            used.update(range(close - 6, close))
            cnt['for'] += 1
    return apply(src, edits)


def tl0_question(src, cnt):
    toks = lex_tl0(src)
    edits = []
    for (_, fb, fe, kind) in functions(toks):
        if kind == 2:
            continue
        ret = ['return', ';'] if kind == 0 else ['return', '0', ';']
        for i in stmt_starts(toks, fb, fe):
            t = toks[i]
            if not (t.t == 'let' and toks[i + 1].k == 'id' and toks[i + 2].t == '='):
                continue
            semi = stmt_end(toks, i)
            if semi is None:
                continue
            name = toks[i + 1].t
            want = ['if', name, '==', '0', '{'] + ret + ['}']
            seg = toks[semi + 1:semi + 1 + len(want)]
            if [x.t for x in seg] != want or semi + len(want) >= fe:
                continue
            if any(x.t == '?' for x in toks[i:semi]):
                continue
            edits.append((toks[semi].s, seg[-1].e, '?;' + nls(src, toks[semi].s, seg[-1].e)))
            cnt['question'] += 1
    return apply(src, edits)


def tl0_compound(src, cnt):
    toks = lex_tl0(src)
    edits = []
    for (_, fb, fe, _) in functions(toks):
        for i in stmt_starts(toks, fb, fe):
            if toks[i].k != 'id' or toks[i].t in ('let', 'if', 'while', 'return', 'for', 'break', 'continue', 'else'):
                continue
            semi = stmt_end(toks, i)
            if semi is None:
                continue
            # the place: a name, or a name and one [..] without a call
            q = i + 1
            if toks[q].t == '[' and toks[q].m:
                q = toks[q].m + 1
            if toks[q].t != '=':
                continue
            place = [x.t for x in toks[i:q]]
            if '(' in place:
                continue
            n = len(place)
            rhs = toks[q + 1:semi]
            if len(rhs) < n + 2 or [x.t for x in rhs[:n]] != place:
                continue
            op = rhs[n]
            if op.k != 'p' or op.t not in ('+', '-', '*', '&', '|', '^', '<<', '>>'):
                continue
            e0 = q + 1 + n + 1
            if loose(toks, e0, semi, PREC[op.t]) or e0 >= semi:
                continue
            # the right side starts with the place, so place op E is (place) op E
            edits.append((toks[q].s, toks[e0].s, op.t + '= '))
            cnt['compound'] += 1
    return apply(src, edits)


def tl0_mut(src, cnt):
    toks = lex_tl0(src)
    edits = []
    for (_, fb, fe, _) in functions(toks):
        assigned = set()
        for i in stmt_starts(toks, fb, fe):
            t = toks[i]
            if t.k == 'id' and i + 1 < fe and toks[i + 1].t in ('=', '+=', '-=', '*=', '&=', '|=', '^=', '<<=', '>>='):
                assigned.add(t.t)
        for i in stmt_starts(toks, fb, fe):
            if toks[i].t == 'let' and toks[i + 1].k == 'id' and toks[i + 1].t in assigned:
                edits.append((toks[i].e, toks[i].e, ' mut'))
                cnt['mut'] += 1
    out = apply(src, edits)
    # on the first line, so every line keeps its number
    return '#![mut_checked] ' + out if edits else out


def tl0_numbers(src, cnt):
    toks = lex_tl0(src)
    edits = []
    k = 0
    for i, t in enumerate(toks):
        if t.k != 'num':
            continue
        if i > 0 and toks[i - 1].t == '.':
            continue
        k += 1
        if t.t == '18446744073709551615':
            edits.append((t.s, t.e, 'u64::MAX'))
            cnt['max'] += 1
        elif re.fullmatch(r'[1-9][0-9]{4,}', t.t):
            d = t.t
            g = []
            while len(d) > 3:
                g.insert(0, d[-3:])
                d = d[:-3]
            g.insert(0, d)
            edits.append((t.s, t.e, '_'.join(g) + ('u64' if k % 2 else '')))
            cnt['number'] += 1
        elif k % 7 == 0 and re.fullmatch(r'[0-9]+|0x[0-9a-fA-F]+', t.t):
            edits.append((t.e, t.e, 'u64' if k % 14 else 'u8' if t.t.isdigit() and int(t.t) < 256 else 'u64'))
            cnt['number'] += 1
    return apply(src, edits)


def tl0_attrs(src, cnt):
    toks = lex_tl0(src)
    edits = []
    i = 0
    while i < len(toks):
        t = toks[i]
        if t.k == 'id' and t.t == 'gen' and i + 2 < len(toks) and toks[i + 1].k == 'id' and toks[i + 2].t == 'ends':
            edits.append((toks[i + 1].s, toks[i + 1].s, "'"))
            cnt['gen'] += 1
        if t.t == '@' and i + 1 < len(toks) and toks[i + 1].k == 'id':
            if i >= 2 and toks[i - 2].t == 'unit' and toks[i - 1].k == 'id':
                edits.append((t.s, toks[i + 1].e, "<'%s>" % toks[i + 1].t))
                cnt['unit'] += 1
                i += 2
                continue
            nm = toks[i + 1]
            end = i + 1
            if i + 2 < len(toks) and toks[i + 2].t == '(' and toks[i + 2].m:
                end = toks[i + 2].m
                if nm.t in ('pure_in', 'cache') and toks[i + 3].k == 'id':
                    edits.append((toks[i + 3].s, toks[i + 3].s, "'"))
                    cnt['gen'] += 1
            if end + 1 < len(toks) and toks[end + 1].t == ';':
                edits.append((t.s, t.e, '#!['))
                edits.append((toks[end + 1].s, toks[end + 1].e, ']'))
            else:
                edits.append((t.s, t.e, '#['))
                edits.append((toks[end].e, toks[end].e, ']'))
            cnt['attr'] += 1
            i = end + 1
            continue
        i += 1
    return apply(src, edits)


def tl0_never(src, cnt):
    toks = lex_tl0(src)
    edits = []
    for (fi, fb, fe, kind) in functions(toks):
        p = toks[fi + 2].m
        if kind == 1 and toks[p + 2].t == 'u64' and toks[fb + 1].t == 'exit' and toks[fb + 2].t == '(':
            edits.append((toks[p + 2].s, toks[p + 2].e, '!'))
            cnt['never'] += 1
    return apply(src, edits)


def sugar_tl0(src, mut=True):
    cnt = {k: 0 for k in ('for', 'question', 'compound', 'mut', 'number', 'max', 'attr', 'unit', 'gen', 'never')}
    # files are separated by 0x1c in a build; one file here
    src = tl0_loops(src, cnt, mut)
    src = tl0_question(src, cnt)
    src = tl0_compound(src, cnt)
    if mut:
        src = tl0_mut(src, cnt)
    src = tl0_numbers(src, cnt)
    src = tl0_never(src, cnt)
    src = tl0_attrs(src, cnt)
    return src, cnt


# ---- tl-ledger ----

RTY = {'address': 'Address', 'u256': 'U256', 'u128': 'U128', 'u64': 'U64', 'bool': 'Bool', 'bytes32': 'Bytes32'}


def led_type(toks, i, src):
    """The Rust spelling of the plain type at i and the token after it, or None."""
    t = toks[i]
    if t.t == 'map' and toks[i + 1].t == '[':
        keys = []
        j = i + 1
        while toks[j].t == '[' and toks[j].m == j + 2:
            keys.append(RTY.get(toks[j + 1].t, toks[j + 1].t))
            j += 3
        if not keys or toks[j].k != 'id':
            return None
        v = RTY.get(toks[j].t, toks[j].t)
        for k in reversed(keys):
            v = 'Map<%s, %s>' % (k, v)
        return v, j + 1
    if t.t == 'list' and toks[i + 1].t == '[' and toks[i + 3].t == ';' and toks[i + 4].t == '<=' and toks[i + 6].t == ']':
        return 'Vec<%s, %s>' % (RTY.get(toks[i + 2].t, toks[i + 2].t), toks[i + 5].t), i + 7
    if t.t in RTY:
        return RTY[t.t], i + 1
    return None


def sugar_ledger(src):
    cnt = {k: 0 for k in ('fn', 'require', 'type', 'state_block', 'facts', 'cost', 'rollback')}
    toks = lex_ledger(src)
    edits = []
    d = 0
    n = len(toks)
    # runs of state lines at depth 0
    i = 0
    while i < n:
        t = toks[i]
        if t.t == '{':
            d += 1
        elif t.t == '}':
            d -= 1
        elif d == 0 and t.t == 'state' and toks[i + 1].k == 'id' and toks[i + 2].t == ':':
            run = []
            j = i
            while j < n and toks[j].t == 'state' and toks[j + 1].k == 'id' and toks[j + 2].t == ':':
                e = j
                while toks[e].t != ';':
                    e += 1
                run.append((j, e))
                j = e + 1
            if len(run) >= 2:
                for k, (a, e) in enumerate(run):
                    edits.append((toks[a].s, toks[a + 1].s, 'state { ' if k == 0 else ''))
                    edits.append((toks[e].s, toks[e].e, ',' if k + 1 < len(run) else ' }'))
                cnt['state_block'] += 1
            i = j
            continue
        i += 1
    # types after ':' (states, externs, consts, parameters)
    for i in range(1, n):
        if toks[i - 1].t == ':' and toks[i].k == 'id':
            r = led_type(toks, i, src)
            if r:
                ty, nx = r
                if src[toks[i].s:toks[nx - 1].e] != ty:
                    edits.append((toks[i].s, toks[nx - 1].e, ty))
                    cnt['type'] += 1
    # ops: op -> fn, clauses -> attributes; requires
    d = 0
    for i in range(n):
        t = toks[i]
        if t.t == '{':
            d += 1
        elif t.t == '}':
            d -= 1
        if d == 0 and t.t == 'op' and toks[i + 1].k == 'id' and toks[i + 2].t == '(' and toks[i + 2].m:
            p = toks[i + 2].m
            attrs = []
            j = p + 1
            if toks[j].t == 'facts' and toks[j + 1].t == '{' and toks[j + 1].m:
                fe = toks[j + 1].m
                attrs.append('#[' + re.sub(r'//[^\n]*', '', src[toks[j].s:toks[fe].e]) + ']')
                edits.append((toks[j].s, toks[fe].e, nls(src, toks[j].s, toks[fe].e)))
                cnt['facts'] += 1
                j = fe + 1
            # zone clauses stay (fl_op_clauses: a word list before rollback)
            while toks[j].k == 'id' and toks[j].t not in ('rollback', 'cost', 'ensures', 'completes', 'reverts', 'modifies'):
                j += 1
            if toks[j].t == 'rollback':
                attrs.append('#[rollback]')
                edits.append((toks[j].s, toks[j].e, ''))
                cnt['rollback'] += 1
                j += 1
            if toks[j].t == 'cost' and toks[j + 1].t == '(' and toks[j + 1].m:
                ce = toks[j + 1].m
                attrs.append('#[cost' + src[toks[j + 1].s:toks[ce].e] + ']')
                edits.append((toks[j].s, toks[ce].e, nls(src, toks[j].s, toks[ce].e)))
                cnt['cost'] += 1
                j = ce + 1
            if toks[j].t == 'cost' and toks[j + 1].k == 'num':
                attrs.append('#[cost(%s)]' % toks[j + 1].t)
                edits.append((toks[j].s, toks[j + 1].e, ''))
                cnt['cost'] += 1
            pre = ''.join(a.replace('\n', ' ') + ' ' for a in attrs)
            edits.append((t.s, t.e, pre + 'fn'))
            cnt['fn'] += 1
        if d >= 1 and t.t == 'require':
            e = i
            depth = 0
            el = None
            while e < n and toks[e].t != ';':
                if toks[e].t == 'else' and el is None:
                    el = e
                e += 1
            if el is not None and e == el + 2 and toks[el + 1].k == 'id':
                edits.append((t.s, toks[i + 1].s, 'require!('))
                edits.append((toks[el - 1].e, toks[el + 1].s, ', '))
                edits.append((toks[e].s, toks[e].s, ')'))
                cnt['require'] += 1
    return apply(src, edits), cnt


def main():
    mode, inp, outp = sys.argv[1:4]
    mut = '--no-mut' not in sys.argv
    src = open(inp, encoding='latin-1').read()
    if mode == 'tl0':
        out, cnt = sugar_tl0(src, mut)
    else:
        out, cnt = sugar_ledger(src)
    open(outp, 'w', encoding='latin-1').write(out)
    print(json.dumps(cnt))


if __name__ == '__main__':
    main()
