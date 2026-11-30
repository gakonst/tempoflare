#!/usr/bin/env python3
"""hillclimb/derive.py: what a tl-ledger spec already tells a compiler about speed.

A prototype outside the build (tempolang's build has no Python; this only
reads the specs). For every op of every tl-ledger program it derives, from
the source alone:

  footprint   the storage cells the op may touch, keys as symbolic
              expressions over the op's parameters
  static      whether every key is a function of calldata alone (params,
              consts, literals, extern inputs keyed by those): then
              admission computes the exact footprint before execution
              (prefetch, conflict groups, an access list nobody declares)
  algebra     for each state variable, how the op uses it:
                read   read only
                delta  written only by += / -=, read only in monotone
                       guards (amount <= cell): commutes with other deltas
                       under a window (TL_PARX's delta window, derived
                       instead of hand-written)
                order  a counter bumped by a literal and also read or used
                       as a key: a serialization point
                exact  anything else (= writes, value reads)
  cost        reads / writes in the body (all paths summed; tlc cost gives
              the worst path)

It is a tolerant scanner, not tlc's parser: it understands the statement
forms the specs use (require, if/else, let, cell assignments) and lists
what it could not classify instead of guessing.

usage: python3 -I hillclimb/derive.py [--md] examples/tip20_core.tl examples/precompiles/*.tl
"""
import re
import sys
from collections import defaultdict

IDENT = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
KEYWORDS = {
    "require", "else", "if", "let", "op", "true", "false", "old", "sum",
    "max_u256", "max_u128", "max_u64", "when", "read",
}


def strip_comments(src):
    return re.sub(r"//[^\n]*", "", src)


def match_close(s, i, o, c):
    depth = 0
    for j in range(i, len(s)):
        if s[j] == o:
            depth += 1
        elif s[j] == c:
            depth -= 1
            if depth == 0:
                return j
    return len(s) - 1


class Program:
    def __init__(self, path):
        self.path = path
        src = strip_comments(open(path).read())
        self.states = {}
        for m in re.finditer(r"^\s*state\s+(\w+)\s*:\s*([^;]+);", src, re.M):
            # ghost outputs (out, auth_out, view_out, ...) are return values
            # the model stores, not node storage
            if re.search(r"(^|_)out(_|$)", m.group(1)):
                continue
            self.states[m.group(1)] = m.group(2).count("map[")
        self.externs = set(re.findall(r"^\s*extern\s+(\w+)", src, re.M))
        self.consts = set(re.findall(r"^\s*const\s+(\w+)", src, re.M))
        self.ops = []
        for m in re.finditer(r"^op\s+(\w+)\s*\(([^)]*)\)", src, re.M):
            name, params = m.group(1), m.group(2)
            pnames = [p.split(":")[0].strip() for p in params.split(",") if p.strip()]
            b = src.index("{", m.end())
            e = match_close(src, b, "{", "}")
            self.ops.append(Op(self, name, pnames, src[b + 1:e]))


class Access:
    def __init__(self, var, keys, kind, static):
        self.var, self.keys, self.kind, self.static = var, keys, kind, static

    def cell(self):
        return self.var + "".join("[%s]" % k for k in self.keys)


class Op:
    def __init__(self, prog, name, params, body):
        self.prog, self.name, self.params = prog, name, params
        self.lets = {}
        self.accesses = []
        self.unknown = []
        self.reads = self.writes = 0
        self._scan(body)

    def _is_static_expr(self, e):
        p = self.prog
        for t in IDENT.findall(e):
            if t in KEYWORDS or t in self.params or t in p.consts or t.isupper() or t in p.externs:
                continue
            if t in self.lets and not self.lets[t]:
                continue
            if re.fullmatch(r"[0-9_]+|0x[0-9a-fA-F]+", t):
                continue
            return False
        return True

    def _cells(self, e):
        out = []
        for m in IDENT.finditer(e):
            v = m.group(0)
            if v not in self.prog.states:
                continue
            if m.start() > 0 and (e[m.start() - 1].isalnum() or e[m.start() - 1] == "_"):
                continue
            keys, j = [], m.end()
            while j < len(e) and e[j] == "[":
                k = match_close(e, j, "[", "]")
                keys.append(e[j + 1:k].strip())
                j = k + 1
            out.append((v, keys, m.start(), j))
        return out

    def _record(self, var, keys, kind):
        static = all(self._is_static_expr(k) for k in keys)
        self.accesses.append(Access(var, keys, kind, static))
        for k in keys:
            self._reads_in(k, "value")

    def _reads_in(self, e, ctx):
        for v, keys, s, t in self._cells(e):
            kind = "guard" if ctx == "guard" and self._monotone(e, s, t) else "value"
            self._record(v, keys, "read_" + kind)
            self.reads += 1

    def _monotone(self, e, s, t):
        # the atom around the cell, between && / || / parentheses
        cands = [e.rfind("&&", 0, s), e.rfind("||", 0, s)]
        start = max(cands)
        start = 0 if start < 0 else start + 2
        ends = [x for x in (e.find("&&", t), e.find("||", t)) if x >= 0]
        end = min(ends) if ends else len(e)
        atom = e[start:end].strip().strip("()").strip()
        cell = e[s:t].strip()
        m = re.fullmatch(r"(.+?)\s*(<=|>=|<|>)\s*(.+)", atom)
        if not m:
            return False
        lhs, op, rhs = m.group(1).strip(), m.group(2), m.group(3).strip()
        # amount <= cell / cell >= amount: the lower bound a debit needs,
        # which a delta window carries as "the least balance needed"
        return (rhs == cell and op in ("<=", "<")) or (lhs == cell and op in (">=", ">"))

    def _scan(self, body):
        for raw in re.split(r"[;{}]", body):
            s = " ".join(raw.split())
            if not s or s == "else":
                continue
            m = re.match(r"^(?:else\s+)?if\s+(.*)$", s)
            if m:
                self._reads_in(m.group(1), "guard")
                continue
            m = re.match(r"^require\s+(.*?)(?:\s+else\s+\w+)?$", s)
            if m:
                self._reads_in(m.group(1), "guard")
                continue
            m = re.match(r"^let\s+(\w+)(?:\s*:\s*\w+)?\s*=\s*(.*)$", s)
            if m:
                self.lets[m.group(1)] = (not self._is_static_expr(m.group(2))) or bool(self._cells(m.group(2)))
                self._reads_in(m.group(2), "value")
                continue
            m = re.match(r"^(\w+)((?:\[.*?\])*)\s*(\+=|-=|\*=|=)\s*(.*)$", s)
            if m:
                var, keystr, aop, rhs = m.groups()
                keys, j = [], 0
                while j < len(keystr) and keystr[j] == "[":
                    k = match_close(keystr, j, "[", "]")
                    keys.append(keystr[j + 1:k].strip())
                    j = k + 1
                self._reads_in(rhs, "value")
                if var in self.prog.states:
                    kind = {"+=": "add", "-=": "sub"}.get(aop, "set")
                    if kind == "add" and re.fullmatch(r"\d+", rhs.strip()):
                        kind = "bump"
                    self._record(var, keys, kind)
                    self.writes += 1
                continue
            self.unknown.append(s)

    def algebra(self):
        by = defaultdict(set)
        for a in self.accesses:
            by[a.var].add(a.kind)
        used_as_key = set()
        for a in self.accesses:
            for k in a.keys:
                used_as_key.update(t for t in IDENT.findall(k) if t in self.prog.states)
        out = {}
        for v, kinds in by.items():
            if not kinds & {"add", "sub", "set", "bump"}:
                out[v] = "read"
            elif "bump" in kinds and (v in used_as_key or kinds & {"read_value", "read_guard"}):
                out[v] = "order"
            elif "set" in kinds or "read_value" in kinds:
                out[v] = "exact"
            else:
                out[v] = "delta"
        return out

    def static(self):
        return all(a.static for a in self.accesses)

    def dyn_keys(self):
        return sorted({a.cell() for a in self.accesses if not a.static})


def main(argv):
    md = "--md" in argv
    progs = [Program(p) for p in argv if not p.startswith("--")]
    tot = defaultdict(int)
    rows = []
    for p in progs:
        for o in p.ops:
            alg = o.algebra()
            tot["ops"] += 1
            tot["static"] += o.static()
            tot["unknown"] += bool(o.unknown)
            tot["writing"] += any(c != "read" for c in alg.values())
            tot["writing_delta_only"] += bool(alg) and all(c in ("read", "delta") for c in alg.values()) and any(c == "delta" for c in alg.values())
            for c in alg.values():
                tot["pairs_" + c] += 1
            rows.append((p.path.split("/")[-1], o, alg))
    if md:
        print("| program | op | calldata footprint | reads/writes | delta | order | exact | keys that need state |")
        print("|---|---|---|---|---|---|---|---|")
        for f, o, alg in rows:
            col = lambda c: ", ".join(sorted(v for v, k in alg.items() if k == c)) or "-"
            print("| %s | %s | %s | %d/%d | %s | %s | %s | %s |" % (
                f, o.name, "yes" if o.static() else "no", o.reads, o.writes,
                col("delta"), col("order"), col("exact"), ", ".join(o.dyn_keys()) or "-"))
        print()
    n = max(1, tot["ops"])
    print("programs %d, ops %d" % (len(progs), tot["ops"]))
    print("ops whose whole footprint is a function of calldata: %d (%.0f%%)" % (tot["static"], 100.0 * tot["static"] / n))
    print("ops that write and whose writes are all deltas: %d of %d writing ops" % (tot["writing_delta_only"], tot["writing"]))
    pairs = max(1, sum(tot[k] for k in tot if k.startswith("pairs_")))
    for c in ("read", "delta", "order", "exact"):
        print("(op, state) pairs %-5s: %d (%.0f%%)" % (c, tot["pairs_" + c], 100.0 * tot["pairs_" + c] / pairs))
    if tot["unknown"]:
        print("ops with statements the scanner did not classify: %d" % tot["unknown"])
        for f, o, alg in rows:
            for u in o.unknown[:1]:
                print("  %s %s: %s" % (f, o.name, u[:110]))


if __name__ == "__main__":
    main(sys.argv[1:])
