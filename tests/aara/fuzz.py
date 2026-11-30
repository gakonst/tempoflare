#!/usr/bin/env python3
"""AARA soundness fuzzing (docs/HILLCLIMB.md, "Implemented: aara").

Random tl-ledger programs with list parameters, top-level for loops, walks,
branches, map2 cells, map-keyed keys and node event declarations; each op's
bound from tlc cost (aara.tl) against the storage reads, writes and map-key
hashes the interpreter really performs (tlc run, built with
tests/aara/fuzz.sh's counting edits to interp.tl) and the logs the op's
event declarations emit for its actual arguments. The bound, evaluated at
the call's list and walk sizes, must never be below what ran.

usage: fuzz.py TLC TLC_COUNT SEED N [WORK]
Prints one summary line; exits 1 on the first exceeded bound (the program
and the call are kept in WORK).
"""
import os, random, re, subprocess, sys, tempfile

STATES = [  # name, declaration (the index is the state's number)
    ("s0", "state s0: u256;"), ("s1", "state s1: u256;"),
    ("m0", "state m0: map[address] u256;"), ("m1", "state m1: map[address] u256;"),
    ("b0", "state b0: map[address] bool;"), ("d0", "state d0: map[address][address] u256;"),
    ("k0", "state k0: map[address] address;"), ("e0", "extern e0: u256;"),
    ("x0", "extern x0: map[address] u256;"), ("hd", "state hd: u128;"),
    ("nx", "state nx: map[u128] u128;"), ("qv", "state qv: map[u128] u256;"),
]
SI = {n: i for i, (n, _) in enumerate(STATES)}
ADDRS = [1, 2, 3, 4]
AMTS = [0, 1, 2, 5, 100]


class Gen:
    def __init__(self, rng):
        self.r = rng

    def expr(self, sc, d=0):
        r = self.r
        keys = sc["addr"]
        opts = ["a", "lit", "s0", "s1", "m0", "m1", "d0", "e0", "x0", "mk"]
        if sc["locals"]:
            opts += ["loc", "loc"]
        if sc.get("cur"):
            opts += ["qv", "qv"]
        if d < 2:
            opts += ["bin", "bin"]
        o = r.choice(opts)
        if o == "a":
            return "a"
        if o == "lit":
            return str(r.choice([0, 1, 2, 7, 100]))
        if o == "loc":
            return r.choice(sc["locals"])
        if o in ("s0", "s1", "e0"):
            return o
        if o in ("m0", "m1", "x0"):
            return "%s[%s]" % (o, r.choice(keys))
        if o == "d0":
            return "d0[%s][%s]" % (r.choice(keys), r.choice(keys))
        if o == "mk":
            return "m0[k0[%s]]" % r.choice(sc["params"])
        if o == "qv":
            return "qv[%s]" % sc["cur"]
        return "%s %s %s" % (self.expr(sc, d + 1), r.choice(["+", "-"]), self.expr(sc, d + 1))

    def atom(self, sc):
        r = self.r
        k = r.randrange(5)
        if k == 0:
            return "b0[%s]" % r.choice(sc["addr"])
        if k == 1:
            return "!b0[%s]" % r.choice(sc["addr"])
        if k == 2:
            return "%s %s %s" % (r.choice(sc["addr"]), r.choice(["==", "!="]), r.choice(sc["addr"]))
        return "%s %s %s" % (self.expr(sc, 1), r.choice(["<", "<=", ">", ">=", "==", "!="]), self.expr(sc, 1))

    def cond(self, sc):
        return " && ".join(self.atom(sc) for _ in range(self.r.choice([1, 1, 2])))

    def assign(self, sc):
        r = self.r
        keys = sc["addr"]
        k = r.randrange(7)
        if k == 0:
            return "s0 = %s;" % self.expr(sc)
        if k == 1:
            return "s1 %s %s;" % (r.choice(["+=", "-="]), self.expr(sc))
        if k == 2:
            return "m0[%s] %s %s;" % (r.choice(keys), r.choice(["=", "+=", "-="]), self.expr(sc))
        if k == 3:
            return "m1[%s] = %s;" % (r.choice(keys), self.expr(sc))
        if k == 4:
            return "d0[%s][%s] %s %s;" % (r.choice(keys), r.choice(keys), r.choice(["=", "+="]), self.expr(sc))
        if k == 5:
            return "b0[%s] = %s;" % (r.choice(keys), r.choice(["true", "false"]))
        if sc.get("cur"):
            return "qv[%s] = %s;" % (sc["cur"], self.expr(sc))
        return "k0[%s] = %s;" % (r.choice(sc["params"]), r.choice(sc["params"]))

    def block(self, sc, n, depth, writes, ind):
        r = self.r
        out = []
        for _ in range(n):
            k = r.randrange(10)
            pad = "    " * ind
            if k < 3:
                out.append(pad + "require %s else E%d;" % (self.cond(sc), r.randrange(3)))
            elif k < 5 and sc["nlet"] < 6 and depth == 0:
                nm = "l%d" % sc["nlet"]
                sc["nlet"] += 1
                out.append(pad + "let %s = %s;" % (nm, self.expr(sc)))
                sc["locals"].append(nm)
            elif k < 8 and writes:
                out.append(pad + self.assign(sc))
            elif depth < 3:
                out.append(pad + "if %s {" % self.cond(sc))
                out += self.block(sc, r.randrange(3), depth + 1, writes, ind + 1)
                if r.randrange(2):
                    out.append(pad + "} else {")
                    out += self.block(sc, r.randrange(3), depth + 1, writes, ind + 1)
                out.append(pad + "}")
            else:
                out.append(pad + "require %s else E9;" % self.cond(sc))
        return out

    def loop(self, sc, lists, writes, nloop):
        r = self.r
        if r.randrange(4) == 0:
            cur = "v%d" % nloop
            head = "walk %s from hd next nx {" % cur
            inner = dict(sc, addr=list(sc["params"]), locals=[], cur=cur, nlet=sc["nlet"])
        else:
            xs = r.choice(lists)
            el = "it%d" % nloop
            head = "for %s in %s {" % (el, xs)
            inner = dict(sc, addr=sc["params"] + [el], locals=[], cur=None, nlet=sc["nlet"])
        body = self.block(inner, r.randrange(1, 4), 1, writes, 2)
        sc["nlet"] = inner["nlet"]
        return ["    " + head] + body + ["    }"]

    def op(self, i):
        r = self.r
        sc = {"params": ["p"], "addr": ["p"], "locals": [], "nlet": 0, "cur": None}
        lists = ["xs", "ys"]
        lines = []
        nloop = 0
        # at most two loops: the interpreter holds 6 arguments (interp.tl
        # IS_ARG .. IS_LOC), and each loop's element or cursor takes one
        for _ in range(r.randrange(2, 7)):
            if r.randrange(3) == 0 and nloop < 1:
                lines += self.loop(sc, lists, False, nloop)
                nloop += 1
            else:
                lines += self.block(sc, 1, 0, True, 1)
        if r.randrange(2):
            lines += self.loop(sc, lists, True, nloop)
        elif nloop < 2:
            lines += self.loop(sc, lists, False, nloop)
        hdr = "op o%d(p: address, a: u256, xs: list[address; <= 4], ys: address[3]) rollback {" % i
        evs = []
        for k in range(r.randrange(4)):
            tail = r.choice(["", "", " 1 each xs", " 1 each ys", " when a %d" % r.choice([0, 1]),
                             " 1 each xs when a %d" % r.choice([0, 1])])
            evs.append((tail, "node event o%d = 0x%02x (p) a%s;" % (i, k + 1, tail)))
        return [hdr] + lines + ["}", ""], evs

    def program(self, nops):
        text = ["ledger fz lang2;", ""] + [d for _, d in STATES] + [""]
        events = {}
        for i in range(nops):
            body, evs = self.op(i)
            text += body
            events[i] = [t for t, _ in evs]
            text += [e for _, e in evs]
        return "\n".join(text) + "\n", events


def limbs(v):
    return "%d 0 0 0" % v


def parse_bounds(out):
    """op name -> {resource: (constant, {size: coefficient})} from tlc cost's aara lines."""
    res = {}
    for line in out.splitlines():
        m = re.match(r"[^:]*: op \x60([^\x60]*)\x60: (sload .*) \(worst path\)", line)
        if not m:
            continue
        b = {}
        for part in m.group(2).split(", "):
            words = part.split(" + ")
            rname, c = words[0].split(" ")
            terms = {}
            for w in words[1:]:
                if w == "host":
                    continue
                k, s = w.split(" * ")
                terms[s[len("len("):-1]] = int(k)
            b[rname] = (int(c), terms)
        res[m.group(1)] = b
    return res


def main():
    tlc, tlcc, seed, n = sys.argv[1], sys.argv[2], int(sys.argv[3], 0), int(sys.argv[4])
    work = sys.argv[5] if len(sys.argv) > 5 else tempfile.mkdtemp()
    rng = random.Random(seed)
    progs = calls = okc = tight = invalid = 0
    worst = 0.0
    for it in range(n):
        g = Gen(random.Random(rng.getrandbits(64)))
        text, events = g.program(rng.randrange(1, 4))
        path = os.path.join(work, "p.tl")
        with open(path, "w") as f:
            f.write(text)
        cp = subprocess.run([tlc, "cost", path], capture_output=True, text=True, timeout=600)
        if "error[cost]: E17" in cp.stdout:
            sys.stdout.write(cp.stdout)
            print("FAIL aara error on program %d (%s)" % (it, path))
            sys.exit(1)
        bounds = parse_bounds(cp.stdout)
        if len(bounds) != len(events):
            invalid += 1
            continue
        progs += 1
        cmds = []
        meta = []
        walk = 0
        for c in range(24):
            if c % 6 == 0:
                # a fresh state: cells over the address pool and a walk chain
                cmds.append("r")
                for s in ("s0", "s1", "e0"):
                    cmds.append("x %d %s %s %s" % (SI[s], limbs(0), limbs(0), limbs(rng.choice(AMTS))))
                for s in ("m0", "m1", "x0", "b0", "k0"):
                    for a in ADDRS:
                        v = rng.choice(ADDRS) if s == "k0" else (rng.randrange(2) if s == "b0" else rng.choice(AMTS))
                        cmds.append("x %d %s %s %s" % (SI[s], limbs(a), limbs(0), limbs(v)))
                for a in ADDRS:
                    for b in ADDRS:
                        cmds.append("x %d %s %s %s" % (SI["d0"], limbs(a), limbs(b), limbs(rng.choice(AMTS))))
                walk = rng.randrange(6)
                cmds.append("x %d %s %s %s" % (SI["hd"], limbs(0), limbs(0), limbs(1 if walk else 0)))
                for j in range(1, walk + 1):
                    cmds.append("x %d %s %s %s" % (SI["nx"], limbs(j), limbs(0), limbs(j + 1 if j < walk else 0)))
                    cmds.append("x %d %s %s %s" % (SI["qv"], limbs(j), limbs(0), limbs(rng.choice(AMTS))))
            o = rng.randrange(len(events))
            p, a = rng.choice(ADDRS), rng.choice(AMTS)
            nx, ny = rng.randrange(5), rng.randrange(4)
            args = [limbs(p), limbs(a), str(nx)] + [limbs(rng.choice(ADDRS)) for _ in range(nx)]
            args += [str(ny)] + [limbs(rng.choice(ADDRS)) for _ in range(ny)]
            cmds.append("o %d %s" % (o, " ".join(args)))
            meta.append((o, a, nx, ny, walk))
        with open(os.path.join(work, "p.cmds"), "w") as f:
            f.write("\n".join(cmds) + "\n")
        with open(os.path.join(work, "p.cmds")) as fin:
            rp = subprocess.run([tlcc, "run", path], stdin=fin, capture_output=True, text=True, timeout=600)
        outs = [l for l in rp.stdout.splitlines() if l.startswith("c ")]
        if len(outs) != len(meta):
            print("FAIL tlc run printed %d outcomes for %d calls (%s)" % (len(outs), len(meta), path))
            sys.stdout.write(rp.stdout[-2000:] + rp.stderr[-2000:])
            sys.exit(1)
        for (o, a, nx, ny, walk), line in zip(meta, outs):
            w = line.split()
            got = {"sload": int(w[1]), "sstore": int(w[2]), "keccak": int(w[3])}
            logs = 0
            if w[4] == "ok":
                okc += 1
                for t in events[o]:
                    m = re.search(r"when a (\d+)", t)
                    if m and int(m.group(1)) != a:
                        continue
                    logs += nx if "each xs" in t else ny if "each ys" in t else 1
            got["log"] = logs
            b = bounds["o%d" % o]
            size = {"xs": nx, "ys": ny}
            calls += 1
            hit = False
            for rname, v in got.items():
                c, terms = b[rname]
                bound = c + sum(k * size.get(s, walk) for s, k in terms.items())
                if v > bound:
                    print("FAIL op o%d (a %d, |xs| %d, |ys| %d, walk %d): %s %d above its bound %d (%s)" % (o, a, nx, ny, walk, rname, v, bound, path))
                    sys.exit(1)
                if bound:
                    worst = max(worst, v / bound)
                if v == bound and v > 0:
                    hit = True
            tight += hit
    print("aara fuzz: seed %#x: %d programs (%d did not parse), %d calls (%d completed), no bound exceeded; %d calls met a bound exactly, max count/bound %.2f" % (seed, progs, invalid, calls, okc, tight, worst))


if __name__ == "__main__":
    main()
