#!/usr/bin/env python3
"""Random staged programs against two compilers: tl0c/modes.tl's stage axis
(the compiler under test, TLC) must accept and reject exactly what the seed's
gens.tl stage check did (seed/tlc, or REF=path): same exit code, same error
and line. Usage: fuzz_stage.py TLC [N [SEED]]; prints one line per
difference and a summary, exits 1 on any difference."""
import os, random, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STAGES = ["const", "fork", "chain", "block", "tx", "dynamic"]


def expr(r, atoms, fns, depth):
    k = r.randrange(6 if depth > 0 and fns else 4)
    if k == 0:
        return str(r.randrange(100))
    if k <= 2:
        return r.choice(atoms)
    if k == 3:
        return "(%s + %s)" % (r.choice(atoms), expr(r, atoms, fns, depth - 1))
    f = r.choice(fns)
    return "%s(%s, %s)" % (f, expr(r, atoms, fns, depth - 1), expr(r, atoms, fns, depth - 1))


def stage_attr(r, names):
    # sinks lean late (block .. dynamic), so about half the programs build
    parts = ["%s: %s" % (n, r.choice(STAGES[2:] + STAGES[4:] * 3)) for n in names if r.random() < 0.3]
    return "@stage(%s) " % ", ".join(parts) if parts else ""


def program(r):
    out = []
    consts, globs = [], []
    for i in range(3):
        a = "@stage(%s) " % r.choice(STAGES) if r.random() < 0.6 else ""
        out.append("%sconst K%d = %d;" % (a, i, r.randrange(50)))
        consts.append("K%d" % i)
    for i in range(3):
        a = "@stage(%s) " % r.choice(STAGES[3:] + ["dynamic"] * 2) if r.random() < 0.4 else ""
        out.append("%svar g%d: u64;" % (a, i))
        globs.append("g%d" % i)
    fns = []
    for i in range(4):
        name = "f%d" % i
        out.append("")
        out.append("%sfn %s(a: u64, b: u64) -> u64 {" % (stage_attr(r, ["a", "b", "return"]), name))
        atoms = ["a", "b"] + consts + globs
        out.append("    let x = %s;" % expr(r, atoms, fns, 2))
        atoms.append("x")
        out.append("    let y = %s;" % expr(r, atoms, fns, 2))
        atoms.append("y")
        if r.random() < 0.5:
            out.append("    x = %s;" % expr(r, atoms, fns, 1))
        if r.random() < 0.5:
            out.append("    %s = %s;" % (r.choice(globs), expr(r, atoms, fns, 1)))
        out.append("    return %s;" % expr(r, atoms, fns, 2))
        out.append("}")
        fns.append(name)
    out.append("")
    out.append("fn main() -> u64 {")
    atoms = consts + globs
    for f in fns:
        out.append("    %s(%s, %s);" % (f, expr(r, atoms, fns, 1), expr(r, atoms, fns, 1)))
    out.append("    return 0;")
    out.append("}")
    out.append("@legacy;")
    return "\n".join(out) + "\n"


def compile_with(tlc, src):
    p = subprocess.run([tlc, "build0"], input=src.encode(), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=120)
    return p.returncode, p.stderr.decode().strip()


def main():
    tlc = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 100
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    ref = os.environ.get("REF", os.path.join(ROOT, "seed", "tlc"))
    r = random.Random(seed)
    diff = rej = 0
    for i in range(n):
        src = program(r)
        a = compile_with(tlc, src)
        b = compile_with(ref, src)
        if a[0] != 0:
            rej += 1
        if a != b:
            diff += 1
            fd, path = tempfile.mkstemp(prefix="fuzz_stage_", suffix=".tl")
            os.write(fd, src.encode())
            os.close(fd)
            print("DIFF program %d (%s): %r vs %r" % (i, path, a, b))
    print("fuzz_stage: %d programs, %d rejected (156), %d differ" % (n, rej, diff))
    sys.exit(1 if diff else 0)


main()
