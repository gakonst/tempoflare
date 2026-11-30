#!/usr/bin/env python3
"""tlc cost's two lines per op (check.tl's worst path, then aara.tl's vector)
across goldens: for every op without a loop, the inferred ops (sload +
sstore on one path) must equal check.tl's worst path, and sload and sstore
cover its reads and writes. Prints the counts; exits 1 on a disagreement.

usage: agree.py COST_OUTPUT...
"""
import re, sys

ops = loopfree = same = exact = loops = 0
bad = []
for path in sys.argv[1:]:
    chk = {}
    for line in open(path):
        m = re.match(r"(.*): op \x60([^\x60]*)\x60: (\d+) storage operations on the worst path \((\d+) reads, (\d+) writes\)(.*)", line)
        if m:
            chk[m.group(2)] = (int(m.group(4)), int(m.group(5)), "incomplete" in m.group(6))
            continue
        m = re.match(r"(.*): op \x60([^\x60]*)\x60: sload (\d+)(.*?), sstore (\d+)(.*?), keccak", line)
        if not m:
            continue
        ops += 1
        name = m.group(2)
        sl, ss = int(m.group(3)), int(m.group(5))
        if " * len(" in line:
            loops += 1
            continue
        rd, wr, inc = chk[name]
        if inc:
            continue
        loopfree += 1
        if sl < rd or ss < wr:
            bad.append("%s %s: sload %d sstore %d below reads %d writes %d" % (path, name, sl, ss, rd, wr))
        if "worst feasible" in line or "E177" in line:
            bad.append("%s %s: ops differ from check.tl's worst path" % (path, name))
        else:
            same += 1
        if sl == rd and ss == wr:
            exact += 1
print("aara agree: %d ops, %d with loops; %d loop-free: %d with ops equal to check.tl's worst path, %d with sload and sstore equal to its reads and writes" % (ops, loops, loopfree, same, exact))
for b in bad:
    print("FAIL " + b)
sys.exit(1 if bad else 0)
