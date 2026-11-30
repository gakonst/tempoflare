#!/usr/bin/env python3
"""Source-shape guard ONLY, not a native worker-interleaving regression.

Run from any directory:
  python3 -I -B tests/node/parx_recovery/check_source.py

Checks the shared cached-state fallback registration and its safety dependencies.
An explicit native, real-worker fault schedule is still required. In particular,
passing this file says nothing about runtime roots, reaping or memory ordering.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]


def need(condition, message):
    if not condition:
        raise ValueError(message)


def compact(source):
    # These functions have no block comments or brace-bearing string literals.
    return re.sub(r"\s+", "", re.sub(r"//[^\n]*", "", source))


def function(source, name):
    starts = list(re.finditer(r"\bfn " + re.escape(name) + r"\(", source))
    need(len(starts) == 1, name + ": expected one definition")
    start = source.index("{", starts[0].end())
    depth = 1
    end = start + 1
    while depth and end < len(source):
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    need(depth == 0, name + ": unterminated body")
    return compact(source[start + 1:end - 1])


def check_registration(source):
    body = function(source, "imp_px_exec")
    call = "imp_po_push(wadd(imp_pa_g,k));"
    registration = "letst=imp_px_state(h);ifimp_px_on==2&&st==0{" + call + "}"
    need(body.count(call) == 1, "fallback must register exactly once")
    need(registration in body, "register the cached pending state after every wait-loop exit")
    need(body.index("cr_resume();") < body.index(registration) < body.index("lettag=0;"),
         "registration must follow the loop and precede sender/local execution")
    need(body.count("letst=imp_px_state(h);") == 1,
         "fallback and replay must share one state snapshot")
    need("ifst==1{" in body, "ready-record handling disappeared")
    need("imp_po_resolve(own-1);ifimp_po_tn[own-1]==0{exec_par_own(own);}" in body,
         "pending writes must be resolved before enabling owner skips")


def rejected(source):
    try:
        check_registration(source)
    except ValueError:
        return True
    return False


def main():
    source = (ROOT / "src-tl/node/import.tl").read_text()
    tail = (ROOT / "src-tl/node/handler_par_tail.tl").read_text()
    ahead = (ROOT / "src-tl/exec/par_ahead.tl").read_text()
    check_registration(source)
    push = function(source, "imp_po_push")
    need(push.startswith("ifimp_pon>=IMP_PO_MAX{returnexec_par_ooff();}"),
         "full pending queue must disable skips, not drop tracking silently")
    need("imp_po[imp_pon]=gk;imp_pon=imp_pon+1;" in push,
         "pending entry must be stored before incrementing the count")
    clear = function(source, "imp_po_clear")
    need("imp_pon=0;" in clear and "imp_po_tn[w]=0;" in clear,
         "next-window clear must reset the queue and worker taints")
    start = function(ahead, "pax_start")
    need("exec_par_oclear(1);imp_po_clear();" in start,
         "pending lifetime must end with the window-owner reset")
    off = function(tail, "exec_par_ooff")
    need("px_oon=0;px_ow=0;" in off, "overflow must disable both current and future owner skips")
    resolve = function(source, "imp_po_resolve")
    need("ifs==1{letrl=load64(hh+16);exec_par_ofore(imp_pa_at(load64(hh+8),rl),rl);}" in resolve,
         "a late published record must mark its writes foreign")
    need("elseifs==2{" in resolve and "imp_po_taint(o-1);" in resolve,
         "a late no-record write must taint its worker")
    # Guard self-tests are deliberately lexical, not behavioral simulations.
    call = "imp_po_push(wadd(imp_pa_g, k));"
    need(source.count(call) == 1, "expected the reviewed call spelling")
    need(rejected(source.replace(call, "", 1)), "guard accepted missing registration")
    old = source.replace(call, "", 1).replace(
        "if imp_px_on == 2 && imp_pa_wait == 0 {",
        "if imp_px_on == 2 && imp_pa_wait == 0 {\n" + call, 1)
    need(rejected(old), "guard accepted registration on the no-wait path only")
    need(rejected(source.replace("if imp_px_on == 2 && st == 0 {",
                                 "if imp_px_on == 2 && st == 1 {", 1)),
         "guard accepted registration of ready rather than pending records")
    print("PASS parx_recovery source-shape guard and lexical mutants; NOT a runtime regression")


if __name__ == "__main__":
    main()
