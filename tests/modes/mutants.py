#!/usr/bin/env python3
"""Hand mutants of the modes checker and its code generation: each mutant
edits src-tl/tl0c/modes.tl or gen.tl, builds tlc with the seed, and runs
tests/modes and tests/gens (reject outputs, ok runs), the ghost erasure and
tests/modes/fuzz_stage.py. KILLED when anything fails.
Usage: mutants.py [NAME...] (all by default); MUTANTS_DIR is the scratch
directory (default $TMPDIR/modes-mutants)."""
import os, shutil, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
W = os.environ.get("MUTANTS_DIR", os.path.join(tempfile.gettempdir(), "modes-mutants"))
M = [
 ("leq_always", "tl0c/modes.tl", "    return (a & not(b)) == 0;", "    return 1;"),
 ("escape_off", "tl0c/modes.tl", "    if (v & MD_LOC) != 0 || (p & md_dlp) != 0 {\n        sf_viol(191, line);", "    if (p & md_dlp) != 0 {\n        sf_viol(191, line);"),
 ("summary_off", "tl0c/modes.tl", "        md_new = md_new | (p & not(md_dlp));", "        md_new = md_new;"),
 ("stale_noloop", "tl0c/modes.tl", "            if lb < t && le > t && md_ender_in(j, le, rr) {", "            if lb < t && le > t && md_ender_in(j, le, rr) && 0 {"),
 ("stale_call_off", "tl0c/modes.tl", "                    if rr != 0 && md_reaches(c, rr) {", "                    if rr != 0 && md_reaches(c, rr) && 0 {"),
 ("shared_store", "tl0c/modes.tl", "    if c == MD_CONC || (c != 0 && st) {", "    if c == MD_CONC {"),
 ("con_load_off", "tl0c/modes.tl", "            if k == 0 {\n                md_con_access(v, 0, line);", "            if k == 9 {\n                md_con_access(v, 0, line);"),
 ("disjoint_same", "tl0c/modes.tl", "        return md_le(as1, ac, als, alc, bs1, bc) || md_le(bs1, bc, bls, blc, as1, ac);", "        return 1;"),
 ("le_strict", "tl0c/modes.tl", "    return ac1 + lc1 <= bc1;", "    return ac1 + lc1 < bc1;"),
 ("refine_edge", "tl0c/modes.tl", "            if sf_ash[ix] >= h || sf_asl[ix] < md_ty_lo(s, k) {", "            if sf_ash[ix] > h || sf_asl[ix] < md_ty_lo(s, k) {"),
 ("refine_low", "tl0c/modes.tl", "            if sf_ash[ix] >= h || sf_asl[ix] < md_ty_lo(s, k) {", "            if sf_ash[ix] >= h {"),
 ("ghost_arg_pure", "tl0c/modes.tl", "                            if md_ghost_arg(c, k) && md_ghost_pure(j, e) == 0 {", "                            if md_ghost_arg(c, k) && md_ghost_pure(j, e) == 9 {"),
 ("ghost_let_pure", "tl0c/modes.tl", "                if md_ghost_pure(t + 5, r) == 0 || un_tp(r + 1, P_SEMI) == 0 {", "                if un_tp(r + 1, P_SEMI) == 0 {"),
 ("exit_path_all", "tl0c/modes.tl", "        if md_ends_noret(lb, rb) {\n            return 1;", "        if 1 {\n            return 1;"),
 ("za_mmap_sys", "tl0c/modes.tl", "    return v == 9 || v == 12 || v == 25;", "    return v == 12 || v == 25;"),
 ("za_strict_as_relaxed", "tl0c/modes.tl", "        if (m == 2 && md_zs[i]) || (m == 1 && md_zr[i]) {", "        if (m == 2 && md_zr[i]) || (m == 1 && md_zr[i]) {"),
 ("cse_self_store", "tl0c/modes.tl", "            if md_cse_p[k] == q {\n                md_cse_at[k] = 0;", "            if md_cse_p[k] == q && 0 {\n                md_cse_at[k] = 0;"),
 ("cse_labels", "tl0c/modes.tl", "md_cse_epoch && bound <= at && at <= now;", "md_cse_epoch && at <= now;"),
 ("cse_calls", "tl0c/modes.tl", " || n == S_ARGV || n > S_NW_LAST {", " || n == S_ARGV {"),
 ("cse_globals", "tl0c/gen.tl", "        if md_cse_n != 0 && (k != T0_K_NAME || gen_local(r_sym) == 0) {", "        if md_cse_n != 0 && (k != T0_K_NAME || gen_local(r_sym) == 0) && 0 {"),
 ("stage_args_join", "tl0c/modes.tl", "                            if gn_rst[s] == 0 {\n                                v = v | (md_ev & MD_STG);", "                            if gn_rst[s] == 0 {\n                                v = v;"),
 ("ghost_inline_eval", "tl0c/gen.tl", "        if na < np && md_ghost_arg(n, na) {", "        if na < np && md_ghost_arg(n, na) && 0 {"),
 ("unique_param_disjoint", "tl0c/modes.tl", "        return ua || ub;", "        return 1;"),
]
def run(cmd, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
def tests(tlc):
    fails = []
    for d in ["modes", "gens"]:
        for f in sorted(os.listdir(f"{ROOT}/tests/{d}")):
            p = f"{ROOT}/tests/{d}/{f}"
            if f.startswith("reject_") and f.endswith(".tl"):
                try:
                    r = subprocess.run([tlc, "build0"], stdin=open(p), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=120)
                except subprocess.TimeoutExpired:
                    fails.append(f + " (timeout)"); continue
                want = open(p[:-3] + ".out", "rb").read()
                if r.stderr != want:
                    fails.append(f)
            elif f.startswith("ok_") and f.endswith(".tl"):
                r = subprocess.run([tlc, "build0"], stdin=open(p), capture_output=True, timeout=120)
                if r.returncode != 0:
                    fails.append(f + " (build)"); continue
                open(f"{W}/hm.bin", "wb").write(r.stdout); os.chmod(f"{W}/hm.bin", 0o755)
                try:
                    rc = subprocess.run([f"{W}/hm.bin"], timeout=60).returncode
                except subprocess.TimeoutExpired:
                    rc = -1
                if rc != 0:
                    fails.append(f + " (run)")
    a = subprocess.run([tlc, "build0"], stdin=open(f"{ROOT}/tests/modes/ok_ghost.tl"), capture_output=True, timeout=120).stdout
    b = subprocess.run([tlc, "build0"], stdin=open(f"{ROOT}/tests/modes/ghost_plain.tl"), capture_output=True, timeout=120).stdout
    if a != b:
        fails.append("ghost erasure")
    r = run(f"python3 {ROOT}/tests/modes/fuzz_stage.py {tlc} 40 7", timeout=600)
    if r.returncode != 0:
        fails.append("fuzz_stage")
    return fails
os.makedirs(W, exist_ok=True)
only = sys.argv[1:]
for name, f, old, new in M:
    if only and name not in only:
        continue
    d = f"{W}/{name}"
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(f"{ROOT}/src-tl", f"{d}/src-tl")
    p = f"{d}/src-tl/{f}"
    s = open(p).read()
    if s.count(old) != 1:
        print(f"{name}: EDIT DID NOT APPLY ({s.count(old)})", flush=True); continue
    open(p, "w").write(s.replace(old, new))
    files = " ".join(f"{d}/src-tl/{x.strip()}" for x in open(f"{ROOT}/src-tl/tlc.files") if x.strip())
    r = run(f"{ROOT}/scripts/build0.sh -o {d}/tlc {files}", timeout=900)
    if r.returncode != 0:
        print(f"{name}: UNBUILT {r.stderr.strip().splitlines()[0][:100]}", flush=True); continue
    fails = tests(f"{d}/tlc")
    print(f"{name}: {'KILLED by ' + ', '.join(fails[:4]) if fails else 'SURVIVED'}", flush=True)
    shutil.rmtree(f"{d}/src-tl", ignore_errors=True)
