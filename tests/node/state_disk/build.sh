#!/bin/sh
# Builds src-tl/drivers/node_state_disk.tl over the node's state stack in one
# STATE_FILES mode: full (the reference: the state-bloat dump given as the
# store argument loads into the tables, prestate_bloat_file) or disk3
# (node/state_disk3.tl, the backend itself, docs/engine/disk3.md; disk2 is
# retired).
# Usage: sh tests/node/state_disk/build.sh full|disk3 OUT (KEEP_TMPD=1 keeps the generated helpers;
# DRIVER=file links that driver in place of drivers/node_state_disk.tl, XSHIM=file
# before it (full mode: with store/pages.tl's byte helpers, which the driver reads): drivers/node_state_xe.tl with tests/d3xe_full.tl or, D3_XE=1, tests/d3xe_seam.tl)
set -eu
cd "$(dirname "$0")/../../.."
MODE=$1
OUT=$2
TLC=tests/store/tlc
S=src-tl
case $MODE in full|disk3) ;; *) echo "state_disk/build.sh: mode full or disk3" >&2; exit 2;; esac
export STATE_FILES=$MODE
. "$S/node/sources.sh" > /dev/null
T=$S/store
K="$S/crypto/keccak.tl $S/crypto/keccak_f.tl"
TMPD=$(mktemp -d)
[ -n "${KEEP_TMPD:-}" ] || trap 'rm -rf "$TMPD"' EXIT
echo 'fn sf_exec_full() -> u64 { return 0; }' > "$TMPD/sf_exec.tl"
# node/iface.tl's if_nohist, which node/state_full.tl reads (f60d20c9): this build links no iface.tl
echo 'var if_nohist: u64;' >> "$TMPD/sf_exec.tl"
# and its if_root_here, which node/state_full.tl sets (TL_FULL_R3)
echo 'var if_root_here: u64;' >> "$TMPD/sf_exec.tl"
# and its if_par_veto, which node/state_disk3.tl sets at the store's open
echo 'var if_par_veto: u64;' >> "$TMPD/sf_exec.tl"
# shellcheck disable=SC2154
# (the driver sets sf_canary: src-tl/tests/sf_canary.tl in place of the
# node's no-op seam)
SF=$(echo " $ST " | sed "s| $S/node/state_full_canary_none.tl | $S/tests/sf_canary.tl |; s| $T/mpt.tl | |; s| [^ ]*/state_full.tl | |; s| $S/node/store_load[_a-z]*.tl | |; s| [^ ]*/sf_exec.tl | $TMPD/sf_exec.tl |")
SFULL=$S/node/state_full.tl
# eng_kept_fast: blocks the store finalized from a kept root (0 here; disk3
# answers it below)
echo 'fn eng_kept_fast() -> u64 { return 0; }' > "$TMPD/kept0.tl"
# eng_root: the store's own root, which the driver reads only over a disk
# store (st_fetch 1); full mode has none
echo 'fn eng_root(out: u64) -> ! { exit(88); return 0; }' >> "$TMPD/kept0.tl"
# the pipelined validator's store interface (W3) for the driver's pipeline
# phase: full roots at pp_st_defer and keep the root for
# pp_st_attach
cat > "$TMPD/pp_fake.tl" <<'PPEOF'
var pp_fk_root: [u8; 32];
var pp_fk_blk: u64;
fn pp_st_defer(block: u64) -> u64 { state_root(bufaddr(pp_fk_root)); pp_fk_blk = wadd(block, 1); return 0; }
fn pp_st_ready(block: u64) -> u64 { if pp_fk_blk == wadd(block, 1) { return 1; } return 0; }
@span(out32, 32) fn pp_st_attach(block: u64, out32: u64) -> u64 { if pp_fk_blk != wadd(block, 1) { return 9; } st_cp32(out32, bufaddr(pp_fk_root)); return 0; }
fn pp_st_drop(block: u64) -> u64 { if pp_fk_blk == wadd(block, 1) { pp_fk_blk = 0; } return 0; }
fn d_pipe_kill() -> u64 { return 0; }
fn d_pipe_stat() -> u64 { return 0; }
fn d_seen_note(k32: u64) -> u64 { return 0; }
@span(a20, 20, k32, 32, out32, 32) fn d_ring_rd(h: u64, a20: u64, k32: u64, out32: u64) -> u64 { return state_sload(a20, k32, out32); }
fn d_kid(step: u64) -> u64 { return 0; }
fn d_kid_end(step: u64) -> u64 { return 0; }
PPEOF
EXTRA="$S/node/store_load_stub.tl $TMPD/kept0.tl $TMPD/pp_fake.tl"
if [ "$MODE" = disk3 ]; then
  # node/state_disk3.tl is the whole backend (no state.tl, state_full.tl or
  # mpt_mem.tl): the driver's helpers from those files, its store root
  # through v2, and no from-scratch reference (st_fetch 1: the full-mode
  # run is the reference); the pipeline phase through disk3's own store
  # interface (node/state_disk3_pipe.tl: TL_PIPE=1 with TL_D3_R3=1 defers
  # roots to r3's workers, else it refuses and the driver roots at once),
  # its counters a "P deferred refused attached kept settled dropped
  # waited" line; the workload's seen slot of each fresh hash noted as the
  # handler notes its own (node/handler.tl hd_seen_note, into the
  # hd_snk node/state_disk3_pfstub.tl declares; d3h_noted reads it), and
  # its hashed key left as the store's hint, as selection leaves a worker's
  # (node/handler.tl hd_seen_at; d3h_answer1 takes it)
  cat > "$TMPD/d3_shim.tl" <<'EOF'
@span(out, 32) fn eng_root(out: u64) -> u64 { return d3_store_root(out); }
fn eng_kept_fast() -> u64 { dkc_line(); if d3s_stat(0) == 1 { d3s_report(); } return d3_kept_fins(); }
fn imp_env(key: u64, klen: u64, def: u64) -> u64 { return def; }
var sf_canary: u64;
var d_hkb: [u8; 32];
@span(k32, 32) fn d_seen_note(k32: u64) -> u64 { let s = mem_sl(bufaddr(hd_snk), 2097152, 32 * (load64(k32 + 24) & 65535), 32); let i = 0; while i < 32 fuel 32 { store8(s + i, load8(k32 + i)); i = i + 1; } st_keccak256(k32, 32, bufaddr(d_hkb)); st_hk_hint(k32, bufaddr(d_hkb)); return 0; }
@span(a20, 20, k32, 32, out32, 32) fn d_ring_rd(h: u64, a20: u64, k32: u64, out32: u64) -> u64 { if h == 0 { return state_sload(a20, k32, out32); } st_cp32(bufaddr(hd_ringk), k32); hd_ringh = h; let r = state_sload(a20, k32, out32); hd_ringh = 0; return r; }
fn sf_stats_applied() -> u64 { return 0; }
fn sf_stats_records() -> u64 { return 0; }
fn state_root_full(out32: u64) -> u64 { return IfRes.Unavailable; }
@span(a, n, b, n) @pre(n <= 512) fn st_eq(a: u64, b: u64, n: u64) -> u64 { return mem_eq(a, b, n); }
@span(p, 32) fn st_zero32(p: u64) -> u64 { store64(p, 0); store64(p + 8, 0); store64(p + 16, 0); store64(p + 24, 0); return 0; }
fn d_pipe_kill() -> u64 { return 0; }
fn d_pipe_stat() -> u64 {
    put('P');
    let i = 0;
    while i < 7 fuel 7 { put(' '); put_num(d3p_stat(i)); i = i + 1; }
    put(10);
    return 0;
}
EOF
  # the canaries tests/node/state_disk3 runs (TL_D3_R3_CANARY, TL_D3_R3_PCAN,
  # TL_V3_PF=9, TL_D3P_CANARY, TL_D3C_CAN, TL_D3W_CAN, TL_D3X_PCAN,
  # TL_D3S_XCAN, TL_D3H_HKCAN, TL_D3H_CHECK=2, TL_D3H_FEED=9; with D3_XE=1
  # TL_D3E_CAN): src-tl/tests/d3_canary.tl (and d3xe_canary.tl) in place of
  # the node's no-op seams
  SF=$(echo " $ST " | sed "s| $T/mpt.tl | |; s| [^ ]*/sf_exec.tl | $TMPD/sf_exec.tl |; s| $S/node/state_disk3_canary_none.tl | $S/tests/d3_canary.tl |; s| $S/node/state_disk3_xe_canary_none.tl | $S/tests/d3xe_canary.tl |")
  case " $SF " in *" $S/tests/d3_canary.tl "*) ;; *) echo "state_disk/build.sh: no node/state_disk3_canary_none.tl in sources.sh's disk3 list" >&2; exit 1;; esac
  if [ "${D3_XE:-}" = 1 ]; then case " $SF " in *" $S/tests/d3xe_canary.tl "*) ;; *) echo "state_disk/build.sh: no node/state_disk3_xe_canary_none.tl in sources.sh's D3_XE=1 list" >&2; exit 1;; esac; fi
  # (the JIT keccak for r3, the roots of TL_D3_R3=1)
  # the front: node/state_api.tl's forwarders, and with TL_V3_PF=1 a
  # prefetch before every block of keys the workload reads
  # (src-tl/tests/d3pf_front.tl); no handler, so no transaction fields
  # (node/state_disk3_pfstub.tl)
  # shellcheck disable=SC2086
  "$TLC" build0 $S/rt.tl $S/node/hex.tl $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/vectors.tl $K $S/crypto/jit_map.tl $S/crypto/x86_jit.tl $S/crypto/keccak_jit.tl $S/x86dec.tl $S/crypto/jit_bound.tl $T/mpt.tl $T/state_root.tl $SF \
    $S/node/state_disk3_pfstub.tl $S/tests/d3pf_front.tl $S/tests/d3rs_front.tl $S/tests/d3c_front.tl $S/tests/d3c_xb.tl $S/tests/d3w_front.tl "$TMPD/d3_shim.tl" $S/sys.tl ${XSHIM:-} "${DRIVER:-$S/drivers/node_state_disk.tl}" -o "$OUT"
  exit 0
fi
# shellcheck disable=SC2086
"$TLC" build0 $S/rt.tl $S/node/hex.tl $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/vectors.tl $K $T/mpt.tl $T/state_root.tl $SF \
  "$SFULL" $S/node/state_api.tl $EXTRA $S/sys.tl ${XSHIM:+$T/pages.tl} ${XSHIM:-} "${DRIVER:-$S/drivers/node_state_disk.tl}" -o "$OUT"
