#!/bin/sh
# Builds the full-state voting validator: drivers/sx_validator.tl's networking
# and consensus (src-tl/tests/sx_validator.files without the stub hooks) over
# the node (node/voter.tl, node/propose.tl, full state from genesis:
# sources.sh STATE_FILES=full), joined by node/val_glue.tl. voter.tl's and
# propose.tl's hooks are vt_node_* (the glue's node_* wrap them with the
# fetching, broadcasting and printing the validator needs). node/fin.tl,
# node/follow.tl and node/snap.tl give the glue's node_stop the follower's
# snapshot format and network identities. node/val_fin.tl (node_finalized,
# the F line and vg_commit, split out so node_mc links them) follows
# val_glue.tl with no separator: one scope, val_glue.tl's own text.
# usage: scripts/node-devnet/build-validator.sh <tlc build0 reading stdin, e.g. seed/tlc> <out bin>   (from the repository root)
# env: as src-tl/node/sources.sh (CRYPTO_DIR, STORE_DIR, EXEC_DIR, ...);
# TL_ALIGN_FN, TL_ALIGN_LOOP, TL_TEXT_PAD reach tlc build0 (the code
# layout, scripts/build0.sh);
# PIPE_PROPOSE=1 links the pipelined propose (node/pipe.tl, its store
# interface PIPE_ST, default node/pipe_st_full.tl, the in-memory test fake,
# for STATE_FILES=full only (a disk store links its own pp_st_*),
# node/pipe_cand.tl (proposals kept in JOURNAL.cand before the vote) and
# node/pipe_glue.tl; on at run time with TL_PIPE=1) where the default
# build links node/val_glue_prop.tl, val_glue.tl's last function (the
# glue's vgl_vt_node_propose), concatenated with val_glue.tl with no
# separator, so the default build's source and ELF are those of a
# val_glue.tl that ends with it.
set -eu
TLC=$1; O=$2
S=src-tl
# STATE_FILES=disk3 (node/state_disk3.tl: the datadir v2 node,
# docs/engine/disk3.md), xe (full plus xe's files, docs/engine/xe_intake.md)
# or full, the default: the devnet
# (tl-validator-full.sh, val-input.sh) and every test that builds this
# without STATE_FILES feed genesis A/S lines and fetched blocks with no
# datadir, and a disk3 node without the F line stops (89). disk (datadir v1)
# was deleted and disk2 is retired (sources.sh says so).
case "${STATE_FILES:-}" in disk) echo "build-validator: STATE_FILES=disk (datadir v1) was deleted; use disk3" >&2; exit 2;; disk2) export STATE_FILES=disk2;; disk3) export STATE_FILES=disk3;; xe) export STATE_FILES=xe;; *) export STATE_FILES=full;; esac
# the build's block parts (node/pr_bp.tl, linked after net/bparts.tl
# below) in place of sources.sh's no-ops
BP_HOOK=
# JITCK_LAST: the page check (crypto/jit_bound.tl) links last, then
# chacha_jit.tl's (crypto/jit_bound_cp.tl)
JITCK_LAST=1
# STATE_FILES=full: the in-memory node links r3's roots by default
# (sources.sh FULL_R3=1: store/state_r3.tl), on at run time only with
# TL_FULL_R3=1 (default 0 since 9dfdcc94: inline mpt_mem roots, until the
# node fits 24G with r3); FULL_R3=0 links the seam's stub (store/state_r3_none.tl).
# xe and disk3 builds are unchanged.
if [ "$STATE_FILES" = full ]; then export FULL_R3="${FULL_R3:-1}"; fi
. "$S/node/sources.sh" > /dev/null
# STATE_FILES=xe: xe's intake owns the mempool role (src-tl/xe/xe_in.tl), so
# the pipeline's ready source is admission's (xe/xe_src_adm.tl, which
# node/sources.sh's copy of xe_src.tl with XSV_ADM = 1 forwards to) while it
# runs; the offline builder keeps xe_src.tl's v0 feed
[ -z "${XSV_ADM_SRC:-}" ] || XE_FILES=$(echo " $XE_FILES " | sed "s| $S/xe/xe_src.tl | $XSV_ADM_SRC |; s|^ *||; s| *$||")
# the follower's JSON-RPC ("H <port>" on the node input; node/val_rpc.tl
# joins it to the validator: its pool feeds the mempool, committed blocks
# move its head)
. "$S/node/rpc_files.sh"
RPC="$RPC_FILES $S/node/rpc_trace_none.tl $S/node/vr_hold.tl $S/node/val_rpc.tl $S/node/val_harness.tl"
# devp2p to tempo nodes ("D" lines: net/dpeers.tl, when this tree has it),
# less what the node links already
DP=""
[ -f "$S/net/dpeers.tl" ] && for x in crypto/hmac_sha256.tl crypto/aes.tl crypto/aes_ctr.tl crypto/keccak_stream.tl crypto/secp256k1_sign.tl crypto/secp256k1_ecdh.tl \
  net/ecies.tl net/rlpx.tl net/snappy.tl net/forkid.tl net/devp2p.tl net/dpeers.tl; do
  case " $CRYPTO " in *"/$(basename "$x") "*) continue;; esac
  DP="$DP $S/$x"
done
# snapshots (node/snap.tl) read store/state.tl's tables: a backend without
# them (disk3) links the stub, as the follower build does
SNAP=$S/node/snap.tl
case " $ST " in *"/state_full.tl "*) ;; *) SNAP="$S/node/snap_stub.tl";; esac
VGP="$S/node/val_glue_prop.tl"
# the store interface: the in-memory fake for STATE_FILES=full only; disk3
# (sources.sh SF_DISK=3) links its own pp_st_* (node/state_disk3_pipe.tl),
# so the fake would clash. The overlay rename (pp_st_rename) is
# node/pipe_st_sf.tl's over node/state_full.tl for full, disk3's own in
# node/state_disk3_pipe.tl.
PST=${PIPE_ST-}
[ -n "$PST" ] || [ "${SF_DISK:-0}" != 0 ] || PST="$S/node/pipe_st_full.tl"
[ "${SF_DISK:-0}" = 3 ] || PST="$PST $S/node/pipe_st_sf.tl"
[ "${PIPE_PROPOSE:-0}" = 1 ] && VGP="$S/node/pipe.tl $PST $S/node/pipe_cand.tl $S/node/pipe_glue.tl"
# STATE_FILES=xe: xe's glue (sources.sh XE_GLUE, src-tl/xe/xe_glue.tl), a
# lone validator proposing through xe's pipeline
[ -n "${XE_GLUE:-}" ] && VGP="$XE_GLUE"
SD2=$(mktemp -d)
HEAD="$S/rt.tl $S/world/os.tl $S/sys.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
NODE="$CRYPTO $CODEC $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/node/mempool.tl $S/node/voter.tl $S/node/propose.tl $S/node/admok.tl $S/node/pr_lane.tl $S/node/enc_bnd.tl $S/node/pr_hx.tl $S/node/pr_held.tl $S/node/vt_cert_none.tl $XE_FILES"
# the validator's list, minus what the node already links and the stub hooks
SX=""
for x in $(cat "$S/tests/sx_validator.files"); do
  case "$x" in rt.tl|sys.tl|rlp.tl|consensus/hooks_stub.tl) continue;; esac
  case " $NODE " in *" $S/$x "*) continue;; esac
  # crypto files exec (or CRYPTO_DIR) already links under another path
  case "$x" in crypto/*) case " $NODE " in *"/$(basename "$x") "*) continue;; esac;; esac
  SX="$SX $S/$x"
done
# each file, a newline and the 0x1c separator that scopes priv items
# (scripts/test.sh). Whole-line comments are emptied (line numbers stay) so
# the validator's source stays under tlc's MAX_SRC, but for the constant-time
# annotations (// ct-...) that ctx86 reads from KEEP_SRC; the build below
# empties those too.
NC='\|^[[:space:]]*// ct-|!s|^[[:space:]]*//.*$||'
# no test-only file (scripts/testonly.sh)
. "$(dirname "$0")/../testonly.sh"
# shellcheck disable=SC2086
testonly_refuse build-validator $HEAD $NODE $SX $S/consensus/outcome.tl $S/consensus/vcfg.tl $S/crypto/chacha_jit.tl $S/node/fin.tl $S/node/follow.tl $SNAP $S/node/vpx.tl $S/node/spv.tl $S/net/bparts.tl $S/node/pr_bp.tl $RPC $DP $S/node/val_glue.tl $S/node/val_fin.tl $VGP $JITCK $S/crypto/jit_bound_cp.tl
{ for x in $HEAD $NODE; do sed "$NC" "$x"; printf '\n\034'; done
  for x in $SX $S/consensus/outcome.tl $S/consensus/vcfg.tl; do sed "$NC" "$x"; printf '\n\034'; done
  for x in $S/crypto/chacha_jit.tl $S/node/fin.tl $S/node/follow.tl $SNAP $S/node/vpx.tl $S/node/spv.tl $S/net/bparts.tl $S/node/pr_bp.tl $RPC $DP; do sed "$NC" "$x"; printf '\n\034'; done
  sed "$NC" "$S/node/val_glue.tl"; sed "$NC" "$S/node/val_fin.tl"; for x in $VGP; do sed "$NC" "$x"; done; printf '\n\034'
  for x in $JITCK $S/crypto/jit_bound_cp.tl; do sed "$NC" "$x"; printf '\n\034'; done; } > "$SD2/all.tl"
[ -n "${KEEP_SRC:-}" ] && cp "$SD2/all.tl" "$KEEP_SRC"
# comment-only lines go blank (line numbers kept) to stay under MAX_SRC
# into a file of this build's own, renamed over O: builds of the same O at
# once (validators of one devnet starting together) never write one file
sed 's|^[[:space:]]*//.*$||' "$SD2/all.tl" | "$TLC" build0 > "$O.tmp.$$"
chmod +x "$O.tmp.$$"; mv "$O.tmp.$$" "$O"
# TL_SYMS=1: also O.syms (tlc build0 syms of the same source: the functions'
# addresses and one "budget" line per @budget, which scripts/engine/budget.py
# --syms reads, so a bench checks the budgets of the binary it ran)
if [ "${TL_SYMS:-}" = 1 ]; then
  sed 's|^[[:space:]]*//.*$||' "$SD2/all.tl" | "$TLC" build0 syms > "$O.syms.tmp.$$"
  mv "$O.syms.tmp.$$" "$O.syms"
fi
[ -n "${KEEP_SRC:-}" ] && cp "$SD2/all.tl" "$KEEP_SRC"; rm -rf "$SD2"
