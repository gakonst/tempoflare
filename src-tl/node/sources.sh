# Source selection shared by check.sh and the other node build scripts.
# Sourced with S=src-tl set; sets CRYPTO, TRIE, EXEC, HOOKS, FINS.
# Inputs (env): CRYPTO_DIR, STORE_DIR, EXEC_DIR, PC_FILES, STATE_FILES,
# HANDLER_FILES, FIN (1: also sets FINS, the finalization-certificate
# files). Needs tl0 with the 16 GiB arena.
C=${CRYPTO_DIR:-$S/crypto}
T=${STORE_DIR:-$S/store}
# BLS12-381 MinSig files, in link order, for FIN=1 (see the end).
FIN_BLS="bls12381_consts bls12381_h2c_consts bls12381_fp bls12381_fpmul jit_map bls12381_jit bls12381_tower bls12381_curve bls12381_codec bls12381_pairing bls12381_h2c bls12381_fr"
CRYPTO="$C/keccak.tl $C/keccak_f.tl $C/sha256.tl $C/secp256k1.tl $C/ecrecover.tl"
if [ -f "$C/p256.tl" ]; then CRYPTO="$CRYPTO $C/p256.tl"; fi
if [ -f "$C/webauthn.tl" ]; then CRYPTO="$CRYPTO $C/webauthn.tl"; fi
# ed25519 (Validator Config V2 signatures, node/pc_vc2.tl)
if [ -f "$C/ed25519.tl" ]; then CRYPTO="$CRYPTO $C/sha512.tl $C/ed25519.tl"; fi
CRYPTO="$CRYPTO $C/hooks.tl"
# Generated x86-64 keccak-f[1600] and sha256 (crypto/hash_jit.tl's
# hash_use_jit, which the node drivers call at start-up).
if [ -f "$C/hash_jit.tl" ]; then CRYPTO="$CRYPTO $C/jit_map.tl $C/x86_jit.tl $C/keccak_jit.tl $C/sha256_shani.tl $C/hash_jit.tl"; fi
# The keccak pages' bound check at setup (crypto/jit_bound.tl on x86dec.tl):
# JITCK. With JITCK_LAST=1 the build links it after everything else (the
# validator, builder and follower builds: so its code and the decoder move
# no other function); else it goes with CRYPTO.
JITCK=
if [ -f "$C/jit_bound.tl" ]; then JITCK="$S/x86dec.tl $C/jit_bound.tl"; fi
[ "${JITCK_LAST:-0}" = 1 ] || CRYPTO="$CRYPTO $JITCK"
grep -q '^fn p256_verify' $CRYPTO || CRYPTO="$CRYPTO $S/node/crypto_stub_p256.tl"
echo "crypto: $C"
# RLP is the shared src-tl/rlp.tl, which the codec list links (node builds
# name "$S/rlp.tl $S/node/rlp.tl").
TRIE="$T/mpt.tl $T/trie_iface.tl"
# older tl-store trees carry their own keccak.tl (main: crypto/keccak.tl in CRYPTO)
if [ -f "$T/keccak.tl" ]; then TRIE="$T/keccak.tl $TRIE"; fi
echo "tries: $T"
X=${EXEC_DIR:-$S/exec}
if [ -f "$X/node_adapter.tl" ]; then
  # tl-exec's build.d lists, paths relative to its worktree root, minus what
  # the node build brings itself (runtime, its hook stubs, test drivers).
  # Crypto files the node build lacks (bn254, bls, ...) come from exec's own
  # tree (the version its callers were written against), else CRYPTO_DIR; tl-store files it lists replace the same files in TRIE, and its
  # exec/root.tl maps st_keccak256, so store/keccak.tl goes too.
  XR=$(cd "$X/../.." && pwd)
  EXEC=""
  for f in $(sed -e 's/#.*//' -e '/^[[:space:]]*$/d' $X/build.d/*.list | grep -v 'rt.tl\|tempo_iface_stub\|exec/json.tl\|statetest.tl'); do
    case "$f" in
      src-tl/x86dec.tl|src-tl/crypto/jit_bound.tl) ;;   # JITCK above
      src-tl/crypto/*)
        b=$(basename "$f")
        case " $CRYPTO " in *"/$b "*) ;; *) if [ -f "$XR/$f" ]; then EXEC="$EXEC $XR/$f"; else EXEC="$EXEC $C/$b"; fi;; esac;;
      src-tl/rlp.tl|src-tl/store/rlp.tl) ;;   # shared src-tl/rlp.tl comes with the codec
      src-tl/lib/mem.tl|src-tl/lib/layout.tl) ;;   # so do src-tl/lib/mem.tl and lib/layout.tl (the codec list links them)
      src-tl/store/*|src-tl/lib/*)  # the tree's own store/lib (main) over exec's copies
        if [ -f "$S/${f#src-tl/}" ]; then EXEC="$EXEC $S/${f#src-tl/}"; else EXEC="$EXEC $XR/$f"; fi;;
      *) EXEC="$EXEC $XR/$f";;
    esac
  done
  EXEC="$EXEC $X/node_adapter.tl"; echo "exec: $X"
  # FIN=1 (the live follower): exec's copies of the BLS12-381 files are
  # replaced by CRYPTO_DIR's (fin.tl needs its line-table API, and each file
  # is linked once).
  if [ "${FIN:-0}" = 1 ]; then
    NE=""
    for f in $EXEC; do
      b=$(basename "$f" .tl)
      case " $FIN_BLS " in *" $b "*) NE="$NE $C/$b.tl";; *) NE="$NE $f";; esac
    done
    EXEC=$NE
    # exec's pc_bls.tl still names the limb width LW (CRYPTO_DIR: BFP_LW).
    if grep -q '^const BFP_LW' "$C/bls12381_fp.tl" && ! grep -q '^const LW\b' $EXEC && grep -qw LW $EXEC; then
      FD=$(mktemp -d); sed -n 's/^const BFP_LW\b/const LW/p' "$C/bls12381_fp.tl" > "$FD/fin_lw.tl"
      EXEC="$EXEC $FD/fin_lw.tl"
    fi
  fi
  # Older bls12381_fp.tl (exec's tree before the crypto rename to bfp_pl)
  # declares a global pl that collides with the node codec's pool array pl;
  # link renamed copies (pl -> bls_pl) staged in a temp dir.
  case " $EXEC " in *"/bls12381_"*)
    BD=""; NE=""
    for f in $EXEC; do
      case "$f" in */bls12381_*)
        if grep -q '^var pl\b' "$f"; then
          [ -n "$BD" ] || BD=$(mktemp -d)
          sed 's/\bpl\b/bls_pl/g' "$f" > "$BD/$(basename "$f")"; NE="$NE $BD/$(basename "$f")"
        else NE="$NE $f"; fi;;
      *) NE="$NE $f";; esac
    done
    EXEC=$NE;;
  esac
  case " $EXEC " in *"/store/"*) TRIE=$(echo " $TRIE " | sed "s| $T/keccak.tl | |");; esac
  for f in $TRIE; do
    case " $EXEC " in *"/store/$(basename "$f") "*|*"/src-tl/$(basename "$f") "*) TRIE=$(echo " $TRIE " | sed "s| $f | |");; esac
  done
else
  echo "sources.sh: no $X/node_adapter.tl (EXEC_DIR must be a tl-exec tree)" >&2; exit 1
fi
PC=${PC_FILES:-$S/node/pc*.tl}
# pc_dex.tl owns its price binding. The default pc*.tl glob also includes
# pc_lg.tl and pc_lg_dex_price_kernel.tl. Keep those dependencies when a
# caller supplies explicit PC_FILES containing DEX but omitting the runtime/core.
DEX_MODULES=""
for f in $PC; do
  case "$f" in */pc_dex.tl)
    for module in pc_lg pc_lg_dex_price_kernel; do
      found=0
      for linked in $PC; do case "$linked" in */$module.tl) found=1 ;; esac; done
      [ "$found" = 1 ] || DEX_MODULES="$DEX_MODULES $S/node/$module.tl"
    done ;;
  esac
done
PC="$PC$DEX_MODULES"
# State: witness-backed sparse MPT (eth_getProof W lines) over the A/S
# prestate table (node/witness.tl, node/state_store.tl).
# STATE_FILES=full: the stateful node (node/state_full.tl over tl-store's
# state.tl and mpt_mem.tl from STORE_DIR): full state from genesis, no
# prestate or witness lines after it.
# (STATE_FILES=disk, datadir v1 over store/eng.tl, was deleted, and
# STATE_FILES=disk2, node/state_disk2.tl over datadir v2, is retired: disk3
# below is the datadir v2 node, docs/engine/disk3.md.)
# STATE_FILES=xe: the in-memory (full) state files, or with XE_COLD=disk3
# disk3's (below: xe's kernel and pipeline reading and writing through
# disk3's state interface, docs/engine/state_iface.md section 7), plus xe's own files
# (XE_FILES, src-tl/xe/xe.files in link order: docs/engine/xe_intake.md),
# which the validator (scripts/node-devnet/build-validator.sh) and the
# offline builder bench (scripts/node-build/build.sh) link after the node;
# the files there named *_glue.tl are the validator's glue (XE_GLUE), which
# build-validator.sh links after node/val_glue.tl in place of
# node/val_glue_prop.tl.
XE_FILES=""
XE_GLUE=""
# r3's workers default to half the CPUs, no more than the cgroup's memory
# holds at SR3_WMIB MiB each (store/state_r3.tl, lib/layout.tl ly_r3): the
# full node mirrors its state into the mempool process, xe's intake does
# not, so an xe build fits twice as many (4 at the bench's 24G, 2 for the
# full node, docs/REAL_STATE.md)
SR3_WMIB=12288
if [ "${STATE_FILES:-}" = xe ]; then
  SR3_WMIB=6144
  XE_FILES=$(sed -e 's|#.*||' -e '/^[[:space:]]*$/d' -e '/_glue\.tl[[:space:]]*$/d' -e "s|^|$S/|" "$S/xe/xe.files" | tr '\n' ' ')
  XE_GLUE=$(sed -e 's|#.*||' -e '/^[[:space:]]*$/d' -e "s|^|$S/|" "$S/xe/xe.files" | grep '_glue\.tl[[:space:]]*$' | tr '\n' ' ' || :)
  # over disk3, xe's node-state accessors are xe_nst_d3.tl's (disk3's
  # journal of the open block, no record handles) in place of xe_nst.tl's
  if [ "${XE_COLD:-}" = disk3 ]; then
    XE_FILES=$(echo " $XE_FILES " | sed "s| $S/xe/xe_nst.tl | $S/xe/xe_nst_d3.tl |")
    STATE_FILES=disk3
  else
    STATE_FILES=full
  fi
  # xe's intake (src-tl/xe/xe_in.tl): node/rpc_files.sh links this copy of
  # rpc_fw.tl with FW_XE = 1, then xe_in.tl; scripts/node-devnet/build-validator.sh
  # links xe_src_adm.tl and this copy of xe_src.tl with XSV_ADM = 1 in
  # xe_src.tl's place
  FWD=$(mktemp -d)
  sed 's/^const FW_XE = 0;/const FW_XE = 1;/' "$S/node/rpc_fw.tl" > "$FWD/rpc_fw.tl"
  sed 's/^const XSV_ADM = 0;/const XSV_ADM = 1;/' "$S/xe/xe_src.tl" > "$FWD/xe_src.tl"
  FW_XE_SRC="$FWD/rpc_fw.tl $S/xe/xe_in.tl"
  XSV_ADM_SRC="$S/xe/xe_src_adm.tl $FWD/xe_src.tl"
fi
SF_DISK=0
if [ "${STATE_FILES:-}" = disk2 ]; then echo "sources.sh: STATE_FILES=disk2 is retired: use disk3 (docs/engine/disk3.md)" >&2; exit 2; fi
# STATE_FILES=disk3: the backend at layer 2 (node/state_disk3.tl over the
# record table store/v3_rt.tl and datadir v2; docs/engine/disk3.md): its
# own bk_state_*, roots and overlays, so neither store/state.tl,
# node/state_full.tl nor store/mpt_mem.tl. Its files link only into disk3
# builds: with them the cold-read prefetch (store/uring.tl and
# v2_file_batch.tl's batched page reads, store/v3_pf.tl, the key derivation
# node/state_disk3_pf.tl and the backend side node/state_disk3_pfb.tl; the
# transaction fields, node/state_disk3_pftx.tl, link with the handler).
# D3_XE=1: the state seam for the execution engine xe
# (node/state_disk3_xe.tl, docs/engine/disk3.md section 13, ahead of it its
# test-only seam's no-ops, node/state_disk3_xe_canary_none.tl); without it the
# stager's xe calls are node/state_disk3_xestub.tl's.
if [ "${STATE_FILES:-}" = disk3 ]; then
  SF_DISK=3
  SD3=$(mktemp -d)
  # D3_SHADOW=1: the shadow measurement (node/state_disk3_sh.tl, TL_D3_SHADOW);
  # without it the no-op entries (node/state_disk3_sh_none.tl)
  if [ "${D3_SHADOW:-}" = 1 ]; then D3SH=$S/node/state_disk3_sh.tl; else D3SH=$S/node/state_disk3_sh_none.tl; fi
  if [ "${D3_XE:-}" = 1 ]; then D3XE="$S/xe/xe_sys.tl $S/xe/xe_mem.tl $S/xe/xe_ring.tl $S/xe/xe_st.tl $S/node/state_disk3_dix.tl $S/node/state_disk3_xe_canary_none.tl $S/node/state_disk3_xe.tl"; else D3XE=$S/node/state_disk3_xestub.tl; fi
  if [ -f "$X/node_adapter.tl" ] && grep -q '^var na_full_state' "$X/node_adapter.tl"; then
    echo 'fn sf_exec_full() -> u64 { na_full_state = 1; return 0; }' > "$SD3/sf_exec.tl"
  else
    echo 'fn sf_exec_full() -> u64 { return 0; }' > "$SD3/sf_exec.tl"
  fi
  STATE_FILES="$T/pages.tl $T/v2_index.tl $T/v2.tl $T/v2_root.tl $T/v2_delta.tl $T/v2_wal.tl $T/v2_merge.tl $T/v2_file.tl $T/v2_wal_file.tl $T/uring.tl $T/v2_file_batch.tl $T/v3_pf.tl $T/seed.tl $T/v3_rt.tl $T/r3_sys.tl $T/fork_skip.tl $T/r3.tl $T/v3_r3p.tl $S/node/state_disk3_canary_none.tl $S/node/state_disk3.tl $S/node/state_disk3_pf.tl $S/node/state_disk3_pfb.tl $S/node/state_disk3_r3.tl $S/node/state_disk3_pipe.tl $S/node/state_disk3_stx.tl $S/node/state_disk2_rd.tl $S/node/state_disk3_rd.tl $S/node/state_disk3_hot.tl $S/node/state_disk3_rds.tl $S/node/state_disk3_kid.tl $S/node/state_disk3_par.tl $D3SH $D3XE $S/node/state_disk3_stub.tl $SD3/sf_exec.tl"
fi
if [ "${STATE_FILES:-}" = full ]; then
  # store/fork_skip.tl (fork hygiene: state_r3.tl's workers and xe_x4.tl's
  # sealer fork without the node's large private mappings) links into
  # every full and disk3 build (an xe build without FULL_R3=1 links x4
  # without r3), so each build with either caller has it once.
  STATE_FILES="$T/mpt_mem.tl $T/state.tl $T/fork_skip.tl"
  # FULL_R3=1: state.tl's roots through r3 when the node runs with
  # TL_FULL_R3=1 (store/state_r3.tl; default 0, inline): the engine, its provider over
  # state.tl's tries (xe/xe_r3p_mem.tl) and the caller; r3 needs the JIT
  # keccak (crypto/keccak_jit.tl: CRYPTO above, or the build line's own).
  # Without it the seam's stub, which keeps the tries' roots. The
  # validator (scripts/node-devnet/build-validator.sh) sets FULL_R3=1 for
  # STATE_FILES=full unless FULL_R3=0; other drivers of this file
  # (the follower, the builder bench, tests) link the stub unless they set it.
  # The generated state_r3_w.tl holds the MiB each r3 worker costs
  # (SR3_WMIB above), from which lib/layout.tl sizes TL_FULL_R3_W's default.
  if [ "${FULL_R3:-0}" = 1 ]; then
    SR3D=$(mktemp -d)
    echo "const SR3_WMIB = $SR3_WMIB;" > "$SR3D/state_r3_w.tl"
    STATE_FILES="$STATE_FILES $T/pages.tl $T/r3_sys.tl $T/r3.tl $S/xe/xe_r3p_mem.tl $SR3D/state_r3_w.tl $T/state_r3.tl"
  else
    STATE_FILES="$STATE_FILES $T/state_r3_none.tl"
  fi
  # state_full.tl's bk_state_begin_block stacks pending blocks on tl-store's
  # st_begin_one, and its bk_state_commit files the block's records (for
  # older-block proofs) around st_commit_one.
  # (ahead of it its test-only seam's no-ops, node/state_full_canary_none.tl:
  # the test drivers link src-tl/tests/sf_canary.tl there)
  STATE_FILES="$STATE_FILES $S/node/state_full_canary_none.tl $S/node/state_full.tl"
  # sb_store_load (the node input's F line of a file that is no
  # state-bloat dump): a stub loader (SbErr.Format) in full builds.
  STATE_FILES="$STATE_FILES $S/node/store_load_stub.tl"
  SD=$(mktemp -d)
  # sf_exec_full (state_full.tl calls it before each block): tells tl-exec it
  # runs on the full state (na_full_state: absent accounts are known absent)
  # when the exec seam has the flag; a no-op otherwise.
  if [ -f "$X/node_adapter.tl" ] && grep -q '^var na_full_state' "$X/node_adapter.tl"; then
    echo 'fn sf_exec_full() -> u64 { na_full_state = 1; return 0; }' > "$SD/sf_exec.tl"
  else
    echo 'fn sf_exec_full() -> u64 { return 0; }' > "$SD/sf_exec.tl"
  fi
  STATE_FILES="$STATE_FILES $SD/sf_exec.tl"
fi
# STATE_FILES=cf: tempoflare's store (src-tl/cf: the Durable Object SQLite
# pages behind fixed caches, TEMPOFLARE.md "The state store"): cf/store.tl
# over the page ABI, its x86 device cf/pg_sim.tl (TL_CF_DEV=<file>, else
# memory) and the backend cf/state_cf.tl; no store/state.tl, mpt_mem.tl or
# node/state_full.tl.
if [ "${STATE_FILES:-}" = cf ]; then
  SDC=$(mktemp -d)
  if [ -f "$X/node_adapter.tl" ] && grep -q '^var na_full_state' "$X/node_adapter.tl"; then
    echo 'fn sf_exec_full() -> u64 { na_full_state = 1; return 0; }' > "$SDC/sf_exec.tl"
  else
    echo 'fn sf_exec_full() -> u64 { return 0; }' > "$SDC/sf_exec.tl"
  fi
  STATE_FILES="$S/cf/store_cfg.tl $S/cf/pg_sim.tl $S/cf/store.tl $S/cf/state_cf.tl $SDC/sf_exec.tl"
fi
ST=${STATE_FILES:-$S/node/witness.tl $S/node/state_store.tl}
# STATE_FILES=disk3: store/mpt.tl (from EXEC or TRIE) links ahead of the
# state files, so its span accessors mpt_sl and mpt_slw, which the store's
# hot paths (pages.tl, v2*.tl) call, inline there (tl0c inlines a function
# only into callers after it). FULL_R3=1 does the same, so r3.tl's and its
# in-memory provider's span accessors inline as in their own tests (their
# @insns budgets hold). Other builds keep their order.
if [ "$SF_DISK" = 3 ] || [ "${FULL_R3:-0}" = 1 ]; then
  MPT=""
  for f in $EXEC $TRIE; do case "$f" in */store/mpt.tl) MPT=$f;; esac; done
  if [ -n "$MPT" ]; then
    EXEC=$(echo " $EXEC " | sed "s| $MPT | |; s|^ *||; s| *$||")
    TRIE=$(echo " $TRIE " | sed "s| $MPT | |; s|^ *||; s| *$||")
    ST="$MPT $ST"
  fi
fi
# handler.tl and pc*.tl run on tl-exec, so a stub-exec build leaves them out.
# node/handler_ft.tl: the handler's fast lanes; HD_FT=0 links a copy with
# them off (the generic path only: tests/node/ft/run.sh's importer).
if [ -z "${HANDLER_FILES+x}" ] && [ -f "$S/node/handler.tl" ] && [ -f "$X/node_adapter.tl" ]; then
  FT="$S/node/handler_ft.tl"
  if [ "${HD_FT:-1}" = 0 ]; then FTD=$(mktemp -d); sed 's/^const HD_FT = 1;/const HD_FT = 0;/' "$FT" > "$FTD/handler_ft.tl"; FT="$FTD/handler_ft.tl"; fi
  HANDLER_FILES="$S/node/handler.tl $S/node/handler_key.tl $S/node/handler_fee.tl $FT $S/node/handler_par.tl $S/node/handler_par_tail.tl"
fi
# disk3's prefetch reads transaction fields as the handler does
# (node/state_disk3_pftx.tl); without the handler, node/state_disk3_pfb.tl
# derives nothing from them (node/state_disk3_pfstub.tl).
if [ "$SF_DISK" = 3 ]; then
  case " ${HANDLER_FILES:-} " in
    *"/handler.tl "*) HANDLER_FILES="$HANDLER_FILES $S/node/state_disk3_pftx.tl";;
    *) HANDLER_FILES="${HANDLER_FILES:-} $S/node/state_disk3_pfstub.tl";;
  esac
fi
# The T15 boundary DKG check (node/dkg.tl) needs ed25519 and the BLS12-381
# files exec links.
DKG="$S/node/dkg.tl"
case " $CRYPTO $EXEC " in *"/sha512.tl "*) ;; *) DKG="$C/sha512.tl $DKG";; esac
case " $CRYPTO $EXEC " in *"/ed25519.tl "*) ;; *) DKG="$C/ed25519.tl $DKG";; esac
DKG=$(echo "$DKG" | sed "s|$C/ed25519.tl $C/sha512.tl|$C/sha512.tl $C/ed25519.tl|")
# The node/iface.tl state calls: node/state_api.tl forwards them to the
# backend's bk_state_* (every backend above defines those, none state_*).
# It links ahead of the precompiles and exec so the forwarders inline. A
# build with its own front sets STATE_API (scripts/node-follow/build.sh sets
# it empty: node/rpc_trace_state.tl answers them).
STATE_API=${STATE_API-$S/node/state_api.tl}
# The xe hooks in node/import.tl's build branch: the stub
# (src-tl/xe/xe_none.tl: every transaction runs exec_tx) unless the build
# links xe's files (STATE_FILES=xe: XE_FILES, which the build scripts link
# after the node).
XE_HOOK=$S/xe/xe_none.tl
[ -z "$XE_FILES" ] || XE_HOOK=
# The build's block parts calls in node/propose.tl and node/import.tl
# (TL_BP=1): the validator links node/pr_bp.tl after its glue
# (scripts/node-devnet/build-validator.sh sets BP_HOOK empty); every other
# build their no-ops, src-tl/node/pr_bp_none.tl.
BP_HOOK=${BP_HOOK-$S/node/pr_bp_none.tl}
# The parallel import's test-only seam (node/canary_none.tl's no-ops),
# first so it links ahead of every caller (the handler, node/import.tl,
# vpx.tl, fpx.tl), with exec's (exec/tempo_canary_none.tl, in EXEC) and
# xe's (xe/xe_canary_none.tl, first in XE_FILES). CANARIES=1: a test build,
# which links their test-only halves instead (src-tl/tests/canary.tl,
# tempo_canary.tl and xe_canary.tl: the canary knobs, such as
# TL_PAR_CANARY, the tests set; scripts/testonly.sh lets such a build link
# those three and no other test-only file). Node builds leave it unset.
CANARY=$S/node/canary_none.tl
if [ "${CANARIES:-0}" = 1 ]; then
  CANARY=$S/tests/canary.tl
  EXEC=$(echo " $EXEC " | sed "s| [^ ]*/src-tl/exec/tempo_canary_none.tl | $S/tests/tempo_canary.tl |; s|^ *||; s| *$||")
  case " $EXEC " in *" $S/tests/tempo_canary.tl "*) ;; *) echo "sources.sh: CANARIES=1: no exec/tempo_canary_none.tl in EXEC" >&2; exit 1;; esac
  if [ -n "$XE_FILES" ]; then
    XE_FILES=$(echo " $XE_FILES " | sed "s| $S/xe/xe_canary_none.tl | $S/tests/xe_canary.tl |; s|^ *||; s| *$||")
    case " $XE_FILES " in *" $S/tests/xe_canary.tl "*) ;; *) echo "sources.sh: CANARIES=1: no xe/xe_canary_none.tl in XE_FILES" >&2; exit 1;; esac
  fi
fi
HOOKS="$CANARY $STATE_API $PC $ST $EXEC ${HANDLER_FILES:-} $XE_HOOK $BP_HOOK $DKG"
# FIN=1: node/fin.tl (finalization certificates, network identity) over
# consensus/codec.tl + verify.tl and CRYPTO_DIR's BLS files; FINS links
# after HOOKS (exec, when it lists them, already carries the BLS files).
FINS=""
if [ "${FIN:-0}" = 1 ]; then
  case " $CRYPTO $EXEC " in *"/sha256.tl "*) ;; *) FINS="$C/sha256.tl";; esac
  case " $EXEC " in *"/bls12381_pairing.tl "*) ;; *) for b in $FIN_BLS; do case " $CRYPTO $FINS " in *"/$b.tl "*) ;; *) FINS="$FINS $C/$b.tl";; esac; done;; esac
  FINS="$FINS $S/world/os.tl $S/consensus/vote.tl $S/consensus/codec.tl $S/consensus/verify.tl $S/node/fin.tl"
fi
