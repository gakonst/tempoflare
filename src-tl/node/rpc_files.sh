# The JSON-RPC's files (node/rpc*.tl), shared by the follower
# (scripts/node-follow/build.sh, which adds node/rpc_sink_none.tl) and the
# validator builds (scripts/node-devnet/build-validator.sh,
# scripts/node-witness/build-valrpc.sh, which add node/val_rpc.tl).
# Sourced with S set (and ST, sources.sh's state files); sets RPC_FILES.
case " ${ST:-} " in *"/cf/state_cf.tl "*) RST="$S/node/rpc_state_full.tl $S/node/rpc_proof_disk3.tl";; *"/state_disk3.tl "*) RST="$S/node/rpc_state_disk3.tl $S/node/rpc_proof_disk3.tl";; *"/state_full.tl "*) RST="$S/node/rpc_state_full.tl $S/node/rpc_proof_full.tl";; *) RST="$S/node/rpc_state_sparse.tl $S/node/rpc_proof_sparse.tl";; esac
# the front workers' socket batches: store/uring.tl's, linked by a disk
# store's state files; else node/rpc_fw_ur_none.tl (no ring), or RPC_UR
# (tests/node/rpc_front/run.sh: store/uring.tl in a full build)
UR=${RPC_UR:-$S/node/rpc_fw_ur_none.tl}
case " ${ST:-} " in *"/uring.tl "*) UR="";; esac
RPC_FILES="$S/node/rpc_json.tl $S/node/rpc.tl $S/node/rpc_leaf.tl $S/node/rpc_store.tl $S/node/rpc_logz.tl $S/node/rpc_cache.tl $S/node/rpc_memo.tl $RST $S/node/rpc_tx.tl $S/node/rpc_block.tl $S/node/rpc_call.tl $S/node/rpc_override.tl $S/node/rpc_fee.tl $S/node/rpc_proof.tl $S/node/rpc_filter.tl $S/node/adm_fast.tl $S/node/rpc_pool.tl $S/node/rpc_access.tl $S/crypto/sha1.tl $S/node/ws.tl $S/node/rpc_ws.tl $S/node/rpc_gas.tl $S/node/rpc_http.tl $S/node/rpc_workers.tl $UR $S/node/rpc_fw.tl"
# STATE_FILES=xe (node/sources.sh FW_XE_SRC): rpc_fw.tl with FW_XE = 1, and
# src-tl/xe/xe_in.tl after it
if [ -n "${FW_XE_SRC:-}" ]; then RPC_FILES=$(echo "$RPC_FILES" | sed "s|$S/node/rpc_fw.tl|$FW_XE_SRC|"); fi
