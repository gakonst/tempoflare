#!/bin/bash
# rust_replay.sh: Rust tempo (tempo-reth) re-executes a tempolang chain block
# by block from the state the tempolang run started on, every block checked by
# Rust: header against its parent (hash link, number, timestamp, gas limit,
# base fee), body against header (tx root), every sender recovered from its
# signature, execution, then gas used, receipts root and logs bloom, and the
# state root, each block on its own (one RLP file per block, so tempo-reth
# import's pipeline runs once per block and its merkle stage checks every
# block's state root, not only a batch's last).
#
#   bash scripts/verify/rust_replay.sh run CHAIN GENESIS OUT
#       CHAIN    the run's block store (scripts/engine/xe_box.sh's
#                $SD/results/<tag>.store: load.sh LOAD_STORE, TLBS records)
#                or scripts/engine/xe_chain.sh's <out>.br (B/R lines)
#       GENESIS  the genesis the run's node started on: $SD/$DS/node-devnet/
#                genesis.json (load.sh regenesises its datadir copy onto it)
#       OUT      a new directory: chain/ (blocks/<n>.rlp, index.tsv),
#                import.log, result.json, summary
#   bash scripts/verify/rust_replay.sh base         the cached imported
#                datadir for $DS and $RETH (below), made when missing
#   bash scripts/verify/rust_replay.sh build-main [REF] [OUT]  tempo-reth from
#                tempoxyz/tempo at REF (main) into OUT ($SD/bin/tempo-reth-<sha12>),
#                cargo build --release --bin tempo (needs cargo)
#
# Env: SD (/data/storage), DS (bloat1gf), RETH (the tempo-reth binary,
# $SD/bin/tempo-reth: stage100's release v$TEMPO_VERSION), RR_BASE (the
# imported datadir: init --chain $SD/$DS/genesis.json, then
# init-from-binary-dump of $SD/$DS/state_bloat.bin, as scripts/storage/
# import.sh does for the Rust arm; default $SD/dd/rr-<RETH's sha256 16>-$DS,
# made once per binary and dataset; RR_BASE=$SD/dd/reth-$DS reuses stage100's
# own import when RETH is the binary that made it), RR_KEEP (0: OUT/dd, the
# datadir copy the chain was imported into, is deleted at the end; 1 keeps
# it), RR_CHUNK (0: every block in its own pipeline run; N > 0: N blocks a
# file, faster, state root checked only at each file's last block; a
# divergence inside one is then found again at RR_CHUNK=0 from that file on),
# RR_BLOCKS (unset: every block the chain holds from 1; N: blocks 1..N only,
# the heights the run finalized, so blocks stored past it are not claimed; a
# chain holding fewer than N replays what it holds and result.json's blocks
# says how many).
#
# Prints and writes OUT/summary:
#   rust_replay: <chain> blocks 1..N (T txs): Rust <version> accepted A of N:
#     all_ok | FIRST BAD block B (<field>: <reth's error>)
# and OUT/result.json {chain, blocks, txs, accepted, all_ok, first_bad,
# field, error, genesis_hash, block1_parent, rust_version, chain_tip_hash,
# split_checks_ok, rr_chunk, wall_s}. Exit 0 only when all_ok.
# Block 0: the replay starts only if block 1's parent is the genesis hash
# Rust's regenesis wrote (else first_bad 1, field genesis): both nodes'
# block 0 is the chain spec's genesis header over the dump's state.
set -u
R=$(cd "$(dirname "$0")/../.." && pwd)
export SD=${SD:-/data/storage}
DS=${DS:-bloat1gf}
RETH=${RETH:-$SD/bin/tempo-reth}
cmd=${1:?usage: rust_replay.sh run CHAIN GENESIS OUT | base | build-main [REF] [OUT]}; shift
log() { echo "rust_replay $(date -u +%H:%M:%S): $*" >&2; }
die() { log "$*"; exit 1; }
bin_id() { sha256sum "$RETH" | cut -c1-16; }
base_dir() { echo "${RR_BASE:-$SD/dd/rr-$(bin_id)-$DS}"; }

make_base() {
  b=$(base_dir)
  [ -n "$(ls -A "$b" 2> /dev/null)" ] && [ -f "$b/.rr_ok" ] && { echo "$b"; return 0; }
  [ -x "$RETH" ] || die "no tempo-reth at $RETH"
  [ -f "$SD/$DS/state_bloat.bin" ] && [ -f "$SD/$DS/genesis.json" ] || die "no dataset $SD/$DS (stage100.sh data)"
  log "importing $DS into $b with $("$RETH" --version | head -n 1)"
  rm -rf "$b"; mkdir -p "$b"
  "$RETH" init --chain "$SD/$DS/genesis.json" --datadir "$b" > "$b.init.log" 2>&1 || { tail -5 "$b.init.log" >&2; die "init failed"; }
  "$RETH" init-from-binary-dump --chain "$SD/$DS/genesis.json" --datadir "$b" "$SD/$DS/state_bloat.bin" > "$b.dump.log" 2>&1 ||
    { tail -5 "$b.dump.log" >&2; die "init-from-binary-dump failed"; }
  touch "$b/.rr_ok"; echo "$b"
}

case $cmd in
base) make_base ;;
build-main)
  ref=${1:-main}; src=$SD/src/tempo-main
  command -v cargo > /dev/null || { [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"; }
  command -v cargo > /dev/null || die "no cargo"
  [ -d "$src/.git" ] || git clone -q https://github.com/tempoxyz/tempo "$src" || die "clone failed"
  (cd "$src" && git fetch -q origin && { git checkout -q -f "origin/$ref" 2> /dev/null || git checkout -q -f "$ref"; }) || die "no ref $ref"
  sha=$(cd "$src" && git rev-parse HEAD)
  out=${2:-$SD/bin/tempo-reth-$(echo "$sha" | cut -c1-12)}
  log "building tempo $sha"
  (cd "$src" && CARGO_TARGET_DIR=$SD/target-tempo-main cargo build --locked -q --release --bin tempo) || die "build failed"
  cp "$SD/target-tempo-main/release/tempo" "$out"; echo "$sha" > "$out.commit"
  log "$out: $("$out" --version | head -n 3 | tr '\n' ' ')"
  echo "$out" ;;
run)
  chain=${1:?run CHAIN GENESIS OUT}; gen=${2:?run CHAIN GENESIS OUT}; out=${3:?run CHAIN GENESIS OUT}
  [ -s "$chain" ] || die "no chain $chain"; [ -s "$gen" ] || die "no genesis $gen"
  [ -x "$RETH" ] || die "no tempo-reth at $RETH"
  mkdir -p "$out"; t0=$(date +%s)
  ver=$("$RETH" --version | sed -n 's/^Tempo Version: //p; s/^Commit SHA: /sha /p' | tr '\n' ' ' | sed 's/ $//')
  kind=--store; case $chain in *.br) kind=--br ;; esac
  rm -rf "$out/chain"
  python3 -I "$R/scripts/verify/rr_blocks.py" split $kind "$chain" "$out/chain" > "$out/split.out" 2> "$out/split.err"
  split_rc=$?
  cat "$out/split.out" "$out/split.err" >&2
  n=$(awk 'NR > 1 { m = $1 } END { print m + 0 }' "$out/chain/index.tsv" 2> /dev/null)
  [ "${n:-0}" -gt 0 ] || die "no block read from $chain ($out/split.err)"
  [ -z "${RR_BLOCKS:-}" ] || [ "$n" -le "$RR_BLOCKS" ] || n=$RR_BLOCKS
  txs=$(awk -v n="$n" 'NR > 1 && $1 <= n { s += $10 } END { print s + 0 }' "$out/chain/index.tsv")
  p1=$(awk 'NR == 2 { print $3 }' "$out/chain/index.tsv")
  tip=$(awk -v n="$n" '$1 == n { print $2 }' "$out/chain/index.tsv")
  b=$(make_base) || exit 1
  # Rust's block 0: regenesis onto GENESIS, as load.sh's Rust arm does. Its
  # header is GENESIS's own (state root over GENESIS's alloc). tempolang's
  # datadir builds block 0 over the init genesis's alloc with the synced
  # accounts replaced (scripts/harness/tl-datadir merged_genesis), so with
  # RR_BLOCK0=auto (the default) a chain whose block 1 does not link to
  # GENESIS's block 0 is tried again on that merged genesis ($out/merged.json:
  # GENESIS with $SD/$DS/genesis.json's alloc and GENESIS's
  # ValidatorConfigV2 account): same config, same state (regenesis syncs the
  # same account), only block 0's header state root differs. block0 in the
  # result says which one the chain links to (genesis, merged or none).
  regen() { # chain spec
    rm -rf "$dd"; cp -a "$b" "$dd"; rm -f "$dd/.rr_ok"
    "$RETH" regenesis --chain "$1" --datadir "$dd" --sync-validator-config-v2 --color never > "$out/regenesis.log" 2>&1 ||
      { tail -5 "$out/regenesis.log" >&2; die "regenesis failed ($out/regenesis.log)"; }
    sed -n 's/.*new_genesis_hash=\(0x[0-9a-f]*\).*/\1/p' "$out/regenesis.log" | tail -n 1
  }
  dd=$out/dd; spec=$gen; block0=genesis
  gh=$(regen "$gen") || exit 1; gh0=$gh
  if [ "$gh" != "$p1" ] && [ "${RR_BLOCK0:-auto}" = auto ] && [ -f "$SD/$DS/genesis.json" ]; then
    vc=0xcccccccc00000000000000000000000000000001
    jq -c --arg a "$vc" '.alloc | with_entries(.key |= (ascii_downcase | if startswith("0x") then . else "0x" + . end)) | {($a): .[$a]}' "$gen" > "$out/merged.vc"
    jq -c --slurpfile v "$out/merged.vc" '.alloc | with_entries(.key |= (ascii_downcase | if startswith("0x") then . else "0x" + . end)) + $v[0]' "$SD/$DS/genesis.json" > "$out/merged.alloc"
    jq --slurpfile a "$out/merged.alloc" '.alloc = $a[0]' "$gen" > "$out/merged.json"
    rm -f "$out/merged.vc" "$out/merged.alloc"
    gh=$(regen "$out/merged.json") || exit 1
    if [ "$gh" = "$p1" ]; then spec=$out/merged.json; block0=merged
      log "block 1 links to block 0 over the init alloc ($gh), not to GENESIS's ($gh0): importing on $spec"
    else gh=$gh0; regen "$gen" > /dev/null || exit 1; fi
  fi
  [ "$gh" = "$p1" ] || block0=none
  acc=0; bad=0; field=; err=; ok=0; rtip=
  if [ "$gh" != "$p1" ]; then
    bad=1; field=genesis; err="block 1's parent $p1 is not Rust's genesis $gh0 (nor the merged genesis's)"
  else
    # one file a block (RR_CHUNK=0) or RR_CHUNK blocks a file
    files=$out/files; rm -rf "$files"; mkdir -p "$files"
    if [ "${RR_CHUNK:-0}" -gt 0 ]; then
      k=1; while [ $k -le "$n" ]; do
        e=$((k + RR_CHUNK - 1)); [ $e -le "$n" ] || e=$n
        f=$files/$(printf %09d $e).rlp
        for j in $(seq $k $e); do cat "$out/chain/blocks/$(printf %09d $j).rlp"; done > "$f"
        k=$((e + 1))
      done
    else
      for j in $(seq 1 "$n"); do f=$(printf %09d "$j").rlp; ln -s "$out/chain/blocks/$f" "$files/$f"; done
    fi
    ls "$files" | sed "s|^|$files/|" > "$out/files.list"
    log "importing $n blocks ($txs txs) into Rust ($ver) from $(wc -l < "$out/files.list") files"
    # shellcheck disable=SC2046
    "$RETH" import --chain "$spec" --datadir "$dd" --fail-on-invalid-block --color never \
      $(cat "$out/files.list") > "$out/import.log" 2>&1
    rc=$?
    # the files imported in full: "Chain was fully imported" after each "Importing file i of N"
    last_ok=$(awk '/Importing file [0-9]+ of/ { for (i = 1; i <= NF; i++) if ($i == "file") cur = $(i + 1) }
      /Chain was fully imported/ { ok = cur } END { print ok + 0 }' "$out/import.log")
    if [ "${RR_CHUNK:-0}" -gt 0 ]; then
      acc=$(( last_ok * RR_CHUNK )); [ $acc -le "$n" ] || acc=$n
    else acc=$last_ok; fi
    # Rust's own hash of the last block it holds, against the chain's
    if [ "$acc" -gt 0 ]; then
      rtip=$("$RETH" db --datadir "$dd" --chain "$spec" --color never get static-file headers "$acc" 2> /dev/null |
        awk '/^BlockHash/ { f = 1; next } f && /0x/ { gsub(/[" ]/, ""); print; exit }')
    fi
    if [ $rc = 0 ] && [ "$acc" = "$n" ] && [ "$rtip" = "$tip" ]; then ok=1
    elif [ $rc = 0 ] && [ "$acc" = "$n" ]; then
      bad=$n; field=block_hash; err="Rust hashes block $n $rtip, the chain $tip"
    else
      bad=$((acc + 1))
      err=$(grep -v '^ *$' "$out/import.log" | grep -iE 'error|mismatch|invalid|failed|panick' | grep -v 'fail-on-invalid' | head -n 3 | tr '\n' ' ' | cut -c1-600)
      [ -n "$err" ] || err="import exit $rc after $acc blocks (see $out/import.log)"
      lc=$(echo "$err" | tr 'A-Z' 'a-z')
      case $lc in
        *receipt*) field=receipts_root ;; *bloom*) field=logs_bloom ;; *"gas used"*|*gasused*|*gas_used*) field=gas_used ;;
        *"state root"*|*stateroot*|*state_root*) field=state_root ;;
        *"transaction root"*|*"transactions root"*|*tx_root*) field=tx_root ;; *signature*|*sender*|*recover*) field=sender_recovery ;;
        *parent*|*detached*) field=parent_hash ;;
        *nonce*|*insufficient*|*intrinsic*|*transaction*) field=tx_execution ;;
        *) field=other ;;
      esac
    fi
  fi
  [ "${RR_KEEP:-0}" = 1 ] || rm -rf "$dd"
  wall=$(( $(date +%s) - t0 ))
  esc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
  printf '{"chain":"%s","blocks":%s,"txs":%s,"accepted":%s,"all_ok":%s,"first_bad":%s,"field":"%s","error":"%s","genesis_hash":"%s","block0":"%s","genesis_hash_of_GENESIS":"%s","block1_parent":"%s","rust_tip_hash":"%s","rust_version":"%s","chain_tip_hash":"%s","split_checks_ok":%s,"rr_chunk":%s,"wall_s":%s}\n' \
    "$(esc "$chain")" "$n" "$txs" "$acc" "$([ $ok = 1 ] && echo true || echo false)" "$bad" "$field" "$(esc "$err")" \
    "$gh" "$block0" "$gh0" "$p1" "$rtip" "$(esc "$ver")" "$tip" "$([ $split_rc = 0 ] && echo true || echo false)" "${RR_CHUNK:-0}" "$wall" > "$out/result.json"
  if [ $ok = 1 ]; then s="all_ok"; else s="FIRST BAD block $bad ($field: $err)"; fi
  [ "$block0" != merged ] || s="$s; block 0 = GENESIS's header over the init alloc, not GENESIS's own (Rust's regenesis gives $gh0)"
  echo "rust_replay: $(basename "$chain") blocks 1..$n ($txs txs): Rust $ver accepted $acc of $n: $s ($wall s)" | tee "$out/summary"
  [ $ok = 1 ] && [ $split_rc = 0 ] ;;
*) die "unknown command $cmd" ;;
esac
