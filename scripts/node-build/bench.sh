#!/bin/sh
# Offline block builder bench: the full-state tl validator's mempool,
# selection, execution, roots and seal (drivers/node_build.tl) over
# pre-signed TIP-20 transfers, with no consensus and no network.
# Accounts are drivers/node_keys.tl's (funded with pathUSD and AlphaUSD as
# genesis slots), transactions drivers/node_load.tl's EIP-1559 transfers of
# pathUSD between them (blast.sh's MIX 1), signed in groups of up to 1024
# accounts, SIGNERS at once, and interleaved so each group's senders arrive
# in nonce order. The signed input is kept in W (keyed by its settings) and
# reused. Prints the bench's per-block "nb" lines (VERBOSE=1) and its
# RESULT line; with CHECK=1 the timed run also keeps the chain it built
# (node_build's chain 2: each block written raw to fd 3, outside its stage
# timers, and printed as B and R lines after the RESULT line), which the
# full-state validator (scripts/node-devnet/build-validator.sh) then
# imports from genesis as a follower, executing every block and checking
# its state root: "RESULT check all_ok=1 blocks=<n>" when it caught up to
# the bench's last block. The timed run prints each block's hash (H lines,
# outside its stage timers); CHECK refuses before importing when the kept
# blocks 1.. are not those hashes, and the validator must catch up to the
# H lines' tip hash, which commits to every block below it: the chain
# verified is the chain measured. (Building again does not reproduce it
# with RCW > 0: what a block takes depends on which senders the recovery
# workers recovered in time.)
# usage: scripts/node-build/bench.sh
# env: ACCOUNTS (default 40000), PER (transactions a sender, default 4),
#      BMS (block timestamp step in ms, default 500), FEED (transactions
#      added before each block, 0: all the mempool holds, default 20000), RCW
#      (sender recovery workers, default 0), PAR (TL_PAR workers executing
#      the build, node/import.tl; default 0, sequential), BLOCKS (0: until
#      the mempool is empty), GAS_LIMIT (block gas limit, default 4000000000), GAS (each
#      tx's gas limit, default 300000), GENESIS (default
#      tests/node/val_full/genesis.json.gz, a 7-validator localnet, chain
#      1337), SIGNERS (default nproc), W (work dir, default
#      ~/.cache/tl-build-bench), TLC (default tests/crypto/tlc.sh), CHECK,
#      TASKSET (a CPU list the bench runs on, e.g. 0-3), VERBOSE, PIPE (1:
#      the selection in its own process while the build runs, 2: also
#      conflict groups for the PAR workers; docs/ARCHITECTURE.md
#      "Pipelined building"; default 0), SEAL (1, with PIPE: the roots, seal
#      and finalization in a sealer process, one block behind the executor;
#      "Deferred sealing"; default 1, 0 seals in the executor), BH (1 or 2:
#      a quarter of the transfers go to a contract reading its parent's hash
#      by BLOCKHASH and another quarter to one reading it from the EIP-2935
#      history contract, 2 at depths 0 to 259 instead; default 0), VPAR
#      (CHECK: the importing validator's TL_PAR, default PAR), VR3
#      (CHECK: the importing validator's TL_FULL_R3: always 0, its
#      mpt_mem roots, built without r3 (FULL_R3=0), whatever the builder
#      roots with; 1, a checker on r3, is refused unless CHECK_SELF=1),
#      FULL_R3 (1: the builder linked with r3's roots, store/state_r3.tl,
#      and run with TL_FULL_R3=1: r3 is off by default), PREWARM
#      (CHECK: 1 fills the validator's mempool with the transactions first,
#      their senders recovered by VRCW workers, default 2), VBIN (CHECK: the
#      importing validator's ELF, default the STATE_FILES=full one built
#      here without r3 (val-mm); e.g. a STATE_FILES=xe validator), VENV (CHECK: more of its
#      environment, e.g. "TL_XE=3 TL_XE_VERIFY=1": src-tl/xe/xe_x3v.tl's
#      verify path)
#      MIX (drivers/node_load.tl's kind weights w1559 wproto w2d wfresh wexp
#      wfee, default "1": EIP-1559 transfers; "0 0 0 0 1": 0x76 transfers on
#      expiring nonces, txgen's tip20 preset), VALID (valid_before in s,
#      default 3600; the default genesis's timestamp is 0, and an expiring
#      nonce must be valid at most 300 s ahead from T11, 30 before: 25),
#      TXG (1: txgen's tip20 preset as the scoreboard signs it, node_load's
#      kind 8: 0x76 on expiring nonces with a drawn nonce, priority fee =
#      max fee, the fee token pathUSD named in the transaction, the
#      transfers' token pathUSD or AlphaUSD by signing group; MIX is then
#      ignored), ZMIX (node_load's payments-mix call weights "wxfer wmemo
#      wmint wburn", its Z line, e.g. "0 1 0 0": every call transferWithMemo
#      (memo "tl" || the transaction's index); default none: transfers),
#      XE (1: the builder runs with TL_XE=1, the xe kernel for the
#      transactions it admits, src-tl/xe/xe_nb.tl; the CHECK validator
#      never sees TL_XE)
#      BENCH_BIN (a directory of prebuilt keys, load, nb and val binaries,
#      default W/bin-<the sources' hash>)
#      REPLAY ("k d": every k-th transaction line that is a 0x76 again d
#      lines later, its signature's v byte 27 or 28 written as 0 or 1:
#      another transaction hash, the same sender and replay hash, so the
#      copy is a replay of the original on both paths; tests/node/xe_x3)
set -eu
R=$(cd "$(dirname "$0")/../.." && pwd)
cd "$R"
ACCOUNTS=${ACCOUNTS:-40000}; PER=${PER:-4}; BMS=${BMS:-500}; FEED=${FEED:-20000}; RCW=${RCW:-0}; PAR=${PAR:-0}
BLOCKS=${BLOCKS:-0}; GAS_LIMIT=${GAS_LIMIT:-4000000000}; GAS=${GAS:-300000}
GENESIS=${GENESIS:-tests/node/val_full/genesis.json.gz}; SIGNERS=${SIGNERS:-$(nproc)}
W=${W:-$HOME/.cache/tl-build-bench}; TLC=${TLC:-tests/crypto/tlc.sh}; CHECK=${CHECK:-0}; PIPE=${PIPE:-0}; SEAL=${SEAL:-1}; BH=${BH:-0}
MIX=${MIX:-1}; set -- $MIX 0 0 0 0 0 0; MIX6="$1 $2 $3 $4 $5 $6"; VALID=${VALID:-3600}; TXG=${TXG:-0}
[ "$TXG" = 1 ] && MIX6="0 0 0 0 0 0"
ZMIX=${ZMIX:-}
# the builder's root engine: r3 only linked (FULL_R3=1) and on
# (TL_FULL_R3=1, which r3 needs: it is off by default). CHECK's validator
# never roots with r3: it is built without it (FULL_R3=0) and runs its
# mpt_mem roots, so no r3 bug can root the builder's chain and the check
# the same wrong way (docs/BUGS.md, the harness rows); a checker on r3
# (VR3=1) is a self-check, refused unless CHECK_SELF=1.
BR3=0; [ "${FULL_R3:-0}" = 1 ] && BR3=1
VR3=${VR3:-0}
if [ "$CHECK" = 1 ] && [ "$VR3" != 0 ] && [ "${CHECK_SELF:-0}" != 1 ]; then
  echo "bench: CHECK refused: the importing validator would root with r3 (VR3=$VR3); leave VR3 unset, or CHECK_SELF=1 for a self-check" >&2; exit 1
fi
mkdir -p "$W"
# CANARIES=1 (node/sources.sh): the builder a test build, with the canaries'
# test-only halves (src-tl/tests/canary.tl, tempo_canary.tl, xe_canary.tl):
# binaries of their own (bin-SRC hashes the flag and those files). CHECK's
# validator is built without them.
SRC=$( { cat src-tl/drivers/node_build*.tl src-tl/drivers/node_keys.tl src-tl/drivers/node_load.tl src-tl/node/*.tl src-tl/exec/*.tl src-tl/store/*.tl src-tl/xe/*.tl src-tl/xe/xe.files src-tl/tests/canary.tl src-tl/tests/tempo_canary.tl src-tl/tests/xe_canary.tl; echo "canaries=${CANARIES:-0}"; } | sha256sum | cut -c1-12)
B=${BENCH_BIN:-$W/bin-$SRC}; mkdir -p "$B"
one() { # one <out> <files under src-tl>
  o=$1; shift
  [ -x "$o" ] && return 0
  for x in "$@"; do cat "src-tl/$x"; printf '\n\034'; done | "${TL0C:-seed/tlc}" build0 > "$o.tmp" && chmod +x "$o.tmp" && mv "$o.tmp" "$o"
}
one "$B/keys" rt.tl sys.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl crypto/ecrecover.tl drivers/node_keys.tl
one "$B/load" rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl drivers/node_load.tl
# PIPE_PROPOSE=1: the builder with the pipelined propose (scripts/node-build/build.sh;
# on with TL_PIPE=1), checked by the default validator
NB=$B/nb; [ "${PIPE_PROPOSE:-0}" = 1 ] && NB=$B/nb-pp
# XE: the builder with xe's files (STATE_FILES=xe), whatever STATE_FILES says
NBS=${STATE_FILES:-full}; [ "${XE:-0}" != 0 ] && NB=$NB-xe && NBS=xe
# XE_PIPE=1: the builder proposing through xe's pipeline (STATE_FILES=xe
# with drivers/node_build_xe.tl: src-tl/xe/xe_pipe.tl), checked by the
# default validator
[ "${XE_PIPE:-0}" = 1 ] && NB=$NB-xepipe && NBS=xe
# FULL_R3=1: the builder's state roots through r3 (store/state_r3.tl), a
# binary of its own
[ "${FULL_R3:-0}" = 1 ] && NB=$NB-r3
[ -x "$NB" ] || STATE_FILES=$NBS sh scripts/node-build/build.sh "$TLC" "$NB" > /dev/null
# CHECK's validator: built without r3 (FULL_R3=0: the seam's stub) unless
# a self-check asks for it (VR3=1)
VB=$B/val-mm; VF=0; [ "$VR3" = 1 ] && VB=$B/val && VF=1
if [ "$CHECK" = 1 ] && [ ! -x "$VB" ]; then env -u PIPE_PROPOSE -u STATE_FILES -u XE_PIPE -u CANARIES FULL_R3=$VF sh scripts/node-devnet/build-validator.sh "${TL0C:-seed/tlc}" "$VB" > /dev/null; fi
case $GENESIS in *.gz) gzip -dc "$GENESIS" > "$W/genesis.json" ;; *) cp "$GENESIS" "$W/genesis.json" ;; esac
# BH: two contracts in the genesis that read block hashes, each storing the
# hash it read in its slot 0 and logging it, at depth slot2 + amount % slot1
# (amount: the transfer's, 1 + its global index): BHC1 by BLOCKHASH, BHC2 by
# a static call to the EIP-2935 history contract (logged with the call's
# success). Groups 1 and 2 of every 4 send their transfers there.
BHC1=0xb10c000000000000000000000000000000000001; BHC2=0xb10c000000000000000000000000000000000002
if [ "$BH" != 0 ]; then
  case $BH in 1) M=1; D=1 ;; 2) M=260; D=0 ;; *) echo "bench: BH is 0, 1 or 2" >&2; exit 2 ;; esac
  DEP=6024356001549006600254014303
  C1=0x${DEP}40805f555f5260205fa000
  C2=0x${DEP}5f5260205f60205f730000f90827f1c53a10cb7a02335b1753200029355afa5f51805f555f5260205fa100
  jq --arg a1 $BHC1 --arg a2 $BHC2 --arg c1 "$C1" --arg c2 "$C2" --arg m "$(printf '0x%x' $M)" --arg d "$(printf '0x%x' $D)"     '.alloc[$a1] = {balance: "0x0", code: $c1, storage: {"0x0": "0x1", "0x1": $m, "0x2": $d}}
     | .alloc[$a2] = {balance: "0x0", code: $c2, storage: {"0x0": "0x1", "0x1": $m, "0x2": $d}}' "$W/genesis.json" > "$W/genesis.json.tmp"
  mv "$W/genesis.json.tmp" "$W/genesis.json"
fi
# the input: genesis lines (the E line's gas limit replaced), F, X
KEY=$(echo "n1 $ACCOUNTS $PER $GAS $GAS_LIMIT $VALID $MIX6 txg$TXG${ZMIX:+ z$ZMIX} $(sha256sum < "$W/genesis.json") $(sha256sum < "$B/load") $(sha256sum < "$B/keys")" | sha256sum | cut -c1-12)
IN=$W/in-$KEY
if [ ! -s "$IN" ]; then
  t0=$(date +%s)
  D=$W/sig-$KEY; rm -rf "$D"; mkdir -p "$D"
  NG=$(( (ACCOUNTS + 1023) / 1024 )); [ "$NG" -ge "$SIGNERS" ] || NG=$SIGNERS
  [ "$NG" -le $((ACCOUNTS / 2)) ] || NG=$((ACCOUNTS / 2))
  # group g: accounts g, g + NG, ... (keys) and their transactions
  seq 0 $((NG - 1)) | xargs -P "$SIGNERS" -I{} sh -c '
    g={}; n=$(( ($2 - g + $3 - 1) / $3 ))
    tok=0x20c0000000000000000000000000000000000000; ft=0x20c0000000000000000000000000000000000001; ex=
    [ "$8" = 0 ] || case $((g % 4)) in 1) tok=$9 ;; 2) tok=${10} ;; esac
    if [ "${12}" = 1 ]; then ft=0x20c0000000000000000000000000000000000000; ex=" 0 0 1"; [ $((g % 2)) = 1 ] && tok=0x20c0000000000000000000000000000000000001; fi
    i=0; : > "$1/k$g"
    while [ $i -lt $n ]; do "$4" $((g + i * $3)) 1 >> "$1/k$g"; i=$((i + 1)); done
    { echo "C 1337 40000000000 $5 0 $((n * $6)) 0 ${11} $tok $ft$ex"; [ -z "${13}" ] || echo "Z 1 ${13} 0 0"; awk "{ \$4 = 1; print }" "$1/k$g"; } |
      "$7" | grep "^X " > "$1/x$g"' _ "$D" "$ACCOUNTS" "$NG" "$B/keys" "$GAS" "$PER" "$B/load" "$BH" $BHC1 $BHC2 "$VALID $MIX6" "$TXG" "$ZMIX"
  # genesis.sh first, on its own: in a pipeline its failure (no jq on the
  # box) went unseen and node_build failed later on a chain with no genesis
  sh src-tl/node/genesis.sh "$W/genesis.json" - > "$W/genesis.v" || { echo "bench: genesis.sh failed" >&2; exit 1; }
  {
    awk -v gl="$GAS_LIMIT" '$1 == "E" { $4 = gl } $1 == "G" { $4 = gl } { print }' "$W/genesis.v"
    cat "$D"/k* | awk '{ print "F", $3 }'
    paste -d '\n' $(seq 0 $((NG - 1)) | sed "s|^|$D/x|") | grep '^X '
  } > "$IN.tmp"
  mv "$IN.tmp" "$IN"; rm -rf "$D"
  echo "bench: signed $(grep -c '^X ' "$IN") transactions of $ACCOUNTS accounts in $(( $(date +%s) - t0 )) s" >&2
fi
if [ -n "${REPLAY:-}" ]; then
  set -- $REPLAY
  RIN=$IN-r$1-$2
  if [ ! -s "$RIN" ]; then
    awk -v k="$1" -v d="$2" '$1 == "X" { n++; print; if (n in q) { print q[n]; delete q[n] }
        h = $4; t = substr(h, length(h) - 1); v = ""
        if (t == "1b") v = "00"; if (t == "1c") v = "01"
        if (n % k == 0 && substr(h, 1, 4) == "0x76" && v != "") { $4 = substr(h, 1, length(h) - 2) v; q[n + d] = $0 }
        next }
      { print }
      END { for (i in q) print q[i] }' "$IN" > "$RIN.tmp"
    mv "$RIN.tmp" "$RIN"
  fi
  IN=$RIN
fi
echo "bench: input $IN" >&2
TS=; [ -n "${TASKSET:-}" ] && TS="taskset -c $TASKSET"
[ "$PAR" -gt 0 ] && TS="env TL_PAR=$PAR $TS"
[ "${XE:-0}" != 0 ] && TS="env TL_XE=$XE $TS"
[ "$BR3" = 0 ] || TS="env TL_FULL_R3=1 $TS"
# CHECK=1: chain 2, the blocks kept in W/chain.bin (fd 3) and printed
# after the RESULT line
NBC=0; [ "$CHECK" = 1 ] && NBC=2
rm -f "$W/chain.bin"; : > "$W/chain.bin"
$TS "$NB" "$BMS" "$FEED" "$RCW" "$BLOCKS" $NBC "$PIPE" 0 "$SEAL" < "$IN" > "$W/out" 2> "$W/err" 3<> "$W/chain.bin" || { echo "bench: node_build failed: $(tail -3 "$W/err")" >&2; tail -3 "$W/out" >&2; exit 1; }
rm -f "$W/chain.bin"
[ "${VERBOSE:-0}" = 1 ] && grep '^nb ' "$W/out"
grep '^nb fail' "$W/out" >&2 || :
grep '^RESULT' "$W/out"
if [ "$CHECK" = 1 ]; then
  # the measured blocks: "<n> <hash>" from the timed run's H lines (the last
  # line a number has, should a block be sealed again)
  awk '$1 == "H" { h[$2 + 0] = $3 } END { for (n in h) print n, h[n] }' "$W/out" | sort -n > "$W/hashes"
  [ -s "$W/hashes" ] || { echo "bench: CHECK refused: the measured run printed no block hashes (H lines)" >&2; exit 1; }
  # the kept chain: the timed run's A, S, B and R lines (W/chain.raw); its
  # blocks 1.. must be the measured ones, hash for hash
  grep '^[ASBR] ' "$W/out" > "$W/chain.raw" || :
  awk '$1 == "B" && $2 + 0 >= 1 { h[$2 + 0] = $3 } END { for (n in h) print n, h[n] }' "$W/chain.raw" | sort -n > "$W/chain.hashes"
  if ! cmp -s "$W/hashes" "$W/chain.hashes"; then
    d=$(awk 'NR == FNR { m[$1] = $2; if ($1 > mt) mt = $1; next } { c[$1] = $2; if ($1 > ct) ct = $1 }
      END { t = mt > ct ? mt : ct
            for (n = 1; n <= t; n++) if (m[n] != c[n]) { printf "block %d is %s in the imported chain, %s in the measured run", n, (n in c) ? c[n] : "missing", (n in m) ? m[n] : "missing"; break }
            printf " (tips: imported %d, measured %d)", ct, mt }' "$W/hashes" "$W/chain.hashes")
    echo "bench: CHECK refused: the chain to import is not the measured one: $d" >&2; exit 1
  fi
  # genesis lines, the funding slots, then B/R per block
  { sh src-tl/node/genesis.sh "$W/genesis.json" - | grep -v '^E ' | awk -v gl="$GAS_LIMIT" '$1 == "G" { $4 = gl } { print }'; cat "$W/chain.raw"; } > "$W/chain.tmp"
  # PREWARM=1: the validator's mempool holds the transactions first (U 2:
  # read and classified before the first block, senders recovered by its
  # VRCW recovery workers), as the pool of a validator verifying proposals
  if [ "${PREWARM:-0}" = 1 ]; then
    grep '^X ' "$IN" | head -n 131000 | awk '{ print "T", $4 }' > "$W/pool"
    { echo "U 2"; echo "W ${VRCW:-2}"; echo "M $W/pool"; cat "$W/chain.tmp"; } > "$W/chain"
  else
    { echo "U 1"; cat "$W/chain.tmp"; } > "$W/chain"
  fi
  rm -f "$W/chain.tmp"
  # the tip the validator must reach: the measured run's
  N=$(tail -1 "$W/hashes" | cut -d' ' -f1); H=$(tail -1 "$W/hashes" | cut -d' ' -f2 | cut -c3-)
  NK=1111111111111111111111111111111111111111111111111111111111111111
  PORT=$((20000 + $$ % 20000))
  # a port another process holds stops the validator at once (fail 8): the
  # next one
  VP=${VPAR:-$PAR}; VTS=; [ -n "${TASKSET:-}" ] && VTS="taskset -c $TASKSET"
  [ "$VP" -gt 0 ] && VTS="env TL_PAR=$VP $VTS"
  VTS="env TL_FULL_R3=$VR3 $VTS"
  for t in 1 2 3; do
    # shellcheck disable=SC2086
    env -u TL_XE $VTS ${VENV:+env $VENV} "${VBIN:-$VB}" $PORT $NK - "$W/genesis.json" 0 < "$W/chain" > "$W/check" 2> "$W/check.err" || :
    grep -q 'sx_validator: fail 8$' "$W/check.err" || break
    PORT=$((PORT + 7))
  done
  ok=0; grep -q "^node: caught up to $N $H\$" "$W/check" && ok=1
  # the checker must not have rooted with r3 (VR3=0 runs without it)
  [ "$VR3" = 1 ] || ! grep -q '^state_full: r3 roots' "$W/check" "$W/check.err" || { echo "bench: CHECK: the checker rooted with r3" >&2; ok=0; }
  [ $ok = 1 ] || grep '^node:' "$W/check" | tail -3 >&2
  echo "RESULT check all_ok=$ok blocks=$N builder_r3=$BR3 checker_r3=$VR3$([ "$VR3" = 1 ] && echo " self=1")"
  # verify: each imported block's execution (the validator's "node: vx"
  # lines) for the blocks of at least 1000 transactions; ms_15k is a
  # block's time scaled to 15,000 transactions (median, min, max)
  grep '^node: vx [0-9]' "$W/check" | tr '=' ' ' | awk '$5 >= 1000 { print $7 * 15000 / $5 / 1000, $5, $7 }' | sort -n |
    awk -v p="$VP" '{ v[NR] = $1; t += $2; u += $3 } END { if (NR == 0) { print "RESULT verify blocks=0"; exit }
      printf "RESULT verify par=%d blocks=%d txs=%d us_per_tx=%.2f ms_15k_p50=%.1f ms_15k_min=%.1f ms_15k_max=%.1f\n", p, NR, t, u / t, v[int((NR + 1) / 2)], v[1], v[NR] }'
fi
