#!/bin/sh
# Synthetic heavy chain for the replay benchmarks: BLOCKS blocks of about
# TXS transactions each, built offline (drivers/node_build.tl: the
# full-state validator's selection, execution and seal) from the val_full
# genesis (chain 1337) with ACCOUNTS funded senders, in a payments-like mix
# signed by drivers/node_load.tl (its Z and M lines):
#   calls (CALLS: transfer, transferWithMemo, mint, burn weights) of
#     pathUSD; mints and burns by each sender group's issuer (its first
#     sender, given ISSUER_ROLE in the genesis: node_build's I lines);
#   envelopes (MIX: node_load kinds 0..5): EIP-1559, 0x76 on the protocol
#     nonce (one or two calls), 0x76 on reused 2D nonce keys, on a fresh 2D
#     nonce key, expiring nonces, and 0x76 paying its fee in AlphaUSD,
#     which the fee AMM swaps to the block's validator token (pathUSD);
#   recipients: HOT % a hot merchant (one of the first MERCHANTS accounts,
#     Zipf-like: merchant r gets about 1 / r of them), the rest a uniform
#     sender of the same group; senders round robin over each group of up
#     to 1024, HOTSEND % of them drawn Zipf-like over the group instead.
# Everything is a function of the settings and SEED: the same settings give
# the same chain, byte for byte. The transactions are signed SEG blocks at
# a time, every group's in parallel (SIGNERS processes), each segment's
# expiring nonces valid for VALID s from its first block's timestamp, and
# interleaved group by group in block order; the builder (sequential, no
# recovery workers, whose timing would decide which transactions a block
# takes; PAR TL_PAR execution workers) takes TXS of them before each block
# (its feed). The builder feeds the next block's transactions before it
# builds one, so block 1 takes two feeds: (BLOCKS + 1) x TXS are signed
# (a block holds at most 4 MB: a larger one spills into the next ones).
# Writes to <out dir>:
#   chain.rlp     blocks 1..BLOCKS as concatenated block RLPs (a Y line's)
#   genesis.snap  the follower's snapshot of block 0 (a U line's)
#   base.txt      the lines before the U line (the chain id and forks)
#   genesis.txt   the genesis and block 0 as fetch.sh lines (for a replay
#                 from genesis)
#   stats.txt     its RESULT synth line
# so a replay of the chain into a full-state follower
# (scripts/node-follow/build.sh with STATE_FILES=full) is
#   cat base.txt; echo "Q 1000000000 1"; echo "U <out>/genesis.snap <c>"
#   echo "Y <out>/chain.rlp 0 <BLOCKS>"
# With CHECK=1 (default) synth.sh runs that replay once and prints its
# counts ("RESULT check all_ok=1": every block's state root, receipts root,
# bloom and gas matched). A directory already holding the chain of the
# same settings and binaries is reused.
# usage: scripts/node-replay/synth.sh <out dir>
# env: SEED (default 1), BLOCKS (default 200), TXS (default 16000),
#      ACCOUNTS (default 100000), MERCHANTS (default 1024, at most 4096),
#      MIX (default "60 14 8 2 6 10"), CALLS (default "68 24 5 3"), HOT
#      (default 35), HOTSEND (default 20), SEG (default 50), BMS (block
#      timestamp step in ms, default 500), GAS_LIMIT (default 3000000000),
#      GAS (each transaction's gas limit, default 300000), VALID (default
#      240), SIGNERS (default nproc), PAR (default 0), HOLD (the
#      builder's window of X lines; default its largest), CHECK, TLC (default tests/crypto/tlc.sh), TL0C
#      (default seed/tlc), NF (a built full-state follower)
set -eu
R=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:?usage: synth.sh <out dir>}
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
cd "$R"
SEED=${SEED:-1}; BLOCKS=${BLOCKS:-200}; TXS=${TXS:-16000}; ACCOUNTS=${ACCOUNTS:-100000}
MERCHANTS=${MERCHANTS:-1024}; MIX=${MIX:-60 14 8 2 6 10}; CALLS=${CALLS:-68 24 5 3}
HOT=${HOT:-35}; HOTSEND=${HOTSEND:-20}; SEG=${SEG:-50}; BMS=${BMS:-500}
GAS_LIMIT=${GAS_LIMIT:-3000000000}; GAS=${GAS:-300000}; VALID=${VALID:-240}
SIGNERS=${SIGNERS:-$(nproc)}; CHECK=${CHECK:-1}
PAR=${PAR:-0}
TLC=${TLC:-tests/crypto/tlc.sh}; TL0C=${TL0C:-seed/tlc}; export TL0C
MAXFEE=40000000000
PATHUSD=0x20c0000000000000000000000000000000000000; ALPHA=0x20c0000000000000000000000000000000000001
GENESIS=tests/node/val_full/genesis.json.gz
[ "$MERCHANTS" -le "$ACCOUNTS" ] && [ "$MERCHANTS" -le 4096 ] && [ "$ACCOUNTS" -ge 2048 ] || { echo "synth: need 2048 <= ACCOUNTS and MERCHANTS <= min(ACCOUNTS, 4096)" >&2; exit 2; }
# the binaries, keyed by their sources
SRC=$(cat src-tl/drivers/node_build.tl src-tl/drivers/node_keys.tl src-tl/drivers/node_load.tl src-tl/drivers/node_follow.tl src-tl/node/*.tl src-tl/exec/*.tl src-tl/store/*.tl | sha256sum | cut -c1-12)
B=$OUT/bin-$SRC; mkdir -p "$B"
one() { # one <out> <files under src-tl>
  o=$1; shift
  [ -x "$o" ] && return 0
  for x in "$@"; do cat "src-tl/$x"; printf '\n\034'; done | "$TL0C" build0 > "$o.tmp" && chmod +x "$o.tmp" && mv "$o.tmp" "$o"
}
one "$B/keys" rt.tl sys.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl crypto/ecrecover.tl drivers/node_keys.tl
one "$B/load" rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl drivers/node_load.tl
[ -x "$B/nb" ] || sh scripts/node-build/build.sh "$TLC" "$B/nb" > /dev/null
NF=${NF:-}
nf() { [ -n "$NF" ] && return 0; NF=$B/nf; [ -x "$NF" ] || STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$NF" > /dev/null; }
KEY=$(echo "s1 $SEED $BLOCKS $TXS $ACCOUNTS $MERCHANTS $MIX $CALLS $HOT $HOTSEND $SEG $BMS $GAS_LIMIT $GAS $VALID $(cat "$B/keys" "$B/load" "$B/nb" "$GENESIS" | sha256sum)" | sha256sum | cut -c1-16)
if [ "$(cat "$OUT/key" 2> /dev/null)" != "$KEY" ] || [ ! -s "$OUT/chain.rlp" ] || [ ! -s "$OUT/genesis.txt" ]; then
  rm -f "$OUT/key" "$OUT/chain.rlp" "$OUT/genesis.snap" "$OUT/stats.txt"
  D=$OUT/work; rm -rf "$D"; mkdir -p "$D"
  t0=$(date +%s)
  gzip -dc "$GENESIS" > "$D/genesis.json"
  # the accounts, 1024 a process: node_keys's K lines at nonce 1 (the
  # builder's F lines fund them as accounts that sent before) and the first
  # fresh 2D nonce key 5 (1..4 are the reused ones)
  NG=$(( (ACCOUNTS + 1023) / 1024 ))
  seq 0 $((NG - 1)) | xargs -P "$SIGNERS" -I{} sh -c 'c=$(( $2 - {} * 1024 )); [ $c -le 1024 ] || c=1024; "$1" $(({} * 1024)) $c | awk "{ \$4 = 1; \$9 = 5; print }" > "$3/keys.{}"' _ "$B/keys" "$ACCOUNTS" "$D"
  for i in $(seq 0 $((NG - 1))); do cat "$D/keys.$i"; done > "$D/keys"; rm -f "$D"/keys.*
  # NG groups: accounts g, g + NG, ...; the first of each (account g) is
  # its issuer
  awk -v ng=$NG -v d="$D" '{ print > (d "/st" ((NR - 1) % ng)) }' "$D/keys"
  head -n "$MERCHANTS" "$D/keys" | awk '{ print "M", $3 }' > "$D/merchants"
  # the builder's input: the genesis lines (gas limit replaced), F, I, X
  {
    sh src-tl/node/genesis.sh "$D/genesis.json" - | awk -v gl="$GAS_LIMIT" '$1 == "E" { $4 = gl } $1 == "G" { $4 = gl } { print }'
    awk '{ print "F", $3 }' "$D/keys"
    head -n "$NG" "$D/keys" | awk '{ print "I", $3 }'
  } > "$D/in"
  # segment s: the feeds of blocks s * SEG + 1.., which the builder takes
  # into blocks from s * SEG (block 1 for the first two)
  NF1=$((BLOCKS + 1)); NSEG=$(( (NF1 + SEG - 1) / SEG )); PERG=$(( (SEG * TXS + NG - 1) / NG ))
  s=0
  while [ $s -lt $NSEG ]; do
    nb=$SEG; [ $(( (s + 1) * SEG )) -le "$NF1" ] || nb=$(( NF1 - s * SEG ))
    now=$(( s * SEG * BMS / 1000 ))
    # group g signs its share of the segment's transactions, global indices
    # from s * PERG, from the nonces the segment before left (S lines)
    seq 0 $((NG - 1)) | xargs -P "$SIGNERS" -I{} sh -c '
      g={}; D=$1; tot=$(( $2 * $3 )); ng=$4; c=$(( (tot + ng - 1 - g) / ng ))
      { echo "C 1337 $5 $6 $7 $c $(( $8 * $9 )) ${10} ${11} ${12} ${13}"
        echo "Z $(( ${14} * 1000003 + g )) ${15} ${16} ${17}"
        cat "$D/merchants" "$D/st$g"; } | "${18}" > "$D/o$g" || { echo "synth: node_load failed (group $g)" >&2; exit 255; }
      grep "^X " "$D/o$g" > "$D/x$g"
      awk -v g=$g "{ print g \".\" \$2 }" "$D/x$g" | sort -u >> "$D/sn$g"
      awk "NR == FNR { if (\$1 == \"S\") s[\$2] = \$3 \" \" \$4 \" \" \$5 \" \" \$6 \" \" \$7 \" \" \$8; next } { print \"K\", \$2, \$3, s[FNR - 1] }" "$D/o$g" "$D/st$g" > "$D/st$g.n"
      mv "$D/st$g.n" "$D/st$g"; rm -f "$D/o$g"' _ \
      "$D" "$nb" "$TXS" "$NG" "$MAXFEE" "$GAS" "$now" "$s" "$PERG" "$VALID" "$MIX" "$PATHUSD" "$ALPHA" "$SEED" "$CALLS" "$HOT" "$HOTSEND" "$B/load"
    paste -d '\n' $(seq 0 $((NG - 1)) | sed "s|^|$D/x|") | grep '^X ' >> "$D/in"
    s=$((s + 1))
  done
  rm -f "$D"/x*
  SENDERS=$(cat "$D"/sn* | sort -u | wc -l); rm -f "$D"/sn*
  KINDS=$(awk '$1 == "X" { c[$3]++ } END { for (k = 0; k < 6; k++) printf "%s%d", (k ? "," : ""), c[k] + 0 }' "$D/in")
  t1=$(date +%s)
  # the build, printing the chain: the funding and issuer slots as A and S
  # lines, then B and R lines from block 0
  TP=; [ "$PAR" -gt 0 ] && TP="env TL_PAR=$PAR"
  $TP "$B/nb" "$BMS" "$TXS" 0 "$BLOCKS" 1 0 "${HOLD:-0}" < "$D/in" > "$D/chain.raw" 2> "$D/err" || { echo "synth: node_build failed: $(tail -3 "$D/err")" >&2; exit 1; }
  rm -f "$D/in"
  RES=$(grep '^RESULT' "$D/chain.raw" | tail -1)
  rv() { echo "$RES" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
  [ "$(rv all_built)" = 1 ] && [ "$(rv blocks)" = "$BLOCKS" ] || { echo "synth: build stopped: $RES $(grep '^nb fail' "$D/chain.raw" | head -2)" >&2; exit 1; }
  t2=$(date +%s)
  # the follower's genesis: each A line followed by every S line of its
  # account (the builder's funding and issuer slots join the tokens')
  {
    { sh src-tl/node/genesis.sh "$D/genesis.json" - | grep -v '^E ' | awk -v gl="$GAS_LIMIT" '$1 == "G" { $4 = gl } { print }'
      grep '^[AS] ' "$D/chain.raw"; } |
      awk '$1 == "A" { if (!($2 in a)) { a[$2] = $0; o[++n] = $2 }; next }
           $1 == "S" { s[$2, ++c[$2]] = $0; next }
           { print }
           END { for (i = 1; i <= n; i++) { x = o[i]; print a[x]; for (j = 1; j <= c[x]; j++) print s[x, j] } }'
    awk '$1 == "B" || $1 == "R" { print; if ($1 == "R") exit }' "$D/chain.raw"
  } > "$OUT/genesis.txt"
  grep '^[CEV] ' "$OUT/genesis.txt" > "$OUT/base.txt"
  awk '$1 == "R" { if (n++) print substr($2, 3) }' "$D/chain.raw" | tr 'a-f' 'A-F' | basenc --base16 -d > "$OUT/chain.rlp"
  rm -f "$D/chain.raw"
  echo "RESULT synth seed=$SEED blocks=$BLOCKS txs=$(rv txs) gas=$(rv gas) left=$(rv left) p50_txs=$(rv p50_txs) max_txs=$(rv max_txs) accounts=$ACCOUNTS senders=$SENDERS groups=$NG merchants=$MERCHANTS kinds=$KINDS calls=$(echo "$CALLS" | tr ' ' ',') hot=$HOT hotsend=$HOTSEND sign_s=$((t1 - t0)) build_s=$((t2 - t1)) build_tx_per_s=$(rv tx_per_s) bytes=$(wc -c < "$OUT/chain.rlp") sha256=$(sha256sum < "$OUT/chain.rlp" | cut -c1-16)" > "$OUT/stats.txt"
  rm -rf "$D"
  echo "$KEY" > "$OUT/key"
fi
cat "$OUT/stats.txt"
if [ ! -s "$OUT/genesis.snap" ]; then
  # the follower's snapshot of block 0 (P every 0: at EOF only)
  nf
  { cat "$OUT/genesis.txt"; echo "Q 1000000000 1"; echo "P 0 $OUT/genesis.snap.tmp"; } | "$NF" > "$OUT/snap.log" 2>&1 || :
  [ -s "$OUT/genesis.snap.tmp" ] || { echo "synth: no snapshot: $(tail -3 "$OUT/snap.log")" >&2; exit 1; }
  mv "$OUT/genesis.snap.tmp" "$OUT/genesis.snap"
fi
if [ "$CHECK" = 1 ]; then
  nf
  N=$(sed -n 's/.* blocks=\([0-9]*\) .*/\1/p' "$OUT/stats.txt")
  { cat "$OUT/base.txt"; echo "Q 1000000000 1"; echo "U $OUT/genesis.snap $SIGNERS"; echo "Y $OUT/chain.rlp 0 $N"; } | "$NF" > "$OUT/check.log" 2>&1 || :
  sm=$(grep '^summary' "$OUT/check.log" | tail -1)
  v() { echo "$sm" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
  ok=0; [ "$(v all_ok)" = "$N" ] && [ "$(v state_ok)" = "$N" ] && [ "$(v rcpt_ok)" = "$N" ] && [ "$(v bloom_ok)" = "$N" ] && ok=1
  echo "RESULT check all_ok=$ok all_ok_n=$(v all_ok) blocks=$(v blocks) state_ok=$(v state_ok) rcpt_ok=$(v rcpt_ok) bloom_ok=$(v bloom_ok) txs=$(v txs_total) gas=$(v gas_used) wall_ms=$(v wall_ms) mgas_per_s=$(awk -v x="$(v mgas_per_s_x100)" 'BEGIN { printf "%.1f", x / 100 }')"
  [ $ok = 1 ] || { grep -v '^summary' "$OUT/check.log" | tail -3 >&2; exit 1; }
fi
