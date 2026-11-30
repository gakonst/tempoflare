#!/bin/sh
# Differential fuzz of block execution: random transaction streams
# (tests/node/difffuzz/gen.sh: TIP-20 transfers, approvals and permits, DEX
# place / cancel / swap / withdraw, AccountKeychain and FeeManager calls,
# fee tokens, contract creations running random code, reverts and out of
# gas at random points) are built into blocks by the tl validator's
# builder (drivers/node_valrpc.tl mode o over tests/node/rpc_pool/idle's
# genesis, "P" lines) and every block is then imported by the full-state
# follower (drivers/node_follow.tl) in several execution modes, which must
# agree at every block.
# usage: tests/node/difffuzz/run.sh <tlc>   (from the repository root; tlc a
#        stdin build0 like seed/tlc, used as TL0C when TL0C is unset)
# Per seed:
#  1. the builder, sequential: its blocks carry the state root, receipts
#     root (logs), bloom and gas used of its own execution;
#  2. the builder again under each TL_PAR mode: the same blocks;
#  3. the follower sequential and under each TL_PAR mode (TL_PAR_MIN=1:
#     every block with transactions through the workers): every block
#     all_ok (gas, receipts root, bloom and state root as built) and blk
#     lines (less timings) identical to the sequential import, and the
#     persistent workers (node/fpx.tl) never reforked for a write set the
#     mirror could not carry (fpx_r_bad=0: deployed code goes with it);
#  4. the follower over the same blocks as a Y file under each TL_PARX
#     worker count (cross-block execution, a window of 16 blocks) and with
#     TL_EVPROF=1 (the per-contract EVM profile), and as a Y file with 2
#     sender workers (senders, keychain key ids and fee payers from the
#     workers' hints, handler.tl hd_hx): the same;
#  5. each follower binary in EXTRA (space-separated paths, built from
#     another branch, same input format) the same;
#  6. each builder binary in EXTRA_VR (node_valrpc built from another
#     branch, or a script running one with its own env): the same blocks.
# Env: SEEDS (count, default 6; 48 with TL_HEAVY=1), SEED0 (first seed,
# default 1), BLOCKS (12; 40 heavy), TXS per block (24; 40 heavy), MODES
# (TL_PAR values, default "2 4 8"), PARX (TL_PARX values, "2 4"), FORKS
# (1: every stream crosses T8, T11 and T14 with the CurrentCommittee
# block-end call, gen.sh <forks>; 0: none; default every odd seed; an
# EXTRA_VR builder from before "X" lines needs 0), CREATES (the percentage
# of transactions that are CREATE2 factory calls, gen.sh: default 50 on
# every third seed, 0 on the others; an EXTRA_VR builder needs no change), JOBS (seeds run at once, 2), KEEP (dir:
# the input of every diverging seed is kept there, shrunk to a minimal
# repro: transactions dropped while the same mode still diverges).
# A canary (TL_PAR_CANARY=1: the parallel committer takes every record
# unchecked) must diverge on the first seed, so the comparison bites.
# Prints one line per diverging seed and a summary; exits 1 on any.
set -eu
TLC=$1
H=${TL_HEAVY:-}
SEEDS=${SEEDS:-$([ -n "$H" ] && echo 48 || echo 6)}
SEED0=${SEED0:-1}
BLOCKS=${BLOCKS:-$([ -n "$H" ] && echo 40 || echo 12)}
TXS=${TXS:-$([ -n "$H" ] && echo 40 || echo 24)}
MODES=${MODES:-2 4 8}
PARX=${PARX:-2 4}
JOBS=${JOBS:-2}
OUT=${DF_OUT:-}
if [ -z "$OUT" ]; then
  OUT=$(mktemp -d); trap 'rm -rf "$OUT"' EXIT
  S=src-tl
  for x in rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl drivers/tx_sign.tl; do cat "$S/$x"; printf '\n'; done | "${TL0C:-$TLC}" build0 > "$OUT/sign"
  chmod +x "$OUT/sign"
  TL0C="${TL0C:-$TLC}" sh scripts/node-witness/build-valrpc.sh tests/crypto/tlc.sh "$OUT/vr" > /dev/null
  TL0C="${TL0C:-$TLC}" STATE_FILES=full CANARIES=1 sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$OUT/nf" > /dev/null
  gzip -dc tests/node/rpc_pool/idle/input.txt.gz | awk '/^J /{exit} {print}' > "$OUT/genesis"
fi
EXTRA_X=
for e in ${EXTRA:-}; do EXTRA_X="$EXTRA_X x:$e"; done
for e in ${EXTRA_VR:-}; do EXTRA_X="$EXTRA_X y:$e"; done
KEEP=${KEEP:-}
[ -z "$KEEP" ] || mkdir -p "$KEEP"
FORKS=${FORKS:-2}
CREATES=${CREATES:-}
export OUT MODES PARX EXTRA_X BLOCKS TXS KEEP FORKS CREATES
cat > "$OUT/one.sh" <<'EOF'
# one seed: "seed <n> blocks=<b> txs=<t> div=<d> [mode@block ...]"
set -u
s=$1; W=$OUT/s$s.$$; mkdir -p "$W"
build() { # stream $1 -> follower blocks; builder TL_PAR $2 (0 sequential)
  cat "$OUT/genesis" "$1" | TL_PAR=$2 TL_PAR_MIN=1 "$OUT/vr" o 2> /dev/null | sed -n 's/^O //p'
}
blk() { grep '^blk ' "$1" | sed 's/ us=[0-9]*//; s/ lag_ms=[0-9-]*//'; }
okc() { grep -o 'all_ok=[0-9]*' "$1" | tail -n 1 | cut -d= -f2; }
# diverge <stream> <mode>: status 0 when the mode disagrees with sequential
diverge() {
  build "$1" 0 > "$W/b0"
  { cat "$OUT/genesis"; grep '^[VE] ' "$1"; cat "$W/b0"; } > "$W/f0"   # the stream's chain spec
  nb=$(( $(grep -c '^B ' "$W/b0") + 1 ))
  case $2 in
    vr*) build "$1" "${2#vr}" > "$W/bm"; : > "$W/l0"; : > "$W/lm"; cmp -s "$W/b0" "$W/bm" && return 1; return 0 ;;
    y:*) cat "$OUT/genesis" "$1" | "${2#y:}" o 2> /dev/null | sed -n 's/^O //p' > "$W/bm"; : > "$W/l0"; : > "$W/lm"; cmp -s "$W/b0" "$W/bm" && return 1; return 0 ;;
    x*) awk '/^B [1-9]/ { exit } { print }' "$W/f0" > "$W/y"
      awk 'f && /^R / { print substr($2, 3) } /^B [1-9]/ { f = 1 }' "$W/f0" | perl -ne 'chomp; print pack("H*", $_)' > "$W/y.rlp"
      echo "Y $W/y.rlp" >> "$W/y"
      TL_PARX="${2#x}" TL_PARX_WIN=16 "$OUT/nf" < "$W/y" > "$W/nm" 2> /dev/null ;;
    ys) awk '/^B [1-9]/ { exit } { print }' "$W/f0" > "$W/y"
      awk 'f && /^R / { print substr($2, 3) } /^B [1-9]/ { f = 1 }' "$W/f0" | perl -ne 'chomp; print pack("H*", $_)' > "$W/y.rlp"
      echo "Y $W/y.rlp 0 0 2" >> "$W/y"
      TL_PAR=0 "$OUT/nf" < "$W/y" > "$W/nm" 2> /dev/null ;;
    evprof) (cd "$W" && TL_EVPROF=1 "$OUT/nf" < f0 > nm 2> /dev/null) ;;
    can) TL_PAR=2 TL_PAR_MIN=1 TL_PAR_CANARY=1 "$OUT/nf" < "$W/f0" > "$W/nm" 2> /dev/null ;;
    x:*) "${2#x:}" < "$W/f0" > "$W/nm" 2> /dev/null ;;
    *) TL_PAR=$2 TL_PAR_MIN=1 "$OUT/nf" < "$W/f0" > "$W/nm" 2> /dev/null
      grep -aq 'fpx_r_bad=[1-9]' "$W/nm" && return 0 ;;   # the pool reforked on a write set it could not carry
  esac
  TL_PAR=0 "$OUT/nf" < "$W/f0" > "$W/n0" 2> /dev/null
  blk "$W/n0" > "$W/l0"; blk "$W/nm" > "$W/lm"
  [ "$(okc "$W/n0")" = "$nb" ] || return 0
  [ "$(okc "$W/nm")" = "$nb" ] || return 0
  cmp -s "$W/l0" "$W/lm" && return 1
  return 0
}
first() { diff "$W/l0" "$W/lm" 2> /dev/null | grep -m1 '^[<>] blk' | cut -d' ' -f3; }
shrink() { # ddmin over the J lines of $1, keeping the P lines
  f=$1; n=$(grep -c '^J ' "$f"); c=$(( (n + 1) / 2 ))
  while [ "$c" -ge 1 ]; do
    i=0
    while [ "$i" -lt "$n" ]; do
      awk -v a="$i" -v b="$((i + c))" '/^J /{k++; if (k > a && k <= b) next} {print}' "$f" > "$f.try"
      if diverge "$f.try" "$2"; then mv "$f.try" "$f"; n=$(grep -c '^J ' "$f"); else i=$((i + c)); fi
    done
    [ "$c" = 1 ] && break; c=$(( (c + 1) / 2 ))
  done
  # drop the blocks after the one with the last transaction
  awk -v keep="$(awk '/^J /{l=NR} END{print l+1}' "$f")" 'NR <= keep' "$f" > "$f.try"
  mv "$f.try" "$f"
}
fk=$FORKS; [ "$fk" != 2 ] || fk=$((s % 2))
cr=${CREATES:-}; [ -n "$cr" ] || { [ $((s % 3)) = 0 ] && cr=50 || cr=0; }
CREATES=$cr TMPDIR_DF=$W sh tests/node/difffuzz/gen.sh "$OUT/sign" "$s" "$BLOCKS" "$TXS" "$fk" > "$W/in"
cat "$OUT/genesis" "$W/in" | "$OUT/vr" o > "$W/vr.log" 2> /dev/null
nb=$(grep -c '^O B ' "$W/vr.log"); nt=$(grep -o 'txs_built=[0-9]*' "$W/vr.log" | cut -d= -f2)
div=0; ds=
for m in $(for p in $MODES; do echo "vr$p $p"; done) $(for p in $PARX; do echo "x$p"; done) evprof ys $EXTRA_X ${CANARY:+can}; do
  if diverge "$W/in" "$m"; then
    fb=$(first); [ "$m" = can ] || div=$((div + 1))
    ds="$ds $m@${fb:-build}"
    if [ -n "$KEEP" ] && [ "$m" != can ]; then
      mm=$(echo "$m" | tr '/:' '__'); cp "$W/in" "$W/in.$mm"; shrink "$W/in.$mm" "$m"
      cp "$W/in.$mm" "$KEEP/seed$s.$mm.txt"
      ds="$ds(min $(grep -c '^J ' "$W/in.$mm") txs, $(grep -c '^P ' "$W/in.$mm") blocks)"
    fi
  fi
done
echo "seed $s forks=$fk blocks=$nb txs=${nt:-0} div=$div$ds"
rm -rf "$W"
EOF
t0=$(date +%s)
seq "$SEED0" $((SEED0 + SEEDS - 1)) | xargs -P "$JOBS" -I{} sh "$OUT/one.sh" {} > "$OUT/seeds"
CANARY=1 MODES= PARX= EXTRA_X= sh "$OUT/one.sh" "$SEED0" > "$OUT/canary"
t1=$(date +%s)
sort -k2 -n "$OUT/seeds" | grep -v ' div=0$' || true
sum() { awk -v k="$1" '{for (i = 1; i <= NF; i++) if (index($i, k "=") == 1) s += substr($i, length(k) + 2)} END{print s + 0}' "$OUT/seeds"; }
nb=$(sum blocks); nt=$(sum txs); nd=$(sum div); ns=$(wc -l < "$OUT/seeds")
fail=0
case "$(cat "$OUT/canary")" in *" can@"*) echo "canary: caught";; *) echo "canary: NOT caught ($(cut -c1-120 "$OUT/canary"))"; fail=1;; esac
[ "$ns" = "$SEEDS" ] || { echo "only $ns of $SEEDS seeds finished"; fail=1; }
[ "$nd" = 0 ] || fail=1
el=$((t1 - t0)); [ "$el" -gt 0 ] || el=1
echo "difffuzz: seeds=$ns blocks=$nb txs=$nt modes=seq,$(echo $MODES | tr ' ' ,),builder,parx$(echo $PARX | tr ' ' ,),evprof,ysenders${EXTRA:+,extra}${EXTRA_VR:+,extra_vr} divergences=$nd wall_s=$el seed_blocks_per_h=$((nb * 3600 / el))"
exit $fail
