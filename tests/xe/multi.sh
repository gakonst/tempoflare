#!/usr/bin/env bash
# xe on every validator of a network: four STATE_FILES=xe validators run
# with TL_XE=3 TL_XE_MULTI=1 (src-tl/xe/xe_glue.tl, xe_pipe.tl xpp_multi),
# each proposing through xe's pipeline (TL_XE=3's kernel) whenever it leads
# and verifying the others' blocks through the generic import, on
# tests/node/pipe_devnet's genesis with a four-player DKG outcome
# (tests/xe/multi4.txt, made by tests/xe/multi_gen.py: slots 2..5 of the
# tlnet localnet, threshold 3, epoch length 302400, 1000 funded
# drivers/node_keys.tl accounts), on loopback, gossip to all ("G *").
# Load: the senders split four ways, each quarter fed to one validator's
# mempool file ("M"), in FEEDS steps of FEED_MS: PER protocol-nonce
# EIP-1559 TIP-20 transfers per sender (signed ahead; xe's general
# segment) and HOT txgen-shaped 0x76 expiring-nonce transfers per step and
# validator (drivers/node_load.tl kind 8, signed as they are fed: xe's hot
# shape). Each step's batch goes to its validator's mempool file and to the
# next one's (slot 5's to slot 2's): mempool-file transactions are not
# gossiped, so this is what puts one transaction in two leaders' xe
# sources, each block including some that the other's source still holds.
# A short build deadline (VAL_K, the node input's "K <ms>": xe's selection
# caps a block at the deadline over the measured cost a transaction) keeps
# a backlog in each xe source, so the other leader's blocks finalize
# transactions the source still queues (stale=) or holds in an unfinalized
# ancestor (held=).
# Checks:
#  - the four finalize the same digest at every height they share, each to
#    at least the chain's height;
#  - every transfer included (the chain's transaction count over slot 2's
#    RPC equals the transfers sent) and no proposal failed verification
#    (no X line, verify invalid 0 on every validator);
#  - every validator led blocks with transactions through xe (XP lines
#    with n > 0), its kernel ran hot transactions (x3_hot > 0), and the
#    multi bookkeeping ran (stale + held > 0: refs another leader's block
#    held; fnote > 0: our blocks freed by a finalization);
#  - the chain (hash, state root, receipts root, transaction count at every
#    height) is the same over all four RPCs;
#  - REF (a STATE_FILES=full validator) imports slot 2's chain from genesis
#    with every block executed and its roots, gas, bloom and hash checked
#    ("node: caught up to N <hash N>").
# OFF=1 runs the same network with TL_XE_MULTI=0 (the old path on every
# validator; TL_XE_MULTI is on by default): it must print no XP line, and the chain checks
# hold (with the node's default 300 ms build deadline, VAL_K_OFF: the old
# path's capped blocks at 3 ms let expiring transfers lapse).
# VERIFY=1 adds TL_XE_VERIFY=1 (src-tl/xe/xe_x3v.tl): each validator verifies
# the others' blocks through xe, their leading hot run on the kernel, and
# keeps its cache across them. Also checked, on every validator's last XP
# line: peer blocks verified through xe's kernel (xv_blk > 0, xv_hot > 0),
# the cache kept across them (xv_keep > 0), none refused (xv_bad 0, no XV
# line). NEG=1 (with VERIFY=1) runs slot NEG_SLOT (3) with TL_XE_CANARY=1
# too: its first proposal with a hot segment writes one recipient's balance
# one higher (a wrong state root in its header); instead of no refusal, the
# other three must refuse that block through xe's verify path (an XV line
# with code 27, E_STATE_ROOT, and hot > 0, and their X line for it), and
# the chain checks hold without it.
# GOSSIP=1 runs every validator with xe's intake (TL_XE_SRC=1) and
# TL_XE_GOSSIP=1 (src-tl/xe/xe_src_adm.tl xsa_gossip), and sends each step's
# hot transfers to slot 2's RPC only (eth_sendRawTransaction over keep-alive
# connections, tests/xe/big_post.py; the protocol-nonce ones still go to the
# mempool files): every one must be admitted, and the check that every
# validator led blocks with hot transactions through xe then holds only if
# slot 2 gossiped them to the other three. GOSSIP=0 sends them the same way
# without TL_XE_GOSSIP (the control: only slot 2 can propose them).
# GOSSIP runs admission in the consensus process (TL_XE_ADM_PROC=0, as
# GOSSIP_ADM says): with admission's own process the consensus process
# cannot index an address its admission never saw (xe_idx.tl xi_get_ax), so
# a peer includes the gossiped transfers but on the generic path.
# usage: bash tests/xe/multi.sh   env: VAL (an xe validator ELF), REF (a
#        STATE_FILES=full one; both built when unset), VAL_ENV (default
#        "TL_XE=3 TL_XE_MULTI=1"; OFF=1: "TL_XE=3 TL_XE_MULTI=0"), PER (2), HOT (200),
#        FEEDS (8), FEED_MS (1500), VAL_K (3 ms), WAIT (240 s), PORT (RPC base port,
#        19480: slot i's RPC at PORT + i), W (work dir, kept with KEEP=1 or
#        on failure), LOCK (tests/node/tlnet/lock.sh's lock: the consensus
#        ports 8200..8500 are fixed)
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$R"
VAL_K=${VAL_K:-3}; [ "${OFF:-0}" != 1 ] || VAL_K=${VAL_K_OFF:-300}; PER=${PER:-2}; HOT=${HOT:-200}; FEEDS=${FEEDS:-8}; FEED_MS=${FEED_MS:-1500}; WAIT=${WAIT:-240}; B=${PORT:-19480}
[ "${NEG:-0}" != 1 ] || VERIFY=1; NEG_SLOT=${NEG_SLOT:-3}
GOS=${GOSSIP:-}
if [ -n "$GOS" ]; then XE_ADD="TL_XE_SRC=1 TL_XE_ADM_PROC=${GOSSIP_ADM:-0}"; [ "$GOS" = 1 ] && XE_ADD="$XE_ADD TL_XE_GOSSIP=1"; else XE_ADD=; fi
if [ "${OFF:-0}" = 1 ]; then VAL_ENV=${VAL_ENV-TL_XE=3 TL_XE_MULTI=0}; elif [ "${VERIFY:-0}" = 1 ]; then VAL_ENV=${VAL_ENV-TL_XE=3 TL_XE_MULTI=1 TL_XE_VERIFY=1}; else VAL_ENV=${VAL_ENV-TL_XE=3 TL_XE_MULTI=1}; fi
if [ -n "${W:-}" ]; then mkdir -p "$W"; W=$(cd "$W" && pwd -P); else W=$(mktemp -d "${TMPDIR:-/tmp}/xe_multi.XXXXXX"); fi
SLOTS="2 3 4 5"
NK=1111111111111111111111111111111111111111111111111111111111111111
P0=0x20c0000000000000000000000000000000000000; P1=0x20c0000000000000000000000000000000000001
FAIL=0; PIDS=""
ok() { echo "xe_multi: ok   $*"; }
bad() { echo "xe_multi: FAIL $*"; FAIL=$((FAIL + 1)); }
die() { echo "xe_multi: $*" >&2; exit 1; }
now_ms() { date +%s%3N; }
T0=$(now_ms)
cleanup() {
  for p in $PIDS; do kill -9 -- "-$p" 2> /dev/null || kill -9 "$p" 2> /dev/null || :; done
  if [ "${KEEP:-0}" = 1 ] || [ "$FAIL" != 0 ]; then echo "xe_multi: work dir kept: $W" >&2; else rm -rf "$W"; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# ---------------------------------------------------------------- binaries
build() { # build <state> <out>
  STATE_FILES=$1 sh scripts/node-devnet/build-validator.sh seed/tlc "$2" > "$2.log" 2>&1 || { tail -n 5 "$2.log"; die "FAIL build $1"; }
}
[ -n "${VAL:-}" ] || { VAL=$W/val_xe; build xe "$VAL"; }
[ -n "${REF:-}" ] || { REF=$W/val_full; build full "$REF"; }
# NEG=1: the canary slot runs a test build (CANARIES=1 links xe's canaries,
# src-tl/tests/xe_canary.tl; a plain node build ignores TL_XE_CANARY since #837)
if [ "${NEG:-0}" = 1 ] && [ -z "${VALC:-}" ]; then
  VALC=$W/val_xe_canary
  CANARIES=1 STATE_FILES=xe sh scripts/node-devnet/build-validator.sh seed/tlc "$VALC" > "$VALC.log" 2>&1 || { tail -n 5 "$VALC.log"; die "FAIL build xe CANARIES=1"; }
fi
one() { # one <out> <files under src-tl>: build0 with the seed compiler
  local o=$1; shift
  for x in "$@"; do cat "src-tl/$x"; printf '\n\034'; done | seed/tlc build0 > "$o" && chmod +x "$o"
}
KEYS=$W/keys; LOAD=$W/load
one "$KEYS" rt.tl sys.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl crypto/ecrecover.tl drivers/node_keys.tl
one "$LOAD" rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl drivers/node_load.tl
echo "xe_multi: VAL=$VAL ($VAL_ENV $XE_ADD) REF=$REF W=$W"

# ---------------------------------------------------------------- inputs
G=$W/genesis.json
X=$(awk '$1 == "X" { print $2 }' tests/xe/multi4.txt)
gzip -dc tests/node/pipe_devnet/genesis.json.gz | jq --arg x "$X" '.extraData = $x' > "$G"
sh src-tl/node/genesis.sh "$G" - > "$W/g.lines"
while read -r t i k s; do [ "$t" = S ] || continue; echo "$k" > "$W/key$i"; echo "$s" > "$W/share$i"; done < tests/xe/multi4.txt
"$KEYS" 0 1000 | awk '{ $4 = 1; print }' > "$W/keys.all"
# quarter q (slot 2 + q): senders 250 q .. 250 q + 249
q=0; for i in $SLOTS; do sed -n "$((q * 250 + 1)),$((q * 250 + 250))p" "$W/keys.all" > "$W/keys$i"; q=$((q + 1)); done
NP=$((250 * PER))
for i in $SLOTS; do
  { echo "C 1337 40000000000 300000 0 $NP 0 3600 1 0 0 0 0 0 $P0 $P1"; cat "$W/keys$i"; } | "$LOAD" | awk '$1 == "X" { print "T", $4 }' > "$W/proto$i"
  [ "$(wc -l < "$W/proto$i")" = "$NP" ] || die "node_load signed $(wc -l < "$W/proto$i") of $NP"
done
TOTAL=$(( 4 * (NP + HOT * FEEDS) ))

# ---------------------------------------------------------------- nodes
[ -z "${LOCK:-}" ] || export TLNET_LOCK=$LOCK
. tests/node/tlnet/lock.sh
tlnet_lock
for i in $SLOTS; do
  : > "$W/m$i"
  { echo "M $W/m$i"; echo "H $((B + i))"; echo "G *"; echo "K $VAL_K"; cat "$W/g.lines"; } > "$W/in$i"
  XENV=; BIN=$VAL; [ "${NEG:-0}" != 1 ] || [ "$i" != "$NEG_SLOT" ] || { XENV=TL_XE_CANARY=1; BIN=$VALC; }
  # shellcheck disable=SC2086
  setsid env $VAL_ENV $XE_ADD $XENV "$BIN" "8${i}00" "$(cat "$W/key$i")" "$W/share$i" "$G" 100000 "$W/j$i" 2000 0 < "$W/in$i" >> "$W/o$i" 2>> "$W/e$i" &
  PIDS="$PIDS $!"
done
rpc() { curl -sf -m 30 -X POST -H 'content-type: application/json' --data-binary @- "http://127.0.0.1:$1"; }
call() { printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":%s}' "$2" "$3" | rpc "$1" | jq -r '.result // empty' 2> /dev/null || :; }
head_of() { local h; h=$(call $((B + $1)) eth_blockNumber '[]'); [ -n "$h" ] && echo $((h)) || echo 0; }
alive() { for p in $PIDS; do kill -0 "$p" 2> /dev/null || return 1; done; }
end=$(( $(now_ms) + WAIT * 1000 ))
for i in $SLOTS; do
  while [ "$(head_of "$i")" -lt 2 ]; do
    alive && [ "$(now_ms)" -lt $end ] || { for j in $SLOTS; do tail -n 3 "$W/o$j" "$W/e$j"; done >&2; die "FAIL the network did not start (slot $i)"; }
    sleep 0.5
  done
done
ok "four validators finalizing (heads $(for i in $SLOTS; do printf '%s ' "$(head_of "$i")"; done)) after $(( ($(now_ms) - T0) / 1000 )) s"

# ---------------------------------------------------------------- load
s=0; : > "$W/hot.ans"
while [ $s -lt "$FEEDS" ]; do
  q=0; : > "$W/hot.tx"
  for i in $SLOTS; do
    a=$(( s * NP / FEEDS )); b=$(( (s + 1) * NP / FEEDS ))
    sed -n "$((a + 1)),${b}p" "$W/proto$i" > "$W/step"
    { echo "C 1337 40000000000 300000 $(date +%s) $HOT $(( 1000000 * (q + 1) + s * HOT )) 60 0 0 0 0 0 0 $P1 $P0 0 0 1"; cat "$W/keys$i"; } |
      "$LOAD" | awk '$1 == "X" { print $4 }' > "$W/hstep"
    # GOSSIP: the hot ones to slot 2's RPC only (below), else to the mempool files
    if [ -n "$GOS" ]; then cat "$W/hstep" >> "$W/hot.tx"; else sed 's/^/T /' "$W/hstep" >> "$W/step"; fi
    nx=$(( i == 5 ? 2 : i + 1 ))
    cat "$W/step" >> "$W/m$i"; cat "$W/step" >> "$W/m$nx"
    q=$((q + 1))
  done
  if [ -n "$GOS" ]; then
    python3 -I tests/xe/big_post.py $((B + 2)) "$W/hot.tx" "$W/hot.a1" 8 32 || :
    cat "$W/hot.a1" >> "$W/hot.ans"
  fi
  s=$((s + 1)); sleep "$(awk -v m="$FEED_MS" 'BEGIN { printf "%.3f", m / 1000 }')"
done
if [ -n "$GOS" ]; then
  na=$(grep -c '"result":"0x[0-9a-f]\{64\}"' "$W/hot.ans" || :)
  [ "$na" = $((4 * HOT * FEEDS)) ] && ok "slot 2's RPC admitted all $na hot transfers sent to it (TL_XE_SRC=1$([ "$GOS" = 1 ] && echo ', TL_XE_GOSSIP=1'))" ||
    bad "slot 2's RPC admitted $na of $((4 * HOT * FEEDS)) hot transfers: $(grep -v '"result":"0x' "$W/hot.ans" | head -n 2 | tr '\n' ' ' | cut -c1-200)"
fi
# the chain's transactions over slot 2's RPC (heights 1..h)
chain_txs() {
  local h=$1 a=1 b n=0 c
  while [ $a -le "$h" ]; do
    b=$((a + 49)); [ $b -le "$h" ] || b=$h
    c=$(seq $a $b | awk '{ printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x%x\",false]}", (NR > 1 ? "," : "["), $1, $1 } END { print "]" }' |
      rpc $((B + 2)) | jq '[.[].result.transactions | length] | add' 2> /dev/null || echo 0)
    n=$((n + c)); a=$((b + 1))
  done
  echo $n
}
inc=0; hs=0
while :; do
  h=$(head_of 2)
  if [ "$h" -gt "$hs" ]; then inc=$(chain_txs "$h"); hs=$h; fi
  [ "$inc" -lt "$TOTAL" ] || break
  alive && [ "$(now_ms)" -lt $end ] || break
  sleep 1
done
# three more blocks, so every validator finalized the last one with transactions
h3=$((hs + 3))
while [ "$(head_of 2)" -lt $h3 ] && alive && [ "$(now_ms)" -lt $end ]; do sleep 0.5; done
[ "$inc" = "$TOTAL" ] && ok "every transfer included: $inc of $TOTAL by height $hs" || bad "$inc of $TOTAL transfers included by height $hs"
alive && ok "all four validators alive" || bad "a validator died"

# ---------------------------------------------------------------- chains
# chain <slot> <last> <out>: heights 0..last as "<n> <hash> <stateRoot> <receiptsRoot> <txs>",
# and fetch.sh's B/R lines (<out>.br) for slot 2
chain() {
  local port=$((B + $1)) last=$2 out=$3 a=0 b
  : > "$out"; : > "$out.r"
  while [ $a -le "$last" ]; do
    b=$((a + 49)); [ $b -le "$last" ] || b=$last
    seq $a $b | awk '{ printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x%x\",false]}", (NR > 1 ? "," : "["), $1, $1 } END { print "]" }' |
      rpc "$port" | jq -r 'sort_by(.id)[] | if .result then "\(.id) \(.result.hash) \(.result.stateRoot) \(.result.receiptsRoot) \(.result.transactions | length)" else "\(.id) missing" end' >> "$out" || return 1
    seq $a $b | awk '{ printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"debug_getRawBlock\",\"params\":[\"0x%x\"]}", (NR > 1 ? "," : "["), $1, $1 } END { print "]" }' |
      rpc "$port" | jq -r 'sort_by(.id)[] | "\(.id) \(.result // "missing")"' >> "$out.r" || return 1
    a=$((b + 1))
  done
  ! grep -q missing "$out" "$out.r" || return 1
  awk 'NR == FNR { h[$1] = $2; next } { print "B", $1, h[$1], 0; print "R", $2 }' "$out" "$out.r" > "$out.br"
  rm -f "$out.r"
}
hmin=$hs; for i in $SLOTS; do x=$(head_of "$i"); [ "$x" -ge "$hmin" ] || hmin=$x; done
nc=0
for i in $SLOTS; do chain "$i" "$hmin" "$W/chain$i" && nc=$((nc + 1)) || bad "slot $i's RPC did not give heights 0..$hmin"; done
same=0; for i in 3 4 5; do cmp -s "$W/chain2" "$W/chain$i" && same=$((same + 1)); done
[ $nc = 4 ] && [ $same = 3 ] && ok "the same chain over all four RPCs: hash, state root, receipts root, txs at heights 0..$hmin" ||
  bad "the four RPCs' chains differ at heights 0..$hmin ($same of 3 equal to slot 2's)"
if [ "${VERIFY:-0}" = 1 ]; then
  # the receipts of the block with the most transactions, as each RPC keeps
  # them (three of the four verified it, through xe with TL_XE_VERIFY)
  hb=$(sort -k5,5n "$W/chain2" | tail -n 1 | awk '{ print $1 }')
  nr=0
  for i in $SLOTS; do
    printf '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockReceipts","params":["0x%x"]}' "$hb" | rpc $((B + i)) | jq -S '.result' > "$W/rc$i" 2> /dev/null || :
  done
  for i in 3 4 5; do [ -s "$W/rc2" ] && cmp -s "$W/rc2" "$W/rc$i" && nr=$((nr + 1)); done
  nrc=$(jq 'length' "$W/rc2" 2> /dev/null || echo 0)
  [ $nr = 3 ] && [ "$nrc" -gt 0 ] && ok "block $hb's $nrc receipts the same JSON over all four RPCs" || bad "block $hb's receipts differ ($nr of 3 equal to slot 2's, $nrc receipts)"
fi
for i in $SLOTS; do kill -TERM -- "-$(echo $PIDS | cut -d' ' -f$((i - 1)))" 2> /dev/null || :; done
sleep 1
for p in $PIDS; do kill -9 -- "-$p" 2> /dev/null || :; wait "$p" 2> /dev/null || :; done; PIDS=""
# F lines: one digest per height across the four
fins() { awk '$1 == "F" { for (i = 4; i <= NF; i++) if ($i ~ /^n=/) print substr($i, 3), $3 }' "$1" | sort -n -k1,1 -u; }
cat "$W"/o? | awk '$1 == "F" { n = ""; for (i = 4; i <= NF; i++) if ($i ~ /^n=/) n = substr($i, 3); if (n == "") next; if (n in d && d[n] != $3) bad++; d[n] = $3 } END { print bad + 0 }' > "$W/fbad"
lo=$(for i in $SLOTS; do fins "$W/o$i" | tail -n 1 | awk '{ print $1 + 0 }'; done | sort -n | head -n 1)
[ "$(cat "$W/fbad")" = 0 ] && [ "${lo:-0}" -ge "$hs" ] && ok "one digest per height across the four F logs, each finalized to $lo or more" ||
  bad "F lines: $(cat "$W/fbad") heights with two digests, lowest last height ${lo:-0} (chain $hs)"
nx=0; ninv=0
for i in $SLOTS; do
  x=$(grep -c '^X ' "$W/o$i" || :); nx=$((nx + x))
  vl=$(grep -ao 'verify ok/invalid/pending [0-9/]*' "$W/e$i" | tail -1 | awk '{ print $3 }')
  ninv=$((ninv + $(echo "${vl:-0/0/0}" | cut -d/ -f2)))
done
if [ "${NEG:-0}" = 1 ]; then
  # the canary's block refused by the other three, through xe's verify path
  nref=0; nxl=0
  for i in $SLOTS; do
    [ "$i" != "$NEG_SLOT" ] || continue
    grep -q '^XV [0-9]* refused code=27 hot=[1-9]' "$W/o$i" && nref=$((nref + 1))
    grep -q '^X [0-9]* 27 ' "$W/o$i" && nxl=$((nxl + 1))
  done
  [ $nref = 3 ] && [ $nxl = 3 ] && ok "slot $NEG_SLOT's canary block (a balance one higher) refused by the other three through xe's verify path (XV code 27, its hot segment run; X lines: $nx)" ||
    bad "the canary block refused through xe on $nref of 3 validators (XV code 27), X lines with code 27 on $nxl of 3"
else
  [ $nx = 0 ] && [ $ninv = 0 ] && ok "no proposal failed verification (no X line, verify invalid 0)" || bad "$nx X lines, $ninv invalid verifications"
fi
# xe's proposals per validator: XP lines with transactions, the kernel's hot transactions
xp_sum() { awk -v k="$2" '$1 == "XP" { for (i = 1; i <= NF; i++) { split($i, f, "="); if (f[1] == k) s += f[2] } } END { print s + 0 }' "$1"; }
xp_last() { awk -v k="$2" '$1 == "XP" { for (i = 1; i <= NF; i++) { split($i, f, "="); if (f[1] == k) v = f[2] } } END { print v + 0 }' "$1"; }
nxp=0; nlead=0; nhot=0; st=0; hd=0; fn=0; line=""
for i in $SLOTS; do
  x=$(awk '$1 == "XP" { for (i = 1; i <= NF; i++) if ($i ~ /^n=[1-9]/) n++ } END { print n + 0 }' "$W/o$i")
  t=$(xp_sum "$W/o$i" x3_hot)
  nxp=$((nxp + $(grep -c '^XP ' "$W/o$i" || :)))
  [ "$x" -gt 0 ] && nlead=$((nlead + 1)); [ "$t" -gt 0 ] && nhot=$((nhot + 1))
  st=$((st + $(xp_sum "$W/o$i" stale))); hd=$((hd + $(xp_sum "$W/o$i" held))); fn=$((fn + $(xp_last "$W/o$i" fnote)))
  line="$line slot $i: $x blocks, $t hot;"
done
echo "xe_multi: xe proposals with transactions:$line stale $st, held $hd, fnote $fn"
if [ "${OFF:-0}" = 1 ]; then
  [ $nxp = 0 ] && ok "TL_XE_MULTI=0: no xe proposal (the old path on every validator)" || bad "TL_XE_MULTI=0 but $nxp XP lines"
else
  [ $nlead = 4 ] && [ $nhot = 4 ] && ok "every validator led blocks with transactions through xe, the kernel running hot ones" ||
    bad "xe led blocks with transactions on $nlead of 4 validators, hot ones on $nhot"
  [ $((st + hd)) -gt 0 ] && [ "$fn" -gt 0 ] && ok "multi bookkeeping: $st stale refs freed, $hd held, $fn of our blocks freed by finalization" ||
    bad "multi bookkeeping idle: stale $st held $hd fnote $fn"
fi
if [ "${VERIFY:-0}" = 1 ]; then
  # TL_XE_VERIFY's counters on each validator's last XP line (totals)
  nv=0; vline=""; drops=0
  for i in $SLOTS; do
    vb=$(xp_last "$W/o$i" xv_blk); vh=$(xp_last "$W/o$i" xv_hot); vk=$(xp_last "$W/o$i" xv_keep); vbad=$(xp_last "$W/o$i" xv_bad)
    nxv=$(grep -c '^XV ' "$W/o$i" || :); dr=$(xp_last "$W/o$i" x3_drop); drops=$((drops + dr))
    vline="$vline slot $i: $vb blocks, $vh hot, kept $vk, drops $dr;"
    if [ "${NEG:-0}" = 1 ] && [ "$i" != "$NEG_SLOT" ]; then
      [ "$vb" -gt 0 ] && [ "$vh" -gt 0 ] && [ "$vk" -gt 0 ] && [ "$vbad" = 1 ] && [ "$nxv" = 1 ] && nv=$((nv + 1))
    else
      [ "$vb" -gt 0 ] && [ "$vh" -gt 0 ] && [ "$vk" -gt 0 ] && [ "$vbad" = 0 ] && [ "$nxv" = 0 ] && nv=$((nv + 1))
    fi
  done
  echo "xe_multi: xe verify (peer blocks through the kernel, the cache kept across them; x3_drop: the proposals' cache drops):$vline"
  [ $nv = 4 ] && ok "every validator verified peer blocks through xe's kernel and kept its cache across them ($drops proposal drops in all)" ||
    bad "xe verify on $nv of 4 validators ($vline)"
fi
# REF imports slot 2's chain from genesis, every root checked
n=$(tail -1 "$W/chain2" | awk '{ print $1 }'); h=$(tail -1 "$W/chain2" | awk '{ print substr($2, 3) }')
{ grep -v '^E ' "$W/g.lines"; cat "$W/chain2.br"; } > "$W/ref.in"
"$REF" $((B + 50)) "$NK" - "$G" 0 < "$W/ref.in" > "$W/ref.out" 2> "$W/ref.err" || :
grep -q "^node: caught up to $n $h\$" "$W/ref.out" && ok "REF (full) imported heights 1..$n, every root checked" ||
  bad "REF did not import the chain to $n: $(tail -n 2 "$W/ref.out" | tr '\n' ' ')"
echo "xe_multi: $(( ($(now_ms) - T0) / 1000 )) s"
if [ $FAIL = 0 ]; then echo "xe_multi: ok"; else echo "xe_multi: FAIL ($FAIL)"; fi
exit $((FAIL > 0))
