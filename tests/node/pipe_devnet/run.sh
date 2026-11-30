#!/usr/bin/env bash
# tests/node/pipe_devnet/run.sh: the end-to-end correctness harness of the
# pipelined node (W3 SPEC tests 3 and 4) on one host, for any validator ELF
# or packed bundle, pipelined or not. A lone tl validator on a one-validator
# genesis (genesis.json.gz: tests/node/tlnet's localnet with a one-player
# DKG outcome, gen_genesis.py) and a small state-bloat dump, its mempool fed
# from the node input's "M <file>" with pre-signed TIP-20 transfers
# (drivers/node_load.tl: EIP-1559 on protocol nonces, and 0x76 on expiring
# nonces signed as they are fed), builds blocks until the pool is empty.
# Steps (STEPS, default "1 2 3 4"):
#  1. lone: the validator under test (VAL, backend VAL_STATE: disk2 and
#     disk3 open a datadir v2 the datadir tool imported, full loads the dump) from
#     genesis; every transfer included; its chain (hash, state root,
#     receipts root, tx count per height) read from its RPC and checked
#     against its own F lines. A pipelined VAL (PP lines) must propose on
#     the node's cadence under this trickle feed (node/pipe_glue.tl
#     ppg_cadence): the median interval between the P lines of consecutive
#     finalized heights is at least half of CADENCE (the node input's
#     cadence, 400 ms by default; the wait's lead takes at most half),
#     leaving out the calls whose pending block stopped at a size or
#     deadline cap (PP full=1, which propose at once), so a regression to a
#     block every call (~50 ms) fails.
#  2. verify: that chain imported by the full-state node (REF, a
#     STATE_FILES=full validator, as a non-voting catch-up: SECONDS 0) from
#     the same genesis + dump, anchored on the chain's own block 0: every
#     block executed and its state root, receipts root, gas, bloom and hash
#     checked ("node: caught up to N <hash N>"); and block 0's state root =
#     REF's genesis root (= the datadir import's root for disk2 and disk3).
#  3. devnet: the validator and a tl follower (FOL, default REF; slot 3's
#     key, no share: an observer) as two processes over loopback, the
#     validator fed as in 1: the follower finalizes every height the
#     validator did, with the same hash, state root, receipts root and tx
#     count at every height, and the validator's chain verifies as in 2.
#  4. restart: the validator SIGKILLed (its whole process group) once it
#     included KILL_AT percent of the transfers, restarted on the same
#     datadir, journal and mempool file: it resumes at or above its last
#     finalized height (no finalized block lost or changed), includes every
#     transfer, and the whole chain verifies as in 2. A pipelined VAL
#     (PP lines in its log) must defer blocks again after the restart
#     (its last PP line's fresh + pre > 0, once a block after the restart
#     holds transactions), and execute blocks ahead (P lines with pre=3)
#     when the pool held more than a block: PIPE_RUN (3) heights in a row
#     after the restart with transactions. The default load drains in one
#     block after the restart; PER=60 CHUNK=3000 KILL_AT=8 keeps the pool
#     full for several.
# Canaries (CANARY=1, after the steps): the verifier must refuse a chain
# when its state is one dump byte off (the first block's root check), and
# when one block's state root in the chain is changed; with CANARY=2 also a
# follower on that changed dump must not follow (step 3's comparison
# fails). Each canary prints "caught" or FAIL.
#
# usage: bash tests/node/pipe_devnet/run.sh   (from anywhere; runs at the repository root)
# env:
#   VAL        validator under test: an sx_validator ELF or a scripts/harness/pack.sh
#              bundle (default: built from this tree with STATE_FILES=VAL_STATE)
#   VAL_STATE  disk3 (default), full, xe (built STATE_FILES=xe, run as
#              full), xe_r3 (the same built with FULL_R3=1, so VAL_ENV
#              may root through r3, TL_FULL_R3=1: the scoreboard's xe;
#              with TL_XE=4 its XP lines must show the sealer sealed
#              blocks, x4_blk > 0) or xe_d3 (xe over disk3: built STATE_FILES=xe
#              XE_COLD=disk3, run as disk3 with TL_XE=1 and TL_SPLITVAL=0,
#              docs/engine/state_iface.md section 7; its XP lines must show
#              the kernel ran, xe_tx > 0): VAL's backend (a bundle with
#              bin/DATADIR_V2 is disk3; disk2 is retired)
#   T15        1: every fork the genesis leaves unscheduled at time 0 (T14,
#              T15), as scripts/storage/load.sh's chain (default 0)
#   VAL_ENV    extra environment for VAL, e.g. "TL_PIPE=1" (default empty)
#   KEEP_FAIL  h: step 1's pipelined VAL runs with TL_PIPE_FAIL=h
#              (node/pipe_cand.tl: the first append of block h to
#              JOURNAL.cand fails as a short write would), and must decline
#              that proposal (a "P <view> fail 96" line after "node:
#              candidates fail 7"), never vote it, then keep and finalize h
#   LONE_HOOK  a script step 1 runs once the lone validator's RPC is up
#              (args: its RPC port, the run's file prefix, node_keys, node_load,
#              its pid: the leader of its session)
#   NOFEED     1: step 1 feeds nothing from the node input (LONE_HOOK's only)
#   VAL_T      the validator under test's cadence (ms): its node input's
#              "T <ms>" line (node/val_glue.tl; default none: 400 ms), e.g. a
#              long one so one block takes what LONE_HOOK sent at once
#   VAL_K      its build deadline (ms): the node input's "K <ms>" line
#              (default none: 300 ms), which caps a block's transactions at
#              the deadline over their measured cost (node/propose.tl)
#   GAS_LIMIT  the genesis gasLimit (every block's; default the genesis
#              file's 500,000,000: about 9,000 expiring-nonce TIP-20 transfers
#              at ~55,000 gas each)
#   STORE_HOOK a script verify_store runs once REF replayed the block store
#              and its chain was read, before REF stops (args: REF's RPC port
#              XRPC, the run's file prefix); its failure is a failed check
#   RPC_CMP    1: every block with transactions over VAL's RPC (with its
#              transactions, its receipts, each transaction and receipt by
#              hash: tests/node/pipe_devnet/rpc_cmp.sh, every from nonzero),
#              read in collect, must be the same JSON as REF's once REF
#              replayed the block store (verify_store), every field
#   REF        the STATE_FILES=full validator ELF that verifies (default: built)
#   FOL, FOL_STATE (full), FOL_ENV   step 3's follower (default REF)
#   DT         the V2 datadir tool (default: VAL's bundle's, else built,
#              scripts/harness/build-datadir.sh V2=1)
#   CADENCE    the node input's cadence (ms, its "T" line; 400 when none):
#              step 1's cadence check
#   SPEC       the node input's "P" line (speculative child builds; default 0,
#              as scripts/storage/buildbench.sh runs the builder), "" for none
#   ACCOUNTS (1000, at most the 1000 the genesis funds), PER (3 protocol
#   transfers each), EXP (1000 expiring transfers), CHUNK (150 protocol
#   transfers a feed step, each with EXP/steps expiring ones), FEED_MS (250),
#   GAS (300000), PAIRS (20000 dump pairs per block, 2 blocks each of
#   pathUSD, AlphaUSD and the fee manager), KILL_AT (40: percent included
#   before step 4's kill), TIMEOUT (180 s per wait), W (work dir, kept with
#   KEEP=1 or on failure; default a temp dir), CACHE (built binaries,
#   default ~/.cache/tl-pipe-devnet), LOCK (tests/node/tlnet/lock.sh's
#   lock: the localnet's ports 8200 and 8300 are fixed; "-" skips it)
# Prints one "ok"/"FAIL" line per check, timings, and "pipe_devnet: ok" or
# "pipe_devnet: FAIL (n)"; exits 1 on any failure.
set -euo pipefail
R=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$R"
D=$R/tests/node/pipe_devnet
STEPS=${STEPS:-1 2 3 4}
ACCOUNTS=${ACCOUNTS:-1000}; PER=${PER:-3}; EXP=${EXP:-1000}; CHUNK=${CHUNK:-150}; FEED_MS=${FEED_MS:-250}
GAS=${GAS:-300000}; PAIRS=${PAIRS:-20000}; KILL_AT=${KILL_AT:-40}; TIMEOUT=${TIMEOUT:-180}
SPEC=${SPEC-0}; CANARY=${CANARY:-0}; PIPE_RUN=${PIPE_RUN:-3}; CADENCE=${CADENCE:-400}
VAL_STATE=${VAL_STATE:-disk3}; FOL_STATE=${FOL_STATE:-full}
VAL_ENV=${VAL_ENV:-}; FOL_ENV=${FOL_ENV:-}
CACHE=${CACHE:-$HOME/.cache/tl-pipe-devnet}
[ "$ACCOUNTS" -le 1000 ] || { echo "pipe_devnet: ACCOUNTS is at most 1000 (the genesis funds 1000)" >&2; exit 2; }
# slot 2 is the player (gen_genesis.py), slot 3 a registered non-player
SK2=54743dc5e24d2a413b159584c1226df6eccfc4caa8cd7b63c7cb56ff66cd60b5
SK3=081f5b7d6c24c39b0f8482503f90ca4303aecc3ef99b8df24e81f59fc8b37396
NK=1111111111111111111111111111111111111111111111111111111111111111
VPORT=${VPORT:-8200}; FPORT=${FPORT:-8300}; VRPC=${VRPC:-18200}; FRPC=${FRPC:-18300}; XPORT=${XPORT:-18900}; XRPC=${XRPC:-18901}
P0=0x20c0000000000000000000000000000000000000; P1=0x20c0000000000000000000000000000000000001
FE=0xfeec000000000000000000000000000000000000
mkdir -p "$CACHE"
if [ -n "${W:-}" ]; then mkdir -p "$W"; W=$(cd "$W" && pwd -P); else W=$(mktemp -d "${TMPDIR:-/tmp}/pipe_devnet.XXXXXX"); fi
KEEP=${KEEP:-0}
FAIL=0; PIDS=""
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; FAIL=$((FAIL + 1)); }
die() { echo "pipe_devnet: $*" >&2; exit 1; }
now_ms() { date +%s%3N; }
# port_wait <port>...: until no socket listens on any of them (/proc/net/tcp
# and tcp6, state 0A), 30 s at most: a validator stopped a moment ago (an
# earlier run's, or its forked workers) can hold its port, and a process
# started on it would fail to listen (sx_validator: fail 8)
port_wait() {
  local i=0 p hs=
  for p in "$@"; do hs="$hs:$(printf '%04X' "$p") "; done
  while [ $i -lt 150 ] && awk -v hs=" $hs" '$4 == "0A" && index(hs, " " substr($2, length($2) - 4) " ") { f = 1 } END { exit !f }' /proc/net/tcp /proc/net/tcp6 2> /dev/null; do
    sleep 0.2; i=$((i + 1))
  done
}
T00=$(now_ms)
lap() { echo "  ($1: $(( ($(now_ms) - $2) / 1000 )) s)"; }
cleanup() {
  for p in $PIDS; do kill -9 -- "-$p" 2> /dev/null || kill -9 "$p" 2> /dev/null || :; done
  if [ "$KEEP" = 1 ] || [ "$FAIL" != 0 ]; then echo "pipe_devnet: work dir kept: $W" >&2; else rm -rf "$W"; fi
}
trap cleanup EXIT
# a TERM or INT ends the run through cleanup too (bash runs the EXIT trap on
# exit, not on a signal it does not trap)
trap 'exit 1' INT TERM HUP

# ---------------------------------------------------------------- binaries
TLB=$(cat src-tl/rt.tl src-tl/node/hex.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/crypto/sha256.tl \
  src-tl/crypto/secp256k1.tl src-tl/crypto/secp256k1_sign.tl src-tl/crypto/ecrecover.tl src-tl/sys.tl src-tl/drivers/node_keys.tl \
  src-tl/drivers/node_load.tl seed/tlc | sha256sum | cut -c1-12)
one() { # one <out> <files under src-tl>: build0 with the seed compiler (scripts/node-build/bench.sh's)
  local o=$1; shift
  [ -x "$o" ] && return 0
  for x in "$@"; do cat "src-tl/$x"; printf '\n\034'; done | seed/tlc build0 > "$o.tmp.$$" && chmod +x "$o.tmp.$$" && mv "$o.tmp.$$" "$o"
}
KEYS=$CACHE/keys-$TLB; LOAD=$CACHE/load-$TLB
one "$KEYS" rt.tl sys.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl crypto/ecrecover.tl drivers/node_keys.tl
one "$LOAD" rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl drivers/node_load.tl
# the validators' inputs (src-tl, the seed, the build scripts), committed
# and not, so a commit that changes nothing they read reuses the builds
TREE=$( { git rev-parse HEAD:src-tl HEAD:seed HEAD:scripts/node-devnet HEAD:scripts/harness; git status --porcelain -- src-tl seed scripts/node-devnet scripts/harness
  git diff HEAD -- src-tl seed scripts/node-devnet scripts/harness; } | sha256sum | cut -c1-12)
build_val() { # build_val <full|disk3|xe|xe_r3|xe_d3> -> path (cached per input tree)
  local o=$CACHE/val-$1-$TREE st=$1 xc= r3=${FULL_R3:-}
  [ "$1" = xe_d3 ] && st=xe && xc=disk3
  [ "$1" = xe_r3 ] && st=xe && r3=1
  if [ ! -x "$o" ]; then
    echo "pipe_devnet: building the STATE_FILES=$st${xc:+ XE_COLD=$xc}${r3:+ FULL_R3=$r3} validator (scripts/node-devnet/build-validator.sh)" >&2
    FULL_R3=$r3 STATE_FILES=$st XE_COLD=$xc sh scripts/node-devnet/build-validator.sh seed/tlc "$o" >&2 ||
      die "build failed: the STATE_FILES=$st${xc:+ XE_COLD=$xc} validator (scripts/node-devnet/build-validator.sh)"
  fi
  [ -x "$o" ] || die "build failed: no validator at $o"
  echo "$o"
}
# a packed bundle: its payload (bin/sx_validator_full, bin/datadir_tool,
# bin/DATADIR_V2) unpacked under W
unbundle() { # unbundle <bundle> <dir>
  local off; off=$(sed -n '1,20s/^id=.* off=\([0-9]*\)$/\1/p' "$1")
  [ -n "$off" ] || die "$1: neither an ELF nor a scripts/harness/pack.sh bundle"
  mkdir -p "$2"; tail -c +"$off" "$1" | tar -xzf - -C "$2"
}
is_elf() { [ "$(head -c 4 "$1" | od -An -c | tr -d ' ')" = '177ELF' ]; }
VAL_DT=
if [ -n "${VAL:-}" ]; then
  VAL=$(readlink -f "$VAL"); [ -f "$VAL" ] || die "VAL $VAL: no such file"
  if ! is_elf "$VAL"; then
    unbundle "$VAL" "$W/valbundle"; VAL=$W/valbundle/bin/sx_validator_full
    if [ -f "$W/valbundle/bin/DATADIR_V2" ]; then VAL_STATE=disk3; VAL_DT=$W/valbundle/bin/datadir_tool; else VAL_STATE=full; fi
  fi
else
  VAL=$(build_val "$VAL_STATE")
fi
# an xe validator (STATE_FILES=xe: the in-memory node proposing through
# xe's pipeline, src-tl/xe/xe_glue.tl) runs the full state's datadirs
XE_X4=0
[ "$VAL_STATE" = xe_r3 ] && echo " $VAL_ENV " | grep -q ' TL_XE=4 ' && XE_X4=1
case $VAL_STATE in xe|xe_r3) VAL_STATE=full ;; esac
# xe over disk3 runs on disk3's datadir v2, its kernel on (TL_XE=1) and its
# mempool in the consensus process (TL_SPLITVAL=0: xe's v0 feed takes the
# arrivals there, src-tl/xe/xe_src.tl xe_src_v0_feed)
XE_D3=0
if [ "$VAL_STATE" = xe_d3 ]; then
  VAL_STATE=disk3; XE_D3=1; export TL_SPLITVAL=0
  echo " $VAL_ENV " | grep -q ' TL_XE=' || VAL_ENV="TL_XE=1 $VAL_ENV"
fi
case $VAL_STATE in disk3|full) ;; *) die "VAL_STATE is disk3, full or xe (disk2 is retired)" ;; esac
# disk3 opens a datadir v2 (the V2 datadir tool's import)
v2st() { [ "$1" = disk3 ]; }
REF=${REF:-$(build_val full)}; REF=$(readlink -f "$REF")
FOL=${FOL:-$REF}; FOL=$(readlink -f "$FOL")
DT=${DT:-$VAL_DT}
if echo "$VAL_STATE $FOL_STATE" | grep -q 'disk[23]' && [ -z "$DT" ]; then
  DT=$CACHE/datadir_v2-$TREE
  [ -x "$DT" ] || V2=1 sh scripts/harness/build-datadir.sh "$DT" >&2
fi
echo "pipe_devnet: VAL=$VAL ($VAL_STATE${VAL_ENV:+, $VAL_ENV}) REF=$REF FOL=$FOL ($FOL_STATE${FOL_ENV:+, $FOL_ENV}) W=$W"
echo "pipe_devnet: sha256 VAL $(sha256sum < "$VAL" | cut -c1-16) REF $(sha256sum < "$REF" | cut -c1-16) FOL $(sha256sum < "$FOL" | cut -c1-16)"

# one localnet run at a time on this host (fixed ports: tlnet's lock)
[ -z "${LOCK:-}" ] || export TLNET_LOCK=$LOCK
. tests/node/tlnet/lock.sh
tlnet_lock

# ---------------------------------------------------------------- inputs
t0=$(now_ms)
G=$W/genesis.json
gzip -dc "$D/genesis.json.gz" > "$G"
# T15=1: every fork the genesis leaves unscheduled (t14Time, t15Time null)
# at time 0, as scripts/storage/load.sh's chain has them
if [ "${T15:-0}" = 1 ]; then
  jq '.config |= with_entries(if (.key | test("^t[0-9a-z]+Time$")) and .value == null then .value = 0 else . end)' "$G" > "$G.t15" && mv "$G.t15" "$G"
fi
if [ -n "${GAS_LIMIT:-}" ]; then
  jq --arg g "$(printf '0x%x' "$GAS_LIMIT")" '.gasLimit = $g' "$G" > "$G.gl" && mv "$G.gl" "$G"
fi
python3 -I tests/store/temposb_gen.py "$W/dump.bin" "$P0,$P1,$FE" "$PAIRS" --blocks-per-addr 2 --seed 7 --zero-every 7 --dup-every 11
# the canary dump: one value byte off (the first block's sixth pair)
cp "$W/dump.bin" "$W/dump_bad.bin"
python3 -I -c 'import sys; f = open(sys.argv[1], "r+b"); f.seek(40 + 64 * 5 + 63); b = f.read(1); f.seek(-1, 1); f.write(bytes([b[0] ^ 1]))' "$W/dump_bad.bin"
sh src-tl/node/genesis.sh "$G" - > "$W/g.lines"
dd_env() { # dd_env <state>: tl-datadir's environment for that backend
  if v2st "$1"; then echo "TL_DATADIR_V2=1 TL_DATADIR_TOOL=$DT"; else echo "TL_DATADIR_V2=0"; fi
}
# shellcheck disable=SC2046
tld() { local st=$1; shift; env $(dd_env "$st") bash scripts/harness/tl-datadir "$@"; }
mk_datadir() { # mk_datadir <state> <dir> <dump>: the datadir, as the benchmark makes it
  rm -rf "$2"
  v2st "$1" || tld "$1" init --chain "$G" --datadir "$2" > "$2.init" 2>&1
  tld "$1" init-from-binary-dump --chain "$G" --datadir "$2" "$3" > "$2.import" 2>&1 || { cat "$2.import" >&2; die "import into $2 failed"; }
}
for st in $(echo "$VAL_STATE $FOL_STATE" | tr ' ' '\n' | sort -u); do
  mk_datadir "$st" "$W/master-$st" "$W/dump.bin"
done
IMPORT_ROOT=$(sed -n 's/.* root=0x\([0-9a-f]*\).*/\1/p' "$W/master-disk2.import" "$W/master-disk3.import" 2> /dev/null | head -1 || :)
# REF's own genesis root over the dump (E line: block 0 built from the alloc + dump)
{ cat "$W/g.lines"; echo "F $W/dump.bin"; } > "$W/ref_gen.in"
port_wait "$XPORT" "$XRPC"
"$REF" "$XPORT" "$NK" - "$G" 0 < "$W/ref_gen.in" > "$W/ref_gen.out" 2> "$W/ref_gen.err" || :
# block 0's header carries the alloc's root (genesis built); the blocks
# after it execute over the alloc + dump (state files root), as on a
# benchmark datadir
GEN_ROOT=$(sed -n 's/^node: genesis built, state root \([0-9a-f]*\)$/\1/p' "$W/ref_gen.out" | head -1)
SF_ROOT=$(sed -n 's/^node: state files root \([0-9a-f]*\) .*/\1/p' "$W/ref_gen.out" | head -1)
[ -n "$GEN_ROOT" ] && [ -n "$SF_ROOT" ] || { tail -n 3 "$W/ref_gen.out" "$W/ref_gen.err" >&2; die "REF did not load the dump and build the genesis"; }
if [ -n "$IMPORT_ROOT" ]; then
  [ "$IMPORT_ROOT" = "$SF_ROOT" ] && ok "datadir v2 import root = REF's genesis + dump root ($SF_ROOT)" || bad "datadir v2 import root $IMPORT_ROOT != REF's genesis + dump root $SF_ROOT"
fi
# the transfers: ACCOUNTS senders (node_keys, nonce 1 as the genesis funds
# them), PER protocol transfers each, in nonce order
"$KEYS" 0 "$ACCOUNTS" | awk '{ $4 = 1; print }' > "$W/keys"
NPROTO=$((ACCOUNTS * PER))
{ echo "C 1337 40000000000 $GAS 0 $NPROTO 0 3600 1 0 0 0 0 0 $P0 $P1"; cat "$W/keys"; } | "$LOAD" | awk '$1 == "X" { print "T", $4 }' > "$W/tx.proto"
[ "$(wc -l < "$W/tx.proto")" = "$NPROTO" ] || die "node_load signed $(wc -l < "$W/tx.proto") of $NPROTO"
NCH=$(( (NPROTO + CHUNK - 1) / CHUNK )); EPC=$(( EXP / NCH )); TOTAL=$((NPROTO + EPC * NCH))
# NOFEED=1: nothing fed from the node input (LONE_HOOK's transactions only)
[ "${NOFEED:-0}" = 1 ] && TOTAL=0
echo "pipe_devnet: block 0 root $GEN_ROOT, genesis + dump root $SF_ROOT; $NPROTO protocol + $((EPC * NCH)) expiring transfers in $NCH steps"
lap inputs "$t0"

# ---------------------------------------------------------------- nodes
# node_input <name> <state> <datadir> <rpc port>: the node input VAL/FOL read
node_input() {
  local mp=$W/$1.mp
  [ -f "$mp" ] || : > "$mp"
  { echo "M $mp"; echo "H $4"; [ -z "$SPEC" ] || echo "P $SPEC"
    case $1 in fol|cfol) ;; *) [ -z "${VAL_T:-}" ] || echo "T $VAL_T"; [ -z "${VAL_K:-}" ] || echo "K $VAL_K" ;; esac
    tld "$2" node-input --datadir "$3"; } > "$W/$1.in"
}
# start <name> <bin> <state> <datadir> <port> <sk> <share> <rpc> <env>: in its
# own process group (setsid), so a kill takes its forked processes too;
# argv as scripts/harness/tempo gives it
start() {
  local n=$1 bin=$2 st=$3 dd=$4 port=$5 sk=$6 share=$7 rpc=$8 e=$9 run sv=
  run=$(tld "$st" run-dir --datadir "$dd")
  node_input "$n" "$st" "$dd" "$rpc"
  ! v2st "$st" || sv="TL_SPLITVAL=${TL_SPLITVAL:-1}"
  port_wait "$port" "$rpc"
  # shellcheck disable=SC2086
  setsid env $sv $e "$bin" "$port" "$sk" "$share" "$G" 1000000000 "$run/journal" 2000 0 0 300 0 5 20000 \
    < "$W/$n.in" >> "$W/$n.out" 2>> "$W/$n.err" &
  eval "PID_$n=$!"; PIDS="$PIDS $!"
}
pid() { eval "echo \$PID_$1"; }
alive() { kill -0 "$(pid "$1")" 2> /dev/null; }
stop() { local p; p=$(pid "$1"); kill -TERM -- "-$p" 2> /dev/null || :; for _ in $(seq 50); do kill -0 "$p" 2> /dev/null || break; sleep 0.1; done
  kill -9 -- "-$p" 2> /dev/null || :; wait "$p" 2> /dev/null || :; }
hardkill() { local p; p=$(pid "$1"); kill -9 -- "-$p" 2> /dev/null || :; wait "$p" 2> /dev/null || :; }
# the finalized blocks of a log: "<height> <digest>" (F <view> <digest> [*] n=<h>)
fins() { awk '$1 == "F" { for (i = 4; i <= NF; i++) if ($i ~ /^n=/) print substr($i, 3), $3 }' "$1" | sort -n -k1,1 -u; }
fin_h() { fins "$1" | awk '{ h = $1 } END { print h + 0 }'; }
# the transactions in the finalized blocks of a log (P lines whose digest is finalized)
included() { awk 'NR == FNR { f[$2] = 1; next } $1 == "P" && ($4 in f) && !s[$4]++ { for (i = 5; i <= NF; i++) if ($i ~ /^t=/) t += substr($i, 3) } END { print t + 0 }' <(fins "$1") "$1"; }
wait_rpc() { # wait_rpc <name> <port>: its RPC up and a block finalized
  local end=$(( $(now_ms) + TIMEOUT * 1000 ))
  while ! grep -q "^node: rpc $2 ok" "$W/$1.out" 2> /dev/null || [ "$(fin_h "$W/$1.out")" = 0 ]; do
    alive "$1" && [ "$(now_ms)" -lt $end ] || { tail -n 5 "$W/$1.out" "$W/$1.err" >&2; return 1; }
    sleep 0.2
  done
}
# feed <name> <from step> <to step>: steps of CHUNK protocol transfers and
# EPC expiring ones (signed now, valid 25 s: TIP-1106 allows at most 30)
feed() {
  local mp=$W/$1.mp s=$2 a
  while [ "$s" -lt "$3" ]; do
    a=$((s * CHUNK))
    sed -n "$((a + 1)),$((a + CHUNK))p" "$W/tx.proto" >> "$mp"
    if [ "$EPC" -gt 0 ]; then
      { echo "C 1337 40000000000 $GAS $(date +%s) $EPC $((NPROTO + s * EPC)) 25 0 0 0 0 1 0 $P0 $P1"; cat "$W/keys"; } |
        "$LOAD" | awk '$1 == "X" { print "T", $4 }' >> "$mp"
    fi
    s=$((s + 1)); sleep "$(awk -v m="$FEED_MS" 'BEGIN { printf "%.3f", m / 1000 }')"
  done
}
# chain_inc <name> <port> <from> <first log>: the transactions in heights
# <from>..its finalized height, the chain's count: over its RPC, and for a
# height its RPC does not hold (a restarted node's holds the heights it
# finalized since its start) the last P line at that height in <first log>
# (the run before the restart). A block the restart restored from
# JOURNAL.cand (node/pipe_cand.tl) has its P line in <first log> and is
# finalized after the restart, often as an ancestor with no F line of its
# own, so included() over either log misses it.
chain_inc() {
  local h a=$3 b o="$W/$1.inc"
  h=$(fin_h "$W/$1.out"); : > "$o"
  while [ "$a" -le "$h" ]; do
    b=$((a + 49)); [ $b -le "$h" ] || b=$h
    seq "$a" $b | awk '{ printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x%x\",false]}", (NR > 1 ? "," : "["), $1, $1 } END { print "]" }' |
      rpc "$2" | jq -r 'sort_by(.id)[] | "\(.id) \(if .result then (.result.transactions | length) else "-" end)"' >> "$o" 2> /dev/null || :
    a=$((b + 1))
  done
  awk 'NR == FNR { if ($1 == "P") { p[$3] = 0; for (i = 5; i <= NF; i++) if ($i ~ /^t=/) p[$3] = substr($i, 3) } next }
    { s += ($2 == "-" ? p[$1] + 0 : $2) } END { print s + 0 }' "$4" "$o"
}
# drained <name> <total> [<port> <from> <first log>]: total transfers in
# finalized blocks of its log (with <port>: in the chain's heights <from>
# and up, chain_inc) and three more blocks finalized after the last one
# that had any
drained() {
  local end=$(( $(now_ms) + TIMEOUT * 1000 )) inc last
  while :; do
    if [ -n "${3:-}" ]; then inc=$(chain_inc "$1" "$3" "$4" "$5"); else inc=$(included "$W/$1.out"); fi
    if [ "$inc" -ge "$2" ]; then
      last=$(awk '$1 == "P" { for (i = 5; i <= NF; i++) if ($i ~ /^t=[1-9]/) n = $3 } END { print n + 0 }' "$W/$1.out")
      [ "$(fin_h "$W/$1.out")" -lt $((last + 3)) ] || return 0
    fi
    alive "$1" && [ "$(now_ms)" -lt $end ] || { echo "  $1: $inc of $2 included" >&2; return 1; }
    sleep 0.3
  done
}
rpc() { curl -sf -m 30 -X POST -H 'content-type: application/json' --data-binary @- "http://127.0.0.1:$1"; }
# chain <port> <last> <out>: heights 0..last from a node's RPC as
# "<n> <hash> <stateRoot> <receiptsRoot> <txs>" (<out>) and fetch.sh's B/R
# lines (<out>.br: B <n> <hash> 0, R <debug_getRawBlock>)
chain() {
  local port=$1 last=$2 out=$3 a=0 b
  : > "$out"; : > "$out.r"
  while [ $a -le "$last" ]; do
    b=$((a + 49)); [ $b -le "$last" ] || b=$last
    seq $a $b | awk '{ printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x%x\",false]}", (NR > 1 ? "," : "["), $1, $1 } END { print "]" }' |
      rpc "$port" | jq -r 'sort_by(.id)[] | if .result then "\(.id) \(.result.hash) \(.result.stateRoot) \(.result.receiptsRoot) \(.result.transactions | length)" else "\(.id) missing" end' >> "$out" || return 1
    seq $a $b | awk '{ printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"debug_getRawBlock\",\"params\":[\"0x%x\"]}", (NR > 1 ? "," : "["), $1, $1 } END { print "]" }' |
      rpc "$port" | jq -r 'sort_by(.id)[] | "\(.id) \(.result // "missing")"' >> "$out.r" || return 1
    a=$((b + 1))
  done
  if grep -q missing "$out" "$out.r"; then echo "  rpc $port: $(cat "$out" "$out.r" | grep -c missing) answers missing" >&2; return 1; fi
  awk 'NR == FNR { h[$1] = $2; next } { print "B", $1, h[$1], 0; print "R", $2 }' "$out" "$out.r" > "$out.br"
  rm -f "$out.r"
}
# self_check <name> <chain>: the node's own F lines name the chain's hash at
# every height of the chain (one finalized while it was read is past it)
self_check() {
  local m; m=$(awk 'NR == FNR { h[$1] = $2; next } ($1 in h) { n++; if (("0x" $2) != h[$1]) bad++ } END { print n + 0, bad + 0 }' "$2" <(fins "$W/$1.out"))
  [ "${m#* }" = 0 ] && [ "${m% *}" -gt 0 ]
}
# verify <tag> <chain> [dump]: REF imports blocks 1..N of the chain over the
# genesis alloc + dump, anchored on the chain's block 0, every root checked
verify() {
  local tag=$1 c=$2 dump=${3:-$W/dump.bin} n h
  n=$(tail -1 "$c" | awk '{ print $1 }'); h=$(tail -1 "$c" | awk '{ print substr($2, 3) }')
  { grep -v '^E ' "$W/g.lines"; echo "F $dump"; cat "$c.br"; } > "$W/$tag.vin"
  port_wait "$XPORT" "$XRPC"
  "$REF" "$XPORT" "$NK" - "$G" 0 < "$W/$tag.vin" > "$W/$tag.vout" 2> "$W/$tag.verr" || :
  VERIFY_N=$n
  grep -q "^node: caught up to $n $h\$" "$W/$tag.vout"
}
# verify_store <tag> <name>: REF replays a copy of the node's block store
# (JOURNAL.blocks, what a restart resumes from) from genesis + dump with
# no peer: every stored block executed and committed with its roots
# checked (node/val_glue.tl vg_store_replay); it must reach the node's last
# finalized height and digest. REF's RPC then gives the chain
# (<tag>.chain), which the restarted node's own RPC lacks below its restart.
verify_store() {
  local tag=$1 n h end p
  n=$(fin_h "$W/$2.out"); h=$(fins "$W/$2.out" | awk -v n="$n" '$1 == n { print $2 }')
  rm -rf "$W/$tag.vs"; mkdir -p "$W/$tag.vs"
  cp "$(tld "$VAL_STATE" run-dir --datadir "$W/dd-$2")/journal.blocks" "$W/$tag.vs/journal.blocks"
  { echo "H $XRPC"; cat "$W/g.lines"; echo "F $W/dump.bin"; } > "$W/$tag.vin"
  port_wait "$XPORT" "$XRPC"
  "$REF" "$XPORT" "$NK" - "$G" 60 "$W/$tag.vs/journal" < "$W/$tag.vin" > "$W/$tag.vout" 2> "$W/$tag.verr" &
  p=$!; end=$(( $(now_ms) + TIMEOUT * 1000 ))
  while ! grep -q '^node: caught up to ' "$W/$tag.vout" && kill -0 $p 2> /dev/null && [ "$(now_ms)" -lt $end ]; do sleep 0.2; done
  # the store may hold a block past the last F line (the node stopped
  # between a finalization's persist and its line): REF must replay every
  # stored block, at least to the last F line, and reach that line's digest
  local m; m=$(sed -n 's/^node: caught up to \([0-9]*\) .*/\1/p' "$W/$tag.vout" | tail -n 1)
  VERIFY_N=${m:-0}; local r=1
  if [ -n "$m" ] && [ "$m" -ge "$n" ] && grep -q "^node: from the block store $m blocks 1\.\.$m\$" "$W/$tag.vout"; then
    chain "$XRPC" "$m" "$W/$tag.chain" && [ "$(awk -v n="$n" '$1 == n { print substr($2, 3) }' "$W/$tag.chain")" = "$h" ] && r=0
  fi
  # STORE_HOOK: a script run with REF's RPC up on the replayed chain
  if [ "$r" = 0 ] && [ -n "${STORE_HOOK:-}" ]; then
    bash "$STORE_HOOK" "$XRPC" "$W/$2" || bad "$2: STORE_HOOK $STORE_HOOK failed"
  fi
  # RPC_CMP=1: the blocks and transactions collect read over VAL's RPC
  if [ "$r" = 0 ] && [ "${RPC_CMP:-0}" = 1 ] && [ -s "$W/$2.rpcb.json" ]; then
    local cm
    if cm=$(bash "$D/rpc_cmp.sh" cmp "$XRPC" "$W/$2" 2>&1); then ok "$2: rpc_cmp: $cm"; else bad "$2: rpc_cmp: $cm"; fi
  fi
  kill -9 $p 2> /dev/null || :; wait $p 2> /dev/null || :
  return $r
}
compare() { # compare <a> <b>: the same hash, roots and txs at every height both have
  local m; m=$(awk 'NR == FNR { l[$1] = $0; next } ($1 in l) { n++; if (l[$1] != $0) bad++ } END { print n + 0, bad + 0 }' "$1" "$2")
  CMP_N=${m% *}; [ "${m#* }" = 0 ] && [ "${m% *}" -gt 0 ]
}
txs_in() { awk '{ s += $5 } END { print s + 0 }' "$1"; }
root0() { awk '$1 == 0 { print substr($3, 3) }' "$1"; }

# pipe_after <first log> <restart log>: a pipelined VAL (PP lines,
# node/pipe_glue.tl) deferred blocks after its restart, and executed blocks
# ahead when the pool held more than a block (PIPE_RUN heights in a row
# with transactions)
pipe_after() {
  grep -q '^PP ' "$1" || return 0
  local last f p i e nt run piped
  last=$(grep '^PP ' "$2" | tail -n 1)
  ppkv() { echo "$last" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -n 1; }
  f=$(ppkv fresh); p=$(ppkv pre); i=$(ppkv idle); e=$(ppkv empty)
  f=${f:-0}; p=${p:-0}; i=${i:-0}; e=${e:-0}
  # the heights after the restart whose block has transactions, and the
  # longest run of them in a row
  awk '$1 == "P" && $3 ~ /^[0-9]+$/ && length($4) == 64 { for (j = 5; j <= NF; j++) if ($j ~ /^t=[1-9]/) print $3 }' "$2" | sort -n -u > "$W/pipe_after.h"
  nt=$(wc -l < "$W/pipe_after.h")
  run=$(awk 'NR > 1 && $1 == l + 1 { r++ } NR == 1 || $1 != l + 1 { r = 1 } { l = $1; if (r > m) m = r } END { print m + 0 }' "$W/pipe_after.h")
  piped=$(grep -c '^P .* pre=3 ' "$2" || :)
  if [ "$nt" = 0 ]; then echo "  (restart: no block with transactions after the restart: the pipeline not checked)"; return 0; fi
  if [ $((f + p)) -gt 0 ]; then ok "restart: the pipeline deferred $((f + p)) blocks after the restart (built and deferred $f, executed ahead $p; old way $i, empty $e; $nt with transactions)"
  else bad "restart: no block deferred after the restart ($last)"; fi
  if [ "$run" -ge "$PIPE_RUN" ]; then
    if [ "$piped" -gt 0 ]; then ok "restart: $piped blocks executed ahead (pre=3) after the restart ($run heights in a row with transactions)"
    else bad "restart: no block executed ahead after the restart, with $run heights in a row with transactions ($last)"; fi
  fi
}
# cadence_check <name>: a pipelined VAL (PP lines) proposed on the cadence
# (step 1's header): "<pairs> <median ms> <min ms>" of the intervals
# between the P lines (w=) of consecutive finalized heights whose earlier
# call left no capped block pending (its PP line's full=0)
cadence_check() {
  grep -q '^PP ' "$W/$1.out" || return 0
  local m n med mn
  m=$(awk 'NR == FNR { f[$2] = 1; next }
    $1 == "PP" { full = 0; for (i = 2; i <= NF; i++) if ($i ~ /^full=/) full = substr($i, 6) + 0; next }
    $1 == "P" && ($4 in f) && length($4) == 64 { w = -1; for (i = 5; i <= NF; i++) if ($i ~ /^w=/) w = substr($i, 3) + 0
      if (w >= 0) { W[$3 + 0] = w; F[$3 + 0] = full }; full = 0 }
    END { n = 0; for (h in W) if (((h + 1) in W) && F[h] == 0) d[n++] = W[h + 1] - W[h]
      for (i = 1; i < n; i++) { x = d[i]; j = i - 1; while (j >= 0 && d[j] > x) { d[j + 1] = d[j]; j-- }; d[j + 1] = x }
      if (n == 0) print 0, 0, 0; else print n, d[int((n - 1) / 2)], d[0] }' <(fins "$W/$1.out") "$W/$1.out")
  n=${m%% *}; med=$(echo "$m" | cut -d' ' -f2); mn=${m##* }
  if [ "$n" = 0 ]; then echo "  ($1: no consecutive heights without a capped block pending: the cadence not checked)"; return 0; fi
  if [ "$med" -ge $((CADENCE / 2)) ]; then ok "$1: pipelined blocks on the cadence: interval p50 $med ms, min $mn ms over $n consecutive heights (at least $((CADENCE / 2)) ms: half of $CADENCE)"
  else bad "$1: pipelined blocks below the cadence: interval p50 $med ms, min $mn ms over $n consecutive heights (want at least $((CADENCE / 2)) ms: a block every call?)"; fi
}
# xe_check <name>: an xe VAL (XP lines, src-tl/xe/xe_glue.tl) proposed every
# block with transactions through xe's pipeline: no proposal left to the old
# path (XP old=0), no block verified as a peer's (slow=0), and its XP lines
# hold every transfer
xe_check() {
  grep -q '^XP ' "$W/$1.out" || return 0
  local last n t
  last=$(grep '^XP ' "$W/$1.out" | tail -n 1)
  n=$(grep -c '^XP ' "$W/$1.out")
  t=$(awk '$1 == "XP" { for (i = 4; i <= NF; i++) if ($i ~ /^n=/) s += substr($i, 3) } END { print s + 0 }' "$W/$1.out")
  if echo "$last" | grep -q ' slow=0 old=0'; then ok "$1: $n proposals through xe's pipeline, $t transactions, none left to the old path or verified as a peer's"
  else bad "$1: xe's last XP line: $last"; fi
  [ "$t" -ge "$TOTAL" ] && ok "$1: xe's blocks hold all $TOTAL transfers" || bad "$1: xe's blocks hold $t of $TOTAL transfers"
  # xe over disk3: the kernel must have run (xe_tx, the transactions it
  # took), or xe could fall back to the generic path over disk3 unseen
  if [ "$XE_D3" = 1 ]; then
    local k
    k=$(awk '$1 == "XP" { for (i = 4; i <= NF; i++) { if ($i ~ /^xe_tx=/ && substr($i, 7) + 0 > m) m = substr($i, 7) + 0; if ($i ~ /^x3_hot=/ && substr($i, 8) + 0 > m) m = substr($i, 8) + 0 } } END { print m + 0 }' "$W/$1.out")
    [ "$k" -gt 0 ] && ok "$1: xe's kernel ran $k transactions over disk3" || bad "$1: xe's kernel ran no transaction over disk3 (xe_tx 0)"
  fi
  # TL_XE=4 (src-tl/xe/xe_x4.tl): the sealer Z must have sealed blocks
  # (x4_blk, cumulative), or L could leave it unforked unseen
  if [ "$XE_X4" = 1 ]; then
    local zb
    zb=$(awk '$1 == "XP" { for (i = 4; i <= NF; i++) if ($i ~ /^x4_blk=/ && substr($i, 8) + 0 > m) m = substr($i, 8) + 0 } END { print m + 0 }' "$W/$1.out")
    [ "$zb" -gt 0 ] && ok "$1: TL_XE=4's sealer sealed $zb blocks" || bad "$1: TL_XE=4's sealer sealed no block (x4_blk 0)"
  fi
}
# keep_fail_check <name>: with KEEP_FAIL=h, the failed append of block h
# (node: candidates fail 7, after h's P line: node_propose prints it before
# the glue keeps the block) declined that proposal (the next P line is
# "P <view> fail 96"), and h was proposed again, kept and finalized after
keep_fail_check() {
  [ -n "${KEEP_FAIL:-}" ] || return 0
  local m
  m=$(awk -v h="$KEEP_FAIL" 'NR == FNR { f[$2] = 1; next }
    /^node: candidates fail 7$/ && !c { c = NR; next }
    $1 == "P" && c && !n { n = 1; if ($3 == "fail" && $4 == 96) d = 1; next }
    $1 == "P" && d && $3 + 0 == h && ($4 in f) { fin = 1 }
    END { print (c > 0), d + 0, fin + 0 }' <(fins "$W/$1.out") "$W/$1.out")
  if [ "$m" = "1 1 1" ]; then ok "$1: the failed append of block $KEEP_FAIL to JOURNAL.cand declined its proposal (fail 96), then $KEEP_FAIL was kept and finalized"
  else bad "$1: KEEP_FAIL=$KEEP_FAIL: failed append seen, its proposal declined, $KEEP_FAIL finalized after: $m (want 1 1 1)"; fi
}
# ---------------------------------------------------------------- steps
for s in $STEPS; do case $s in 1|2|3|4) ;; *) die "STEPS: 1 2 3 4" ;; esac; done
has() { case " $STEPS " in *" $1 "*) return 0 ;; esac; return 1; }
run_lone() { # run_lone <name>: on a fresh datadir copy, fed until drained
  local n=$1
  cp -a --sparse=always "$W/master-$VAL_STATE" "$W/dd-$n"
  local e=$VAL_ENV
  [ "$n" != lone ] || [ -z "${KEEP_FAIL:-}" ] || e="$e TL_PIPE_FAIL=$KEEP_FAIL"
  start "$n" "$VAL" "$VAL_STATE" "$W/dd-$n" $VPORT $SK2 "$D/signing.share" "$VRPC" "$e"
  wait_rpc "$n" "$VRPC" || { bad "$n: the validator did not start"; return 1; }
  # LONE_HOOK: a script run with the RPC up (port, the run's file prefix,
  # node_keys, node_load), e.g. tests/xe/in_send.sh's eth_sendRawTransaction calls
  [ -z "${LONE_HOOK:-}" ] || bash "$LONE_HOOK" "$VRPC" "$W/$n" "$KEYS" "$LOAD" "$(pid "$n")" || bad "$n: LONE_HOOK $LONE_HOOK failed"
  [ "${NOFEED:-0}" = 1 ] || feed "$n" 0 "$NCH"
  if drained "$n" "$TOTAL"; then ok "$n: $TOTAL transfers included by height $(fin_h "$W/$n.out")"; else bad "$n: not drained"; fi
}
collect() { # collect <name> <port>: the chain to the node's finalized height, checked against its log
  chain "$2" "$(fin_h "$W/$1.out")" "$W/$1.chain" || { bad "$1: chain over rpc $2"; return 1; }
  if self_check "$1" "$W/$1.chain"; then ok "$1: $(wc -l < "$W/$1.chain") heights over rpc, every F line's digest the chain's"
  else bad "$1: F lines and rpc chain differ"; fi
  [ "$(txs_in "$W/$1.chain")" -ge "$TOTAL" ] && ok "$1: the chain holds $(txs_in "$W/$1.chain") transactions in $(awk '$5 > 0' "$W/$1.chain" | wc -l) blocks" ||
    bad "$1: the chain holds $(txs_in "$W/$1.chain") of $TOTAL transactions"
  [ "$(root0 "$W/$1.chain")" = "$GEN_ROOT" ] && ok "$1: block 0's state root is REF's ($GEN_ROOT)" || bad "$1: block 0 root $(root0 "$W/$1.chain") != REF's $GEN_ROOT"
  local sr; sr=$(sed -n 's/^node: state files root \([0-9a-f]*\) .*/\1/p' "$W/$1.out" | head -1)
  [ "$sr" = "$SF_ROOT" ] && ok "$1: started on REF's genesis + dump root" || bad "$1: started on state root $sr, REF's genesis + dump is $SF_ROOT"
  # RPC_CMP=1: its blocks and transactions, for verify_store to compare with REF's
  if [ "${RPC_CMP:-0}" = 1 ]; then
    local cm
    if cm=$(bash "$D/rpc_cmp.sh" save "$2" "$W/$1" "$W/$1.chain" 2>&1); then ok "$1: rpc_cmp: $cm"; else bad "$1: rpc_cmp: $cm"; fi
  fi
}
verify_step() { # verify_step <name>: both proofs, over its RPC's chain and over its block store
  local t; t=$(now_ms)
  if [ -s "$W/$1.chain.br" ]; then
    if verify "$1" "$W/$1.chain"; then ok "$1: REF imported its rpc chain 1..$VERIFY_N from genesis + dump, every root checked (all_ok)"
    else bad "$1: REF verification: $(grep '^node: \(catch-up\|caught\)' "$W/$1.vout" | tr '\n' ' ')"; fi
  fi
  if verify_store "$1.store" "$1"; then ok "$1: REF replayed its block store 1..$VERIFY_N from genesis + dump, every root checked"
    if [ -s "$W/$1.chain" ]; then
      if compare "$W/$1.chain" "$W/$1.store.chain"; then ok "$1: the same hash, roots and txs over its rpc and REF's at all $CMP_N heights"
      else bad "$1: its rpc and REF's differ"; fi
    fi
  else bad "$1: REF block store replay: $(grep '^node: \(catch-up\|caught\|from\)' "$W/$1.store.vout" | tr '\n' ' ')"; fi
  lap "verify $1" "$t"
}
if has 1 || has 2; then
  t=$(now_ms)
  echo "== 1. lone validator"
  if run_lone lone; then collect lone "$VRPC" || :; cadence_check lone; xe_check lone; keep_fail_check lone; fi
  stop lone
  # a pipelined block finalizes from its kept receipts, never executed again
  # (the PP line's rx=: node/voter.tl vt_n_rx)
  RX=$(awk '$1 == "PP" { for (i = 2; i <= NF; i++) if ($i ~ /^rx=/) r = substr($i, 4) } END { print r }' "$W/lone.out")
  if [ -n "$RX" ]; then
    [ "$RX" = 0 ] && ok "lone: no pipelined block executed again at its finalization (rx=0)" || bad "lone: $RX finalized blocks executed again for their receipts (PP rx=)"
  fi
  lap "step 1" "$t"
  if has 2; then echo "== 2. verify"; verify_step lone; fi
fi
if has 3; then
  t=$(now_ms)
  echo "== 3. validator + follower"
  cp -a --sparse=always "$W/master-$FOL_STATE" "$W/dd-fol"
  start fol "$FOL" "$FOL_STATE" "$W/dd-fol" $FPORT $SK3 - "$FRPC" "$FOL_ENV"
  if run_lone dev; then
    vh=$(fin_h "$W/dev.out"); end=$(( $(now_ms) + TIMEOUT * 1000 ))
    while [ "$(fin_h "$W/fol.out")" -lt "$vh" ] && alive fol && [ "$(now_ms)" -lt $end ]; do sleep 0.3; done
    collect dev "$VRPC" || :
    if [ "$(fin_h "$W/fol.out")" -ge "$vh" ] && chain "$FRPC" "$vh" "$W/fol.chain"; then
      if compare "$W/dev.chain" "$W/fol.chain"; then ok "devnet: the follower finalized 0..$vh with the same hash, state root, receipts root and txs at all $CMP_N heights"
      else bad "devnet: follower and validator chains differ ($(diff "$W/dev.chain" "$W/fol.chain" | head -2 | tr '\n' ' '))"; fi
    else bad "devnet: the follower reached height $(fin_h "$W/fol.out") of $vh"; fi
    stop dev; stop fol
    verify_step dev
  fi
  stop dev; stop fol
  lap "step 3" "$t"
fi
if has 4; then
  t=$(now_ms)
  echo "== 4. SIGKILL and restart"
  n=kill
  cp -a --sparse=always "$W/master-$VAL_STATE" "$W/dd-$n"
  start $n "$VAL" "$VAL_STATE" "$W/dd-$n" $VPORT $SK2 "$D/signing.share" "$VRPC" "$VAL_ENV"
  if wait_rpc $n "$VRPC"; then
    feed $n 0 "$NCH" &
    fp=$!
    want=$((TOTAL * KILL_AT / 100)); end=$(( $(now_ms) + TIMEOUT * 1000 ))
    while [ "$(included "$W/$n.out")" -lt "$want" ] && alive $n && [ "$(now_ms)" -lt $end ]; do sleep 0.05; done
    hardkill $n
    k_inc=$(included "$W/$n.out"); k_h=$(fin_h "$W/$n.out"); fins "$W/$n.out" > "$W/kill.fins"
    echo "  SIGKILL (the process group) at height $k_h with $k_inc of $TOTAL transfers included"
    wait "$fp" || :
    mv "$W/$n.out" "$W/kill.out1"; mv "$W/$n.err" "$W/kill.err1"
    start $n "$VAL" "$VAL_STATE" "$W/dd-$n" $VPORT $SK2 "$D/signing.share" "$VRPC" "$VAL_ENV"
    if wait_rpc $n "$VRPC"; then
      r_h=$(awk '/^node: caught up to / { print $5 }' "$W/$n.out" | tail -1)
      if [ -n "$r_h" ] && [ "$r_h" -ge "$k_h" ]; then ok "restart: resumed at height $r_h ($k_h finalized before the kill; $(grep -h '^node: from the block store\|^node: caught up' "$W/$n.out" | tr '\n' ' '))"
      else bad "restart: resumed at ${r_h:-?}, below the $k_h finalized before the kill"; fi
      # what the first run did not include is still in the mempool file
      # counted over the chain above the kill's last F line: a block the
      # restart restored from JOURNAL.cand has its P line in the first log
      if drained $n "$((TOTAL - k_inc))" "$VRPC" "$((k_h + 1))" "$W/kill.out1"; then ok "restart: every transfer included by height $(fin_h "$W/$n.out")"; else bad "restart: not drained"; fi
      pipe_after "$W/kill.out1" "$W/$n.out"
      stop $n
      # its RPC holds the blocks since the restart only: the chain is REF's
      # replay of its block store, and the heights above the restart are
      # compared with its RPC's
      verify_step $n
      if [ -s "$W/$n.store.chain" ]; then
        m=$(awk 'NR == FNR { h[$1] = $2; next } { n++; if (("0x" $2) != h[$1]) bad++ } END { print n + 0, bad + 0 }' "$W/$n.store.chain" "$W/kill.fins")
        [ "${m#* }" = 0 ] && [ "${m% *}" -gt 0 ] && ok "restart: the ${m% *} blocks finalized before the kill are the chain's" || bad "restart: ${m#* } of ${m% *} blocks finalized before the kill changed"
        m=$(awk 'NR == FNR { h[$1] = $2; next } { n++; if (("0x" $2) != h[$1]) bad++ } END { print n + 0, bad + 0 }' "$W/$n.store.chain" <(fins "$W/$n.out"))
        [ "${m#* }" = 0 ] && ok "restart: the ${m% *} blocks finalized after the restart are the chain's" || bad "restart: ${m#* } blocks finalized after the restart differ"
        [ "$(txs_in "$W/$n.store.chain")" -ge "$TOTAL" ] && ok "restart: the chain holds $(txs_in "$W/$n.store.chain") transactions" || bad "restart: the chain holds $(txs_in "$W/$n.store.chain") of $TOTAL"
      fi
    else bad "restart: the validator did not come back"; fi
  else bad "kill: the validator did not start"; fi
  stop $n
  lap "step 4" "$t"
fi

# ---------------------------------------------------------------- canaries
if [ "$CANARY" != 0 ]; then
  echo "== canaries"
  c=; for x in lone dev kill; do if [ -s "$W/$x.chain.br" ]; then c=$x; break; fi; done
  if [ -z "$c" ]; then bad "canaries: no chain collected"
  else
    if verify canary_state "$W/$c.chain" "$W/dump_bad.bin"; then bad "canary state (one dump byte off): NOT caught"
    else ok "canary state (one dump byte off): caught ($(grep '^node: catch-up failed' "$W/canary_state.vout" | head -1))"; fi
    # one block's state root changed in the chain: the middle block with transactions
    k=$(awk '$5 > 0 { a[n++] = $1 } END { print a[int(n / 2)] }' "$W/$c.chain"); sr=$(awk -v k="$k" '$1 == k { print substr($3, 3) }' "$W/$c.chain")
    sx=$(echo "$sr" | awk '{ c = substr($0, 1, 1); printf "%s%s", (c == "0" ? "1" : "0"), substr($0, 2) }')
    cp "$W/$c.chain" "$W/canary_hdr.chain"
    awk -v k="$k" -v a="$sr" -v b="$sx" '$1 == "B" { cur = $2 } $1 == "R" && cur == k { n = index($2, a); if (n) $2 = substr($2, 1, n - 1) b substr($2, n + length(a)) } { print }' "$W/$c.chain.br" > "$W/canary_hdr.chain.br"
    if cmp -s "$W/$c.chain.br" "$W/canary_hdr.chain.br"; then bad "canary header: block $k's root not found in its bytes"
    elif verify canary_hdr "$W/canary_hdr.chain"; then bad "canary header (block $k's state root changed): NOT caught"
    else ok "canary header (block $k's state root changed): caught ($(grep '^node: catch-up failed' "$W/canary_hdr.vout" | head -1))"; fi
    if [ "$CANARY" = 2 ]; then
      mk_datadir "$FOL_STATE" "$W/master-bad" "$W/dump_bad.bin"
      start cfol "$FOL" "$FOL_STATE" "$W/master-bad" $FPORT $SK3 - "$FRPC" "$FOL_ENV"
      cp -a --sparse=always "$W/master-$VAL_STATE" "$W/dd-cdev"
      start cdev "$VAL" "$VAL_STATE" "$W/dd-cdev" $VPORT $SK2 "$D/signing.share" "$VRPC" "$VAL_ENV"
      wait_rpc cdev "$VRPC" || :
      feed cdev 0 2; sleep 5
      vh=$(fin_h "$W/cdev.out"); fh=$(fin_h "$W/cfol.out")
      if [ "$fh" -ge 1 ] && chain "$FRPC" "$fh" "$W/cfol.chain" && chain "$VRPC" "$fh" "$W/cdev.chain" && compare "$W/cdev.chain" "$W/cfol.chain"; then
        bad "canary follower (one dump byte off): NOT caught (followed to $fh)"
      else ok "canary follower (one dump byte off): caught (validator at $vh, follower at $fh)"; fi
      stop cdev; stop cfol
    fi
  fi
fi
echo "pipe_devnet: $(( ($(now_ms) - T00) / 1000 )) s"
if [ "$FAIL" = 0 ]; then echo "pipe_devnet: ok"; else echo "pipe_devnet: FAIL ($FAIL)"; exit 1; fi
