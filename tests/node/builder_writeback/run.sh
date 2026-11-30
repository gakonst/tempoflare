#!/bin/sh
# Native correctness gate, not a capacity benchmark. Run from the repo root:
#   sh tests/node/builder_writeback/run.sh <stdin-tlc> <signed-input> <new-out>
# signed-input: scripts/node-build/bench.sh's in-* file, prepared with actual
# node_keys/node_load, e.g. ACCOUNTS=16 PER=4 (16..256 valid X lines). No RPC,
# signing, sockets or worker processes are needed by this gate. Keep new-out
# for the source adapters, complete chains, diagnostic output and verdicts.
set -eu
# Clean runtime knobs in memory before any build or native child. Preserve the
# outer environment otherwise, especially SHIPPY_REMOTE, RUSTC_WRAPPER and
# CARGO_BUILD_RUSTC_WRAPPER byte-for-byte, including their absence. No wrapper
# value is copied into command arguments, files or diagnostic output.
if [ "${1:-}" != --wb-clean ]; then
  exec python3 - "$0" "$@" <<'PY'
import os, sys
env = dict(os.environ)
for name in list(env):
    if name.startswith(("TL_", "NB_")):
        del env[name]
env["SHIPPY_REMOTE_BUILD"] = "0"
os.execvpe("sh", ["sh", sys.argv[1], "--wb-clean", *sys.argv[2:]], env)
PY
fi
shift
[ "$#" = 3 ] || { echo "usage: $0 <stdin-tlc> <signed-input> <new-out>" >&2; exit 2; }
TL0C=$(realpath "$1"); IN=$(realpath "$2")
[ -x "$TL0C" ] && [ -f "$IN" ]
awk '
  NF == 0 || /^#/ { next }
  $1 !~ /^(C|V|G|E|A|S|F|I|X)$/ { exit 1 }
  $1 == "X" { x++; seen=1; if (NF != 4) exit 1; next }
  seen { exit 1 }
  $1 == "E" { e++ } $1 == "G" { g++ } $1 == "F" { f++ }
  END { if (x < 16 || x > 256 || e != 1 || g != 1 || f > 1024) exit 1 }
' "$IN" || { echo "builder_writeback: need a bounded, valid presigned builder fixture" >&2; exit 2; }
NT=$(awk '$1 == "X" { n++ } END { print n }' "$IN")
mkdir "$3"
WB_OUT=$(cd "$3" && pwd)
export TL0C WB_OUT
# Do not silently substitute crypto, executor, state or precompile stubs.
unset CRYPTO_DIR STORE_DIR EXEC_DIR PC_FILES HANDLER_FILES CERT_FILES KEEP_SRC DRIVER FIN WB_VERIFIER
STATE_FILES=full; export STATE_FILES
for f in src-tl/crypto/hooks.tl src-tl/store/trie_iface.tl src-tl/exec/node_adapter.tl src-tl/node/handler.tl src-tl/node/pc.tl src-tl/node/state_full.tl; do
  [ -s "$f" ] || { echo "builder_writeback: missing real source $f" >&2; exit 2; }
done
BASE=7b743db658ba00c3740e1b3b242a933a8c93cf98
git show "$BASE:src-tl/node/import.tl" > "$WB_OUT/import-base.tl"
# the canary hooks that frozen import still sets, which node code no longer
# holds (the canaries are behind test-only seams: docs/ARCHITECTURE.md,
# "Test-only code"); the verifier runs with TL_WBCANARY=0
cat >> "$WB_OUT/import-base.tl" <<'EOF'
var tp_bat_cn: u64;
@total fn exec_par_canary(on: u64) -> u64 { return 0; }
@total fn exec_par_trust_canary(on: u64) -> u64 { return 0; }
EOF
[ "$(grep -c '^fn main() -> u64 {' src-tl/drivers/node_build.tl)" = 1 ]
sed 's/^fn main() -> u64 {/fn bw_driver_main() -> u64 {/' src-tl/drivers/node_build.tl > "$WB_OUT/node_build.tl"
cat tests/node/builder_writeback/observe.tl >> "$WB_OUT/node_build.tl"
ADAPTER=$(realpath tests/node/builder_writeback/compiler.sh)
# A shell entry point avoids requiring the checked-in adapter's executable bit.
printf '#!/bin/sh\nexec sh "%s" "$@"\n' "$ADAPTER" > "$WB_OUT/tlc"
chmod +x "$WB_OUT/tlc"
CANARIES=1 timeout 300 sh scripts/node-build/build.sh "$WB_OUT/tlc" "$WB_OUT/nb" > "$WB_OUT/build.log" 2>&1
WB_VERIFIER=1 timeout 300 sh scripts/node-follow/build.sh "$WB_OUT/tlc" "$WB_OUT/nf" > "$WB_OUT/follow-build.log" 2>&1
cp "$IN" "$WB_OUT/input"

die() { echo "builder_writeback: FAIL ($*) -- $WB_OUT" >&2; exit 1; }
field() { # field <record> <key> <file>: exactly one numeric field is required
  awk -v rec="$1" -v key="$2=" '$1 == rec { for (i=2; i<=NF; i++) if (index($i,key)==1) { v=substr($i,length(key)+1); n++ } }
    END { if (n != 1 || v !~ /^[0-9]+$/) exit 1; print v }' "$3"
}
native() { # inherit the clean controller, including protected wrapper identity
  timeout 45 env TL_PAR=0 TL_PARX=0 TL_VPX=0 TL_WARM_BUILD=0 TL_RC=0 TL_DRCPT=0 "$@"
}
build() { # name, per-tx, canary, deterministic tx cap
  name=$1; tx=$2; cn=$3; cap=$4
  native TL_WBTX="$tx" TL_WBCANARY="$cn" "$WB_OUT/nb" 500 0 0 256 1 0 256 0 0 "$cap" < "$IN" > "$WB_OUT/$name" 2> "$WB_OUT/$name.err" || die "$name exited"
  o=$WB_OUT/$name
  [ "$(field RESULT all_built "$o")" = 1 ] || die "$name all_built"
  [ "$(field RESULT txs "$o")" = "$NT" ] || die "$name transaction coverage"
  [ "$(field RESULT skip "$o")" = 0 ] && [ "$(field RESULT left "$o")" = 0 ] || die "$name skipped/left"
  ! grep -q '^nb fail' "$o" || die "$name proposal failure"
  [ "$(field WB fbk "$o")" = 0 ] || die "$name fallback masked build"
  [ "$(field WB wmh "$o")" = 0 ] && [ "$(field WB pxb "$o")" = 0 ] || die "$name not serial"
  if [ "$cap" = 0 ]; then
    [ "$(field RESULT cut "$o")" = 0 ] || die "$name unexpected cut"
    [ "$(field WB slf "$o")" = "$(field RESULT blocks "$o")" ] || die "$name not the own-build fast path"
  else
    [ "$(field RESULT cut "$o")" -gt 0 ] || die "$name did not exercise a cut"
  fi
  if [ "$tx" = 0 ]; then [ "$(field WB flu "$o")" -gt 0 ] || die "$name batching inactive"
  else [ "$(field WB flu "$o")" = 0 ] || die "$name control batched"; fi
  spent=$cn; if [ "$tx" = 0 ] && [ "$cn" = 1 ]; then spent=2; fi
  [ "$(field WB can "$o")" = "$spent" ] || die "$name canary activation"
  grep '^[ASBR] ' "$o" > "$o.chain"
}
chain_input() { # retain every genesis slot, grouped under its owning A
  o=$WB_OUT/$1
  python3 tests/node/builder_writeback/follow_input.py "$IN" "$o" "$o.follow-input" || die "$1 follower input grouping"
}
verify() {
  name=$1; chain_input "$name"; o=$WB_OUT/$name; n=$(field RESULT blocks "$o")
  rc=0
  native TL_WBTX=1 TL_WBCANARY=0 "$WB_OUT/nf" < "$o.follow-input" > "$o.follow" 2> "$o.follow.err" || rc=$?
  printf '%s\n' "$rc" > "$o.follow.exit"
  [ "$rc" = 0 ] || die "$name independent import exit $rc"
  for k in blocks hash_ok all_ok; do [ "$(field summary "$k" "$o.follow")" = "$((n + 1))" ] || die "$name $k"; done
  for k in linked executed gas_ok rcpt_ok bloom_ok state_ok; do [ "$(field summary "$k" "$o.follow")" = "$n" ] || die "$name $k"; done
  [ "$(field summary first "$o.follow")" = 0 ] && [ "$(field summary last "$o.follow")" = "$n" ] || die "$name height coverage"
  [ "$(field summary txs_total "$o.follow")" = "$NT" ] || die "$name import tx coverage"
  ! grep -q 'code=state_root' "$o.follow" || die "$name state mismatch"
}

build batch 0 0 0; build pertx 1 0 0
cmp "$WB_OUT/batch.chain" "$WB_OUT/pertx.chain" || die 'normal bytes/roots differ'
verify batch; verify pertx
build cut-batch 0 0 2; build cut-pertx 1 0 2
cmp "$WB_OUT/cut-batch.chain" "$WB_OUT/cut-pertx.chain" || die 'cut bytes/roots differ'
verify cut-batch; verify cut-pertx
build control-canary 1 1 0
cmp "$WB_OUT/control-canary.chain" "$WB_OUT/pertx.chain" || die 'unbatched canary changed bytes'
verify control-canary
build canary 0 1 0
if cmp -s "$WB_OUT/canary.chain" "$WB_OUT/batch.chain"; then die 'spent canary changed no bytes'; fi
chain_input canary
rc=0
native TL_WBTX=1 TL_WBCANARY=0 "$WB_OUT/nf" < "$WB_OUT/canary.follow-input" > "$WB_OUT/canary.follow" 2> "$WB_OUT/canary.follow.err" || rc=$?
printf '%s\n' "$rc" > "$WB_OUT/canary.follow.exit"
[ "$rc" = 7 ] || die "canary import exit $rc (expected first-bad 7)"
grep -q '^blk .* state=bad .* code=state_root ' "$WB_OUT/canary.follow" || die 'canary not rejected specifically for state root'
echo "builder_writeback: ok (policy table, activated batch, byte/root A/B, cut A/B, independent unbatched canary) -- $WB_OUT"
