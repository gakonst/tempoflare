#!/bin/sh
# refck_x3: the bounded refinement check of xe's TL_XE=3 block split
# (src-tl/xe/xe_x3.tl: the hot segment on the kernel, the general segment
# through the node's import, x3_undo, x3_order, x3_after) against the node's
# generic import of the same block (src-tl/tests/refck_x3.tl), built over
# the offline builder's own source list (scripts/node-build/build.sh with
# STATE_FILES=xe XE_PIPE=1: the list is generated, so a src-tl/tests
# NAME.files cannot give it): the builder's main renamed, its
# node/val_rpc_none.tl replaced by src-tl/tests/refck_x3_rpc.tl (the RPC's
# receipts kept), then crypto/secp256k1_sign.tl (the checker signs its
# transactions) and the driver appended after the rest (no global of the
# builder's moves: its @insns budgets hold), so every engine
# and node function the check calls is the one the builder links. Runs the
# lines of src-tl/tests/refck_x3.run (TL_HEAVY=1: and refck_x3.heavy) in
# scripts/test.sh's .run format ("!N ARGS": exit N expected), each under
# env TL_XE=3 with the genesis lines of tests/node/val_full's genesis on
# stdin; a line may start with VAR=value words (the engine's canary knobs;
# RX3_GL=<gas> also sets the genesis's block gas limit).
#   tests/xe/refck_x3.sh        env: TL0C (default seed/tlc), RK_BIN (a
#                               built checker), KEEP=1, RUNS (a run list in
#                               place of the two)
set -u
cd "$(dirname "$0")/../.."
TL0C=${TL0C:-seed/tlc}
case $TL0C in /*) ;; *) TL0C=$(pwd)/$TL0C ;; esac
T=$(mktemp -d "${TMPDIR:-/tmp}/refck_x3.XXXXXX")
[ -n "${KEEP:-}" ] && echo "refck_x3: work directory $T" || trap 'rm -rf "$T"' EXIT INT TERM
gzip -dc tests/node/val_full/genesis.json.gz > "$T/genesis.json" &&
  sh src-tl/node/genesis.sh "$T/genesis.json" - > "$T/genesis.v" 2> "$T/genesis.log" ||
  { echo "refck_x3: FAIL genesis.sh: $(tail -n 1 "$T/genesis.log")"; exit 1; }
if [ -n "${RK_BIN:-}" ]; then
  B=$RK_BIN
else
  B=$T/refck_x3
  # the builder's compiler: writes the program it would compile, with the
  # substitutions above, to its -o
  cat > "$T/tlc" <<'EOF'
#!/bin/sh
shift
out=; files=
while [ $# -gt 0 ]; do if [ "$1" = -o ]; then out=$2; shift 2; else files="$files $1"; shift; fi; done
for f in $files; do
  case $f in */node/val_rpc_none.tl) f=src-tl/tests/refck_x3_rpc.tl ;; esac
  case $f in
    */drivers/node_build.tl) sed 's/^fn main() -> u64 {$/fn rx3_nbmain() -> u64 {/' "$f" ;;
    *) cat "$f" ;;
  esac
  printf '\n\034'
done > "$out"
EOF
  chmod +x "$T/tlc"
  STATE_FILES=xe XE_PIPE=1 CANARIES=1 sh scripts/node-build/build.sh "$T/tlc" "$T/nb.src" > "$T/nb.log" 2>&1 ||
    { echo "refck_x3: FAIL the builder's source: $(tail -n 2 "$T/nb.log" | tr '\n' ' ')"; exit 1; }
  n=$(grep -c '^fn rx3_nbmain() -> u64 {$' "$T/nb.src")
  [ "$n" = 1 ] || { echo "refck_x3: FAIL the builder's source has $n mains"; exit 1; }
  { cat "$T/nb.src" src-tl/crypto/secp256k1_sign.tl; printf '\n\034'; sed 's|^[[:space:]]*//.*$||' src-tl/tests/refck_x3.tl; printf '\n\034'; } > "$T/rk.src"
  if ! "$TL0C" build0 < "$T/rk.src" > "$B" 2> "$T/build.log"; then
    e=$(grep -m1 '^tl0c: error' "$T/build.log")
    ln=$(echo "$e" | sed -n 's/^tl0c: error [0-9]* line \([0-9]*\).*/\1/p')
    echo "refck_x3: FAIL build: ${e:-$(tail -n 2 "$T/build.log" | tr '\n' ' ')}: $(sed -n "${ln:-0}p" "$T/rk.src" | cut -c1-160)"; exit 1
  fi
  chmod +x "$B"
fi
fail=0
if [ -n "${RUNS:-}" ]; then echo "$RUNS" > "$T/runs"
else { cat src-tl/tests/refck_x3.run; [ -z "${TL_HEAVY:-}" ] || cat src-tl/tests/refck_x3.heavy; } > "$T/runs"; fi
while IFS= read -r line <&3; do
  case $line in "#"*|"") continue ;; esac
  want=0
  case $line in "!"*) want=${line%% *}; want=${want#!}; line=${line#* } ;; esac
  # RX3_GL=<gas>: the genesis's block gas limit (its E and G lines) instead
  gl=$(echo "$line" | tr ' ' '\n' | sed -n 's/^RX3_GL=//p')
  gen=$T/genesis.v
  if [ -n "$gl" ]; then
    awk -v gl="$gl" '$1 == "E" { $4 = gl } $1 == "G" { $4 = gl } { print }' "$T/genesis.v" > "$T/genesis.gl"; gen=$T/genesis.gl
  fi
  s0=$(date +%s%N)
  # shellcheck disable=SC2086
  env TL_XE=3 $(echo "$line" | tr ' ' '\n' | grep '=' | tr '\n' ' ') "$B" $(echo "$line" | tr ' ' '\n' | grep -v '=' | tr '\n' ' ') < "$gen" > "$T/out" 2>&1
  code=$?
  ms=$(( ($(date +%s%N) - s0) / 1000000 ))
  if [ "$code" = "$want" ]; then
    echo "ok   refck_x3 $line (exit $code, $ms ms): $(grep -v '^refck_x3: FAIL' "$T/out" | tail -n 1 | cut -c1-220)"
    [ "$want" = 0 ] || grep -m1 '^refck_x3: FAIL' "$T/out" | sed 's/^/     /' | cut -c1-240
  else
    echo "FAIL refck_x3 $line: exit $code, want $want ($ms ms)"; sed 's/^/  /' "$T/out" | head -n 30; fail=1
  fi
done 3< "$T/runs"
[ $fail = 0 ] && echo "refck_x3: ok"
exit $fail
