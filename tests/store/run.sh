#!/bin/sh
# tl-store's checks, tl0 binaries only: builds the converters and drivers,
# then runs every TrieTests file and every genesis state root of
# tests/store/vectors/state_roots.txt through the MPT driver, the RLPTests
# through the RLP driver, keccak vectors (unrolled vs loop permutation), the
# alloy-trie oracle (random tries/states and genesis via oracle/'s
# tl-trie) and its recorded roots
# ($V/alloy_trie_roots.txt, no cargo needed),
# the trie DST (incremental trie vs batch builder)
# the node state seam DST and the datadir v2 / disk3 checks. Prints one 'store ...' line per check
# and a final summary; exits non-zero on any failure.
# Usage: sh tests/store/run.sh   (from anywhere; TLC overrides the compiler,
# TRIE_DST="seeds ops" scales the trie DST, TRIE_ORACLE="tests seed" the
# oracle run, TL_TRIE the tl-trie binary, ORACLE=off skips it),
# V2_DST="seeds blocks" the datadir v2 DST, V2_ROOT="seeds blocks" its roots at R = 1..8,
# SHARD=i/n only the checks of slice i (part K below: (K - 1) % n + 1 = i;
# CI runs two, each about half the time).
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
T=${TMPDIR:-/tmp}/tl-store-run.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
V=tests/store/vectors
fail=0
part() { case ${SHARD:-} in */*) [ $(( ($1 - 1) % ${SHARD#*/} + 1 )) = "${SHARD%/*}" ] ;; esac; }
if part 1; then
build() { out=$1; shift; "$TLC" build0 "$@" -o "$T/$out" >/dev/null || { echo "store build $out FAILED"; exit 1; }; }
build trie_vec src-tl/rt.tl src-tl/exec/span.tl src-tl/lib/json.tl $S/drivers/trie_vec.tl
build genesis_vec src-tl/rt.tl src-tl/exec/span.tl src-tl/lib/json.tl $S/drivers/genesis_vec.tl
build rlp_vec src-tl/rt.tl src-tl/exec/span.tl src-tl/lib/json.tl $S/drivers/rlp_vec.tl
build trie src-tl/units.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/state_root.tl $S/lines.tl $S/drivers/trie.tl
build rlp src-tl/units.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/lines.tl $S/drivers/rlp.tl
build trie_dst src-tl/units.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/mpt_mem.tl $S/lines.tl $S/drivers/trie_dst.tl
build mm_pool src-tl/units.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/mpt_mem.tl $S/lines.tl $S/drivers/mm_pool.tl
build trie_gen src-tl/units.tl $S/lines.tl $S/drivers/trie_gen.tl
build keccak_test src-tl/units.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/lines.tl $S/drivers/keccak_test.tl
# run BIN [args] < input, retrying a freshly written binary that is busy
run() { i=0; while :; do "$@" && return 0; rc=$?; { [ $rc -ne 126 ] || [ $i -ge 5 ]; } && return $rc; i=$((i+1)); sleep 0.2; done; }
tp=0; tn=0
for f in trietest trieanyorder trietest_secureTrie trieanyorder_secureTrie hex_encoded_securetrie_test; do
    mode=plain; case $f in *ecure*) mode=secure;; esac
    run "$T/trie_vec" $mode < $V/$f.json > "$T/$f.lines" || { echo "store convert $f FAILED"; fail=1; continue; }
    out=$(run "$T/trie" < "$T/$f.lines"); rc=$?
    echo "$out" | grep -v '^trie passed' | sed "s/^/store $f: /"
    p=$(echo "$out" | sed -n 's/^trie passed=\([0-9]*\) of=.*/\1/p'); n=$(echo "$out" | sed -n 's/^trie passed=[0-9]* of=\([0-9]*\)/\1/p')
    tp=$((tp + ${p:-0})); tn=$((tn + ${n:-0})); [ $rc -eq 0 ] || fail=1
done
while read -r name root; do
    [ "$root" = unknown ] && { echo "store genesis $name: skipped (no expected root)"; continue; }
    run "$T/genesis_vec" "$root" < $V/$name.json > "$T/$name.lines" || { echo "store genesis $name: convert FAILED"; fail=1; continue; }
    out=$(run "$T/trie" < "$T/$name.lines"); rc=$?
    tn=$((tn + 1))
    if [ $rc -eq 0 ]; then tp=$((tp + 1)); echo "store genesis $name: ok"; else fail=1; echo "store genesis $name: FAIL $out"; fi
done < $V/state_roots.txt
echo "store trie tests passing: $tp of $tn"
rp=0; rn=0
for f in rlptest invalidRLPTest rlp_random_example; do
    out=$(run "$T/rlp_vec" < $V/$f.json | run "$T/rlp"); rc=$?
    echo "$out" | grep -v '^rlp passed' | sed "s/^/store $f: /"
    p=$(echo "$out" | sed -n 's/^rlp passed=\([0-9]*\) of=.*/\1/p'); n=$(echo "$out" | sed -n 's/^rlp passed=[0-9]* of=\([0-9]*\)/\1/p')
    rp=$((rp + ${p:-0})); rn=$((rn + ${n:-0})); [ $rc -eq 0 ] || fail=1
done
echo "store rlp tests passing: $rp of $rn"
out=$(run "$T/keccak_test"); rc=$?
echo "store $out"; [ $rc -eq 0 ] || fail=1
# alloy-trie oracle (oracle/'s tl-trie: the HashBuilder Tempo and reth root
# state with): random tries and states from trie_gen and every genesis,
# rooted by alloy and checked by trie.tl (mpt.tl). TL_TRIE (or
# tl-trie next to TL_REF) selects the binary; else it is built when cargo
# can do it offline, and otherwise one 'store oracle: skipped (...)' line
# says why and the rest runs.
ORACLE=${TL_TRIE:-${ORACLE:-}}
[ -z "$ORACLE" ] && [ -n "${TL_REF:-}" ] && ORACLE=$(dirname "$TL_REF")/tl-trie
ORACLE=${ORACLE:-oracle/target/release/tl-trie}
oskip=""
if [ "$ORACLE" = off ]; then
    oskip="ORACLE=off"
elif [ ! -x "$ORACLE" ]; then
    if ! command -v cargo >/dev/null 2>&1; then
        oskip="no cargo"
    elif ! cargo build -q --release --offline --manifest-path oracle/Cargo.toml \
        --bin tl-trie >"$T/oracle.build" 2>&1; then
        oskip="cargo can't build oracle/ tl-trie offline: $(grep -m1 -i 'error' "$T/oracle.build" | cut -c1-120)"
    elif [ ! -x "$ORACLE" ]; then
        oskip="no $ORACLE after cargo build"
    fi
fi
if [ -z "$oskip" ]; then
    oc=0; ofail=0
    run "$T/trie_gen" ${TRIE_ORACLE:-4000 1} > "$T/gen.lines"
    "$ORACLE" < "$T/gen.lines" > "$T/gen.o" 2> "$T/gen.err" || ofail=1
    out=$(run "$T/trie" < "$T/gen.o"); [ $? -eq 0 ] || ofail=1
    echo "$out" | grep -v '^trie passed' | sed "s/^/store oracle: /"
    oc=$((oc + $(echo "$out" | sed -n 's/^trie passed=\([0-9]*\) of=.*/\1/p')))
    grep -v '^oracle roots=' "$T/gen.err" | sed "s/^/store oracle: /"
    echo "store oracle random: $(tail -n 1 "$T/gen.err")"
    while read -r name root; do
        [ "$root" = unknown ] && root=-
        run "$T/genesis_vec" "$root" < $V/$name.json > "$T/$name.olines" || { ofail=1; continue; }
        "$ORACLE" < "$T/$name.olines" > "$T/$name.o" 2> "$T/$name.err" || ofail=1
        grep -q 'input_mismatch=0' "$T/$name.err" || { ofail=1; echo "store oracle $name: $(cat "$T/$name.err")"; }
        out=$(run "$T/trie" < "$T/$name.o") && oc=$((oc + 1)) || { ofail=1; echo "store oracle $name: $out"; }
    done < $V/state_roots.txt
    echo "store oracle: alloy-trie roots matching mpt.tl: $oc"
    [ $ofail -eq 0 ] || fail=1
else
    echo "store oracle: skipped ($oskip)"
fi
# Recorded alloy-trie roots, checked without cargo: the first line of
# $V/alloy_trie_roots.txt names trie_gen's arguments, then one root per
# test, as oracle/'s tl-trie computed them (regenerate with
# trie_gen ARGS | tl-trie | sed -n 's/^R //p').
if [ -f $V/alloy_trie_roots.txt ]; then
    read -r _ rn rs < $V/alloy_trie_roots.txt
    run "$T/trie_gen" "$rn" "$rs" | awk -v f=$V/alloy_trie_roots.txt '
        BEGIN { getline line < f; while ((getline line < f) > 0) roots[n++] = line }
        /^R / { if (i >= n) { print "R missing"; next } print "R " roots[i++]; next }
        { print }
        END { if (i != n) print "T recorded roots count " n " but trie_gen made " i > "/dev/stderr" }' > "$T/rec.lines" 2> "$T/rec.err"
    out=$(run "$T/trie" < "$T/rec.lines"); rc=$?
    [ -s "$T/rec.err" ] && { cat "$T/rec.err" | sed 's/^/store alloy_trie_roots: /'; rc=1; }
    echo "$out" | grep -v '^trie passed' | sed "s/^/store alloy_trie_roots: /"
    echo "store alloy_trie_roots: $(echo "$out" | tail -n 1)"
    [ $rc -eq 0 ] || fail=1
fi
out=$(run "$T/trie_dst" ${TRIE_DST:-100 100}); rc=$?
echo "store $out"; [ $rc -eq 0 ] || fail=1
out=$(run "$T/mm_pool"); rc=$?
echo "store $out (exit $rc)"; [ $rc -eq 0 ] || fail=1
fi
# The DSTs and canaries, as two parts of about equal time with the above.
if part 1 && [ -f tests/store/state_dst.sh ]; then
    sh tests/store/state_dst.sh || fail=1
fi
part 2 && [ -f tests/store/canaries.sh ] && { sh tests/store/canaries.sh || fail=1; }
# the compact page format (store/pages.tl: FS with optional preimages, FA, FP, TP)
part 1 && [ -f tests/store/pf_test.sh ] && { sh tests/store/pf_test.sh || fail=1; }
# datadir v2 (store/v2.tl): crash DST and mpt_mem root differential, canaries
part 2 && [ -f tests/store/v2_dst.sh ] && { sh tests/store/v2_dst.sh ${V2_DST:-} || fail=1; }
# disk3's resident record table (store/v3_rt.tl) against a model: reads, overlay lists, canaries
part 1 && [ -f tests/store/v3_rt.sh ] && { sh tests/store/v3_rt.sh ${V3_RT:-} || fail=1; }
# datadir v2's roots (store/v2_root.tl): the root workers at R = 1..8 against
# mpt_mem and oracle/'s tl-trie, a lost worker, the serial reference
part 1 && [ -f tests/store/v2_root.sh ] && { sh tests/store/v2_root.sh ${V2_ROOT:-} || fail=1; }
# The r3 root engine (store/r3.tl) against mpt_mem and the genesis roots;
# R3_DST="seeds blocks" scales it.
part 2 && [ -f tests/store/r3_dst.sh ] && { sh tests/store/r3_dst.sh ${R3_DST:-} || fail=1; }
# r3 over disk3's provider (store/v3_r3p.tl) against v2's roots: pinned views, restarts, canaries
part 2 && [ -f tests/store/v3_r3p.sh ] && { sh tests/store/v3_r3p.sh ${V3_R3P:-2 30} || fail=1; }
# given roots against a model, kept with them, and r3 over the pages-only provider
part 2 && [ -f tests/store/v2g.sh ] && { sh tests/store/v2g.sh ${V2G:-2 60} || fail=1; }
# datadir v2's WAL ring guard: a record that would reach the live records is
# refused, and what was acknowledged survives a power loss and recovery
part 1 && [ -f tests/store/v2_ring.sh ] && { sh tests/store/v2_ring.sh || fail=1; }
# datadir v2's M2 path (WAL, delta layers, merger) on a real file under SIGKILL
part 2 && [ -f tests/store/v2_kill.sh ] && { sh tests/store/v2_kill.sh ${V2_KILL:-} || fail=1; }
# disk3's batched cold reads (store/v3_pf.tl) against v2's own reads
part 1 && [ -f tests/store/v3_pf.sh ] && { sh tests/store/v3_pf.sh || fail=1; }
# the bloat holders WORKLOAD=cold loads send to (scripts/storage/holders.py)
part 1 && [ -f tests/store/holders.sh ] && { sh tests/store/holders.sh || fail=1; }
# the count weights mixed-preset loads run with (scripts/storage/mixw.py)
part 1 && [ -f tests/store/mixw.sh ] && { sh tests/store/mixw.sh || fail=1; }
# datadir v2 import (store/v2_import.tl): workers, buckets and preimages alike; needs python3
part 1 && [ -f tests/store/v2_import.sh ] && command -v python3 >/dev/null && { sh tests/store/v2_import.sh || fail=1; }
# datadir v2 (Store Format 3: the datadir tool over store/v2.tl,
# tl-datadir); needs bash, python3 and jq.
if part 2 && [ -f tests/store/datadir.sh ] && command -v python3 >/dev/null && command -v jq >/dev/null; then
    bash tests/store/datadir.sh || fail=1
fi
# io_uring batched page reads (store/uring.tl) and the device batch API.
part 2 && [ -f tests/store/uring.sh ] && { sh tests/store/uring.sh || fail=1; }
[ $fail -eq 0 ] && echo "store: all ok" || echo "store: FAILED"
exit $fail

