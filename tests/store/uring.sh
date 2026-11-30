#!/bin/sh
# store/uring.tl, io_uring batched page reads with a pread fallback
# (docs/DISK_NODE.md 3.3), and the device layer's batch API
# (sd_get_batch) on simdisk.
# Usage: sh tests/store/uring.sh [items [dst_ops]]   (defaults 20000 3000)
# Checks, each one "store uring ..." line:
#   - eq: random batches (1..1000 items at random byte offsets of a 64 MiB
#     file plus a 12,345-byte tail) through the ring and through plain
#     pread are byte-identical, at QD 1, 64 and 256;
#   - faults: the same with 30% of completions rewritten to EAGAIN, EINTR
#     or a short read and 20% of enters to EINTR (resubmitted, never short);
#   - eof: items crossing or past the end of the file come back short, with
#     the file's bytes then zeros, exactly as many as expected;
#   - fork: a forked child sets up its own ring (SINGLE_ISSUER) and reads
#     correctly, then the parent;
#   - fallback: TL_URING=0, and io_uring_setup failing with EPERM and
#     ENOSYS (ur_fault_setup), read every batch by pread;
#   - device: sd_batch_dst on simdisk (power loss with its fault model):
#     every batch returns what sd_read returns through writes, fsyncs and
#     crashes.
# When the kernel refuses io_uring here, the ring checks say so and the
# fallback checks still run. TLC selects the compiler; URING_DIR the
# directory for the test file (default $TMPDIR or /tmp).
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
D=${URING_DIR:-${TMPDIR:-/tmp}}/uring.$$
mkdir -p "$D"
trap 'rm -rf "$D"' EXIT
S=src-tl/store
ITEMS=${1:-20000}
OPS=${2:-3000}
fail=0
"$TLC" build0 src-tl/rt.tl $S/uring.tl $S/drivers/uring_test.tl -o "$D/ut" >/dev/null || { echo "store uring build FAILED"; exit 1; }
"$TLC" build0 src-tl/rt.tl $S/kv_rng.tl $S/simdisk.tl $S/drivers/sd_batch_dst.tl -o "$D/sbs" >/dev/null || { echo "store uring build sd_batch_dst (simdisk) FAILED"; exit 1; }
# run BIN [args], retrying a freshly written binary that is busy
run() { i=0; while :; do "$@" && return 0; rc=$?; { [ $rc -ne 126 ] || [ $i -ge 5 ]; } && return $rc; i=$((i+1)); sleep 0.2; done; }
check() { # name, an extended regex its output must match, then the command
    name=$1; want=$2; shift 2
    out=$(run "$@" 2>&1); rc=$?
    out=$(printf '%s' "$out" | tr '\n' ' ')
    if [ $rc -ne 0 ]; then echo "store uring $name: FAIL (exit $rc) $out"; fail=1
    elif ! printf '%s' "$out" | grep -Eq -- "$want"; then echo "store uring $name: FAIL (no /$want/) $out"; fail=1
    else echo "store uring $name: ok $out"; fi
}
F=$D/f64
head -c 67108864 /dev/urandom > "$F"
head -c 12345 /dev/urandom >> "$F"
ring=$(run "$D/ut" 5 | sed -n 's/.* ring=\([0-9]*\) .*/\1/p')
if [ "$ring" = 1 ]; then
    check "eq qd=64" "ring=1 .*preads=0 " "$D/ut" 1 "$F" "$ITEMS" 1 64 0 0
    check "eq qd=1" "ring=1 .*preads=0 " "$D/ut" 1 "$F" $((ITEMS / 4)) 2 1 0 0
    check "eq qd=256" "ring=1 .*preads=0 " "$D/ut" 1 "$F" "$ITEMS" 3 256 0 0
    check "faults qd=64" "eagain=[1-9].*eintr=[1-9].*shortcq=[1-9].*preads=0 " "$D/ut" 1 "$F" "$ITEMS" 4 64 30 20
    check "faults qd=1" "eagain=[1-9].*eintr=[1-9].*shortcq=[1-9].*preads=0 " "$D/ut" 1 "$F" $((ITEMS / 4)) 5 1 30 20
    check "eof qd=64" "ring=1 .*preads=0 eof=[1-9]" "$D/ut" 2 "$F" 6 64
    check "eof qd=1" "ring=1 .*preads=0 eof=[1-9]" "$D/ut" 2 "$F" 7 1
    check "fork" "child=0 " "$D/ut" 3 "$F" $((ITEMS / 4)) 8 32
else
    echo "store uring: io_uring unavailable here ($(run "$D/ut" 5)): ring checks skipped"
fi
check "fallback TL_URING=0" "ring=0 why=1 .*enters=0 " env TL_URING=0 "$D/ut" 1 "$F" $((ITEMS / 4)) 9 64 0 0
check "fallback eof TL_URING=0" "ring=0 why=1 .*enters=0 " env TL_URING=0 "$D/ut" 2 "$F" 10 64
check "fallback EPERM" "ring=0 why=3 errno=1 .*enters=0 " "$D/ut" 1 "$F" $((ITEMS / 4)) 11 64 0 0 1
check "fallback ENOSYS" "ring=0 why=3 errno=38 .*enters=0 " "$D/ut" 1 "$F" $((ITEMS / 4)) 12 64 0 0 38
check "device simdisk seed=1" "crashes=[1-9].*mismatches=0 " "$D/sbs" 1 "$OPS"
check "device simdisk seed=2" "crashes=[1-9].*mismatches=0 " "$D/sbs" 2 "$OPS"
[ $fail -eq 0 ] && echo "store uring: all ok" || echo "store uring: FAILED"
exit $fail
