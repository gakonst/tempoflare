#!/bin/sh
# Static allocation on the block path (docs/ARCHITECTURE.md, "Static
# allocation on the block path"): tlc check0 over the validator builds
# (full state, and FULL_R3=1 STATE_FILES=xe, the bench node); every function
# the run-phase reach (@run and @run(report) entries) still lets allocate,
# map or grow (check0's runalloc and lazy lines), counted once by name over
# both builds. Ratchet: ARCHITECTURE.md's "Static allocation ratchet:" line.
set -eu
tlc=${TL0C:-seed/tlc}
case $tlc in /*) ;; *) tlc=$PWD/$tlc ;; esac
T=${METER_DIR:?}
for b in full xe; do
    printf '#!/bin/sh\ncat > "%s/sa_%s.tl"; "%s" check0 < "%s/sa_%s.tl" > "%s/sa_%s.out" 2>&1; exit 1\n' "$T" "$b" "$tlc" "$T" "$b" "$T" "$b" > "$T/sa_$b.sh"
    chmod +x "$T/sa_$b.sh"
    FULL_R3=1 STATE_FILES=$b sh scripts/node-devnet/build-validator.sh "$T/sa_$b.sh" "$T/sa_$b.bin" > /dev/null 2>&1 &
done
wait
for b in full xe; do
    grep -q '^summary ' "$T/sa_$b.out" 2> /dev/null || { echo "static_alloc: check0 over the $b validator build gave no report: $(head -c 300 "$T/sa_$b.out" 2> /dev/null)" >&2; exit 1; }
done
cat "$T/sa_full.out" "$T/sa_xe.out" | awk '/^runalloc / { print $2, "direct" } /^lazy / { print $2, $NF }' | LC_ALL=C sort -u > "$T/sa_sites"
n=$(awk '{ print $1 }' "$T/sa_sites" | LC_ALL=C sort -u | wc -l | tr -d ' ')
sar() { sed -n 's/^summary .* run_reach \([0-9]*\) .*/\1/p' "$T/sa_$1.out"; }
k() { grep -c " $1$" "$T/sa_sites" || :; }
echo "static allocation: once $(k once), first $(k first), grow $(k grow), map $(k map), direct $(k direct); run-phase reach full $(sar full), xe $(sar xe) functions"
echo "meter static_alloc $n block-path functions that may allocate (tlc check0's lazy and runalloc lines name them)"
