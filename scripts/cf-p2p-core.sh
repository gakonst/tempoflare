#!/bin/sh
# scripts/cf-p2p-core.sh [OUT.wasm]: the Peer DO's module (host/worker.js
# class Peer): tempolang's p2p_fetch (src-tl/net/p2p_fetch.tl, its source
# list src-tl/net/p2p_fetch.list and the std modules it uses, as
# scripts/node-follow/build-p2p.sh builds it for x86) compiled with
# tlc build0 wasm: the plain wasm profile, whose syscalls are imports
# (sys.syscall6, argc, argv, rdtsc) that the host answers on
# cloudflare:sockets, the blocking ones through JSPI.
#
# Its buffers, sized for x86's catch-up batches of up to 1024 blocks (64 MiB
# of bodies, 8 MiB of headers, 8 MiB for one raw block), are cut here to
# what a tip follower with BATCH <= 16 needs and a Worker's 128 MB isolate
# holds: bodies 16 MiB, headers and one raw block 4 MiB each (a devp2p
# message is at most 4 MiB anyway, net/devp2p.tl DP_CAP). The cut is a
# literal swap of those two numbers in p2p_fetch.tl only, checked by count,
# so the source stays tempolang's. Memory CF_P2P_MEM_MIB (default 64: 17 MiB of static data and heap), its
# arena CF_P2P_ARENA_MIB (default 44: 28.3 MiB at start, 13.4 MiB of devp2p buffers at the first dial). Default OUT: target/cf/p2p.wasm.
# TL0C picks the compiler.
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$R/target/cf/p2p.wasm}
case $out in /*) ;; *) out=$PWD/$out ;; esac
mkdir -p "$(dirname "$out")"
if [ -d "$R/tempolang/src-tl" ]; then L=$R/tempolang; else L=$R; fi
cd "$L"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
f=src-tl/net/p2p_fetch.tl
n64=$(grep -c '\b67108864\b' "$f")
n8=$(grep -c '\b8388608\b' "$f")
[ "$n64" = 3 ] && [ "$n8" = 6 ] || { echo "cf-p2p-core: $f's buffer sizes moved (67108864 x$n64, 8388608 x$n8; want 3 and 6): update this script" >&2; exit 1; }
# two fixes not yet in the pinned tempolang (scripts/cf-p2p-fetch.patch):
# the tip's header checked against the tip that was asked (a certificate
# that came while it was asked no longer drops the peer), and an idle pump
# that returns at a new tip (not up to 500 ms later). Skipped once the pin
# has them.
# (patch reads a copy: in the build tree the file is a symlink, which it refuses)
cat "$f" > "$W/orig.tl"
if grep -q 'pf_tq' "$W/orig.tl"; then cp "$W/orig.tl" "$W/fixed.tl"; else patch -s -o "$W/fixed.tl" "$W/orig.tl" < "$R/scripts/cf-p2p-fetch.patch"; fi
grep -q 'pf_tq' "$W/fixed.tl" || { echo "cf-p2p-core: scripts/cf-p2p-fetch.patch did not apply" >&2; exit 1; }
sed -e 's/\b67108864\b/16777216/g' -e 's/\b8388608\b/4194304/g' "$W/fixed.tl" > "$W/p2p_fetch.tl"
for x in $(sh scripts/std.sh expand $(cat src-tl/net/p2p_fetch.list)); do
  case $x in
    "$f") cat "$W/p2p_fetch.tl" ;;
    *) cat "$x" ;;
  esac
  printf '\n\034'
done > "$W/src"
tl0c=${TL0C:-$L/seed/tlc}
TL_WASM_MEM=${CF_P2P_MEM_MIB:-64} TL_WASM_ARENA=${CF_P2P_ARENA_MIB:-44} "$tl0c" build0 wasm < "$W/src" > "$W/out.wasm" || { echo "cf-p2p-core: $tl0c rejected p2p_fetch" >&2; exit 1; }
mv "$W/out.wasm" "$out"
echo "cf-p2p-core: $out $(wc -c < "$out") bytes, memory ${CF_P2P_MEM_MIB:-64} MiB, arena ${CF_P2P_ARENA_MIB:-44} MiB" >&2
