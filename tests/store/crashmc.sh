#!/bin/sh
# Builds store/drivers/v2_dst.tl over simdisk (src-tl/tests/crashmc.files)
# with the checkout's compiler and runs its crash-point enumerator (mode E,
# docs/DISK_NODE.md "Crash points, enumerated") with the arguments given
# (default: src-tl/tests/crashmc.run's). Exits as the enumerator does.
# tests/bugrev's crash_* cases run it on a tree with a bug put back.
#   sh tests/store/crashmc.sh [SEED BLOCKS BUCKET PRE CANARY KINDS P OMAX RJ LANES SAMPLES STOP LEVEL]
set -u
cd "$(dirname "$0")/../.."
TL0C=${TL0C:-seed/tlc}
T=$(mktemp -d "${TMPDIR:-/tmp}/crashmc.XXXXXX")
trap 'rm -rf "$T"' EXIT
{ for f in $(sh scripts/list.sh src-tl/tests/crashmc.files); do cat "src-tl/$f"; printf '\n\034'; done; } | "$TL0C" build0 > "$T/crashmc" 2> "$T/err" || { echo "crashmc build FAILED: $(head -c 300 "$T/err")"; exit 1; }
chmod +x "$T/crashmc"
[ $# -gt 0 ] || set -- 1 6 2 1 0 11 3 64 3 0 10 1 3
"$T/crashmc" E "$@"
