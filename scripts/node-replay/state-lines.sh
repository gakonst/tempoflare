#!/bin/sh
# A tempo datadir's state as drivers/node_snapconv.tl lines, on stdout:
# the preimages first (X / Z: every account-change-sets and
# storage-change-sets static file, in block order), then HashedAccounts
# (H), HashedStorages (s) and Bytecodes (K) from "tempo db list --json",
# read in pages of PAGE entries. Storage v2 datadirs (tempo's snapshots)
# keep only the hashed state; the changesets hold every address and slot
# ever written, plain, which the converter matches to the hashed keys.
# usage: scripts/node-replay/state-lines.sh <tempo> <datadir> [chain]
#        scripts/node-replay/state-lines.sh -j accounts|storages|codes
#          (the JSON of one "db list --json" on stdin to lines; for tests)
#        scripts/node-replay/state-lines.sh -s <datadir>
#          (only the X / Z lines: the converter's "T" line reads the hashed
#          tables from the datadir's db/mdbx.dat itself)
# env: PAGE (default 4000000)
#      SF   the static files to read the changesets from (default
#           <datadir>/static_files; a --minimal download keeps only the
#           last ones: take them from a --with-state-history download)
set -eu
# "tempo db list --json" pretty-prints one field per line (and its log
# lines start without a quote, so they match nothing here)
lines() {
  case $1 in
    accounts) awk '
      /^    "0x[0-9a-fA-F]*",?$/ { gsub(/[", ]/, ""); h = $0 }
      /"nonce":/ { gsub(/[", ]/, ""); sub(/^nonce:/, ""); n = $0 }
      /"balance":/ { gsub(/[", ]/, ""); sub(/^balance:/, ""); b = $0 }
      /"bytecode_hash":/ { gsub(/[", ]/, ""); sub(/^bytecode_hash:/, ""); if ($0 == "null") $0 = "-"; print "H", h, n, b, $0 }' ;;
    storages) awk '
      /^    "0x[0-9a-fA-F]*",?$/ { gsub(/[", ]/, ""); h = $0 }
      /"key":/ { gsub(/[", ]/, ""); sub(/^key:/, ""); k = $0 }
      /"value":/ { gsub(/[", ]/, ""); sub(/^value:/, ""); print "s", h, k, $0 }' ;;
    codes) awk '
      /^    "0x[0-9a-fA-F]*",?$/ { gsub(/[", ]/, ""); if (c) { print "K", $0; c = 0 } else c = 1 }' ;;
  esac
}
if [ "$1" = -j ]; then lines "$2"; exit 0; fi
ONLY_SF=0
if [ "$1" = -s ]; then ONLY_SF=1; set -- - "$2"; fi
TEMPO=$1; D=$2; CHAIN=${3:-mainnet}; PAGE=${PAGE:-4000000}; SF=${SF:-$D/static_files}
# static files sort by their first block: static_file_<segment>_<first>_<last>
for seg in account-change-sets:X storage-change-sets:Z; do
  ls "$SF" | grep "^static_file_${seg%:*}_[0-9]*_[0-9]*$" | sort -t_ -k4,4n \
    | while read -r f; do echo "${seg#*:} $SF/$f"; done
done
[ "$ONLY_SF" = 0 ] || exit 0
for t in HashedAccounts:accounts HashedStorages:storages Bytecodes:codes; do
  skip=0
  while :; do
    n=$("$TEMPO" db --chain "$CHAIN" --datadir "$D" list "${t%:*}" --json --skip "$skip" --len "$PAGE" 2> /dev/null \
      | lines "${t#*:}" | tee /dev/fd/3 | wc -l)
    [ "$n" -eq "$PAGE" ] || break
    skip=$((skip + PAGE))
  done
done 3>&1
