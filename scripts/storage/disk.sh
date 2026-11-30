#!/bin/sh
# Storage scorecard axis "disk": the on-disk size of an implementation's
# datadir for a dataset (docs/ARCHITECTURE.md, "Storage scorecard").
#   scripts/storage/disk.sh <impl> <dataset> [datadir]
# Metrics: datadir_bytes (allocated, du), datadir_apparent_bytes,
# bytes_per_account and bytes_per_slot (datadir_bytes over the dataset's
# accounts and storage slots, $SD/<dataset>/counts: the same denominators for
# every impl), and for reth state_bytes (the state tables only: hashed and
# plain state, tries, bytecodes, from tempo db stats), since a reth datadir
# also holds history the others do not.
# tempolang's current path: its datadir is the whole-state snapshot snap.bin.
set -eu
. "$(dirname "$0")/lib.sh"; . "$(dirname "$0")/impl.sh"
impl=$1; ds=$2; dd=${3:-$(impl_datadir "$impl" "$ds")}
if [ "$impl" = tempolang ] && ! impl_cli tempolang; then dd=$SD/$ds/snap.bin; fi
# mainnet: the datadirs setup.sh made (reth's snapshot, zempo's legacy-import of it)
[ -n "${3:-}" ] || [ "$ds" != mainnet ] || [ "$impl" = tempolang ] || dd=$SD/mainnet/$impl
SB_IMPL_VERSION=$(sb_impl_version "$impl" "$(impl_bin "$impl")")
sb_counts "$SD/$ds"
if [ ! -e "$dd" ]; then sb_emit disk "$impl" "$ds" supported 0 bool; exit 0; fi
b=$(sb_du "$dd"); a=$(sb_du_apparent "$dd")
sb_emit disk "$impl" "$ds" datadir_bytes "$b" B
sb_emit disk "$impl" "$ds" datadir_apparent_bytes "$a" B
# a state-bloat dataset has a few dozen accounts holding every slot: per slot only
[ "${ACCOUNTS:-0}" -lt 1000 ] || sb_emit disk "$impl" "$ds" bytes_per_account "$(sb_div "$b" "$ACCOUNTS" 1)" B
sb_emit disk "$impl" "$ds" bytes_per_slot "$(sb_div "$b" "$SLOTS" 1)" B
if [ "$impl" = reth ]; then
  # tempo db stats: "| Table | Entries | Branch | Leaf | Overflow | Total Size |"
  s=$("$(impl_bin reth)" db --chain "$(impl_chain "$ds")" --datadir "$dd" stats 2> /dev/null | awk -F'|' '
    function sz(v,  n, u) { gsub(/ /, "", v); n = v + 0; u = v; sub(/^[0-9.]+/, "", u)
      return n * (u == "KiB" ? 1024 : u == "MiB" ? 1048576 : u == "GiB" ? 1073741824 : u == "TiB" ? 1099511627776 : 1) }
    { t = $2; gsub(/ /, "", t) }
    t ~ /^(HashedAccounts|HashedStorages|AccountsTrie|StoragesTrie|PlainAccountState|PlainStorageState|Bytecodes)$/ { s += sz($(NF - 1)) }
    END { printf "%d\n", s }')
  sb_emit disk reth "$ds" state_bytes "$s" B
fi
