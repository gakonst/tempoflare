#!/bin/sh
# A live T15 devnet from genesis through the live follower: tempo v1.18.3's
# generate-localnet --hardfork T15 (T14 and T15 active at genesis) with the
# epoch length set to 20, four of its five validators running, captured by
# scripts/node-follow/fetch-live.sh. t15.txt.gz holds the genesis (chainspec
# header, fork schedule from src-tl/node/forks.sh, alloc), the K line and
# blocks 1 through 380 with their finalization certificates. The blocks carry TIP-20
# transfers (legacy and 0x76), plain and contract calls, ConfigurableAccount
# upgradeAccount (one and two owners, one reverting), updateConfig, the
# initial registration of a derived account, txs signed by owner quorums
# (one and two signatures, before and after an update), and an epoch
# boundary every 20 blocks (the T15 DKG outcome check, the CurrentCommittee
# system call). drivers/node_follow.tl built with the full state
# (STATE_FILES=full) must match every block's state root, receipts, bloom,
# gas and certificate. Canaries, each stopping at its first bad block: the
# epoch length as 21, T14 and T15 left unscheduled (T13 rules: 0xAACC is no precompile), one certificate bit flipped.
# usage: tests/node/devnet/run.sh <tlc>        (from the repository root)
# t15b.txt.gz is a second run of the same localnet (blocks 0 through 900):
# sponsored 0x76 txs signed by one- and two-owner quorums, keychain V2 txs
# whose access key is a configurable account (one sponsored), calls into the
# 0xef account shim (empty input, isValidSignature valid and not, a malformed
# signature, onERC721Received, an unknown selector), the fifth (offline)
# validator deactivated at block 308 and a network identity rotation that
# makes the epoch 34 boundary a full DKG, then 0x76 txs with authorization
# lists (a new and an existing authority, the sender itself, a wrong chain, a
# wrong nonce, then a cleared delegation).
# t15c.txt.gz is a third run (blocks 0 through 600): authorization lists
# whose entries are P256 (plain and pre-hashed) and WebAuthn signatures (new
# authorities, a chain-0 entry, then a cleared delegation, a wrong chain and
# a wrong nonce), key authorizations inside 0x76 txs signed by a two-owner
# quorum (a secp256k1 key, one with expiry, limits and call scopes, and a
# configurable account as the delegated key, bound to the account), keychain
# txs signed by those keys and by the delegate's quorum, and Validator Config
# V2 addValidator with an ed25519 signature (then deactivated), plus reverted
# ones: a reused key, a bad signature, an ingress and an egress past 255
# bytes (T14 InvalidIp) and an ingress without a port.
# jl.txt.gz (blocks 0 through 960) is the mixed devnet of
# scripts/mixnet/join-leave.sh: a 6-slot localnet (epoch length 50) with 5
# tempo validators and the full-state tempolang validator, under
# load.sh's TIP-20 transfers and soak.sh faults. Validator Config V2
# deactivates the tempolang validator at block 351 (out of the players at
# the epoch 9 boundary), adds a fresh tempolang key at block 469 (dealt to in
# epoch 10, a player from epoch 11: blocks it proposed and certificates it
# signed), deactivates that one at block 720 and adds another at block 845
# (a player from epoch 18): each reshare changes the players the
# certificates are signed by.
# Compares the output (timings dropped) with tests/node/devnet/expected.txt
# (UPDATE=1 rewrites it). Exits 1 on any difference.
set -eu
TLC=$1
D=tests/node/devnet
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$OUT/follow" > /dev/null
gzip -dc $D/t15.txt.gz > "$OUT/t15.txt"
: > "$OUT/actual"
# run <name> <stop at the first bad block: 0|1> <vector file>
run() {
  { awk '/^B 0 /{exit} {print}' "$3"; echo "Q 1000000 $2"; awk '/^B 0 /{p=1} p' "$3"; } | "$OUT/follow" > "$OUT/log" || echo "exited $?" >> "$OUT/log"
  sed -E 's/ (wall_ms|blocks_per_s_x100|mgas_per_s_x100|import_us_avg|lag_ms_avg|fin_us_avg|fin_us_max)=[0-9]+//g; s/ us=[0-9]+ lag_ms=[0-9]+$//' "$OUT/log" | sed "s|^|$1: |" >> "$OUT/actual"
}
run t15 0 "$OUT/t15.txt"
gzip -dc $D/t15b.txt.gz > "$OUT/t15b.txt"
run t15b 0 "$OUT/t15b.txt"
gzip -dc $D/t15c.txt.gz > "$OUT/t15c.txt"
run t15c 0 "$OUT/t15c.txt"
gzip -dc $D/jl.txt.gz > "$OUT/jl.txt"
run jl 0 "$OUT/jl.txt"
sed 's/^E 20$/E 21/' "$OUT/t15.txt" > "$OUT/e21.txt"
run epoch21 1 "$OUT/e21.txt"
grep -vE '^V (18|19) ' "$OUT/t15.txt" > "$OUT/t13.txt"
run t13 1 "$OUT/t13.txt"
# one bit of block 100's certificate (its last hex digit)
awk '$1 == "Z" && !d { if (++n == 100) { c = substr($2, length($2), 1); $2 = substr($2, 1, length($2) - 1) (c == "0" ? "1" : "0"); d = 1 } } { print }' "$OUT/t15.txt" > "$OUT/fin_bit.txt"
run fin_bit 1 "$OUT/fin_bit.txt"
if [ "${UPDATE:-}" = 1 ]; then cp "$OUT/actual" $D/expected.txt; fi
n=$(grep -c ' summary ' $D/expected.txt || true)
if cmp -s "$OUT/actual" $D/expected.txt; then
  echo "devnet cases=$n diffs=0 ($(grep '^t15: summary' "$OUT/actual" | grep -oE 'blocks=[0-9]+|state_ok=[0-9]+|fin_ok=[0-9]+|dkg_checked=[0-9]+' | tr '\n' ' '))"
else
  diff $D/expected.txt "$OUT/actual" | head -20
  echo "devnet cases=$n diffs=$(diff $D/expected.txt "$OUT/actual" | grep -c '^[<>]')"
  exit 1
fi
