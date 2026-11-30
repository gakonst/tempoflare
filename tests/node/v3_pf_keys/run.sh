#!/bin/sh
# disk3's admission-side key derivation (src-tl/node/state_disk3_pf.tl)
# against the reads the executor makes: the offline builder
# (scripts/node-build/bench.sh) builds blocks of txgen's tip20 preset
# (0x76 TIP-20 transfers on expiring nonces, pathUSD fees) with its state
# front replaced by src-tl/tests/v3pf_trace_state.tl, which prints every
# state read (an exec-table miss: what disk3 reads from its record table or
# the store) with the transaction it belongs to, and the keys the
# derivation gives for that transaction from the fields admission holds.
# Checked: every read a transaction makes is a key derived for it or for a
# transaction before it in the block (the executor's tables hold those), or
# a block constant (the same key read in every block: config, the fee
# manager, the nonce ring pointer, precompile accounts), or the nonce ring
# (ring[ptr] and the evicted hash's seen entry, derived per block from the
# ring pointer, v3k_ring). Prints the hit rate; fails on any other read
# (two block-start reads a block may stay underived: data-dependent ones).
# Usage: sh tests/node/v3_pf_keys/run.sh   env: ACCOUNTS (default 1500),
# BLOCKS (default 4), TLC (default tests/crypto/tlc.sh)
set -u
cd "$(dirname "$0")/../../.."
T=${TMPDIR:-/tmp}/tl-v3pfkeys.$$
mkdir -p "$T"
[ -n "${KEEP:-}" ] || trap 'rm -rf "$T"' EXIT
export STATE_API="src-tl/store/pages.tl src-tl/node/state_disk3_pf.tl src-tl/node/state_disk3_pftx.tl src-tl/tests/v3pf_trace_state.tl"
W="$T/w" ACCOUNTS=${ACCOUNTS:-1500} PER=2 FEED=1000 BLOCKS=${BLOCKS:-4} MIX="0 0 0 0 1" VALID=25 SIGNERS=${SIGNERS:-4} \
  sh scripts/node-build/bench.sh > "$T/bench" 2>&1 || { echo "v3_pf_keys: bench failed: $(tail -n 3 "$T/bench")"; exit 1; }
out="$T/w/out"
grep -q '^PFR ' "$out" || { echo "v3_pf_keys: FAIL: no reads traced ($(tail -n 2 "$T/bench" | tr '\n' ' '))"; exit 1; }
# the prefetch's expiring nonce hash (v3k_exph, made at node/import.tl's
# seam before the block runs) is the handler's for every transaction
pe1=$(grep -c '^PFE [0-9]* 1$' "$out" || :); pe0=$(grep -c '^PFE [0-9]* 0$' "$out" || :)
if [ "$pe1" -gt 0 ] && [ "$pe0" = 0 ]; then echo "v3_pf_keys: expiring nonce hashes from the seam alike: $pe1"
else echo "v3_pf_keys: FAIL: expiring nonce hashes from the seam: $pe1 alike, $pe0 not"; exit 1; fi
# E (existence), C (config commitment) and H (non-empty storage) reads are
# answered by the account's record: they count as its key. A block's reads
# after its last transaction and before the next block (the builder's
# selection of the next block: seen[] checks, fee balances) are judged
# against the next block's derived keys.
awk '
function norm(c) { return (c == "E" || c == "C" || c == "H") ? "A" : c }
function judge(final,   i, k, t, n2) {
  n2 = 0
  for (i = 1; i <= nr; i++) {
    k = rk[i]; t = rt[i]
    if ((k in first) && (first[k] <= t || t == 0)) { if (t > 0 && !carry[i]) hit++; else prehit++; continue }
    if (t > 0 && (k in first)) { late++; continue }
    if (!final && !carry[i]) { n2++; ck[n2] = k; ct[n2] = 0; continue }
    split(k, f, " ")
    if (carry[i]) { csel++ } else if (t <= tx0 + 1) { once++; ok1[k]++ } else { other++; nm[k]++ }
  }
  nr = 0; delete first; delete carry
  for (i = 1; i <= n2; i++) { nr++; rk[nr] = ck[i]; rt[nr] = 0; carry[nr] = 1; sel++ }
}
$1 == "PFB" { if (blk) judge(0); blk++; tx0 = last; next }
$1 == "PFK" { k = $3 " " $4 " " $5; if (!(k in first)) first[k] = $2 + 0; next }
$1 == "PFR" { nr++; rk[nr] = norm($3) " " $4 " " $5; t = $2 + 0; rt[nr] = t; last = t > last ? t : last
  if (t > 0 && !carry[nr]) tot++; else pre++
  next }
END {
  judge(1)
  n = 0
  for (k in nm) { n++; if (n <= 12) print "v3_pf_keys: underived read " k " (" nm[k] " times)" }
  for (k in ok1) print "v3_pf_keys: underived block-start read " k
  printf "v3_pf_keys blocks=%d tx_reads=%d derived=%d (%.2f%%) block_start_underived=%d later_tx=%d other=%d selection_reads=%d derived=%d (next block %d) unmatched=%d\n", blk, tot - sel, hit, tot - sel ? 100 * hit / (tot - sel) : 0, once, late, other, pre, prehit, sel, csel
  # a block-start constant the derivation cannot name without a second
  # read (TIP-403 record of the token policy) is allowed, two a block
  exit (other + late > 0 || once + csel > 2 * blk)
}' "$out"
