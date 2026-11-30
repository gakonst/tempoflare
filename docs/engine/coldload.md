# The cold-heavy load (WORKLOAD=cold)

docs/ENGINE.md section 2: the scoreboard load (txgen's tip20 preset) is hot, so
the store is also measured on a load whose reads miss: senders and recipients
drawn from the bloat holders. This is that load, as a knob of the existing
harness, so Rust tempo and tempolang get the same transaction stream.

    WORKLOAD=cold sh scripts/storage/load.sh <impl> <dataset>          # one impl
    WORKLOAD=cold sh scripts/storage/stage100.sh load reth tempolang@disk3
    WORKLOAD=cold sh scripts/storage/buildbench.sh tempolang@disk3 bloat10gf

WORKLOAD=hot (the default) is the scoreboard load, unchanged. WORKLOAD=cold
writes its metrics as axes coldload, coldload_cold and coldload_warm (and
coldbuild for buildbench.sh), so they never mix with the hot rows, and
stage100.sh records it done apart (load-coldload).

## What it changes

- **Recipients:** uniform over the dump's unsignable holders, holder indices
  [SIGNABLE, HOLDERS): ~41.9M at 10 GiB, ~419M at 100 GiB, each holding a
  balance of all four tokens. A transfer of token t to holder j reads and
  writes balances[j] of t, a slot the dump wrote, and reads j's TIP-403
  receive policy, a slot nobody wrote. Rendered as a txgen spec overlay (the
  preset's own spec included, recipient args replaced by a fast address pool,
  same file name so the pipeline keys on the same preset):

        address_pools:
          bloat_holders:
            fast: { seed: <generate-state-bloat's mnemonic>, range: [SIGNABLE, HOLDERS] }
        templates:
          tip20_transfer:
            call: { args: [ { address_pool: { pool: bloat_holders, select: random } }, 1 ] }

- **Senders:** LOAD_ACCOUNTS (default SIGNABLE / 2: 5,000) of the signable
  holders per phase, cold [0, L), warm [L, 2L), as the hot load's 1,000.
- **HOLDERS is read from the dump** (scripts/storage/holders.py): its
  TIP-20 blocks' pair counts less totalSupply, and the balance slots of 15
  holders at and past SIGNABLE recomputed and compared with the dump's pairs
  at those holders' positions in every token. A dump made with another
  --signable-count or mnemonic fails the load before the node starts.
  bloat1gf here: HOLDERS=4194302, the tool's "Accounts per token: 4194302";
  SIGNABLE 9999 is refused (holder 9999 is a BIP-32 one).
- **The phase is measured from its first transfer** (load_sum.py
  LOAD_TRIM_IDLE=1): txgen derives each sender's key before sending (~2 ms
  apiece with stock txgen: ~10 s of empty blocks for 5,000), which would
  otherwise count in the span.

## Why recipients, and why senders only so far

What txgen and generate-state-bloat allow (tempo/v1.19.0, txgen ca43732):

- generate-state-bloat (crates/state-bloat/src/generate.rs) gives holder i,
  for i in [0, accounts_per_token) (:140), a balance of every --token (:229).
  Holders below --signable-count (:83-84, default 10,000) are BIP-32 children
  m/44'/60'/0'/0/i of --mnemonic (:48, txgen's test mnemonic) (:218); the rest
  are derive_address_fast(keccak256(mnemonic), i) (:175, :227, :307): the
  last 20 bytes of keccak256(seed || u64be(i)). Nobody holds their keys, but
  anyone can name them. The dump stores only slot hashes, not addresses.
- txgen has a destination-only "fast" address pool with exactly that
  derivation (txgen-core/src/accounts.rs:391; its test
  test_fast_address_pool_matches_state_bloat_derivation, :596, fixes holder
  10,000 = 0x8dd0...5683). It derives lazily, so a range of 419M costs nothing.
  Verified here: txgen generate over a 100-holder range sends 3,000 transfers
  to exactly those 100 holders as holders.py derives them, which match the
  real dump.
- tempo's own scenario recipient=existing (contrib/bench/txgen/presets/tip20/
  recipient-existing.yml) uses that pool, but through load.sh its range is
  wrong: helpers.nu:594-610 sizes it from --bloat-mib, and load.sh passes the
  dump file's size, which includes the nonce ring (+384 MB: 1,390 for
  bloat1gf's 1,024 MiB), so ~26% of its recipients would not be holders; and
  it starts at 10,000 (:92) whatever the dataset's --signable-count. Hence the
  overlay above.
- Senders: txgen signs only from mnemonic pools, and derives each signer with
  a full BIP-39 seed (PBKDF2) per index (accounts.rs:242-245, :381-382):
  ~2.2 ms each here, serially, twice per phase (the pipeline's setup and main
  generate). It also reads every sender's nonce (eth_getTransactionCount,
  txgen-cli generate.rs:806-843, 32 at a time) before generating, even for
  expiring nonces (txgen-tempo lib.rs:715, :737), which warms the senders'
  accounts. And only SIGNABLE holders are funded and signable: 10,000 in
  every dataset made so far. So stock tooling caps senders at ~5,000 a phase.

## Cold senders (optional: a dataset and a txgen patch)

- **Dataset:** SIGNABLE=1000000 SIZE_MIB=10240 BLOAT_BALANCE=16777215
  scripts/storage/setup.sh bloat10gfs (generate-state-bloat --signable-count;
  counts keeps SIGNABLE, which load.sh reads). Same size and layout; its first
  1M holders are signable (and are no longer recipients). Needs its own
  import for each implementation.
- **txgen:** scripts/storage/txgen-fast-signers.patch (on ca43732;
  TXGEN_PATCH=scripts/storage/txgen-fast-signers.patch for stage100.sh prep,
  with no txgen-tempo in $SD/bin yet): a pool's signers derive from one
  parent key, in parallel (same keys: its test compares with
  MnemonicBuilder at 5 indices and over a range, and generate's sender
  sequence for 5,000 senders is identical to stock's), and an expiring-nonce-
  only spec skips the per-account nonce reads. Here (5 vCPU, shared):
  5,000 senders 0.33 s (stock ~11 s), 100,000 3.7 s, 1,000,000 37.6 s.
- Then WORKLOAD=cold LOAD_ACCOUNTS=500000 on bloat10gfs: every sender's
  first transfer reads a cold account and cold balances.

## What fraction of reads is cold

Per transfer, the distinct keys read (docs/ENGINE.md section 2): the sender
account, the payer's pathUSD balance, the sender's token balance (3 in 4: the
same slot when the token is pathUSD), the recipient's token balance, the
recipient's receive policy, and the expiring-nonce seen[new], ring[ptr] and
seen[old]: ~7.75. First touches in a phase (calc):

| | hot (tip20) | WORKLOAD=cold | + cold senders (S senders, T transfers) |
|---|---|---|---|
| nonce: seen[new] (absent), ring[ptr], seen[old] (the dump's ring until it wraps at 3M) | 3 | 3 | 3 |
| recipient balance (a dump slot) | ~0 (1,000 users) | ~1: 4 x (HOLDERS - SIGNABLE) = 167.7M slots at 10 GiB, 1.68B at 100 GiB; 2.25M transfers repeat < 1.4% | ~1 |
| recipient receive policy (absent) | ~0 | ~1 | ~1 |
| sender account and balances (2.75) | ~0 | ~0 after the first ~25k keys (5,000 senders) | 2.75 x S(1 - e^(-T/S))/T: 0.66 at S = 1M, T = 900k |
| **first touches / ~7.75 keys** | **3 (39%)** | **5 (65%)** | **~6.8 (88%)** |
| of the 4.75 balance, account and policy keys | 0% | 42% | ~80% |

disk3 keeps the nonce ring resident (node/state_disk3_hot.tl), so for its
store the hot load misses ~0 dump records per transfer and this one ~1 (the
recipient's balance) plus ~1 absent key (the receive policy) beyond
seen[new]. Whether a first touch is a device read depends on the page cache:
with COLD=1 (cache dropped) and MEM_CAP=24G, bloat10gf's store mostly fits
(store_structures.md: 6.91 GB for disk2) and the reads are first-page
misses only; at 100 GiB under the cap most are device reads (store_structures
section 6: ~0.84 per transfer). load.sh's read_b_per_tx is the measure.

## Smoke on the hosted Hand (not a performance result)

bloat1gf (SIZE_MIB=1024, BLOAT_BALANCE=16777215, tempo-xtask v1.19.0 built
here), COLD=0, no MEM_CAP, DURATION=20, TPS=3000, stock txgen ca43732, N=1:

- reth 1.19.0: coldload_cold 48,243 transfers, 2,771 tx/s, funding_failures
  0; coldload_warm 49,032, 2,781 tx/s. (Offered 3,000: txgen-bound here.)
- tempolang@disk3 (the 3c602d5 bundle, TL_SPLITVAL and TL_V3_PF unset):
  coldload_cold 35,583 transfers, 1,806 tx/s; coldload_warm 17,495,
  814 tx/s (this Hand's 5 vCPU were shared with gate runs); funding_failures
  0 in both. Both nodes took the same stream and ran to the end; the rates
  say nothing about either.
