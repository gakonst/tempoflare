# TIP-403 counter regression

TIP-20 is Tempo's token contract interface. Its policy setter assigns a transfer
policy ID to a token. TIP-403 is the transfer-policy registry; its counter is the
next unused policy ID. This test replaces the setter's handwritten counter read
with an entry point emitted by `gen0`, the checked-source code generator.

The baseline is the version with the handwritten read; the candidate is the
checkout containing its generated replacement. The runner builds each version
using all production sources of the full-state
follower (the node that executes and verifies blocks), the `seed/tlc` compiler,
and this directory's `driver.tl`. The driver exercises the real precompile call
path rather than a replacement counter model.

The driver makes 698 calls across the T8, T9, T11 and T13 protocol hardfork rules. It covers policy IDs,
clean and dirty counter words, authorization order, cold and warm reads,
gas boundaries, repeated calls, event emission and journal rollback. Both
transcripts must match byte-for-byte, including status, return data, gas, logs,
persistent and transient storage, and account metadata remaining after each call and any rollback. Independent
assertions require successful policy changes as well as exact invalid-policy
reverts; an all-revert implementation cannot pass.

## Run

From the candidate repository root, choose two new absolute paths outside the
checkout: `B` for a clean baseline worktree and `OUT` for retained test evidence.
The baseline is pinned to tempoxyz/tempolang PR 656, immediately before the counter change.
`TIP403_COUNTER_RUN=1` explicitly enables the otherwise-disabled heavy runner.

```sh
C=$PWD
B=/absolute/path/counter-baseline
OUT=/absolute/path/counter-results
git worktree add --detach "$B" 9b29e3b124db5ae00bfbd1d2c2cfc12cf18de098
TIP403_COUNTER_RUN=1 sh tests/node/tip403_counter_native/run.sh \
  "$C/seed/tlc" "$B" "$C" "$OUT"
```

The runner requires Linux and `timeout`, refuses existing evidence, and allows
420 seconds overall, with separate build and execution limits. It preserves
compiler-wrapper settings and disables remote builds. Allocate sufficient
resources and serialize it with other heavy work; the runner itself does not
reserve a machine or enforce a memory quota. A timeout or partial transcript is
not a pass. It never updates reference files.

## Semantic limit

Here `pid` is the requested policy ID and `low64` extracts the lowest 64 bits
of the stored 256-bit word. A dirty word has nonzero higher bits.
The old handwritten helper returns `max(low64(counter), 2)`; the generated getter returns
`low64(max(counter, 2))`. These differ for dirty high limbs with low64 values of
0 or 1. They are equivalent only at this caller: after establishing `pid >= 2`, it
rejects when `pid >= counter_result`. For these dirty words, the old result
is 2 and the new result is 0 or 1, so both reject every eligible `pid`.
Keep the `pid >= 2` outer guard and check the counter read's error before consuming its result.
This finite regression is not exhaustive equivalence or transaction-admission
proof.
