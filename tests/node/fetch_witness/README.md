# Finite proof-fetch tests

The proof fetcher converts RPC account/storage proofs into node-input witness lines. From the repository root, select an existing Tempolang compiler accepting source bytes on stdin: its `build0` mode emits an executable, and its `check0` mode checks memory-safety obligations and a new output directory outside the worktree:

```sh
sh tests/node/fetch_witness/run.sh --compiler "$PWD/seed/tlc" \
  --out "$PWD/../proof-witness-ci" --phase all
```

The gate builds the executable from `src-tl/fetch_witness/sources.list`. Compiler `check0` checks that eleven-file program and a separate six-file program containing the checked kernels and their test driver. The gate builds/runs the driver and executes 34 native cases, including 20 comparisons with `reference.sh`, the preserved old shell algorithm. It rejects missing or nonzero checker summaries, changed build inputs, required TERM/KILL cleanup signals and surviving test-owned processes. `model_test.py`, `checked_test.py` and `numeric_model.py` are Python models/source checks, not native evidence.

The installed `src-tl/node/fetch_witness.sh` launcher forwards only RPC endpoint, first block and count to the executable. Options selecting mock tools or shortened retries are for direct-executable offline tests, not the public script API. Numeric response IDs are bounded safe integers; mathematically fractional IDs that jq may round are deliberately rejected.

This gate does not exercise cache invalidation or composition with the real block fetcher. It establishes neither cryptographic proof validity, whole-node correctness, universal jq equivalence nor throughput. See the [source-accounting overlay](../../../docs/node-source-inventory/fetch-witness-activation.md) for retained shell dependencies and unresolved inventory coverage.
