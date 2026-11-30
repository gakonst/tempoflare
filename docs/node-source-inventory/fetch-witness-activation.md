# Proof-fetch source accounting

The proof fetcher converts block data and JSON-RPC account/storage proofs into node input. This change proposes replacing its 64-line shell algorithm, `src-tl/node/fetch_witness.sh`, with a 49-line shell launcher. The launcher hashes inputs, builds or reuses a cached Tempolang executable, then forwards only the RPC endpoint, first block and block count. Trailing public arguments cannot select the executable's test controls.

This is a source-accounting proposal, not a new test receipt or a claim that the port is active. The executable still delegates block fetching to `src-tl/node/fetch.sh` and RPC transport to curl.

## Historical inventory and replacement

The [historical dependency inventory](expanded-runtime/README.md) records known files, dependency edges, coverage categories and unresolved call targets. The [block-fetch overlay](fetch-blocks-activation.json) applies the earlier block-fetch replacement without rewriting that baseline. The new [proof-fetch overlay](fetch-witness-activation.json) similarly authenticates the old script and substitutes its replacement; other baseline records and exclusions remain unchanged.

The block-fetch overlay counts 1488 physical shell lines across 34 known files. Replacing the old 64-line proof script with the entire 49-line launcher gives **1488 - 64 + 49 = 1473 lines**, still across 34 files. Counting the separately configured 14-line compiler wrapper gives 1487 lines across 35 files. Shell launchers remain foreign-language code; moving policy to Tempolang does not erase their lines.

The inventory still contains eleven embedded jq programs, totaling 625 payload bytes, and six groups of unresolved dynamic call targets. Its `closure_proven=false` means the dependency inventory is incomplete. No whole-repository foreign-runtime total is established.

## Authentication and limits

The overlay records fingerprints for the launcher, its ordered eleven-file Tempolang source list and each input file. The old algorithm remains an immutable test reference. The installed launcher matches `src-tl/fetch_witness/bootstrap.sh` byte-for-byte, including its descriptive proposal comment; that comment is not a runtime activation guard.

Finite proof-fetch tests do not establish cryptographic proof validity, complete live-fetch/state-replay/repair composition, universal jq equivalence, every descendant's containment or throughput. Numeric response IDs must be integral and within the supported safe-integer range. Request, batch, job and byte capacities remain enforced by the executable. Its initial block-fetch child has a 300-second deadline.

Before publication, the final repository must pass its registered proof-fetch and block-fetch tests. `tests/node/fetch_blocks/MANIFEST.json` must authenticate the final intended file bytes, and normal CI must retain the existing meter and scorecard ratchets. This overlay does not substitute for those results.
