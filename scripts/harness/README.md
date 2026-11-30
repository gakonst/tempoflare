# scripts/harness: tempolang as a tempo-multi-region-benchmark client

The benchmark harness (tempoxyz/tempo-multi-region-benchmark) runs a client
as `/opt/tempo/bin/tempo` (`tempo-setup` is a link to it). These files make
tempolang one:

- `tempo`: the tempo-compatible CLI front. It maps the harness's flags to
  `sx_validator_full`'s argv and node input, and passes every datadir
  operation through unchanged to the backend.
- `tl-datadir`: the datadir backend, the only code that touches the datadir,
  with the subcommands `store-format`, `init`, `init-from-binary-dump`,
  `regenesis`, `db-state`, `node-input`, `genesis`, `run-dir` and
  `initialized`. v0 (Store Format 1): state lives in memory, and the datadir
  keeps what the node input is built from, under `D/tempolang-v0/`. v2
  (Store Format 3): a disk store under `D/tempolang/`, written by the datadir
  tool (`build-datadir.sh`), which the disk3 node opens. A datadir with
  `D/tempolang/FORMAT` is v2; new datadirs are v2 in a disk3 bundle
  (pack.sh's default) and from the repository, v0 in a STATE_FILES=full
  bundle (the script's header has the details).
- `pack.sh OUT [ELF]`: packs (STATE_FILES=disk3 by default, or full, or xe; STATE_FILES=xe XE_COLD=disk3 packs xe over disk3 as a v2 bundle marked bin/XE_D3, which the front runs with TL_XE=3 TL_XE_SRC=0 TL_V3_PF=4 TL_PAR=0 TL_WARM_BUILD=0 unless set) the front, the backend, genesis.sh, forks.sh and
  the static validator ELF into ONE self-extracting `tempo` file, for upload
  to `s3://.../tempolang/<sha>/tempo`. On first run it unpacks next to itself,
  or else under `$HOME/.cache` or `$TMPDIR`. The host needs bash, coreutils,
  tar, gzip and jq, plus openssl only for show-verification-key.
- `tests/harness/local-net.sh BUNDLE`: a 4-validator network on one host,
  driven only through the bundle with the harness's own invocations.

## Harness invocations

| Harness call (where) | Handling |
|---|---|
| `tempo --version` (run_benchmark.sh zempo_store_format) | Prints `Store Format: $(tl-datadir store-format)`, which is 1 for v0 |
| `tempo-setup regenesis --help` (run_benchmark.sh, validator template) | Help text that names `--sync-validator-config-v2` |
| `tempo node --help` (validator template python) | Exits 0. Leaves out `--consensus.verification-mode` and `--builder.disable-prewarming[=`, so the harness adds neither |
| `tempo init --chain G --datadir D` (snapshot builder, validator when bloat is 0) | `tl-datadir init`: keeps G as the state alloc and the header genesis |
| `tempo init-from-binary-dump --chain G --datadir D DUMP` (snapshot builder) | `tl-datadir init-from-binary-dump`: hard-links DUMP to `D/tempolang-v0/dump`, or copies it when it is on another filesystem. The node input gets `F <dump>` |
| `tempo-setup regenesis --chain G --datadir D --sync-validator-config-v2` (validator) | `tl-datadir regenesis`: the header genesis becomes G and the state stays. The ValidatorConfigV2 account is replaced from G (`--sync-genesis-account A` does the same for any account). Run state (journal, block store) is dropped |
| `tempo-setup -q db --datadir D --chain G state --format json --limit N ADDR` (validator) | `tl-datadir db-state`: `{account, address, storage:[{key,value}]}` with nonzero slots only, as zempo prints it. Writes nothing (it runs as root) |
| `tempo consensus show-verification-key --private-key F` (valscope_targets.sh) | Prints `public key: 0x…`, the ed25519 public key, using openssl |
| `tempo node $TEMPO_ARGS …` (tempo-node-launcher, systemd, KillSignal=SIGINT) | Builds the node input and `exec`s `sx_validator_full`, so the validator is MainPID |

## node flag mapping

| Flag | Becomes |
|---|---|
| `--consensus.signing-key F` | SK argument (`0x` plus 64 hex digits, as the harness writes it) |
| `--consensus.signing-share F` | SHARE argument (`-` when the file is missing) |
| `--consensus.listen-address A:P` | PORT argument |
| `--consensus.metrics-address A:P` | `Y A:P` |
| `--http --http.addr A --http.port P` | `H P <ring> A` |
| `--ws --ws.port P` | `J P` when P differs from the HTTP port |
| `--metrics A:P` | `X A:P` |
| `--faucet.enabled` with `--faucet.private-key K --faucet.amount N --faucet.address T…` | `Q K N T…` |
| `--datadir D` | `tl-datadir node-input` (the genesis.sh lines, synced accounts replaced, then `F <dump>`) and `tl-datadir genesis` (GENESIS argument) |
| `--chain` | Logged. The node starts from the datadir's genesis |
| `--tl.*` / `TL_*` | tempolang knobs: gossip (`G *` by default), spec, build-ms, block-ms, recw, stream, overlap, vxlog, rpc-ring, timeout-ms, fetch-ms, alone-ms, verbose, dry-run |
| any other flag | Logged once and ignored |

Peers come from the ValidatorConfigV2 account in the state, which regenesis
syncs from the run genesis. The consensus listener binds 0.0.0.0.
