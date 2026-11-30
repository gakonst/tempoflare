# Witness-fix Tempolang orchestration

Witness-fix repairs missing state witnesses (account/storage proof data) while
preparing node input. Tempolang is this repository's implementation language.
The dedicated witness process below is the executable launched by the shell.

`src-tl/node/fetch_witness_fix.sh` is a 43-line build/cache/exec boundary for a
separate Tempolang executable assembled from 15 inputs. It replaces the
145-line shell implementation, preserved verbatim as test-only `reference.sh`.
`tests/node/witness_fix/bootstrap.proposed.sh` is a byte-for-byte test copy
of the canonical entrypoint, `src-tl/node/fetch_witness_fix.sh`. That entrypoint
bootstraps execution by building a cached executable only when it is missing,
then replacing the shell process with it. Python is used only
in tests, not in the production runtime.

## Reproduction

Static source/model controls, without a compiler or native execution:

```sh
python3 -B tests/node/witness_fix/run.py --static
python3 -B tests/node/witness_fix/build_contract_test.py
python3 -B tests/node/witness_fix/bounded_test.py
python3 -B tests/node/witness_fix/policy_test.py
python3 -B tests/node/witness_fix/need_table_test.py
```

Run the native CI gate from the repository root:

```sh
sh tests/node/witness_fix/run.sh seed/tlc
# To retain evidence, choose a new absolute directory outside the worktree:
python3 -B tests/node/witness_fix/ci.py --compiler seed/tlc --out /outside/tree/NEW
```

On Pyramid, local native execution requires the exclusive resource lane and its
outer supervisor; CI runs under the job owner. `scripts/test.sh` selects this
suite with `GROUP=node ONLY=node/witness_fix` in node shard 3/3.

The gate retains all 54 model tests and the original 40 native plus 24 malformed
command-line cases through each of three paths: direct execution of a newly
compiled ELF, canonical stdin bootstrap, and canonical file-list bootstrap.
ELF is the Linux executable format. Both bootstraps use fresh paths containing
spaces and literal shell syntax. Cold/warm calls must produce matching output
and RPC requests without replacing the cached executable or leaking build
temporaries. The file-list path uses the existing quoted
`tests/spf/tlc.sh` frontend and real `scripts/build0.sh`/seed compiler.
Stdin mode sends framed source bytes to the compiler on standard input;
file-list mode passes source paths to its frontend. The inherited
`SHIPPY_REMOTE`, `CARGO_BUILD_RUSTC_WRAPPER` and `RUSTC_WRAPPER` settings select
external build services/wrappers and may contain credentials. Their bytes and
set-versus-unset state are preserved and never logged.

`ci.py` gives its worker 1200 seconds and owns compiler/fixture descendants
through the existing `build.py` owner. Per-command limits remain active.
SIGKILL or host failure still needs the CI job or outer supervisor. Evidence
includes input hashes, compiler/executable identities, logs and cleanup
receipts. `run.sh` removes temporary evidence on exit and prints bounded failure
logs; use `ci.py` directly to retain the full evidence.

## Same-group descendant completion

A first combined-tree run failed the held-pipe fixture: the process signaled a
tool group but waited only for its leader. The unchanged strict test owner
observed a remaining descendant and rejected the run. That failed run remains
separate evidence, not a passing sample.

The dedicated witness process now enables Linux child-subreaper adoption before
launching tools. It reserves the leader until the single group termination,
reaps that leader, then drains adopted same-group children with nonblocking
waits until ECHILD (no children remain). The drain has a monotonic deadline and
fails on other errors. It sends no further group signal after releasing the
leader's identity. This covers the same-group inherited-pipe fixture, not tools
that escape into another process group/session.

In addition to the original cases, CI repeats held-pipe rejection four times
per execution path. Every case must preserve input files and require no
external cleanup signals; canonical cases also retain cache-identity checks.

The repaired combined-tree gate passed locally on November 18, 2026 PST:
54 models, all three original native/CLI suites, 12 extra lifecycle cases, both
real cold/warm compiler interfaces, and the unchanged global meter/scorecard.
The exclusive supervisor verified resource limits and signal-free release.
Publication and main-branch CI are separate gates; local acceptance is not a
merge or deployment claim. The broader earlier bootstrap matrix additionally
tested source invalidation and real compiler rejection/retry; the committed CI
gate does not claim to reproduce that whole external matrix.

## Proof and accounting scope

Bounded byte/policy kernels carry explicit owned lengths. Legacy adapters still
own JSON/argv provenance, process/RPC orchestration and file installation. The
need table stores requested missing-witness items as up to 4096 fixed-size
136-byte records and sorts whole records.
These finite tests are not exhaustive equivalence, memory proof, live-RPC
acceptance or a performance claim. No compiler seed, trusted contract, meter
floor or scorecard limit is relaxed.

The base is landed Mixnet commit `c07e4ca7aef2333e762429b99418c01a73ab8080`;
its dispatcher and inventory entries are preserved. The runtime shell/recipe
ledger changes from 730 to 628 physical lines across the same 16 files. This
foreign-language count is separate from unchecked Tempolang spans and excludes
the preserved test-only shell and Python fixtures.
