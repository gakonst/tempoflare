# Mixnet follower orchestration in TL (locally validated candidate)


TL means Tempolang. A follower replays blocks from RPC endpoints. This port
replaces the shell orchestration around it, not the node's consensus algorithm.
A snapshot is a saved follower state; the follower signals rejection with exit
status 9, and the orchestrator removes it before rebuilding from genesis.

Compiler interfaces: `TL0C` accepts framed source bytes on standard input for
`build0` (compile) and `check0` (prove safety obligations); `TLC` instead accepts
source filenames for building the `node_follow` follower executable. `@total`
requires all local safety obligations discharged; `@span(pointer, length)`
names a genuinely mapped byte extent, not permission to invent memory ownership.
Unproven sites are remaining safety obligations; raw sites are unchecked
low-level operations. `@trusted` contracts are assumed, not proved. The global
meter counts checked/trusted/legacy function-line spans across runtime sources;
its ratchet rejects a checked share below 34.9% or changed trusted contracts.

Environment/stream names: `PRE=0` disables fetching block prestate, `EPOCH`
passes the genesis epoch length, `P` configures snapshot output and cadence,
and `U` requests loading a snapshot. Exit statuses 64 and 74 indicate invalid
input and I/O failure. A new “root GO” below means explicit authorization by
the validation owner plus external resource/descendant supervision, not just
running as the Unix root user.

The stable entry point remains `scripts/mixnet/tl-follow.sh GENESIS RPCS [COUNT]`.
The original 76-line shell policy is preserved byte-for-byte in
`tests/mixnet/follow/reference.sh`, solely as the test oracle. Production
has no shell fallback: the entry point hashes the actual compiler bytes,
build scripts, and every source in its seven-file translation unit, builds
into a private temporary directory, then atomically installs the content-keyed
executable. `TL0C` is the raw stdin-build0 compiler. `TLC` is independently the
unchanged file-list compiler for building `node_follow`; do not conflate them.
Caller cwd, argument boundaries, and inherited helper environment survive.

`src-tl/mixnet_follow/follow.tl` owns RPC selection (600 full rounds, 599
one-second pauses on exhaustion), snapshot resume, rejection/rebuild, and
continuous restart. `process.tl` is a deliberately small Linux adapter over
existing `rt.tl`/`sys.tl`; it does not copy the launcher supervisor or the live
fetcher's full runtime. It streams a genesis producer and fetch helper into a
concurrently running follower, returns the follower's status (not pipefail),
removes a rejected snapshot on status 9 even for finite COUNT, and retries a
cleanly ended infinite stream after five seconds. `PRE=0`, `EPOCH`, `TLC`,
`STATE_FILES=full` in the build child, and snapshot P/U records are retained.
Genesis generation, jq JSON projection, curl HTTP, the follower build, and
fetch-live remain explicit external helpers. This port does not claim those
helpers became TL, nor that a follower finalization proof was newly checked.

## Checked-span scope and provenance

`checked.tl` contains the actual RPC delimiter scanning, newline trimming,
little-endian snapshot-height decoding/overflow rejection, chunk-safe
`grep -v '^G '` transducer, and exit/restart decision. The transducer consumes
at most 65536 owned input bytes and at most 65537 owned output bytes; it
preserves a pending initial G across reads. These functions have `@total`
and actual caller-owned `@span` contracts, not fabricated whole-arena spans.

The build links the entire canonical `src-tl/fetch_live/bytes.tl` module
exactly once, at the same repository path as the fetcher and launcher. There
is no `mixnet_follow/bytes.tl` fork. The module itself declares `FL_STR` (and
its other bounds) once; `MF_CAP` aliases `FL_STR`. Source file SHA256:
`36ed05e072937a8a465a832af83b881d0fee9ebe79f417ebb76a4a02cb3e5202`.
The exact 202-line module was transferred from the fetch publication worktree,
including the checked prefix and both extended helpers, not reconstructed
from the five functions this port calls. Its first 175 lines are byte-identical
to the previously captured shared module; that older module must not replace
the extension when integrating the launcher or mixnet lane. This shared source originated in fetch PR
https://github.com/tempoxyz/tempolang/pull/661 and is retained on the landed
c6 base through PR663, not a second implementation. Future revisions must
reconcile this same path/hash, not introduce a fork.
No new `@trusted` annotation, trust-table entry, meter exemption, blanket
classification change, or ratchet adjustment is introduced. Allocation,
unknown C-string length discovery, envp/argv provenance, and OS effects remain
explicit legacy obligations. Annotations and mock tests are not check0 evidence.

The historical transfer worktree started at the frozen main snapshot
`94376129e5d4ae5729ae25fd2e843f663b33bb4f` on branch
`feat/mixnet-follow-tempo-20261118`. Only the mixnet-owned files and the
extended canonical byte module were copied from the original detached
`7ec6722683abf6713ae9e2ebe0042969d86c3b5b` worktree. That original is
preserved; its old DEX candidate, seed and unrelated changes were not
transferred. Live main/PR state was not checked. The local native gate passed
on this frozen main-943 candidate; this is not a current-main integration
acceptance claim. Future integrations must rerun the unchanged actual meter
on their frozen source; do not lower the threshold or pad source to pass it.

## Deployment limits

- Linux x86-64 with `/proc/self/environ`, `/usr/bin/env`, jq, curl, sleep,
  dirname, mkdir, and the existing helper scripts. Standard fds 0/1/2 must be
  open. `sys.tl`'s existing pipe/wait and signal semantics are reused, not
  claimed hardened by this port. Stop the *whole caller process group*, as
  for the shell pipeline; there is no new private child supervisor here.
- Strings are below 1 MiB; CLI arguments retain `sys_argv`'s 4095-byte limit;
  inherited environment below 1 MiB and at most 8192 entries; jq scalar
  projection below 65536 bytes; argv below 128 entries. The orchestration
  pool is 16 MiB and reclaims per-restart allocations. Genesis is streamed,
  not bounded by the pool size. Loops have explicit large fuel bounds.
- RPC tokens use commas, space, tab, and LF. Literal URL tokens are supported;
  accidental shell globbing and `echo` escape/option interpretation are not.
  Do not rely on exported shell scratch variables G/R/RPCS/COUNT/NEXT/RPC/
  n/u/st; this implementation does not emulate their accidental side effects.
  Existing exported MIXNET/BIN/SNAP/SNAP_EVERY retain assignment behavior.
- Missing/empty snapshots start from genesis. A nonempty file must expose a
  complete 24-byte header and height at most 9223372036854775806. Truncated,
  unreadable-after-open, or overflowing headers fail closed (64/74), rather
  than reproducing `od`/shell-arithmetic accidents. Authentication remains
  the follower's job; a rejected snapshot still triggers removal/rebuild.
- No deployment/activation, production RPC, network fetch, or benchmark has
  been performed for this candidate. Results below distinguish historical main-943
  acceptance from the later c6 composition; neither is live-main deployment
  or performance evidence.

## Tests and bounded native command

Static/mock-only checks (no TL compiler or native executable):

```sh
python3 tests/mixnet/follow/bootstrap_contract.py
python3 tests/mixnet/follow/differential.py --self-test
python3 tests/mixnet/follow/check_receipt.py --self-test
```

The bootstrap mock validates exact seven-source order and the existing
`build0` stdin framing (`file bytes + LF + FS`), cold/warm/content-key cache
behavior (each source, including the canonical module, invalidates the key),
caller cwd, literal argv/TLC, and refusal to cache a failed build. Static
composition checks require the same canonical module once in production and
edge TUs, unique helper definitions, and exactly one `FL_STR` declaration.
Its output is deliberately a shell sentinel, never represented as an ELF.
The reference-only controls exercise genesis filtering across 64 KiB,
failover/whitespace/retry/exhaustion, snapshot resume/zero/empty/rejection,
finite/default/infinite counts, follower and ignored producer failures,
empty SNAP_EVERY default, and missing follower build success/failure.

Root ran the following bounded native gate once inside the existing
*sole-heavy resource supervisor*. Any rerun requires a new explicit root GO:

```sh
MF_ROOT_GO=1 timeout --signal=TERM --kill-after=5s 180s \
  /bin/sh tests/mixnet/follow/native-gate.sh \
  "$PWD/seed/tlc" "$PWD/target/mixnet-follow-gate"
```

The local guarded entry delegates to `tests/mixnet/follow/run.sh`, the same
body used by the default node CI adapter. The body frames the exact
production and edge TUs, calls actual raw-compiler
`check0` first (requires one summary with zero violations, no violation rows,
and exactly one row with zero unproven/raw sites for each of 15 shared helpers
and 21 mixnet kernels; the edge TU also requires its main row). The gate
rejects malformed or duplicate function rows and any scoped trusted helper.
It builds the actual
production ELF via the production build script, builds/runs 63 TL edge
assertions, then compares seventeen bounded offline shell/TL fixtures. The
native differential requires ELF magic and never builds implicitly. Finally
it runs the actual global meter unchanged and hashes the compiler/TUs/ELFs.
Future source integrations require a fresh run on their exact composition.
Inspect check0 diagnostics and supervise resources and descendant cleanup
externally; scoped kernel discharge is not a whole-port proof.


## Historical main-943 readiness and local acceptance

The original authoring worktree preserves earlier receipts under
`.mixnet-follow-static/`; those remain historical mock-only evidence, not a
compiler result for the amended source. The new receipt-parser self-test
uses synthetic text only. The canonical-source update adds no mixnet policy
change. Static review found a certain checker blocker: `mf_trim` reassigned
its `@span` length parameter, which the region checker rejects (violation 60).
It now keeps the owned extent immutable and trims with a separate bounded
cursor, following the canonical trim kernel. Four extra TL assertions cover
empty/all-LF/non-LF/maximum-length inputs. The repaired source is included
in the local checker and native acceptance below; this does not extend
checked-kernel guarantees to legacy process and OS behavior.

The local receipt `artifacts/mixnet-main943-native-v1/` (outside the
repository) records PASS: both check0 summaries have zero violations; all
22 scoped production helper rows and 23 scoped edge rows have zero
unproven/raw sites. The whole production TU still reports 125 unproven
and 11 raw sites; the edge TU reports 3 unproven and 4 raw sites outside
the required scope. Actual production and edge ELF builds, all twenty-four
TL assertions, all seventeen offline shell-vs-ELF fixtures, and the unchanged
actual meter passed (checked 34.9% at the 34.9% floor, trusted table current).
The source-unchanged receipt covers 3973 paths, and root independently
confirmed descendant cleanup and lease release. That receipt predates the later c6 owned-span recovery below. Its runtime
source and test identity must not be substituted for the accepted c6 bytes.

The parity fixtures use external stubs, not a live node/RPC. They do not
exercise signal-driven shutdown, early consumer rejection while a producer
is blocked, syscall-failure injection, EAGAIN/short I/O, malformed snapshot
native rejection, or all possible genesis chunk splits. Existing `sys_wait`
can also report zero on non-EINTR wait errors; this port does not harden it.
The snapshot path is expected to be a regular file (opening a FIFO can
block); inherited `/proc`/ABI semantics remain outside checked kernels.
These are retained risks, not claims of full equivalence or process safety.
The default `scripts/test.sh` node-group dispatcher now includes
`mixnet_follow` explicitly in shard 2/3 and passes the raw `$TL0C` compiler,
not the file-list wrapper. Its thin `tests/node/mixnet_follow/run.sh` adapter
runs the shared test body with a 180-second timeout and temporary outputs.
It does not set or bypass `MF_ROOT_GO`: only the local entry has that guard.
The local native gate is not a remote CI execution result. No new controller,
lease, scheduler or supervisor is added.


## C6 owned-span recovery — local native and offline seam accepted

The current composition starts from landed PR663 at
`c6d6d298e917a45e29d803f849842f2135cb6015`, retaining the original PR664 port
and adding bounded owned-arena policy. All nine new arena helpers have production
callers. Direct KEY=VALUE construction removes a temporary allocation, and two
one-caller forwarding functions disappear. Unknown argv/literal C-string
discovery and Linux process provenance remain legacy. Shared byte/launcher/
fetch/DEX sources, seed, checker, trust table and ratchets are unchanged.

The first actual c6 check0 attempt failed five obligations; its evidence is
retained. The minimal repair uses immutable span-length locals and explicit
bounds before the separator and NUL stores, with no loop or contract changes.
Accepted checked.tl SHA256:
`4e07bf64213b20abcdc7c534c8e09058bc80a3a071abfcb650e974a57e7a4fb6`.

On 2026-11-19 UTC, actual native acceptance passed: zero check0 violations;
36 production / 37 edge scoped rows with zero unproven/raw sites; both fresh
ELFs; all 63 finite assertions and 17 offline shell/ELF parity cases. The full
production TU retains 108 unproven / 9 raw sites outside the required scope.
The unchanged actual global meter passed **103474 checked / 8967 trusted /
183801 legacy, total 296242**, at the unchanged 34.9% floor. The four incremental
mixnet inputs contain 236 checked / 205 legacy function lines. Source/model
controls remain distinct from this actual compiler/native evidence.

A separate actual cold/warm fixture passed through the canonical launcher,
mixnet and fetch entrypoints and all three cold-build recipes. The three real
ELF cache hashes and mtimes were unchanged on warm snapshot resume; literal
paths/environment and clean descendant termination passed. It uses offline
curl/sleep and validator/follower backends, with real jq/genesis/forks/fetch
conversion. **FIN=0, WITNESS=0; no authentic validator, live-RPC, finalization,
snapshot authentication, witness or TPS acceptance is claimed.**

External receipts, relative to `/home/hand/pyramid-workspace/`:
`artifacts/mixnet-c6-native-actual-v3/` and
`artifacts/mixnet-c6-seam-actual-v1/`, each with GATE, FINAL and ROOT-RELEASE
JSON records. Both runs preserved source identity; independent root release
records confirm no known identity survivors and the original lock free.
N=1 deterministic native run and N=1 seam run; statistical intervals N/A.
Documentation/inventory refresh follows those runs. Remote PR CI and merge
are separate gates, not implied by local acceptance.
