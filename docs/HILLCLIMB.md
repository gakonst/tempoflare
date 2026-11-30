# Hillclimb: types that make fast code the compiler's job

tempolang already shows that Tempo's invariants can be compiler checks. This
document argues for the next step: put into the type system the facts the
node's *fast* code relies on, so the compiler derives that code from the
high-level spec instead of people writing it by hand and defending it in
comments. The analogy is Rust's lifetimes. A borrow is checked inside one
function against signatures, and every caller relies on it without looking
inside. Here a footprint, a commutativity class, a resource bound, a binding
time or a cache generation is checked locally, then relied on globally by
admission, the scheduler, the committer and the code generator.

Once those facts are types, the remaining choice (how many lanes, which
batch width, which keys go to which worker, what to specialise) is a
*schedule*. A wrong schedule is a type error, not a consensus bug, so an
agent can hill-climb over schedules against the bench box, and anything it
finds is correct by construction. Nobody has to solve generalisation: the
spec stays general, and the agent searches for the fastest schedule the
types allow.

Status: design, on branch hillclimb/vision. The only code is
[hillclimb/derive.py](../hillclimb/derive.py), a prototype that reads the
existing tl-ledger specs and prints what the compiler could already derive
from them ([hillclimb/facts.md](../hillclimb/facts.md)). The
[hillclimb/examples/](../hillclimb/examples) files use proposed syntax and
do not compile.

## 1. Where the speed comes from today

ENGINE.md's budget is 80 µs of CPU and 10 µs of serial work per
transaction at 100k tx/s. The ledger operation of a TIP-20 transfer takes
3.1-4.9 ns. The transaction around it (decode, nonce, fee, gas, receipts,
overlay) took 18.2 µs in memory before the W5 fast lanes, which cut it to
5.44 µs (ENGINE.md section 4). So more than 99.9% of the cost is the
*envelope*, and every recent win came from a mechanism that specialises the
envelope to what the spec already implies. Each one is hand-written, and
its soundness is argued in prose:

| mechanism | where | what the prose argues | the type that would own it |
|---|---|---|---|
| Fast lanes for the 0x76 TIP-20 transfer | node/handler_ft.tl | same reads, writes, warm marks, gas and logs as hd_aa for one tx shape | binding-time specialisation of hd_aa (section 3.4) |
| The lanes' entry cache | handler_ft.tl HD_FTC_* | a three-point argument that within one sx_gen, hd_ent(a, k) returns the same entry, so the index can be kept across transactions | a generation type: Entry@Sx, valid until sx_reset (section 3.5) |
| Delta windows | exec/tempo.tl px_pval, px_ucheck | a credit commutes with other credits; a debit commutes while the balance covers "the smallest balance the transaction needed" | cell algebra: delta and window classes (section 3.2) |
| Packed and capped deltas | the fee AMM pool, total_supply under supply_cap | which checks pass the same way for every value in the window | window refinements derived from the op's requires (section 3.2) |
| TL_PX_SCHED predicted keys | node/import.tl phase 1 | which keys a transaction will touch, exact or additive, guessed before it runs | footprint types (section 3.1) |
| Admission prefetch | ENGINE.md item 2 | "admission knows every key a tip20 transfer will touch" | footprint types, depth 0 (section 3.1) |
| Expiring-nonce ring pointer guessed per worker | #546 | one pointer serialises every 0x76 transaction | the analysis flags it as an order point (section 2) |
| One producer for r3 | store/r3.tl R3Prod, MADV_WIPEONFORK | a forked child of the producer must never publish | a linear producer capability (section 3.7) |
| Batched keccak and sender recovery | keccak_jit.tl, 8-lane IFMA | items are independent; order is restored after | a pure-batch effect with an ordered collect (section 3.6) |

Every row is correct today because someone was careful, and every row is a
place a refactor can silently break correctness or quietly lose the
speedup. The bug table agrees: 15 bugs were out-of-order state, 5 were
stale reads of a cached value (the entry cache's class), 8 were capacity
and 6 unbounded cost (docs/BUGS.md).

## 2. What the specs already say

The tl-ledger programs (examples/tip20*.tl, fees.tl, precompiles/*.tl:
26 programs, 243 ops) already contain everything needed to derive the
footprint and algebra of each op. hillclimb/derive.py scans them:

    programs 26, ops 243
    ops whose whole footprint is a function of calldata: 203 (84%)
    (op, state) pairs read : 341 (42%)
    (op, state) pairs delta: 87 (11%)
    (op, state) pairs order: 27 (3%)
    (op, state) pairs exact: 364 (44%)

What that means:

- **84% of ops have a footprint that is a function of calldata alone.**
  For those, admission can compute every storage key before execution,
  with no access list from the user and no guessing: prefetch, conflict
  groups and the scheduler's placement become exact. TIP-20's whole
  balance-moving surface is in that set (transfer, transfer_from, mint,
  burn and the memo forms).
- **The rest need one or two state reads first.** grant_role touches
  roles[sender][role_admins[role]]: depth 1. collect_fee_post_tx goes
  through hop[fee_token]: depth 1. The DEX's place_* key their orders by
  order_seq. A footprint *depth* (how many dependent reads before the set
  is known) is itself a derivable type, and it tells admission how many
  prefetch rounds it needs.
- **Delta cells fall out of the syntax.** TIP-20 balances in transfer and
  burn, fee-manager balances, DEX internal balances on withdraw and cancel:
  written only by += and -=, read only in a guard amount <= cell. These are
  exactly the cells TL_PARX turned into delta windows by hand.
- **Order points are named.** expiring_nonce_ring_ptr (the 0x76
  serialiser that #546 works around), order_seq and book_keys_len in the
  DEX, permit_nonces, the nonce manager's nonces. A compiler that prints
  "this op is serialised by expiring_nonce_ring_ptr" is a design review for
  free. hankie's fees-and-nonces.md replaces the ring with a time-bounded
  cache keyed by keccak(sender || signing hash), which turns that cell's
  key into a function of calldata and removes the order point. The
  analysis says why it parallelises.
- **Bounded loops already exist.** tip403's create_policy_with_accounts
  (for a in accounts), migrate_transfer_policy_ids (for token in tokens)
  and the DEX's tick walk (walk v from lv_first next lv_next). These are
  where a resource bound stops being a constant and becomes a function of
  input size (section 3.3).

The scanner is conservative (mint's total_supply reads as exact because
its require is written max_u256 - total_supply, which the hand-written
capped window covers). A checker built into check.tl would use its alias
cases and path facts and be both exact and sound.

## 3. Seven facts to put in types

Each subsection gives the fact, its local check, what it guarantees
globally and the code it lets the compiler generate.

### 3.1 Footprints

The set of cells an op may touch, as symbolic keys over its inputs.
Move has the coarse version (acquires lists resource *types*); Solana's
Sealevel makes users declare accounts; Block-STM discovers them at run
time. Here the compiler derives them from the spec, and they are exact.

    Γ ⊢ e : τ ! F,d

F is a set of key terms (balance[from], roles[sender][role_admins[role]])
and d is the footprint depth. A read whose key is a function of the
parameters adds that key at depth 0; a read whose key uses a cell read at
depth k adds it at depth k+1. Sequencing takes the union and the maximum
depth. The local check: every access in the body is covered by F, which
modifies already half does for writes (PROPERTIES.md).

What it buys:

- **Admission prefetch** for depth 0, and d rounds for depth d, batched
  through io_uring before selection (ENGINE.md item 2). A miss at
  execution time becomes impossible for spec-defined ops, not a counted
  event.
- **Conflict groups at admission.** TL_PX_SCHED's phase 1 (predicted keys
  in a side table, union-find per slice) becomes a function the compiler
  emits per op: footprint(calldata) -> keys, with each key tagged by its
  algebra (3.2).
- **Generated access lists.** hankie's 0x76 footprints need "an RPC that
  returns a transaction's footprint early, or nobody can build
  transactions" (docs/execution.md). For spec-defined ops the compiler
  emits that function, so eth_footprint is generated, not maintained.
  Mitten measured 5% undeclared accesses costing 30% of throughput and
  25% costing 60%; derived footprints make that rate zero for every
  precompile call.
- **Write protection outside the footprint.** Firedancer flips an x86
  protection key (wrpkru, no syscall) so untrusted execution cannot write
  the accounts DB. With a static footprint the executor can map
  everything else read-only during the op. A memory-protection property for free,
  checked by hardware.

### 3.2 Cell algebra: commutativity as a type

Each (op, cell) pair gets a class:

| class | written by | read by | commutes with | example |
|---|---|---|---|---|
| read | nothing | anything | everything | paused, invalid_recipient |
| delta | += and -= only | monotone guards (amount <= cell) | other deltas, under a window | balance in transfer |
| order | a literal bump (+= 1) | as a key or exact compare | nothing: a serialisation point | expiring_nonce_ring_ptr, order_seq |
| exact | = or value reads | anything | nothing on the same key | allowance in transfer_from |

The window is the key idea, and it is AARA's idea. A delta cell carries
*potential*: its value is credit that guarded debits spend. transfer's
require amount <= balance[from] is a potential check, and the delta window
TL_PARX records ("the smallest balance the transaction needed") is that
potential, written down. So the committer's acceptance test ("the current
balance covers the need") is the potential check of section 3.3 evaluated
against the committed state instead of the speculative one. The typing
rule:

    Γ ⊢ require a <= c[k] ; c[k] -= a ; c[j] += a   :   c ↦ delta, window(c[k]) >= a

Two ops whose classes on a shared key are both delta commute when their
windows are satisfied in either order, which the committer checks with one
comparison per key. Conservation (sum(balance) == total_supply) is what
makes the reordering safe, and check.tl already proves it.

What it buys: TL_PARX's record kinds (exact read, delta, packed delta,
capped delta) are generated per op from the classes, the committer's check
is generated from the windows, and sharding the committer by key prefix
(PERF.md backlog #6) is legal exactly where no order or exact class
crosses the shard. A new precompile gets parallel execution without
anyone writing a window.

### 3.3 Resource types (AARA)

Automatic Amortized Resource Analysis (Hofmann and Jost, POPL 2003;
multivariate, Hoffmann, Aehlig and Hofmann, TOPLAS 2012; Resource Aware
ML, Hoffmann, Das and Weng, POPL 2017) types a program with potential
annotations and infers bounds by linear programming: every typing rule
emits linear constraints, an LP solver minimises the initial potential,
and a well-typed program started with its bound never runs out. Bounds
are polynomials in input sizes (binomial basis, so the shift at a pattern
match stays linear). Nomos (Das, Balzer, Hoffmann, Pfenning, Santurkar,
CSF 2021) puts AARA potential on session types for digital contracts:
each protocol step states the gas it needs.

tempolang already has the degenerate case: cost N bounds an op's storage
accesses, tlc cost prints them, and tl0's @bound(N) bounds a root's cost.
The proposal makes the bound a vector over named resources and lets it
depend on declared sizes:

    Σ; Γ ⊢ e : τ | q⃗ → q⃗'        q⃗ ∈ (sload, sstore, keccak, ecrecover, log_bytes, mem, µs)
    Σ; Γ ⊢ tick(c⃗) : unit | q⃗ + c⃗ → q⃗
    for x in xs : list[T; <= N] { e }   with e : | p⃗ → p⃗   gives   | q⃗ + |xs|·p⃗ → q⃗

Sizes come from types: list[address; <= 256] is the bound commonware's
codec takes as a RangeCfg at decode time, lifted into the type, so decode
rejects an oversized input before allocating and the bound becomes the
size variable of the LP. Pattern matching on sized data uses the
multivariate shift; degree 2 covers everything in the specs today.

What it buys:

- **One check at entry, no metering inside.** An op's bound B(sizes) is
  evaluated once against the gas limit at admission; the body then runs
  without per-access gas checks. Gas stays what the reference charges (the
  spec's ensures read(...) rules already pin which reads are charged);
  the bound proves the charge cannot exceed the limit mid-op, so the
  generated body has no out-of-gas path.
- **Arenas sized at compile time.** The mem component gives a scratch
  size per op; the executor gets one bump region, no growth path, and
  tl0's rule that a @run path may not reach mmap becomes a consequence.
- **Pricing and packing.** Admission evaluates the vector before
  execution, so a builder fills a block as a knapsack over the vector
  rather than discovering cost by running transactions.
- **A per-stage time budget as a type.** The µs component is calibrated
  (Hybrid AARA, Pham, Saad and Hoffmann, PLDI 2024, fits coefficients from measurements; it
  is for tuning, never for enforcement). ENGINE.md's 10 µs serial budget
  becomes a bound on the executor's entry point that the build reports
  per op.

Trust: the LP solver is untrusted. It returns the dual certificate, and
the checker verifies it with the Fourier-Motzkin prover tempolang already
has, so only a linear-arithmetic check is in the trusted base.

### 3.4 Binding times: specialisation by type

A lattice of stages, checked like OxCaml's modes (lattice subsumption,
inferred inside bodies, annotated at interfaces):

    const ⊑ fork ⊑ chain ⊑ block ⊑ tx ⊑ dynamic

A value at stage s may depend only on values at stages ⊑ s. Fork,
chain id, the fee manager's address and the TIP-20 slot numbers are fork
or chain stage; coinbase, base fee and the validator's token are block
stage; the token, sender and amount are tx stage.

What it buys: the compiler specialises hd_aa on its fork- and block-stage
inputs and on the transaction's shape (a 0x76 transfer of a TIP-20 token
on an expiring nonce, fee in the validator's token) and guards the
specialised copy with one test of those inputs. That is handler_ft.tl,
generated. The lanes' contract ("the same reads, writes, warm marks, gas
and logs as the generic code") is then true by construction, because the
lane is the generic code partially evaluated, and translation validation
against the interpreter (principle 4) still checks it. ENGINE.md item 4's
"consts folded, gen0-generated precompile code, fixed slot-key
derivations" is this, in general: a slot key keccak(pad(fee_manager) . 9)
is fork-stage, so it is computed once.

### 3.5 Generations: lifetimes for caches

handler_ft.tl keeps state.tl entry indexes across transactions and spends
50 lines of comments proving it safe: within one sx_gen, hd_ent(a, k)
returns the same entry, because entries are only added, never moved, and
only sx_reset (which bumps sx_gen) removes them. That is a lifetime.

    gen Sx ends by sx_reset;
    @pure_in(Sx) fn hd_ent(a: Addr, k: Key) -> Entry@Sx;

An Entry@Sx is valid until the generation ends. The local check is the
one the comment does by hand: no function but sx_reset removes or moves
entries (the table is priv to state.tl, which units and effects can
already state), and @pure_in(Sx) functions read only Sx-stable data. The
global use: any call of a @pure_in(Sx) function whose arguments are
block-stage (3.4) is memoised across transactions automatically, and an
Entry@Sx used after a possible sx_reset is a compile error. That removes
the hand-written entry cache and the stale-read class (5 bugs, #677) in
the same rule. The three exceptions the comment lists (soft-load retries,
px_touch marks) become effects the purity check rejects, so the memo is
used exactly where it is valid.

### 3.6 Representation kinds

Facts about representation that let the backend pick narrower, wider or
vector code:

- **Widths from invariants.** tip20.tl proves supply_cap <= max_u128,
  total_supply <= supply_cap and sum(balance) == total_supply. So every
  balance fits in 128 bits, and the node's 4-limb u256 arithmetic on
  balances can be 2-limb arithmetic with no overflow branch. The compiler
  derives width(balance) = u128 from the invariants it already proves.
- **Pod layouts for shared memory.** Flux's ByteStable and Firedancer's
  fd_frag_meta_t rely on "no padding, every bit pattern valid or
  validated, fixed size" by convention, with a layout hash pinned in
  source (flux's type_hash_lock). A Pod kind checked by the compiler,
  with the layout hash in the type, makes a torn seqlock read harmless and
  lets a ring entry be one aligned 16 or 32-byte store.
- **Lane ranges for crypto.** Firedancer's AVX-512 ed25519 keeps field
  elements as six radix-2^43 limbs and delays reduction based on a limb
  bound analysis written in comments (fd_r43x6.h). tl0's @range extended
  to vector lanes lets the compiler place reductions itself, which the
  IFMA secp256k1 and BLS code would use.
- **Constant time as a mode.** flow.tl has secret(Z); ctlint and ctx86
  check source and machine code after the fact. A secret mode on values
  (OxCaml-style: secret values may not reach a branch condition, an
  address or a variable-time instruction) makes the backend choose cmov
  and masked loads by construction, and ctx86 becomes a check of the
  backend rather than of each program.
- **Zero-size evidence.** Session tokens and sealed values are already
  zero-cost (the ELF is unchanged). Vox's ghost mode (a void layout, no
  register, no slot) is the same idea, and footprint and window evidence
  should erase the same way.

### 3.7 Places and channels

tl0 has no threads: stages are processes with shared mappings, and every
hand-off is a cross-process cache-line transfer (ENGINE.md risk 3). The
types for that:

- **A linear producer.** Producer<Q> is a unique capability. Flux and
  Firedancer publish with a plain store because there is one writer, kept
  by topology wiring and review; with a linear producer the plain-store
  publish is what the compiler emits, and a shared producer gets the
  atomic form only when it asks. R3Prod is this already, for one ring.
- **Seqlock typestate.** A consumer cursor is Empty, then Reading(v),
  then Validated or SpedPast; using the bytes before Validated is a
  compile error. tempolang's session types express it today.
- **Credits.** Firedancer's STEM_BURST promise (a callback publishes at
  most N fragments, so the hot loop has no credit test) becomes a linear
  Credits<N> in the callback's type.
- **Placement.** Pinned<core> on a process and its regions, checking that
  no two processes share a mutable cache line and generating 128-byte
  padding (the adjacent-line prefetcher pair Firedancer pads for).
- **Generated sandboxes.** tempolang's typed syscalls already know every
  syscall each function can make. The compiler can emit each process's
  seccomp allowlist from the call graph, as Firedancer writes its
  .seccomppolicy files by hand.

## 4. Spec and schedule

Halide separates the algorithm (what) from the schedule (how), and Exo
lets users rewrite the schedule with checked transformations. The
proposal for tempolang:

- **The spec** is tl-ledger plus tl0, as today: the ops, invariants,
  ensures, sessions. It is the interpreter, the oracle and the proof
  target.
- **The facts** of section 3 are derived from the spec and checked. They
  are printed by tlc facts and can be stated in source, where a stated
  fact that the spec does not satisfy is a compile error (a regression
  test for performance assumptions).
- **The schedule** (hillclimb/examples/validator.sched) says how the node
  runs the spec: which ops get specialised lanes, prefetch depth and batch,
  how many workers, how conflict groups are placed, lane widths for
  keccak and recovery, which cells use windows, process placement. Every
  directive is checked against the facts. Grouping by footprint is legal
  only where the footprint is calldata-determined; a window only on a
  delta cell; a memo only on a @pure_in function with block-stage
  arguments.

The hill-climb loop then needs no human judgement on correctness:

    loop:
      the agent proposes a schedule change
      tlc checks it against the facts           (illegal: rejected, nothing runs)
      build; DST interpreter vs native; oracle  (as today)
      scripts/bench-box/ab.sh, N >= 3           (the fitness: 95% interval above zero)
      keep or revert

Today a TL_PARX or fast-lane change needs a person to argue its
soundness, so each experiment is expensive and the search is narrow. With
the facts in types, an experiment is a schedule edit, and the search can
be wide. This is the point of the whole proposal: correctness moves into
the types, so speed becomes a search problem.

## 5. One transfer, end to end

    ┌ spec ─────────────────────────────┐   ┌ derived facts (tlc facts) ───────────────┐
    │ op transfer(from, to, amount)     │   │ footprint depth 0:                        │
    │   require !invalid_recipient[to]  │──▶│   balance[from] delta  window >= amount   │
    │   require amount <= balance[from] │   │   balance[to]   delta                     │
    │   balance[from] -= amount         │   │   paused read                             │
    │   balance[to]   += amount         │   │ cost (sload 3, sstore 2, keccak 2, log 1)  │
    │ invariant cap_bound, conserve ... │   │ width(balance) = u128                     │
    └───────────────────────────────────┘   └───────────────────────────────────────────┘
                                                          │ checked against
                                                          ▼
    ┌ schedule ───────────────────────────────────────────────────────────────────────┐
    │ lane tip20.transfer for tx shape 0x76/expiring/fee-in-validator-token           │
    │ admit: footprint prefetch, io_uring batch 64; recover: secp256k1 8 lanes (IFMA) │
    │ exec: group by exact keys, windows on delta keys, 13 workers                     │
    │ roots: keccak 8 lanes, 3 processes pinned 16-23                                  │
    └─────────────────────────────────────────────────────────────────────────────────┘
                                                          │ generates
                                                          ▼
    admission: keys = (keccak(pad(from).9), keccak(pad(to).9)) at token; prefetch both; price by cost
    worker:    2-limb balance math; records two deltas and one window; no gas checks inside
    committer: accept iff balance[from] >= window; add deltas; else re-run
    eth_footprint(tx) and the access list for hankie's 0x76: the same key function

Everything below the schedule box is generated, and translation
validation plus the oracle still check it against the spec. Today the
same pipeline exists, written by hand across handler_ft.tl, tempo.tl's px_*
records, import.tl's phase 1 and the committer.

## 6. How it fits hankie, mitten and commonware

- **hankie** defers execution behind Multimmit's N producer chains, and a
  producer "reads no state but its own chain's tanks". Footprints and
  windows are what a stateless producer can check: whether a
  transaction's footprint is calldata-determined (so it can be scheduled
  before execution) and whether a tank covers the pending fees, which is
  a potential check over a linear resource (the tank), with the pending
  max_inclusion_fee as the window. The tank rules in fees-and-nonces.md
  (only inclusion fees spend it, renew and reclaim) are a session type
  with a linear balance, which tl0 can state today.
- **mitten** measured the cost of undeclared accesses (5% -> -30%
  throughput). Derived footprints remove them for spec-defined ops, and
  the remaining EVM-contract traffic keeps hankie's priced fallback.
- **commonware** is bounded everywhere: codec RangeCfg on every
  variable-size decode, bounded mailboxes, a deterministic runtime. Those
  are runtime parameters today. As types they are the sizes AARA needs
  (3.3), the capacities @capacity checks, and tempolang's principle 3.
  Marshal's ready prefix and checkpoint order (a checkpoint is synced only
  after its batch's index and history) is a session with an ordering rule,
  the same shape as TxJournal or Build.

## 7. Soundness and what stays trusted

- Footprints, algebra, binding times and generations are syntactic
  analyses over checked code, decidable, and their rules fit check.tl's
  per-path symbolic execution and tl0c's existing passes (session.tl,
  effects.tl, region.tl).
- Resource bounds come from an untrusted LP solver whose certificate the
  existing Fourier-Motzkin prover checks.
- Vox (julesjacobs/oxcaml, branch vox) shows the cost of the other road:
  refinement types discharged by Z3 or a 5,800-line in-tree SMT engine,
  and checks that still run at run time because nothing consumes the
  proofs. tempolang should keep its facts in decidable fragments and make
  the code generator consume them.
- Generated code is still checked the way it is today: translation
  validation against the interpreter, DST, the oracle against Tempo's Rust
  precompiles, and mixnet runs against tempo. The types remove the
  hand-written fast paths, not the checks.

## 8. First three moves

Each lands with a bugrev case or a box A/B, as the repository's rules ask.

1. **tlc facts.** Footprint, depth and algebra per op from check.tl, with
   facts.md's table as its golden output. Then a stated footprint or
   class that the spec breaks is an error. The acceptance test: putting
   #546's ring pointer into a new op prints it as an order point.
2. **Generated phase 1.** Emit footprint(calldata) per op from gen0 and
   replace TL_PX_SCHED's hand-written key prediction for spec-defined
   ops. Box A/B on the synth replay; refused records must not rise.
3. **Generations.** gen ... ends by ... and @pure_in in tl0c, applied to
   state.tl's entries; delete handler_ft.tl's entry cache in favour of
   compiler memoisation. bugrev/stale_read_677 must fail to compile, and
   the replay must not slow down.

## Sources

- tempolang: docs/ENGINE.md (budget, cost model), PERF.md (backlog,
  borrowed ideas), ARCHITECTURE.md ("In-block parallel execution", delta
  windows, TL_PX_SCHED), PROPERTIES.md, TYPESTATE.md, BUGS.md,
  src-tl/node/handler_ft.tl.
- hankie: docs/architecture.md, execution.md (access lists),
  fees-and-nonces.md (tanks, expiring nonces). mitten: README, the
  vendored commonware snapshot (docs/blogs/so-you-wanna-go-fast.md,
  multimmit.md, clearing.md).
- gattaca-com/flux (seqlock queue, dcache, ByteStable, type_hash_lock),
  gattaca-com/helix; firedancer-io/firedancer (tango mcache/fseq, stem,
  wksp, sandbox and pkeys, ballet ed25519 AVX-512 fd_r43x6.h, accdb,
  fd_pack).
- OxCaml (modes, kinds and layouts, zero_alloc, flambda2) and
  julesjacobs/oxcaml branch vox (refinements, ghost erasure, borrows and
  slices).
- Hofmann and Jost, POPL 2003; Hoffmann, Aehlig and Hofmann, TOPLAS 2012;
  Hoffmann, Das and Weng, POPL 2017 (RaML); Hoffmann and Jost, MSCS 2022
  (survey); Das, Balzer, Hoffmann, Pfenning and Santurkar, CSF 2021
  (Nomos); Pham, Saad and Hoffmann, PLDI 2024 (Hybrid AARA); Carbonneaux, Hoffmann and
  Shao, PLDI 2015; Knoth et al., PLDI 2019 (ReSyn); Albert et al.,
  TACAS 2020 (GASOL); Gelashvili et al., PPoPP 2023 (Block-STM);
  Blackshear et al. 2019 (Move); Ragan-Kelley et al., PLDI 2013 (Halide);
  Ikarashi et al., PLDI 2022 (Exo); Henriksen et al., PLDI 2017 (Futhark);
  Protzenko et al., ICFP 2017 (Low*).

## Implemented: aara

Status: implemented on branch hillclimb/aara (section 3.3's resource types for
tl-ledger, over storage). `tlc cost` prints, after check.tl's worst-path line,
each op's cost vector as a linear function of its list and walk sizes, and
`tlc cost` and `tlc check` refuse a stated vector clause below it. The
line prints each resource's form as a clause states it, every size term
as `K * len(name)`:

    examples/precompiles/tip403_registry.tl: op `create_policy_with_accounts`: sload 6 + 1 * len(accounts), sstore 5 + 1 * len(accounts), keccak 2 + 2 * len(accounts), log 2 + 1 * len(accounts) (worst path)

(the constant always, a size's term only when its coefficient is not 0;
an op whose logs a host emits prints `log N + host`). E173 prints the
stated and the inferred forms the same way, with the witness size as
`len(name) = N`. The code is [src-tl/aara.tl](../src-tl/aara.tl) (57
functions, 490 trap sites) over [src-tl/lin.tl](../src-tl/lin.tl) (30
functions, 200 trap sites), both checked by default, every site proven,
none `@trusted`, called from tlc.tl's cost and check commands; it changes
no code generation.

### Syntax

- A sized list parameter: `accounts: list[address; <= 524288]`. It is the
  array parameter `accounts: address[524288]` with the bound in the type
  (same elements, 1 <= N <= 1048576, same parse tables), so the interpreter,
  gen.tl, gen0 and the oracle treat both alike. `for a in accounts { .. }`
  is parse.tl's existing loop, reused.
- A vector clause after the op's parameters (and `rollback`):

      op create_policy_with_accounts(.., accounts: list[address; <= 524288]) rollback
          cost (sload 6 + len(accounts), sstore 5 + len(accounts), keccak 2 + 2 * len(accounts), log 2 + len(accounts)) {

  Each entry is a resource (`sload`, `sstore`, `keccak`, `log`, `ops`)
  and terms `N`, `K * len(X)`, `len(X) * K` or `len(X)` joined by `+`
  in any order, X a list parameter or a walk's cursor: the canonical
  `RES C + K * len(X)` and tl0c's linear-budget order (`len(X) * K + C`)
  both read; a term with two sizes or two numbers is E170. Resources it leaves out are not claimed. The
  scalar `cost N` is unchanged (and still refused on an op with a loop,
  parse.tl's 72).

### What is counted

The resources follow check.tl's cost_stmt, so they agree with the existing
counts: sload is a read of a non-extern cell (in an expression, a condition,
a key, and the read of `+=`/`-=`), sstore a write, keccak one map-key hash per
map level of every storage access (`m[a]` one, `m[a][b]` two), log one per
`node event OP` declaration (`each XS` one per element; the declarations of
one `when P` parameter at most one value's), ops sload + sstore on one path
(the unit of `cost N`). These are the spec's cells: gen0's ghosts and packed
words make the node's real SLOADs fewer, so the bound is an upper bound for
the node too. Host code (`node hook`, `emit` and `input` hosts) is outside;
an op with an emit host prints `log N + host` and may not state a log bound.

### Inference and trust

Every typing rule emits linear rows over potential annotations: one variable
per program point that joins paths (the op's entry, the join after an if, a
loop's continuation and its body's entry, the op's end) and one per size,
P_x, the potential per element:

| construct | rows (for each resource) |
|---|---|
| straight-line code | entry >= next + its cost (a tick) |
| if C A B | cur >= A's start + cost(C), cur >= B's start + cost(C); each branch's end >= the join |
| for x in xs { B } | cur >= I + cost, I the potential after the loop; B judged from its entry pi down to 0; P_xs >= the sum of xs's loops' pi |
| walk v from H next N { B } | a for over a size of its own, \|v\| (no input bounds it), H's read before it and N's read in each pass |
| node events | after the body: plain ones tick log 1; `each XS` a loop over XS; a `when P` group a branch per value |

The bound is B(n) = v_entry + sum P_x * |x|. Every row has only positive
terms and no cycle, so a least solution exists; the solver (aa_solve,
untrusted) finds it by Kleene iteration. Two checks decide what is printed:
every row holds at the solution in exact arithmetic (aa_primal: that alone
makes B sound, by AARA's soundness for this rule set), and, for an op with at
most 63 variables, prover.tl's Fourier-Motzkin proves from the rows alone
that every annotation has v_entry and each P_x at least the solution's
(aa_certify: the bound is the least this rule set allows). An op past 63
variables prints "not certified least (N variables)". A stated clause is
checked by the same prover: S(n) - B(n) >= 0 for every 0 <= |x| <= N (a
walk's |v| >= 0), with a witness size when it fails. Linear potential
suffices: tl-ledger loops are at an op's top level and never nest
(parse.tl), so no bound is quadratic.

### Linear forms (lin.tl)

The forms, the clause's parser and the stated-vs-inferred check are
[src-tl/lin.tl](../src-tl/lin.tl), apart from the ledger: it builds on
rt.tl and prover.tl only (no lexer, parser, checker or op table), so tl0c's
linear `@insns`/`@cost` budgets (the static-budget branch's tl0c/cost.tl
ic_lin_* helpers) can share it. Its API, all over fixed tables:

- forms: LN_NF = 32 forms, each a constant and 16 per-size coefficients,
  saturating at 2^40: `ln_clear`, `ln_copy`, `ln_add`, `ln_max`
  (coefficient-wise, an upper bound of both since sizes are >= 0),
  `ln_scale`, `ln_add_c`, `ln_add_k`;
- the box: `ln_box(n)`, `ln_bound(i, N)` (LN_INF: unbounded, a walk's),
  `ln_name(i, s, e)`; `ln_ge(a, b)` is 1 when prover.tl's Fourier-Motzkin
  proves a(x) >= b(x) at every x in the box (E173 is its 0);
- `ln_put(f, w)` prints `C + K * name ..` (w 1: `K * len(name)`);
- `ln_parse_form(s, e)` and `ln_parse_clause(s, e)` read source bytes
  (form := term {+ term}, term := factor {* factor}, factor := NUMBER |
  NAME | len(NAME); clause := ( WORD form {, WORD form} )) into a term
  table (each term's offset, its numbers' product and count, its atoms'
  spans and whether each is len()), and return LN_OK or an error
  (LN_E_SYNTAX, LN_E_NUM, LN_E_FULL) with its byte offset.

lin.tl resolves no name: aara.tl maps each WORD to a resource (E171,
E174) and each len(X) to a list or walk of the op (E172), allows one
number and one len(X) a term (E170 otherwise), and maps an offset back to
the token its message names; tl0c would map a NAME to a parameter. Moving
the code changed no output or message (tests/aara's goldens, and the
malformed clauses the old parser refused, compared with the old tlc).

### gen0's cost flag and costw.tl

`gen0 FILE PREFIX cost` (src-tl/gen0.tl g0_cost_attr) puts a line before each
generated `P_<op>`: the op's AARA vector (aara.tl aa_infer, as `tlc cost`
prints it), weighted by [src-tl/costw.tl](../src-tl/costw.tl)'s instruction
weights into one form F (lin.tl ln_scale, ln_add), stated as `@cost`:

    @cost(1192750, "aara: 2350 + 4650 * len(xs) at len(xs) <= 256; sload 2 + 2 * len(xs), sstore 1 + 3 * len(xs), keccak 2 + 6 * len(xs), log 1 + 1 * len(xs), ops 3 + 5 * len(xs)")
    fn tlx_add_all(a: u64) -> u64 {

(tests/aara/ok_list.tl). `P_<op>(a)` takes its arguments at `a`, so it has no
u64 parameter a linear `@cost` could name (tl0c's linear forms are over a
function's parameters): the number is F at each list's bound, and F stays
in the reason; an op without sizes states F itself; an op with a walk (no
bound on its length) or without a bound (E176, E178) gets a `// aara: ..`
comment instead. The flag is off by default, and gen0's output without it
is unchanged (all 18 src-tl/node/pc_lg_*.tl modules byte for byte): tl0c on
main does not accept `@cost`, which comes with tl0c's static budgets (not
landed), and the modules the node links are gen0's output. gen0 is now
built with lin.tl, aara.tl and costw.tl (scripts/meter.sh,
scripts/scorecard.sh, tests/gen0/run.sh, fp.sh and typed_read.sh,
tests/oracle/run.sh, tests/bugrev/run.sh).

The weights, in instructions:u (measured with perf_event_open over 100,000
to 200,000 calls, the loop's own count subtracted; costw.tl cites each):

| weight | value | where it comes from |
|---|---|---|
| W_SLOAD | 300 | hd_sload's lookup (exec/state.tl sx_sfind, filled from store/v3_rt.tl v3t_sfind): 265 a hit, 274 a miss (docs/engine/disk3.md), plus about 25 for the call and the key's conversion (estimated) |
| W_SSTORE | 350 | the same lookup, then w_eq and sx_sto_write's journal record and two word copies, about 50 (estimated); the write-back to the record table is once a block, not per SSTORE |
| W_KECCAK | 350 | hd_map's memo hit: 220 (measured on a copy of hd_map and hd_mc_get), plus P_slot packing the key, about 130 (estimated). A miss adds keccak256 of 64 bytes: 2,878 on the AVX-512 code (keccak_use_jit), 8,636 on ct_keccak_f (measured), so a budget over keys a block has not touched is short by about 2,900 a hash |
| W_LOG | 400 | P_log_<op>'s topic packing, np_emit and hd_lg_add's append of a three-topic, one-word log (estimated) |
| W_OPS | 100 | per access, P_get or P_put and np_sload or np_sstore's gas checks (estimated); W_OPS, not W_OP, since parse.tl's word table has W_OP |

### Error numbers (error[cost]: E170 .. E178)

| E | meaning |
|---|---|
| 170 | a malformed clause |
| 171 | an unknown resource |
| 172 | `len(X)` of a name that is not a sized list or walk of the op |
| 173 | a stated bound below the inferred one (the check) |
| 174 | a resource stated twice |
| 175 | a log bound on an op whose logs a host emits |
| 176 | a limit of the analysis (tables, nesting) |
| 177 | the inferred ops below check.tl's worst path (an AARA bug; tlc cost's cross-check) |
| 178 | a solution its own certificate check refuses (a solver bug) |

### Tests

- tests/aara: ok_list, ok_array, ok_when, ok_walk, ok_lin_order and
  reject_below, reject_below_const, reject_walk, reject_resource,
  reject_len, reject_twice, reject_syntax, reject_host, reject_list_type,
  reject_lin_order, reject_lin_product, each through `tlc cost` and
  `tlc check` (32 runs, goldens in tests/aara/golden), plus `tlc cost`
  over examples/ (20 fast files in src-tl/tests/aara.run, the 6 whose check
  takes minutes, tip403_registry among them, in aara.heavy for
  TL_HEAVY=1): src-tl/tests/aara.run has 52 runs, all passing.
- tests/aara/agree.py over those goldens: of the 243 ops of the 26 example
  programs, the 240 without a loop all infer exactly check.tl's worst-path
  ops, and 236 of them its reads and writes too (the other 4 take the worst
  sload and the worst sstore from different paths, each still a sound bound).
  Every op is certified least but tip403's is_authorized_as (76 variables).
- tests/aara/fuzz.sh: random programs with list parameters, loops, walks,
  branches, map2 cells, map-keyed keys and event declarations; each call's
  storage reads, writes and hashes counted by the interpreter (a counting
  copy of interp.tl, edited by the script only) and its logs from its
  arguments, against the bound at the call's sizes. 1,000 programs and
  24,000 calls (seeds 0xaa7a1000 .. 0xaa7a4000): no bound exceeded, 6,543
  calls met a bound exactly. scripts/test.sh runs 40 programs in core.
- tests/aara/fuzz.sh mutants: 7 unsound edits of aara.tl (a loop's
  per-element cost dropped, map2 keys hashed once, an else branch skipped,
  the read of `+=` dropped, a walk's next read dropped, an each event
  counted once, the solver halving its costs): all 7 killed, the first six
  by the fuzz and the last by the certificate check (E178). TL_HEAVY=1.

### Measured

- examples/precompiles/tip403_registry.tl now states its loops' costs:
  create_policy_with_accounts `sload 6 + 1 * len(accounts), sstore 5 +
  1 * len(accounts), keccak 2 + 2 * len(accounts), log 2 + 1 *
  len(accounts)` (check.tl's line said 11 storage operations, without the
  loops), and migrate_transfer_policy_ids `sload 0 + 3 * len(tokens),
  sstore 1 + 4 * len(tokens), keccak 0 + 5 * len(tokens)`; the DEX's
  get_tick_level walk prints `sload 5 + 14 * len(v)`.
- No code changes: gen0 regenerates all 18 committed src-tl/node/pc_lg_*.tl
  modules byte for byte from the edited parse.tl and the annotated
  tip403_registry.tl; the compiler reaches a fixed point (stage1 == stage2
  == stage3, 1,762,318 bytes); the validator and follower ELFs built by the
  base tlc and by this branch's tlc are identical: validator
  (scripts/node-devnet/build-validator.sh) 7,377,661 bytes, sha256
  10d7698d..fe0, follower (STATE_FILES=full scripts/node-follow/build.sh)
  6,573,317 bytes, sha256 9a73ef6a..9e9. tlc cost's time is the checker's: AARA adds tens of
  milliseconds (FM certification) per program.

### Left out, and why

- Resources beyond storage (ecrecover, log bytes, memory, microseconds):
  tl-ledger ops have no such operations; the vector extends by a column.
- Admission evaluating the bound before execution (no metering inside) is
  the node's side and is not wired; the bound is printed and checked.
- Paths are not pruned by feasibility: the agreement above shows check.tl's
  worst feasible path was never below the syntactic one on examples/.
- The interpreter holds 6 arguments (interp.tl IS_ARG .. IS_LOC) while the
  parser allows 12 parameters and loop variables, so an op with more fails
  in `tlc run` with "error limit 0"; the fuzz keeps under it.
- No bugrev case: docs/BUGS.md's six unbounded-cost bugs are all in tl0
  node code, none in a tl-ledger op, so no past bug goes back into a spec
  that an upper bound refuses.

## Implemented: facts

Status: move 1 (section 8) in the tl-ledger checker, on branch
hillclimb/facts. `tlc facts FILE` prints, per op, the facts of
sections 3.1, 3.2 and 3.6 (widths) and a cost bound, derived from check.tl's
own parse tree, alias cases and path facts; an op's `facts { ... }` clause
states them and `tlc check` proves it, failing with error[facts]. Nothing
else reads the clause: parse.tl keeps only its token span (op_fx0, op_fx1),
so gen0, the interpreter, the backends and every driver see the program as
before (gen0 regenerates src-tl/node/pc_lg_tip20_core.tl byte for byte from
the annotated examples/tip20_core.tl). The recording runs only with fx_on
(`tlc facts`, or `tlc check` of a program with a clause), so every other
command checks exactly as before: `tlc check` prints the same bytes as the seed
on all 26 programs (same ops, alias cases, paths and proof obligations;
the width proofs restore the counters and limits they touch).

The compiler sources use none of it, and the committed seed still
bootstraps them (seed -> stage1 -> stage2 == stage3). The seed itself is
not updated here, so `seed/tlc check examples/tip20.tl` (and tip20_core) reads
the new clauses as a syntax error until the seed is regenerated; every test
builds tlc and its drivers from src-tl and is unaffected.

### Syntax

    op transfer(from: address, to: address, amount: u256)
        facts {
            footprint depth 0: balance[from], balance[to], invalid_recipient[to];
            algebra balance[from] delta window amount;
            algebra balance[to] delta;
            cost sload 3, sstore 2, keccak 2;
            width balance u128;
        }
    {
        ...
    }

The clause comes right after the parameter list, before the zone, rollback,
cost, ensures and modifies clauses (flow.tl and gen0 look for the body's
'{' from op_bt, after the zone clauses, so the clause must precede them).
Items, each ending in ';', in any order and number:

- `footprint [depth N | depth unbounded] [: CELL, ...]`
- `algebra CELL read|delta|order|exact [window E | cap E], ...` (windows comma
  separated: a window's bound runs to the next ',' or ';', so a parameter
  named cap or window is still a bound)
- `cost sload N, sstore N, keccak N` (any of the three)
- `width STATE u64|u128|u256`

A CELL is written as in the body (`roles[sender][role_admins[role]]`,
constants by name); a bound E is an expression of the op's parameters,
locals, cells and constants. `tlc facts` prints each op in exactly this syntax,
so its output pasted back is a clause that checks (facts_fuzz's roundtrip).

### What is derived, and how

All of it is recorded inside check.tl's symbolic execution (fx_stmt at each
statement of each live path, fx_width at each write), not from the text:

- Terms (3.1). A term is a cell the op accesses: state and KeyRef keys
  (parameters, constants, scalar and map cells as keys, nested to the
  parser's 3 levels), the inner cells of a key included. The footprint is
  the terms some feasible path reaches: a term only on paths every alias
  case proves dead (from == to after require from != to) is listed apart as
  not reached. Externs are terms (inputs admission must supply) but have no
  class; node ghosts (`node ghost CELL`, a word of the generated module) are not
  storage and are listed apart.
- Depth (3.1). A parameter or constant key is depth 0; a stored cell used as
  a key is its own key's depth plus one; an extern is an input, so its key's
  depth; a for loop's element is calldata (0); a walk's cursor is read link
  after link from state (unbounded). An op's depth is its deepest term's.
- Classes (3.2). Each access marks every term whose keys have the same
  representatives in the current alias case (so in transfer's case from ==
  to a value read of balance[to] marks balance[from] too), with one of:
  used as a key, value read (an expression, an if condition, a comparison
  that is no monotone guard), guard read, = of an expression, = of a
  literal, += or -= of an expression, += or -= of a literal. A term is
  read when nothing writes it; exact when written with = of an expression,
  or written and read by value or as a key unless every write is a literal
  bump or reset (then order: a counter whose value is used, a
  serialization point), or written with = of a literal; delta otherwise
  (only += and -=, read only in guards).
- Windows (3.2). A guard read is an atom of a require, before any write of
  its state on that path (nor in a loop body that writes the state or a
  rollback op's loop), of one of the shapes `small <= c` (c's window: c >= small),
  `c <= big` (cap: c <= big), `small <= E - c` (cap E - small), `c + E <= big` (cap big - E),
  strict forms one past, where the rest of the atom does not read c's state.
  A window belongs to the term it names; the committer joins the windows of
  the terms that meet at one runtime key. A read term read only in guards
  prints its windows too (`algebra total_supply read cap cap` in set_supply_cap):
  it commutes with deltas under them, where a value read commutes with no
  write.
- Cost (3.3, the part this move needs). The worst feasible path's storage
  reads and writes, counted as `tlc cost` counts them but without ghosts and with
  the paths that end at a require proven to revert, and its slot hashes (the
  map terms it touches, one per key level). Not derived for ops with loops.
- Widths (3.6). At every write of a numeric state, on every path of every
  alias case of every op, the prover is asked whether the stored value is at
  most max_u128 and max_u64 from the path's facts (the invariants assumed at
  the entry, the requires, the sum rows). A state whose every write is
  proven to fit (from the all-zero genesis) only ever holds such values:
  tip20's cap_bound, supply_bound and conserve give balance and
  total_supply u128 this way, at the credit in transfer (balance[to] +
  amount <= balance[from] + balance[to] <= sum(balance) == total_supply <=
  supply_cap <= max_u128). Widths are printed only when every op checks.

### Checking a clause

- footprint: every reached term is listed, and the op is no deeper than
  stated (extra cells are allowed: an over-approximation is still sound).
- algebra: the cell is a reached term; its class is at most the stated one
  in read < delta < order < exact, except that a value-read cell is never a
  delta (nor a read with windows); a stated delta's windows (or a read's,
  when stated) are exactly the derived ones, compared as text with
  constants and numbers as values and no spaces.
- cost: each stated bound is at least the worst path's count.
- width: the state is numeric and every write is proven to fit.

Each failure is one error[facts] line at the clause item's line, naming the
op, the cell and the access that breaks it:

    m.tl:21: error[facts]: op `transfer`: `balance[to]` is exact (value read at line 27), stated delta
    m.tl:14: error[facts]: op `mark`: `ring_ptr` is order (used as a key at line 18), stated delta
    m.tl:12: error[facts]: op `grant_role`: footprint depth 1 (`roles[sender][role_admins[role]]` at line 15), stated depth 0
    m.tl:20: error[facts]: op `transfer`: `balance[from]` has windows {window amount}, stated {window amount + 1}
    m.tl:18: error[facts]: op `transfer`: width balance is not u64: the write at line 23 in op `transfer` is not proven to fit

Error numbers: the new diagnostic kind is `error[facts]` (tlc.tl's fx_clauses,
counted with check.tl's and flow.tl's diagnostics; no check.tl DK_ number:
like flow.tl it runs after check()), and parse message 82 (tlc_pm,
`error[syntax]: op 'NAME': its facts { ... } clause has no closing '}'`, the
next free id). No tl0c error number is added.

Stated in source: examples/tip20_core.tl and examples/tip20.tl state the
facts of transfer, transfer_from, mint and burn, and `tlc check` proves them.

### Tests

src-tl/tests/hillclimb_facts.{files,run,heavy} (the drivers group; tlc
built from src-tl/tlc.files), goldens in tests/hillclimb/facts/:

- `tlc facts` over every spec in examples/ (26 programs; account_keychain and
  tip403_registry, minutes each, in .heavy for TL_HEAVY=1).
- ok cases (tlc check accepts, and their tlc facts printout):
  facts_ok_ring (move 1's acceptance test: a new op that bumps a counter
  used as a key prints it as order, the expiring_nonce_ring_ptr shape;
  nonce.tl's own check_and_mark_expiring_nonce prints
  `algebra expiring_nonce_ring_ptr order`), facts_ok_holder_cap (a per-holder
  cap is a capped delta, constants stated by name), facts_ok_alias (a value
  read in a branch the alias case from == to kills leaves balance[from] a
  delta; a branch every case kills is not in the footprint), facts_ok_loops
  (for: depth 0; walk: depth unbounded), facts_ok_flow (a clause beside
  zone labels), facts_ok_shapes (a product window, a value read inside a
  sum, a key two cells deep: depth 2).
- reject cases (error[facts], stdout then stderr): facts_reject_value_read
  (a value read of balance[to] in transfer breaks the stated deltas of
  balance[to] and, through from == to, balance[from]), facts_reject_ring
  (the ring pointer stated delta: order, used as a key), facts_reject_depth
  (grant_role's role_admins key: depth 1 and a missing cell),
  facts_reject_width (balance stated u64), facts_reject_misc (eleven ways:
  missing cells, a wrong window, = stated delta, a value-read cell stated
  delta, cost, a cell never touched, a width on a bool, unreadable facts),
  facts_reject_unclosed (parse message 82), facts_reject_flow (flow.tl
  still sees the body behind a clause).
- Existing goldens updated for new text, not new behaviour:
  tests/golden-tl/canaries.out (tip20_core.tl's line numbers moved by the
  clauses), tests/golden-tl/lang2/front_usage.out (the usage line names
  tlc cost and tlc facts), and one canary in src-tl/tests/lib/canary_table.tl
  ("burn checks total_supply", whose find began at burn's ") {" and now at
  its body's "{"; it passes on the old and the new tip20_core.tl).

### Fuzzing

tests/hillclimb/facts_fuzz.py (python3 -I, outside the build; it runs tlc):

- roundtrip: each program's printed facts, spliced back as its clauses,
  check.
- mutants: every fact of every op weakened one way at a time (a cell
  dropped, the depth lowered, a class lowered, a window dropped, changed or
  added, a cost component or a width lowered) must be error[facts] on that
  op.
- commute: the semantic check of the classes. For random op pairs on states
  the interpreter's own generator reaches (`tlc run`, `g`), when the facts
  clear the pair (on every shared state both are delta or guard-only reads,
  or neither writes it) and both orders complete, A;B and B;A must leave
  equal states. Pairs the facts do not clear are the oracle's control.
- garble: random edits inside facts clauses: tlc check exits 0 or 1 with a
  kind on every diagnostic, never on a signal.

Results (tlc of this branch; seeds 11 to 15, 20 trials per program where
not noted): roundtrip passes on 30 programs (24 of the 26 examples, all
but account_keychain and tip403_registry, whose checks take minutes, and
the 6 ok cases); 1,328 clause mutants over 21 of them (not fees,
stablecoin_dex, tip20_channel_reserve and validator_config_v2, whose
checks take 10 to 70 s each), all killed, none survived; 4,290 op pairs
the facts clear, both orders completing, commuted every time (0
counterexamples), while 763 of the 2,212 pairs they do not clear left
different states, so the oracle can tell; 1,600 garbled programs all
exited 0 or 1 with kinds. The fuzzer found one bug on its first run, a
parameter named cap read as the cap keyword in a window's bound (the
windows are comma separated since).

tests/hillclimb/facts_mutate.py mutates the facts code itself (check.tl's
recording, tlc.tl's printing and checks: operators swapped, literals moved,
conditions forced, statements dropped), rebuilds tlc per mutant and runs the
goldens of the fast programs and facts_fuzz. 30 sampled sites (seed 1) of 2,143: 19 killed. The first run's
survivors included three real gaps (a product in a window's bound, a
value read inside a sum, a key two cells deep), which facts_ok_shapes now
pins; of the 11 left, check.tl:6923 (a guard whose other side reads the
same state inside a sum) is killed by facts_ok_shapes' split since (checked
by hand), and the rest are equivalent or bounds-only: a fuel counter or
table bound moved by one, > for >= on a running maximum, fx_any forced on
(facts recorded for every check, same output), a literal-width test on
bounds past 2^64.

### Measured

Over the 26 programs (243 ops), from the goldens:

| | tlc facts | derive.py (regex prototype) |
|---|---|---|
| ops at depth 0 | 203 | 203 "calldata" |
| depth 1 / 2 / unbounded | 38 / 1 / 1 | - |
| (op, state) pairs read | 341 | 341 |
| delta | 94 | 87 |
| order | 27 | 27 |
| exact | 314 | 364 |
| numeric states u64 / u128 / u256 | 101 / 21 / 38 | - |

Every difference, by cause (an op's class of a state is the join of its
terms'):

- 43 pairs are node ghosts (`node ghost CELL`: fee_manager_node's step,
  stablecoin_dex_node's o_* and lv_*, tip20_node's kc_old, kc_new, reg_pid
  and nq_set, validator_config_v2_node's at, step, old_addr and others,
  receive_policy_guard's escrowed, zone_verifier's verdict): words of the
  generated module, not storage, so not in a footprint. derive.py drops
  only names matching *_out. (41 were exact, 2 delta.)
- 9 exact -> delta: an upper guard is a cap, not a value read. Mint's
  `amount <= max_u256 - total_supply` and `amount <= supply_cap - total_supply`
  give `algebra total_supply delta cap max_u256 - amount, cap supply_cap - amount`
  (tip20_core, tip20 mint and mint_with_memo: the capped window TL_PARX keeps
  by hand); likewise fees' collect_fee_post_tx reserve_user, the DEX's
  ask_total and bid_total in the four place_*, the channel reserve's mint
  held. Section 2's caveat about mint's total_supply is closed this way.
- 2 order -> delta: a literal bump whose only read is a monotone guard
  commutes (tip20 permit's permit_nonces; nonce.tl's increment_nonce under
  `nonces < U64_MAX`, cap 18446744073709551614). Exact for the spec, which
  is only as good as its externs: permit's signature check is the extern
  permit_signature_ok, which in the node depends on the nonce's value; a
  spec that hides a state read in an extern hides it from the facts too.
- 2 delta -> order: storage_credits' sstore_create and the channel
  reserve's open read the credit balance in an if (`credits[owner] > 0`).
  derive.py takes an if's comparison as a monotone guard, which is unsound
  (the else branch runs exactly when the guard fails), so the literal debit
  with that value read is an order point.
- 2 exact -> order: literal decrements whose value is read are counters
  (sstore_create's budget, validator_config_v2 deactivate_validator's
  active_count); derive.py counts only += of a literal as a bump.
- 2 order -> exact: fees' mint bumps lp_supply by a literal and also adds
  an expression to it (not a pure counter), and validator_config_v2
  migrate_validator's cfg is two terms, cfg[SKIPPED] order and
  cfg[V1_COUNT] exact (derive.py classes a state, not a cell).
- 2 depths: receive_policy_guard's store_blocked reads the extern
  receipt_key[nonce], whose key is a state cell (depth 1: admission must
  read nonce to know which input to supply; derive.py ignores extern keys),
  and tip403's migrate_transfer_policy_ids keys by a for loop's element,
  which is calldata (depth 0; derive.py could not read the loop).

On these programs no class differs from derive.py because of an alias
case or a dead path (their ops read no cell by value on a path only one
alias case reaches); facts_ok_alias shows the analysis using both. The
design's section 5 numbers hold for tip20_core's transfer: depth 0, both
balances delta (the debit's window amount), cost sload 3, sstore 2,
keccak 2, balance u128 (hillclimb/examples/tip20_facts.tl's sload 1 is
wrong: the guard, the debit and the credit each read).

Byte identity: the bootstrap reaches a fixed point (stage1 == stage2 ==
stage3, 1,787,659 bytes; the committed seed builds src-tl). The node built
by the seed and by this branch's fixed point is the same: validator
(scripts/node-devnet/build-validator.sh) 7,377,661 bytes, sha256
10d7698d40a01c77..., follower (STATE_FILES=full scripts/node-follow/build.sh)
6,573,317 bytes, sha256 9a73ef6a3966052f..., byte-identical. gen0 built from
this branch regenerates src-tl/node/pc_lg_tip20_core.tl byte for byte from
the annotated examples/tip20_core.tl. tlc check of a program without a
clause never records facts; on all 26 programs it prints what the seed
prints (the annotated tip20.tl and tip20_core.tl print their goldens'
counts: 26 ops, 56 alias cases, 68 paths, 1783 obligations; 6, 12, 17,
69).

Cost of the analysis: with the lock held (/home/hand/heavy.lock, two runs each, seconds):
fees 17.8 seed check / 18.1 this check / 18.4 tlc facts; stablecoin_dex
22.3 / 23.0 / 26.0; tip20_channel_reserve 10.9 / 11.0 / 11.7; tip20 0.37
check / 0.40 facts. tlc check without a clause costs what it did (within
noise: the parser's skip and fx_on tests); tlc facts adds 2 to 17%, most
of it the width proofs (one prover call per write per path, two until a
state first fails u64). Unlocked under load, tip403_registry was 396 s
check and 437 s facts.

### Not done, and why

- The committed seed is not regenerated (the lead does it after merging),
  so `seed/tlc check examples/tip20.tl` (and tip20_core.tl) stops at the
  clause until then, and scripts/bootstrap.sh's seed == stage1 check fails
  as for any src-tl change; the tests build tlc from src-tl.
- Cost is the part of 3.3 this move needs (sload, sstore and keccak bounds
  from the checker's own counts); the resource vector, sizes and AARA are
  not here, and ops with loops have no cost.
- The design's table says a read "commutes with everything"; that holds
  only against other readers. A value read conflicts with any write of the
  cell, so a stated delta rejects a value-read cell; a read used only in
  guards prints its windows and commutes with deltas under them.
- No bugrev case: no fixed bug in docs/BUGS.md is a facts violation of a
  spec (#546's ring pointer is a throughput finding, which facts_ok_ring
  and nonce.tl's golden flag as an order point).
- Externs are taken as functions of their keys (depth from their keys, no
  class); see the permit caveat above.

## Implemented: gens

Status: sections 3.4 and 3.5 (first move 3) in tl0c, on branch
hillclimb/gens: generations, @pure_in functions, generation-indexed values,
@cache globals, binding-time stages and per-generation memos, applied to
exec/state.tl's entry tables and node/handler_ft.tl's entry cache. The
checks live in src-tl/tl0c/gens.tl (with hooks in units.tl, parse.tl,
safety.tl and gen.tl); the compiler's own sources use none of the new
syntax, so the committed seed still builds it (seed/FILES gains
tl0c/gens.tl; the seed binary is to be regenerated).

### Syntax

    gen Sx ends by sx_reset counter sx_gen grows by sx_init, sx_slot, sx_slookup
        protects sx_n, sx_sn, sx_shead, sx_snext, sx_shmax, sx_aslot, sx_ahash,
                 sx_shash, sx_addr, sx_ah_set, sx_sh_set
        reads sx_sto;                    (one line in exec/state.tl)
    unit SxEnt@Sx;                       a value indexed by generation Sx
    @pure_in(Sx) fn f(...) -> SxEnt      pure in the generation
    @pure_in(Sx, keccak256) fn ...       and these helpers are trusted pure
    @cache(Sx) var c: [SxEnt; 6];        a cache of the generation's values
    @stage(chain) const K = ...;  @stage(block) var g: u64;
    @stage(c0: block, return: block) fn f(c0: u64) -> u64
                                          const < fork < chain < block < tx < dynamic

A gen item names the ender, an optional counter (only the ender may write
it), the growers (the other functions that may write the generation's data:
they make the tables and add to them; they are the audit list, as @grant
functions are for effects), the protected data (globals, and writer
accessor functions: calling one is a write) and a read list (data pure
functions may read whose writes are not checked).

### Checks and error numbers (150-157, unused before)

| error | rule |
|---|---|
| 150 | a malformed or unresolved gen, unit U@G, @pure_in or @cache (unknown generation, ender not a function, a protected name that is neither a global nor a function, a @cache over 64 words) |
| 151 | a write of a generation's protected data outside its ender, its growers and helpers called only by them: an assignment to a protected global or element, a store64/store8 whose address derives from a protected pointer or array, a call to a protected writer, or passing such an address to a parameter the callee writes through (per-function summaries over the call graph); an assignment to the counter outside the ender |
| 152 | a @pure_in(G) function with an effect: it may reach G's ender, assigns a global other than its scratch (a global only G's pure functions name), stores to memory not derived from that scratch, does I/O, or calls a function that is not @pure_in(G), not a listed helper and not quiet (no stores, no I/O but exit, transitively) |
| 153 | a @pure_in(G) function, or a quiet function it calls, reads a mutable global that is not G's data, read list or scratch (a global no function assigns is immutable and allowed) |
| 154 | a G-indexed value (a local or parameter of unit U@G) read after a call that may reach G's ender (call-graph reachability, by the calls earlier in the function's text, a loop whose body may reach it making it stale at entry, as 118 does for forks) without a new value since |
| 155 | a G-indexed value stored into a global, a global array element or memory (store64/store8) that is not a @cache(G) |
| 156 | a value of a stage flowing where an earlier stage is declared: an argument for a staged parameter, a store into a staged global, a return from a function with a declared result stage. A value's stage is the latest of what it names (literals and consts: const; staged globals and parameters; locals joined over their assignments; a call with a declared result stage: that stage); unstaged values are unknown and go anywhere, as plain u64 does for units |
| 157 | a memoised function that loads through a parameter or declares a @span (its key would be a pointer, not the bytes), or a @pure_in function whose parameters are all staged at block or earlier but number more than three |

Attribute syntax errors stay 60. check0 prints "gens: G generations, P
pure, M memoised, C caches, S staged, N stage sites".

### Memoisation (code generation)

A @pure_in(G) function whose parameters are all staged at block or earlier
(at most three: they arrive in rax, rcx, rdx) is memoised: its entry is a
stub (gen.tl gen_func, gens.tl gn_emit_memo) that returns the kept result
when it is non-zero and every argument register equals its slot, and
otherwise calls the body and keeps its non-zero result and arguments. The
slots are hidden words laid out first in the data (disp32 operands; a hit
is one load, a test and one compare per argument). A result of 0 is never
kept: in a generation that grows, "not found yet" is not stable, while a
found entry is. The ender empties every memo and @cache of its generation
as it returns (gn_emit_clear: one store per word; the ender is then never
inlined). This is equivalent to keying the slots by the counter: only the
ender ends a generation (151 makes sure nothing else writes its data or
counter) and no pure function can reach the ender (152), so no counter load
is needed on a hit. Programs with no memo and no cache compile byte for
byte as before.

### Applied to the node

- exec/state.tl declares gen Sx and unit SxEnt@Sx. 151 over the validator
  and follower builds found no other writer of the index tables: sx_ah_set
  and sx_sh_set are called only by sx_slot, sx_slookup and sx_reset, and
  sx_addr's rows are written only through sx_slot's sx_wcopy.
- node/handler_ft.tl: the ring pointer (NonceManager slot 3) and the fee
  manager's validator_tokens[coinbase] no longer have hand-kept slots.
  hd_ftg_ring() and hd_ftg_vt(c0, c1, c2) (the coinbase's address word,
  @stage block; the consts @stage chain) are @pure_in(Sx) find-only lookups
  over the tables (sx_lookup's and sx_slookup's probes without the create,
  through state.tl's own accessors, a private scratch and keccak256 as the
  one helper), memoised by the compiler. On a miss (0) the lane calls
  hd_ent as before.
- The token-keyed slots (transaction stage, so not memoised) stay a hand
  cache, but hd_ftc_e, hd_fts_e, the group flags and the fee lane's kept
  entries (hd_ftf_eb, _ec, _ev, _ef) are @cache(Sx) SxEnt values: sx_reset
  empties them, so the sx_gen stamps, hd_ftc_sync and the fork stamp are
  gone, and an entry kept in any other global is 155.
- A kept or memoised entry is taken with the hooks hd_ent's lookup of an
  existing entry runs (hd_ftg_hit: tp_hit_acct, then sx_h_hit_slot's soft
  load retry and px_touch), so the lookup alone is skipped. The design's
  hd_ent cannot itself be @pure_in: it creates and loads entries on a miss
  and runs those hooks on a hit, which is exactly what the purity check
  rejects. The old comment's three-point argument is now: point 1 is 151,
  point 2 is the memo's key (its arguments) plus the token check before each
  hand-cache read, point 3 is gone (the hooks always run).

What stays trusted: the growers only add (the audit list); sx_sto's
account and key fields are written only by sx_slookup (the read list is not
write-checked: other code writes the rows' values and flags); a helper on a
@pure_in list (keccak256) is pure; a pure function writes the scratch bytes
it reads; a value passed to an unannotated parameter or returned as plain
leaves the checks, as units do; data reached through a pointer stored in
memory is not tracked.

### Tests

- tests/gens (src-tl/tests/gens.run, run by scripts/test.sh's drivers
  group): 17 reject programs, one per rule and form (60 a malformed
  @stage; 150 an unknown generation; 151 a direct write and a write through a pointer helper;
  152 an effect and an ender call; 153 a mutable read; 154 the stale-read
  shape and its loop form; 155 a global and memory; 156 a parameter, a
  global, a return and a staged call's result; 157 four arguments and a pointer key), and 5 ok
  programs that scripts/test.sh also runs to exit 0 (ok_memo shows the memo
  hit by a grower that breaks its contract, ok_cache the ender emptying
  caches, ok_scratch a private scratch and helper, ok_fresh, ok_stage):
  27 PASS (22 builds, 5 runs).
- bugrev/ftc_entry_kept (docs/BUGS.md, "Planted generation bugs"): the fee
  lane's kept balances[holder] entry put back in a plain global is 155 at
  hd_fts_e = e + 1.
- tests/gens/fuzz_memo.py: random programs over a grow-only table with
  memoised lookups of 0 to 3 arguments (nested, in loops, across the ender)
  and @cache stores, each built with the annotations and with them stripped
  (the ender then clears the caches by hand): the exit checksums must
  agree.
- scripts/mutate.sh gains a gens area (gens.tl mutated; tests/gens builds,
  runs and the fuzz).

### Measured

- Zero cost without memos: the compiler alone (1117e4e) builds the
  validator, the follower and the offline builder byte for byte as the seed
  does (sha256 10d7698d..., 5d945614..., 41fb177f...), and with exec/state.tl's
  gen Sx and unit SxEnt@Sx (no memo, no cache) the validator and follower
  are still those bytes. tlc builds itself to a fixed point (stage1 ==
  stage2 == stage3); the analysis adds well under a second to the
  validator's compile (phase timer: 0.4 s).
- With the memos and caches: the validator is 7,373,605 bytes (7,377,661
  before). Offline builder bench (scripts/node-build/bench.sh TXG=1
  ACCOUNTS=1000 PER=48 FEED=4000 VALID=25 TASKSET=4, 48,000 transfers,
  40,000 in blocks 2-11), under the shared lock on the Hand: whole-run
  instructions:u 24,070.36M -> 24,061.64M (-8.7M, -0.036%, about -218 a
  transaction; identical across 3 runs each); execution us/tx over blocks
  2-11, interleaved: before 9.74, 10.50, 10.89 -> after 9.76, 10.28, 10.25
  (noise: the Hand is shared). The first version, which always called both
  hit hooks, cost +17.8M instructions (+444 a transaction); hd_ftg_hit now
  calls a hook only when its own first test would not return at once.
  The chains the two builders print are identical (CHECK runs).
- tests/node/ft/run.sh (the lanes' blocks imported by an HD_FT=0
  validator, three mixes: all_ok=1; difffuzz 6 seeds, 78 blocks, every
  mode including TL_PARX: 0 divergences), tests/node/run.sh (node vectors:
  4753 lines match), tests/node/check0 (validator and follower: 0
  violations), bugrev/ftc_entry_kept and bugrev/table pass;
  scripts/scorecard.sh --check is ok.
- tests/gens/fuzz_memo.py: 0 differences over 90 programs (seed 1: 60, seed 2: 30).
  Hand mutants of the memo code it kills: no ender clear of memos (9 of 40
  differ), of caches (5 of 40), a wrong argument slot (2 of 40);
  equivalent ones it cannot: keeping a 0 result (0 is the empty marker)
  and dropping the alignment push (no tl0 code relies on stack alignment).
- scripts/mutate.sh run gens 24 1: 21 mutants of gens.tl built, 15 killed
  at first; of the 6 survivors, a deleted result-stage join (gn_estage)
  was a test gap, now reject_stage_call (killed on a rerun of those
  sites); the other 5 are equivalent (a loop bound one off at 64 or 256
  iterations, a scan one token past a body's brace, an ignored return
  value, and gn_attr's early check of "@stage()", which gn_fstage_of and
  gn_stage1 also refuse with 60, now pinned by reject_attr_malformed).
  tests/gens: 17 reject and 5 ok programs.

## Implemented: footprint

Status: section 3.1, first move 2, on branch hillclimb/footprint. gen0
emits every node-bound op's depth-0 footprint with its algebra, the
TL_PARX scheduler's phase 1 takes its keys from it for the TIP-20 calls
that run spec-defined ops, and admission can ask for the exact slots. No
new syntax and no new checker or tl0c diagnostic: the footprint is derived
from the checked program, not stated, so a stated footprint the spec breaks
(the error the design names) is the facts piece's.

### What gen0 emits

For every op of a program with node bindings (17 of the 18 generated
modules; dex_price_kernel has none), inside the node bindings after
P_slot (so the oracle's native side, which drops the bindings, is
unchanged):

    const P_FPD_OP = d;
    fn P_fp_OP(c20, a, out, sl) -> n      // op OP's entries at out
    fn P_fp(op, c20, a, out, sl) -> n     // the dispatcher, every op
    fn P_fpd(op) -> d
    const P_FP_MAX = m;                   // out holds 128 * m bytes

Ops with the same entries share the first one's P_fp_OP (so the
scorecard's duplicate bodies do not grow), and an op with no entries has
no function (P_fp answers 0). a is the op's arguments as P_call takes them, c20 the account the program
runs at (a parameter rather than P_acct(), so admission can ask about any
token). An entry is 128 bytes: the 32-byte slot (P_slot's, the node's
exact key, when sl != 0; phase 1 passes 0 and pays no keccak), the 20-byte
account (an account cell's is its key's), a flags word at 56, and the two
key words, big-endian, at 64 and 96. Flags:

| bits | meaning |
|---|---|
| 0..1 | class of the (op, cell) pair: 1 read (the op writes the cell nowhere), 2 additive, 3 exact |
| 2 / 5 (4 / 32) | a require reads it monotonically: needs it at least (lower window) / at most (upper window) something |
| 3 (8) | written |
| 4 (16) | the binding goes through the node's host (node slot C = N host LD ST), where the node keeps delta windows |
| 6 / 7 (64 / 128) | the first / second key is an address |
| 8..15, 16..23 | each key's parameter + 1 (0: a constant or none) |
| 32..63 | the binding's word id (one per storage word; packed cells share it) |

Additive means written only by += and -= and read only by monotone
requires: lhs <= rhs, <, >= or > whose sides are sums, differences,
products and quotients the cell enters in one direction (gen0 g0_fpm,
g0_fpadir; values are unsigned and the checker proved no step wraps).
Anything else is exact: a write by =, a read in a let, an if, a value or a
key, an equality or a two-sided require, or a field of a packed word
written (its write stores the word). A slot named by several entries (cells
packed in one word) takes the strongest class. The depth is 0 when the
entries are every key the op may touch, d when some key needs d cell reads
first (those keys are left out: set_role's roles[sender][role_admins[role]]
is depth 1), 255 when no fixed number reaches them (a loop's element, a
walk's cursor, record, string, list and model cells, more than 48 keys).
Transient cells, ghosts and inputs have no entries (not storage the op
owns). Over the 167 node-bound ops: 133 depth 0, 21 depth 1, 13 depth 255;
of their 335 entries 198 are read, 9 additive and 128 exact.
examples/tip20_core.tl gives, for example:

    transfer(from, to, amount)        balance[from] add+lower+host+written, balance[to] add+host+written
    mint(to, amount)                  total_supply add+upper+host+written, supply_cap read+lower, balance[to] add
    burn(from, amount)                balance[from] add+lower, total_supply add (no require reads it)
    transfer_from(spender, from, to)  allowance[from][spender] exact (an if reads it), balances add

The one new rejection is gen0's exit 4 for an op of a node-bound program
named fp_X (its P_fp_ name could be op X's footprint function), with the
message "op `fp_X` is named as the footprint function of another op"
(tests/gen0/bad_op_fp.tl). No numbered error was added.

### Phase 1 and admission (node/import.tl)

From T8, imp_pxs_call takes a TIP-20 call's keys from imp_pxf_call
(TL_PX_FP, default 1; 0 the hand-written cases, which also stay for blocks
before T8, whose rewards step reads balances as values): the selector maps
to the op it runs (transfer and its memo form, transferFrom and its memo
form, mint, burn and their memo forms, burnBlocked and burnAt to
tip20_core's transfer, transfer_from, mint and burn; approve to
tip20_core's approve, whose cell is tip20_node's approve's, allowances at
slot 10) and the footprint's entries become side-table key
words: read entries none; exact ones (and additive ones the node reads
directly) PXS_E; additive ones behind a host PXS_A, and when keyed by an
address, that holder's account word, as the hand-written cases and the
sender's balance key are (a contract a later call runs may read its own
balance as a value, which that call's exact account word then joins).
Other words are a hash of the slot with no keccak: a linear sum (mod 2^59)
of the account's, the word id's and the key words' hashes, mixed. Phase 1
runs before the sender is recovered, so a key at the caller's parameter
(the spender, approve's owner) is stored as PXS_C (low bits 3, the sum
without the caller's share) and worker 0 adds the sender's share in
imp_px_sched's pass 1 (imp_pxf_word); allowance[owner][spender] is then one word whether
approve or transferFrom named it (the hand-written path keyed transferFrom
by its owner's address and approve by nothing).

imp_fp_call(c20, snd, inp, n, out) is the admission and prefetch entry: a
spec-defined TIP-20 call's entries with their exact slots (the caller's
key set from the sender), at every fork; PXS_NONE for any other call. It
covers the op's keys (balances, allowance, supply, cap), not the call's
prelude (the token's paused, policy and reward words). It is not wired
into the validator's admission.

### Tests

- tests/gen0/fp.sh (in tests/gen0/run.sh, GROUP=oracle): fp.tl (one op
  per class rule), fp2.tl (packed fields, account cells) and
  examples/tip20_core.tl: every op's flags and depth as fp.golden, and
  tip20_core's slots for transfer_from and mint equal to the reference
  layout's (cast index: balances at 9, allowances at 10, total_supply 8,
  supply_cap 13); then a fuzz over a recording stub with keccak slots
  (fz.tl): cover (every slot an op reads or writes is an entry's, a
  written one marked written and not read), window (the op succeeds again
  with a windowed or unread additive cell moved the safe way, and adds the
  same amounts) and commute (two ops whose shared slots are additive or
  read in both end in the same state in either order). 30,000 trials each:
  fp cover 24,112, window 11,044, commute 5,460; fp2 30,000 / 17,880 /
  12,672; tip20_core 30,000 / 23,131 / 8,733; no failure.
- FP_MUT=1 tests/gen0/fp.sh: 11 mutants of gen0's analysis (a write by =
  counted additive, a value read ignored, an equality counted monotone, a
  difference's direction kept, a <= window flipped, a non-monotone require
  read as a guard, an if read as a require, a constant key dropped, an
  account cell at the program's account, a key node at depth 0, an access
  left out): 11 of 11 killed (9 by the fuzz, 2 by the golden).
- tests/gen0/run.sh: 177 checks pass (bad_op_fp.tl and fp.sh new).

### Measured

- Correctness. The synthetic chain (scripts/node-replay/synth.sh,
  BLOCKS=40 TXS=16000: 656,000 transactions, 37.18 Ggas) replayed at
  TL_PARX=3 with every root checked: all_ok=40, state, receipts, bloom and
  gas all 40, in every run (17 runs over the three binaries below). The
  mixed devnet run as a Y file (tests/node/par/sched.sh's): blk lines
  identical to the sequential import, all_ok=1201, at TL_PARX=2 and 3.
  tests/node/par/sched.sh passes; tests/node/par/run.sh passes every check
  but "crit d=1: path within 2% of the wall time", a timing check of the
  critical-path tracer that failed under load 10+; rerun under the lock it
  missed once for main and once for this branch out of three each, so it
  is load, not this change.
- Refused records. With the committer waiting for every record
  (TL_PARX_WAIT=1, so the count depends on the schedule alone) the synth
  replay refuses 1,004 records with main, with TL_PX_FP=1 and with
  TL_PX_FP=0, with the same groups (parx_sgrp 23,489, parx_smax 43): on
  this mix (transfers, memos, mints, burns) the generated keys group
  exactly as the hand-written ones. The mixed devnet run: parx_inv 136
  (TL_PARX=2) and 161 (3) for both; keyed by the slot's own word instead
  of the holder's account word (TL_PX_FP=2) it refuses 146 and 183, which
  is why additive balance keys use the account word. Without waiting the
  count follows the late records (timing): main 2,341 / 2,497 / 2,526,
  this branch 2,630 / 2,401 / 2,567.
- Speed. Synth replay at TL_PARX=3 on the 5-core Hand under the heavy
  lock, interleaved, 3 rounds (Mgas/s): main 3,816.5 / 3,806.0 / 3,470.5
  (median 3,806), TL_PX_FP=1 3,784.2 / 3,505.7 / 3,904.6 (median 3,784),
  TL_PX_FP=0 on the same binary 3,812.0 / 3,408.4 / 3,581.7. Within the
  noise: phase 1 hashes the generated keys without keccak (workers' summed
  phase-1 time, TL_PAR_TIME=1: main 9.67 / 11.27 s, this branch 9.28 /
  10.60 s). A box A/B is the lead's.
- Binaries. Not byte-identical, by construction: every node-bound module
  gains its footprint functions and import.tl the phase-1 glue. Follower
  (STATE_FILES=full scripts/node-follow/build.sh) 6,573,317 -> 6,647,061
  bytes, validator (scripts/node-devnet/build-validator.sh) 7,377,661 ->
  7,447,309. The validator calls none of it (phase 1 is TL_PARX's,
  imp_fp_call is not wired), and the replay's roots and blk lines above
  are unchanged; the follower's behaviour differs only in which worker
  phase 1 places a TIP-20 call on.
- Scorecard (scripts/scorecard.sh --check): ok. hand_written_lines
  39,537 -> 39,521 (the glue is @total, and so are imp_pxs_hash and
  imp_pxs_put now), proven_lines 22,424 -> 24,361, trusted and duplicate
  counts unchanged (dup_bodies 12: ops of one footprint share a function).
  docs/scorecard.txt is left for the lead to lower after merging.
- sh scripts/bootstrap.sh: fixed point (gen0.tl and import.tl are not in
  tlc; the compiler sources use no new syntax).

### Left out

- The validator's admission prefetch is not wired (imp_fp_call is there
  for it); the depth-1 footprints (d prefetch rounds) are not emitted.
- The hand-written prediction stays for blocks before T8 and for calls
  that are no spec-defined op (other TIP-20 selectors, contracts).
- A stated footprint or class that the spec breaks is the facts piece
  (tlc facts); this piece derives, it does not check a statement.
- gen0's word id hashes the binding, so the same slot named through two
  bindings (a program's cell and another's account cell) gets two
  scheduler words: a missed join, never a wrong root.


## Results on the integration branch (hillclimb/all)

All four pieces merged (aara, facts, gens, footprint), seed rebuilt to a
fixed point. Measured Nov 28 on bench machines:

- Tests: scripts/test.sh on a 24-job bench machine (BUILD_JOBS=24): 1,447 passed,
  3 failed; the 3 (two build lists missing aara.tl / tl0c/gens.tl, and
  bugc's tip20_reward_finalise golden whose line moved 41 lines with the
  facts clauses) are fixed in the commit that adds this section and pass
  rerun alone (mutant_check 2/0, gens 27/0, hillclimb_facts 43/0, aara
  46/0). The hosted Hand cannot run the whole suite (ulimit -u 276).
- Replay A/B (ab.sh MODES=replay, synth 200 x 16,000, 16 cores, TL_PARX=15),
  base 8226266 vs hillclimb/all, N=4: every block all_ok in every run;
  13,694 ±7 vs 13,603 ±12 Mgas/s, -0.66% (95% CI [-0.75%, -0.58%]), a loss.
  hillclimb/all with TL_PX_FP=0 vs =1, N=3: +0.54% (CI [-0.03%, +1.1%],
  noise): the generated phase-1 footprints account for most of it. The
  win footprints are for (exact admission prefetch, conflict groups before
  execution) is not in this replay, whose keys the hand-written phase 1
  already predicts; TL_PX_FP should default to 0 until a workload shows a
  gain.
- Moderato sync from genesis (scripts/node-replay/run.sh NET=moderato, the
  hillclimb build, a bench machine): every block through the last summary matched state root, receipts, bloom and gas (last=367999 rcpt_ok=367999 state_ok=367999 all_ok=368000 txs_total=9623502 wall_ms=3915944 boundary_ok=17 0). The public RPC limits it to
  `94 blocks/s, so the 46.3M-block chain needs a block archive, not RPC.
- Not measured: the gens memoisation on the validator's landed path (the
  builder bench in the gens section measured -0.036% instructions).


## On main

The four pieces were brought onto main (hillclimb/main) as separate commits
after main had made the whole compiler checked by default: every function
of parse.tl, check.tl, tlc.tl, gen0.tl and src-tl/tl0c is `@total` unless it
is `@trusted("reason")`, and no compiler file carries `@legacy;`. The new
code checks the same way, with no new `@trusted` and no `@legacy;`:

- aara: aara.tl checked as it was; parse.tl's sized-list test and the skip
  over a vector clause moved into two checked helpers (tok_is_list,
  op_skip_costv). tests/aara/fuzz.sh's counting interpreter appends its
  counters as checked functions (interp.tl no longer ends in `@legacy;`).
- facts: the recording in check.tl and the printing and clause checks in
  tlc.tl were written for a `@legacy;` file. Their recursions (key, cell and
  expression walks, the clause's key reader) take a `@rec` depth parameter
  behind wrappers of the old names; table indexes, token positions and
  counters are guarded where the old code would have trapped; the path an
  error line prints is copied once into a fixed buffer instead of kept as a
  pointer.
- gens: tl0c/gens.tl checks by default (halting guards, `@capacity` on its
  counters, `@rec` walks); its attribute words follow main's `@budget`;
  the tests/gens programs check too.
- footprint: gen0's footprint code checks (`@rec` walks, gen0's checked
  array readers, counted statement loops); import.tl's phase-1 glue stays
  `@total`.

The 18 committed pc_lg_* modules are gen0's output byte for byte (meter and
scorecard count them proven), and the seed is rebuilt to a fixed point with
aara.tl and tl0c/gens.tl in seed/FILES, so the notes above that the seed is
not regenerated no longer apply. Numbers and checks on main are in the
list below.

Checked on main (base 5ba9c7b): scripts/meter.sh --check ok (checked 89.6%,
trusted table current, no @trusted function added: 1,141 with main's
table); scripts/scorecard.sh --check ok (hand_written_lines 16,142 ->
16,126, proven_lines 22,467 -> 24,404, trusted and legacy counts
unchanged; the ratchet is tightened to the new values); sh
scripts/bootstrap.sh ok (seed == stage1 == stage2, 1,760,099 bytes). The
validator and the follower of main's tree built by main's seed and by
this branch's seed are byte-identical (6,669,301 and 5,754,005 bytes), so
aara, facts and the gens compiler change no code by themselves; this
branch's own node (gens' memos and caches, footprint's functions) is
6,734,893 and 5,819,597 bytes. GROUP=drivers 1,215 passed (the moved
tip20_reward_finalise golden is fixed since; fuzz_tlc deep's seed
3739811931 times out with main's seed too), GROUP=core 442 passed
(bugrev/d3_vpx_churn needs 8 CPUs to fork its workers), GROUP=lang2,
tests/gen0/run.sh (177) and tests/node/par/sched.sh pass.

## Implemented: sugar

Status: Rust-style syntax for both languages, on main.
Every form is a pure desugaring in front of the lexer: tl0c/lex.tl's
ds0_run (the first call of t0_lex) and lex.tl's dsl_run (the first call of
lex()) rewrite the source text into the plain program it stands for and
keep every token on its line, so the parser, every check, the code
generators and the diagnostics see exactly the hand-desugared program. A
source with no sugar is not touched at all (the scan finds no form and
leaves src alone), so every existing program compiles byte for byte as
before. tlc desugar0 < F (tl0) and tlc desugar F (tl-ledger) print the
plain text. No parser or checker hunk was needed: the only changes outside
the two lexers are capck.tl's -> ! check (ds0_never_check, after cy_die's
fixpoint), ir_go's tail (a rewritten program's interpreter commands move
with it, dsl_tail) and the two tlc commands. Both desugarers are checked
code: the 58 ds0_* functions of tl0c/lex.tl, the 31 dsl_* of lex.tl and
capck.tl's ds0_never_check are @total and prove every trap site (table
reads go through accessors that answer for any index; index arithmetic
wraps; the five recursive ones carry @rec depths). No @trusted and no
@legacy; was added: tlc check0 over tlc.files reports violations 0, with
the same unproven and raw counts as before the sugar, and
scripts/meter.sh --check and scripts/scorecard.sh --check pass. The compiler's own sources use none of
the sugar, so the previous seed builds them; the seed is rebuilt to a fixed
point (stage1 == stage2 == stage3).

### tl0

| sugar | plain |
|---|---|
| `#[total] #[pre(i < N)] fn f(..)`, `#[capacity(8, fatal)] var n: u64;` | `@total @pre(i < N) fn f(..)`, `@capacity(8, fatal) var n: u64;` (every attribute) |
| `#![legacy]`, `#![name(args)]` | `@legacy;`, `@name(args);` |
| `unit SxEnt<'Sx>;` | `unit SxEnt@Sx;` |
| `fn f(e: SxEnt<'Sx>) -> SxEnt<'Sx>`, `[SxEnt<'Sx>; 6]` | `fn f(e: SxEnt) -> SxEnt`, `[SxEnt; 6]` (SxEnt must be a unit of 'Sx, 184) |
| `gen 'Sx ends by ..`, `#[pure_in('Sx, keccak256)]`, `#[cache('Sx)]` | `gen Sx ends by ..`, `@pure_in(Sx, keccak256)`, `@cache(Sx)` |
| `for i in 0..N { S }` | `let i = 0; while i < N fuel N { S i = i + 1; }` |
| `for i in A..=B { S }`, `for i in A..B fuel F { S }` | `let i = A; while i <= B fuel C { .. }` (C = B - A + 1 evaluated, or F) |
| `continue;` in a for body | `i = i + 1; continue;` (a nested while's continue is left alone) |
| `let t = f(x)?;`, `t = f(x)?;` | `let t = f(x); if t == 0 { return 0; }` (`return;` in a function without a result) |
| `f(x)?;` | `if f(x) == 0 { return 0; }` |
| `let mut x = 1;`, `fn f(mut a: u64)` | `let x = 1;`, `fn f(a: u64)` |
| `#![mut_checked]` | nothing; in that file a let without mut (and a for variable) is never assigned (182) |
| `42u64`, `7u8`, `0xffu64`, `1_000_000` | `42`, `7`, `0xff`, `1_000_000` (tl0 already dropped underscores) |
| `u64::MAX`, `u8::MAX` | `18446744073709551615`, `255` |
| `x += 5;` (also -= *= &= \|= ^= <<= >>=), `arr[i] -= 1;` | `x = x + 5;`, `arr[i] = arr[i] - 1;` |
| `x -= a - b;` | `x = x - (a - b);` (parentheses when E binds as loosely as the operator) |
| `fn die(c: u64) -> ! { exit(c); }` | `fn die(c: u64) -> u64 { exit(c); }`, checked never to return (183) |

Where the grammar forced a choice:

- tl0's fuel is one number or const token, so a for loop's fuel is B
  itself when A is 0 and B one token (what hand-written loops say), else
  the count B - A (+ 1 for ..=) evaluated from literals, consts (the
  program's const table) and u64::MAX, or the loop's own fuel N. A bound
  that is a parameter or a let is 180. A one-token bound this source does
  not declare at all (a const of another file, as tlc meter0 reads one file
  alone) is taken as a const: fuel B, which bounds B - A too.
- The loop variable stays declared after the loop (the plain let does);
  under #![mut_checked] it is immutable inside the body, as in Rust.
- ? needs a let, an assignment to a name or an expression statement, ending
  with ?;. The function must return u64, a unit or session state (return
  0;) or nothing (return;): a u8, array, struct or -> ! result is 181.
- A compound assignment's place is duplicated, so it may not contain a call
  (184): Rust evaluates the place once.
- -> ! becomes -> u64 (callers may use the call as a value, as Rust's !
  coerces), and capck.tl's never-returns rule (cy_die_fn: a top-level exit
  or call of a never-returning function, or a trap) must hold, else 183.
- #![mut_checked] reads lets only: a parameter may still be assigned (mut
  on a parameter is accepted and dropped either way).

Before and after (tests/sugar/t0_question_*.tl, the session protocol of
tests/session/ok_tx.tl):

    fn run(v: u64) -> Committed {                 fn run(v: u64) -> Committed {
        let p = tx_open(v)?;                          let p = tx_open(v); if p == 0 { return 0; }
        let ok = tx_validate(p)?;                     let ok = tx_validate(p); if ok == 0 { return 0; }
        let e = tx_exec(ok)?;                         let e = tx_exec(ok); if e == 0 { return 0; }
        return tx_commit(e);                          return tx_commit(e);
    }                                             }

The session checker sees the plain form, so the token-checked-before-use
rule (127) holds for the sugared one by construction.

### tl-ledger

| sugar | plain |
|---|---|
| `fn transfer(..) {`, `pub fn transfer(..)`, `pub op ..` | `op transfer(..) {` |
| `require!(amount <= balance[from], InsufficientBalance);`, `ensure!(..)` | `require amount <= balance[from] else InsufficientBalance;` |
| `Map<Address, U256>`, `Map<Address, Map<Address, U256>>` | `map[address] u256`, `map[address][address] u256` |
| `Vec<Address, 16>`, `List<Address, 16>` | `list[address; <= 16]` |
| `Address U256 U128 U64 Bool Bytes32` after a `:` or in a generic | `address u256 u128 u64 bool bytes32` |
| `state { balance: Map<Address, U256>, total_supply: U256 }` (and `extern { .. }`) | `state balance: map[address] u256; state total_supply: u256;`, each on its field's line |
| `#[facts { .. }] fn f(..)` | `op f(..) facts { .. }` (the clause on the op's line, comments dropped) |
| `#[rollback] #[cost(sload 6 + len(xs), ..)] fn f(..)`, `#[cost(5)]` | `op f(..) rollback cost (sload 6 + len(xs), ..)`, `cost 5` (after the zone clauses, before ensures, modifies and the body) |

A malformed form (an unknown attribute, Map<K> without a value) is left as
written, so the parser reports it as a syntax error at its line. Because a
#[facts] clause moves to its fn's line, a facts error names that line
rather than the item's.

A program written this way (tests/sugar/led_*_sugar.tl; examples/ stays
plain on main):

    state balance: map[address] u256;             state {
    state allowance: map[address][address] u256;      balance: Map<Address, U256>,
    state total_supply: u256;                         allowance: Map<Address, Map<Address, U256>>,
    state supply_cap: u256;                           total_supply: U256,
                                                      supply_cap: U256,
    extern invalid_recipient: map[address] bool;  }
                                                  extern invalid_recipient: Map<Address, Bool>;
    op transfer(from: address, to: address,       #[facts {
                amount: u256)                         footprint depth 0: balance[from], ..;
        facts {                                       ..
            footprint depth 0: balance[from], ..; }]
            ..                                    pub fn transfer(from: Address, to: Address, amount: U256) {
        }                                             require!(!invalid_recipient[to], InvalidRecipient);
    {                                                 require!(amount <= balance[from], InsufficientBalance);
        require !invalid_recipient[to] else ..;       balance[from] -= amount;
        require amount <= balance[from] else ..;      balance[to] += amount;
        balance[from] -= amount;                  }
        balance[to] += amount;
    }

### Errors (tl0c, 180-184; unused before)

| error | meaning |
|---|---|
| 180 | a malformed for (for NAME in A..B { or A..=B), or a bound that is not a constant (a parameter or a let) without fuel N |
| 181 | ? not at the end of a let, an assignment to a name or an expression statement (nested, in a return, with a compound assignment), or in a function whose result is not u64, a unit or nothing |
| 182 | under #![mut_checked], an assignment (= or op=) to a let without mut or to a for variable |
| 183 | fn f() -> ! whose body may return (capck.tl's cy_die rule; listed by check0 as violation 183) |
| 184 | a malformed attribute, a lifetime outside unit U<'G>, T<'G>, gen 'G and an attribute's arguments, T<'G> where T is a unit of another generation or of none, a compound assignment's place with a call, a path other than u64::MAX and u8::MAX |

180, 181, 182 and 184 print a message after the line ("tl0c: error 180
line 5: for: the bound is not a constant (..); write for NAME in A..B fuel
N"). tl-ledger adds no error: its misuses are syntax errors of the plain
parser.

### Tests

- tests/sugar/run.sh (scripts/test.sh runs it after the drivers, with the
  drivers' tlc t_sugar): 8 tl0 pairs (t0_attrs, t0_gens, t0_for,
  t0_question, t0_mut, t0_numbers, t0_compound, t0_never; each X_sugar.tl
  and its hand-desugared X_plain.tl give the same build0 ELF bytes and the
  same check0 output, and the sugared program runs to its "Runs: exit N")
  and 4 tl-ledger pairs (led_fn, led_types, led_attrs, led_facts_reject:
  the same tlc check, cost, facts and gen listing and code bytes, the last a
  failing facts clause reported identically): 20 checks, all passing.
- src-tl/tests/sugar.{files,run} (the drivers group): 11 rejects with their
  messages (reject_for_nonconst, reject_for_malformed, reject_q_result,
  reject_q_place, reject_mut, reject_mut_for, reject_never,
  reject_lifetime, reject_gen_mismatch, reject_attr,
  reject_compound_call) and tlc desugar0 of each tl0 pair printing its
  plain twin byte for byte: 19 runs, all passing.

### Fuzz

tests/sugar/fuzz.py TLC [--node] rewrites real programs into the sugar
forms with tests/sugar/sugarize.py (attributes to #[..], module ones to
#![..], unit U@G to U<'G>, @pure_in(G)/@cache(G) and gen G to lifetimes,
"let V = A; while V < B fuel F { S V = V + 1; }" to for, "let t = f(..); if
t == 0 { return 0; }" to ?, x = x op E to x op= E, let to let mut with
#![mut_checked] wherever the function assigns the name, numbers with _
separators and u64/u8 suffixes, 18446744073709551615 to u64::MAX, -> u64 of
a function that starts with exit to -> !; op to fn, map/list types to
Map/Vec, scalar types to Address/U256/.., require to require!, runs of
state lines to a state block, facts/rollback/cost clauses to attributes)
and requires byte-identical output. Results on main (the rebuilt seed):

- tl-ledger: all 26 programs of examples/ and examples/precompiles/
  rewritten (243 fn, 873 require!, 1,219 types, 26 state blocks, 8
  #[facts], 2 #[cost], 15 #[rollback]): tlc gen's listing and code, gen0's
  module (the programs with node lines) and tlc check identical for all 26
  (check and gen of account_keychain and tip403_registry, minutes each,
  with --heavy).
- self: the 41 compiler files of tlc.files rewritten (437 for loops, 1,714
  compound assignments, 1,960 let mut under #![mut_checked], 1,477
  attributes, 22 ?, 3,835 numbers): the tlc built from them is the seed's
  1,880,803 bytes.
- tests: 411 programs of tests/safety, gens, session and units: build0's
  ELF identical and check0's output identical up to line and site numbers
  (a for loop's let and step and a ? test move to the header's line): 0
  differ (1,086 attributes, 133 for, 22 unit U<'G>, 54 lifetimes, 19 -> !).
- node (--node, measured on the hillclimb branch, not rerun on main): 411
  files under src-tl/node, exec, crypto, store, lib and net rewritten
  (2,978 for, 6,970 compound, 8,951 let mut, 9,750 attributes, 121 ?, 21
  -> !, 411 u64::MAX, 31,621 numbers): the validator and the follower
  built from them were the originals' bytes.

The first runs found two bugs, both fixed: the desugarer copied the newline
before a for body's brace twice when the header spanned two lines (a line
shift in check0's diagnostics, never in the ELF), and a single file read
alone (tlc meter0) rejected T<'G> and for bounds whose declarations live
in other files.

### Byte identity

- The bootstrap reaches a fixed point with the sugar code in (seed/tlc
  1,880,803 bytes, sha256 edf0279f..; stage1 == stage2).
- The new seed builds the validator (scripts/node-devnet/build-validator.sh,
  6,755,389 bytes, sha256 ae2999ef..) and the follower (STATE_FILES=full
  scripts/node-follow/build.sh, 6,053,197 bytes, sha256 f6373691..) to the
  bytes main's previous seed builds from the same tree: a program without
  sugar compiles exactly as before.

### Not done, and why

- Sugar in the compiler's own sources: they must build with the previous
  seed, so they stay plain (the fuzz shows tlc builds itself identically
  from a sugared copy).
- Line-exact diagnostics for a #[facts] clause item: the clause moves to
  its fn's line (the plain parser keeps only the clause's token span).
- A for loop over a non-constant range picks the user's fuel; there is no
  iterator protocol (tl-ledger's existing for x in list is unchanged).
- Rewriting examples/tip20_core.tl and src-tl/node/handler_ft.tl in the
  sugar style stayed on the hillclimb branch: the desugared text is not
  main's file byte for byte (a #[facts] clause moves to its fn's line,
  state blocks keep their indentation, and handler_ft.tl has changed on
  main since), so main keeps the plain files.

## Implemented: determinism

Status: implemented. A tl0c pass
([src-tl/tl0c/det.tl](../src-tl/tl0c/det.tl), checked by default, no
`@trusted`) proves that code marked deterministic reaches no source of
non-determinism except through a declared world seam; consensus/, proto/ and
net/ are marked (all of it but one escaped program), the mempool's and the
RPC pool's hash tables are keyed so no result depends on their layout, and a
simulation world plus a VOPR run the real Simplex voter, four validators in
one process, under network, storage, crash and scheduling faults, from a
seed that replays byte for byte.

### How TigerBeetle does it, and what is adopted

TigerBeetle's replica is generic over its IO-facing parts: Storage,
MessageBus, Time and the state machine are comptime parameters, so the VOPR
(src/vopr.zig) instantiates the production replica with testing/storage.zig
(in-memory sectors with read and write faults, misdirected writes and crash
faults on pending writes, bounded per zone by a ClusterFaultAtlas so the
cluster can always repair), testing/packet_simulator.zig (per-path queues,
loss, replay, exponential delays, clogged paths, partitions of several
modes, symmetric or not, with stability times) and TimeSim (ticks with
linear, periodic, step or non-ideal drift). All memory is allocated at
startup, the replica is a single-threaded event loop, and every random
choice comes from one PRNG seeded from the command line. A seed first picks
the fault options (swarm testing); a safety phase runs requests under faults
with crashes, restarts and pauses; a liveness phase heals a core of replicas
and demands convergence within a bound. Checkers compare replicas at every
commit. Determinism is a discipline there: Zig does not check it.

Adopted: the same seams (time, randomness, network, disk, processes,
environment), swapped by the build list instead of comptime (the file that
defines a seam's functions is the instantiation), one seeded PRNG, virtual
time with per-node offset and linear drift, the packet simulator's fault
model, crash faults confined to in-flight writes, crash and restart,
pauses, swarm-picked options, safety and liveness phases, seed replay.
Added: the compiler enforces it (tl0 has one call graph and no hidden
runtime, so a transitive check is cheap and sound up to the gaps below).

### Syntax

- `@deterministic;` (a module attribute): every function of the file is a
  root. `@deterministic` before a fn: that function is a root. The pass
  reads these plain spellings only, and tests/det uses them.
- `@nondeterministic("reason");`: the ratchet's escape; the file's
  functions are not roots (code they reach from a root is still checked). A file may not carry both (208).
- `world NAME { clock: f, g; rand: h; net: ..; disk: ..; spawn: ..; env: ..;
  host: ..; out: ..; jit: ..; }`: the listed functions are the seam; a call
  to one ends the reach and its body is the world's (never a root). A name
  the program does not define is skipped, so one world file serves every
  build ([src-tl/world/os.tl](../src-tl/world/os.tl) for rt.tl and sys.tl,
  kept out of tlc's own sources so an older seed still builds them); a var
  or const is 208. Seams sit next to the code they wrap: net/sock.tl,
  peers.tl, bstore.tl, dpeers.tl, args.tl; consensus/verify.tl (batch
  verification's random coefficients), epoch.tl, dkg.tl (their files);
  crypto/jit_map.tl, bls12381_jit.tl, chacha20poly1305.tl (CPU features,
  generated code); node/hex.tl (the node's process model and randomness);
  node/mempool.tl (its feed, trace clock, environment switch);
  node/val_glue.tl (the voter's host hooks in the full node).
- `@keyed(K) var T`, `@keyed(K) fn f`, `@commutative fn f`, `@sorts fn f`:
  keyed tables (below).

A world item is one item in tl0c/parse.tl (dt_item_at, a three-line hunk
in decls); the attributes are words of safety.tl's sf_attrs; the pass runs
from checked.tl's sf_passes over every function, @legacy and @trusted ones
too, like effects. tlc check0 prints `determinism roots R reach N seams S
seam_calls C trusted_call2 K keyed_tables T keyed_fns F folds G` and one
`det violation C line L fn F root R` per violation.

### Error numbers (200-209) and what is enforced

From every root, over the direct call graph, every function reached
without passing a seam may not contain:

| error | source |
|---|---|
| 200 | a syscall6 of another number, or one that is not one value; exit and exit_group are fine (nothing runs after them), and so is madvise with a literal hint that keeps memory's contents (normal, random, sequential, willneed, hugepage, nohugepage, cold, pageout, populate) |
| 201 | reading or waiting on time: clock_gettime, gettimeofday, time, nanosleep, clock_nanosleep |
| 202 | randomness: getrandom |
| 203 | the environment: argc, argv, an open of a "/proc..." path |
| 204 | an mmap or arena address in arithmetic that can reach output: `* / % \| ^ << >>` on it, or `&` with a mask of 4096 or more (the kernel picks the base; offsets within a page are fixed); the taint follows lets, stores to globals and returns, to a fixpoint |
| 205 | processes and shared memory: fork, vfork, clone, clone3, futex, wait4, waitid, kill, a raw mmap |
| 206 | a loop that touches a @keyed table outside the table's own @keyed functions and outside a @commutative fold |
| 207 | in a fold's loop: an early exit (break, return), output (put, put_num, flush, a seam call), or an append (`X[n] =` with n stepped in the loop) unless the function also calls a @sorts function |
| 208 | a read of a table key outside its @keyed functions; a malformed world; a file both deterministic and escaped |
| 209 | call2 (an indirect call) outside a @trusted function and outside a jit seam |

Memory never written reads the same in every run without a rule: a let has
an initializer, globals are bss, arena_alloc and mmap return fresh zeroed
pages and the arena never frees (tl0c/gen.tl gen_runtime).

tests/det: 23 programs (each error, the escape, a keyed
table with its fold and its sort, madvise hints), run by
src-tl/tests/det.run. getrandom is now a typed syscall in safety.tl's table
(n bytes at b; tests/safety/ok_sys_random, reject_sys_random_short), so the
node's rand seam nd_random64 is @total and rpc_filter's flt_getrandom is no
longer `@trusted`: the trusted table is one row shorter (1,217 -> 1,216).

### Applied, and the meter

scripts/meter.sh prints `deterministic D P (escapes E files)` and per
directory `detdir` lines; `--check` holds docs/ARCHITECTURE.md's
"Determinism ratchet: deterministic >= N function lines". Now 24,021 of
387,018 function lines (6.2%), one escape (net/p2p_fetch.tl, the follower
fetch program's main):

| dir | deterministic function lines |
|---|---|
| consensus | 6,153 of 6,153 (100%) |
| proto | 6,151 of 6,151 (100%) |
| net | 9,611 of 10,690 (89.9%; p2p_fetch.tl escaped) |
| node | 926 (node/mempool.tl) |
| world, drivers | 311 (world/sim.tl), 869 (drivers/vopr.tl) |

Every build that links these files passes: the 36 src-tl/tests lists that
link one (consensus, proto, net, VOPR), the p2p follower
(net/p2p_fetch.list) and the validator
(scripts/node-devnet/build-validator.sh). net/sock.tl's sk_now_us,
net/peers.tl's np_nodelay, proto/mc.tl's mc_arg (the model checkers'
arguments) and node/val_glue.tl's vc_sload (consensus/vcfg.tl's read of the
node's state) are seams too. Found on the way: the certificate
sender (consensus/certs.tl cct_send_h) read the wall clock through
net/sock.tl sk_now_ms; batch verification draws getrandom coefficients;
the BLS JIT reads cpuid and an environment switch; below the voter's host
hooks the full node reaches madvise, sched_yield, prctl, fork and /proc.

### Keyed tables

The rule: a deterministic function may probe a keyed table through the
table's @keyed functions (their results do not depend on the key), but a
loop that walks the table is an error (206) unless it is a @commutative
fold that exits early, outputs or appends nowhere (207), an append being
fine when the function then sorts by a key-independent order (@sorts).
Reading the key elsewhere is 208.

Applied: node/mempool.tl's mp_ix and mp_incx and node/rpc_pool.tl's pl_hx,
pl_sx and pl_ax homed a key at (k ^ (k >> 29)) & mask of a transaction
hash's or address's own bits, so keys with equal low bits shared one probe
chain.
Their home is now SipHash-1-3 (node/hex.tl nd_sip13, checked against the
reference's vectors) under a 64-bit key drawn once at init from the world's
rand (nd_random64: getrandom in production; a simulation derives it from
the seed, so every seed also explores another bucket layout). mempool.tl
is @deterministic, so its tables' rule is enforced; rpc_pool.tl is still
@legacy and not a root (its @keyed annotations are in place).

tests/node/keyed (scripts/test.sh's node group): 20,000 keys with one
home under the old hash cost 199,990,000 probe steps in a table using it
(n(n-1)/2) and 1,737, 1,712 and 1,748 in the mempool's real mp_incx under
the random key and the fixed keys 1 and 99991 (0.09 a key);
tests/node/mempool passes unchanged. Cost: a table operation is slower
(mp_incx put, has and del, 7.2M operations on the loaded Hand: min 262 ms
before, 631 ms after, about 50 ns an operation; the mempool does a few per
transaction, beside microseconds of hashing and signature recovery). Not
bench-boxed.

### The simulation world

[src-tl/world/sim.tl](../src-tl/world/sim.tl) (@deterministic, checked):
splitmix64 from the seed; one virtual clock in ms, read by each node
through its offset and a linear drift of up to 1,000 ppm; a packet
simulator over 65,536 packets (loss, replay, a delay of min + uniform with
a 1-in-20 tail ten times longer, so reordering; clogged paths; partitions
of uniform size, isolating one node or uniform per node, symmetric or
asymmetric, with stability times); per node a durable image (a write lands
at once, or a prefix when the node crashes during it; reads fail
transiently and are retried; latent sector corruption behind an option);
per node up or down, restarting after a seed-chosen time, and pauses (its
packets and timers wait, then run late). Which ready event runs next is
the seed's choice: that is the interleaving and pausing, done at the world
seam with the voter unchanged.

### VOPR

[src-tl/drivers/vopr.tl](../src-tl/drivers/vopr.tl) (@deterministic,
checked): four instances of consensus/simplex.tl in one process over
world/sim.tl. Blocks are digests (id, view, height, parent id) that a
leader's node_propose creates; the node layer forms certificates at 2f + 1
votes, gossips them and rebroadcasts them on timeouts, as commonware does
(into sx_on_cert); journal_persist writes each 64-byte record to the node's
durable image, which a restart reads back (dropping a torn tail) before
sx_restore. Usage:

    vopr seed S [M]      one run: steps, time, height, faults, trace hash, result
    vopr replay S [M]    the run twice in one process; the hashes must match
    vopr swarm S K [M]   seeds S .. S+K-1 (exit 1 when M = 0 and a seed fails,
                         or M > 0 and none does: the mutant must be caught)
    vopr trace S [M]     one line per event

Checks at every event: no two blocks finalized at a height (1); every
node's running hash over its finalized chain agrees at each height (2); a
node finalizes only children of its last finalized block (3); from the
simulator's own ledger of what each node sent, which a crash does not
erase: no two notarize votes from one node in a view (4), no finalize after
nullify (5), finalize and notarize agree (6); liveness (7): after the 20 s
safety phase faults stop, every node restarts and unpauses, the network
heals, and every node must finalize 3 more blocks within 30 s.

A seed picks delays (min 0-30 ms, mean 30-100 ms), loss 0-30%, replay
0-50%, clogs, partitions, read faults 0-10%, torn writes 0-10%, crashes,
restarts within 3 s, pauses up to 2 s, pending verifies, timeouts of 300 to
1,000 ms and each node's clock offset and drift.

Results on the Hand: 20,000 seeds of the protocol, 0 failures (3 min 12 s
on the loaded Hand; 2,000 seeds take 10.6 s). Mutants, 500 seeds each
(caught, first seed, check): 1 the voter's SXM_FIN_AFTER_NULL 476, seed 1,
check 5; 2 a dropped retransmit (the node drops its retransmitted votes
and certificates) 484, seed 1, liveness; 3 a skipped fsync (journal_persist
returns before the record is durable) 450, seed 1, check 4 (the restarted
node votes again in a view); 4 the voter's SXM_QUORUM_2F 138, seed 3
(liveness), a conflicting finalization first at seed 38 (check 1); 5 the
voter's SXM_NO_JOURNAL 277, seed 1, check 4. Option 9, latent journal
corruption (past the fault model: one copy cannot be repaired): 113, first
seed 5, check 4. Replay: `vopr replay 174` gives trace hash b0aead4f14834a80
twice in one process; `vopr trace 174` (6,988 lines) and `vopr swarm 1
2000` give the same sha256 in separate processes. The first swarms found
two harness bugs, fixed: writes after a node's death landed, and without
certificates a restarted node never learned old notarizations (the
cluster stalled).

scripts/test.sh runs src-tl/tests/vopr.run (300 seeds, two replays, each
mutant caught within 50 to 100 seeds; about 3 s); TL_HEAVY=1 adds
vopr.heavy (20,000 seeds, 2,000 per mutant, option 9).

### Production builds

The annotations and world items generate no code: sx_validator,
simplex_dst, cons_fuzz, proto_mc, net_sxres, dkg_outcome, net_devnet and
simplex_devnet built from these sources by this compiler are byte-identical
to the same programs built from the sources before it by the seed before
it. Node builds change only by the keyed hashing (node/hex.tl's new
functions and the two tables' homes). seed/ is bootstrap --update's output
and a fixed point.

### Default on: node/, exec/, store/, xe/

The rule is the default in node/, exec/, store/ and xe/ as it was in
consensus/, proto/ and world/: every .tl file of these directories but
their drivers/ carries `@deterministic;` (gen0 writes it into every module
it generates) or `@nondeterministic("why");`, and scripts/meter.sh --check
fails on a file with functions and neither ("Determinism scope" in
ARCHITECTURE.md), so a new file is checked without anyone asking. tl0c
cannot see paths (a build is files joined by 0x1c), which is why the
marker is written once per file and the meter enforces it, rather than the
compiler reading a directory.

What changed in tl0c/det.tl:

- `@nondeterministic("why") fn f` is a function's escape, the narrowest
  one: f is no root, a call to it ends the reach as a seam's does, it is
  207 inside a fold, and the meter counts its lines as escaped
  ("Determinism escape ratchet"). Before a var it is 60, and with
  `@deterministic` on the same function 60.
- A parameter or let shadows a global of its name for 204's address
  taint: rt.tl's `var src` holds no address, but a function that stored an
  mmap address into a local named src tainted the global, so every
  parameter named src in the program was an address (crypto/x86_jit.tl's
  `8 * src`).
- rt.tl and sys.tl declare their own seams (world rt: flush, rt_retry,
  read_all; world os: the sys_* file, process and argument calls), so a
  program has the OS world whether or not its list names world/os.tl
  (which stays, empty). check0 prints the determinism line only for a
  program with a root, an escape or a violation.
- The report adds `escapes E escape_calls C`. scripts/meter.d/det.sh
  prints three meters: `deterministic` (seam functions, named by a world
  item of their own file, are the world's and no longer count),
  `det_escaped` (the lines of escaped files and functions) and
  `det_unmarked` (scope files with neither marker), each with its ratchet
  in ARCHITECTURE.md.

Applied: 235 functions became seams in 47 new world items next to them
(spawn 105, disk 57, clock 29, env 21, net 11, out 9, rand 3), and 51
functions carry an escape with its reason: the forked workers' bodies and
their spin-waits (node/import.tl's TL_PAR workers and committer wait,
node/fpx.tl, the warm builder's hand-off, store/state.tl's parallel hash
and compaction, store/trie_async.tl's root verifiers), the JSON-RPC
server's socket loops (node/rpc_fw.tl, rpc_http.tl, rpc_workers.tl,
rpc_ws.tl), the metrics process (node/val_harness.tl), the proposer's
speculative-build wait (node/propose.tl pr_fx_take) and the statetest and
blocktest entries' argc. A thin wrapper (the syscall and its marshalling)
is a seam; a function that mixes a source with logic is escaped, and the
escapes that a few extracted lines would turn into seams are listed in the
lane's notes (most are an inline sched_yield where node/hex.tl's nd_yield
seam exists). No statement changed.

| dir | deterministic function lines before (8202b934) | after | without drivers/ |
|---|---|---|---|
| node | 938 of 115,352 (0.8%) | 111,443 (96.6%) | same (no drivers) |
| exec | 0 of 24,317 | 18,305 (75.3%) | 18,305 of 18,606 (98.4%) |
| store | 0 of 52,103 | 33,522 (64.3%) | 33,522 of 35,173 (95.3%) |
| xe | 0 of 27,248 | 23,289 (85.5%) | 23,289 of 23,492 (99.1%) |
| src-tl | 25,372 of 437,259 (5.8%) | 210,584 of 437,362 (48.1%) | |

The rest of each directory is seams (3,327 lines tree-wide) and escapes
(4,225 lines: 51 functions and net/p2p_fetch.tl). consensus/ and proto/
show 99.5% now only because their seam functions stopped counting.

Keyed tables in scope: besides the mempool's and the RPC pool's,
store/v3_rt.tl's record index and overflow (v3t_aix, v3t_six, v3t_ast,
v3t_sst) and node/state_disk3_rd.tl's overlay index and caches, homed by
the same hash, are `@keyed(v3t_k0)`; node/state_disk3_dix.tl's digest cells
and stash `@keyed(d3d_seed)` (d3d_stat a fold); xe/xe_aix.tl's account index
`@keyed(xai_k0)`, each with its hash and probe functions. No walk of them
outside their own code reaches a result: eviction runs a clock hand in
entry order, commits and wipes walk slabs and lists in insertion order.
The rule sees one key word per table (v3t_k1..k6 and xai_k1..k2 are read
unchecked) and only loops that name the table's global, so the walks
through v3_rt's span accessors were read by hand.

Cost: none. Every build list (src-tl/tests/*.files: the 151 programs that
build at the base), the validator in seven configurations (default,
PIPE_PROPOSE=1, STATE_FILES=xe with and without admission's source,
disk3, disk3 pipelined, FULL_R3=0), the follower, the offline builder in
four, and the exec drivers are byte-identical built from this tree by
this compiler and from 8202b934 by its seed; only tlc itself, the tools
that link gen0.tl (dst, fuzz_native) and fuzz_tlc (its program buffer
grew) differ.

Bugs: the corpus has no fixed bug of this rule's classes that it rejects
on the bug's line. A search of every fix on main found the
nondeterminism bugs to be fork and shared-memory races (#629's warm-build
mailbox read after the fork, r3fork, d3fill, d3write, the retired disk2
sealer, 8208c413's xe publication order, c6412a3a's two builders over one
mailbox) and one host dependence (48253325, the CPU count past a loop's
fuel). The rule sees the fork, futex or shared mmap (205) but not the
racing load or store, and those sites are now seams or escapes, so no
bugrev case would fail on the bug's line. No fixed bug was an iteration
order, address, time-in-a-result or indirect-call bug (204, 206-209).

Found on the way (not fixed here):

- node/state_disk3_xe.tl seeds disk3's xe digest index with
  `xo_now() ^ wmul(xo_getpid(), ...)` and xe/xe_in.tl the account index
  with the clock: lookups do not depend on them, but whether a stash
  overflows (a halt in disk3's index, the general tier in xe's) does. Both
  should draw from the world's rand.
- node/import.tl imp_px_exec: whether a transaction's result comes from a
  TL_PAR worker's record or the committer depends on timing; results are
  equal only if exec_par_commit's read validation and the exec_par_trust
  path (which commits a record without re-checking its reads) are right
  for every interleaving.
- store/v2_wal.tl's WAL id is the clock and pid (datadir bytes differ
  between runs; not consensus data); store/v2_import.tl's worker count
  comes from sched_getaffinity, so the datadir an import writes may differ
  between machines while its roots do not.

### Gaps, and why

- A seam's result is not followed: a clock or pid read through a seam can
  still reach a result (the xe digest index's seed above). Forked workers
  over shared memory are escapes, so a race between them is outside the
  rule; VOPR interleaves nodes (each a cooperative actor that the seed
  pauses and resumes), not one node's forked workers.
- 204 is syntactic: an address operand must stand next to the operator
  (a + b & m with only a an address is missed), relative comparisons of
  addresses from different mmaps are allowed, and addresses passed through
  memory (stored in a table, hashed later) are not followed.
- A fold's totality is trusted: `if v < best` over ties keeps the first in
  slot order; the checker does not prove the comparator total.
- call2 in a @trusted function or a jit seam is counted, not checked: the
  generated code is not on the call graph.
- VOPR has no byzantine node (simplex_dst covers one) and no BLS: votes
  carry no signatures and certificates no bytes. Its storage faults stop
  at what one journal copy survives (torn in-flight writes, transient read
  errors); latent corruption is an option that finds the expected double
  vote. The full node (execution, state, the resolver) is not in it.

## Implemented: modes (OxCaml and vox)

Status: in tl0c on main (brought over from hillclimb/modes onto main's
checked compiler; "On main" below says what changed). OxCaml's mode axes (locality,
uniqueness, contention, linearity), its zero_alloc checker and the vox
fork's ghosts, refinements and disjoint sub-spans, checked locally, relied
on at every call and, where the fact allows better code, consumed by the
code generator. The pass is src-tl/tl0c/modes.tl (checked: no @legacy, no
@trusted; every one of its trap sites proven), with hooks in safety.tl
(attributes, the call-site refinement proof, sf_md_refine), gens.tl (the
stage axis, items and attribute binding), parse.tl (one hunk: the items)
and gen.tl (erased ghosts, refined parameters' bounds, kept loads of unique
spans). The compiler's own sources use none of the new syntax, and the seed
is rebuilt with modes.tl to a fixed point.

### The framework

A mode is a property of a value's use, not of its type: every value stays
a u64. Each binding (parameter, let, global, result) carries one mode per
axis; each axis is a lattice; a value flows only where its mode is at most
what the destination allows (submoding, actual <= expected). Modes are
inferred inside bodies (a let's mode is the join of everything assigned to
it, to a fixed point, as gens.tl did for stages) and declared at signatures,
so a caller relies on the callee's @mode without looking inside it. All
axes are bit sets in one word (md_ev): join is OR, actual <= expected is
(actual & `expected) == 0, a chain a < b < c is the down-closed masks
1 < 3 < 7. Locality also carries, per value, the parameters it derives from
(md_ep), from which the per-function escape summaries are computed over the
call graph.

gens.tl's @stage is now the framework's stage axis (bits 0..5, const <
fork < chain < block < tx < dynamic): md_stage_flow replaces gn_stages and
gn_estage with the same sinks, the same join rules and the same error 156
(tests/gens: 27 of 27 unchanged; tests/modes/fuzz_stage.py: 2,300 random
staged programs, of which 1,775 are rejected, give the same exit, error and
line under main's seed, whose gens.tl runs the checked gn_stages, and under
modes.tl).

### Syntax and errors (190-198; 156 stays the stage axis's)

    region Tx allocs by tx_alloc ends by tx_reset;      a scoped arena
    @mode(p: local, q: unique, r: contended, t: once, return: local) fn ...
    @mode(contended) var g;  @mode(shared) var g;       memory shared across forks
    @atomic fn ...                                      a contended memory accessor
    @zero_alloc fn ...   @zero_alloc(strict) fn ...
    @ghost(cap) fn f(..., cap: u64)    let m = ghost(n + 1);
    type Idx = u64 where self < N;     (<, <=, >, >= joined by &&)

| error | rule |
|---|---|
| 190 | a malformed mode, region, type or ghost list: an unknown word, two modes of one axis, unique on a parameter without a @span, once on a parameter that is not a linear session token or many on one, a region naming no function, an empty refinement |
| 191 | locality: a value local to a region (from its allocator, or a parameter declared local) stored in a global or in memory, returned from a function not declared to return local, or passed to a parameter that lets it escape (declared global, or inferred: the escape summaries) |
| 192 | locality: a local value read after a call that may reach its region's ender (text order; a loop whose body may reach it makes a value from before the loop stale throughout it), or passed to a call that may reach the ender unless the parameter is declared local |
| 193 | uniqueness: at a call, a unique span argument may overlap another span argument (proven only from distinct roots, a global array or a fresh allocation, the caller's own unique parameter, or offsets that end before the other begins: f(p, k, p + k, m)) |
| 194 | contention: a load or store through a contended address (or a store through a shared one), an element of a contended global array, or a contended address given to a syscall or call2, outside an @atomic function |
| 195 | contention: a contended value into an uncontended global, parameter, result or memory |
| 196 | zero_alloc: an allocation (arena_alloc, arena_reserve, mmap, syscall6 mmap/brk/mremap or a non-constant number, call2) reachable from the function, on any path (strict) or on a path that does not end in a call that never returns (relaxed) |
| 197 | a ghost in real code (a branch, an address, a store, a real argument), a ghost argument or ghost let that could have an effect (a call that is not pure arithmetic, a load), a ghost let's name declared again |
| 198 | an argument for a refined parameter not proven in range by the interval prover, in any function, checked or @legacy |

### Table

| OxCaml/vox feature | tl0 syntax | local check | global guarantee | codegen it unlocks | status |
|---|---|---|---|---|---|
| modes: lattices, submoding, inference in bodies, modes at signatures | modes.tl's engine (md_begin, md_expr) | joins over a body's assignments; sinks against declarations | a callee's declared mode holds at every call | (per axis below) | done |
| binding times (gens' @stage) | @stage(...) | 156 | as before | memoisation (gens) | re-hosted as the stage axis, behaviour unchanged |
| locality (local/global, regions) | region R allocs by f ends by e; @mode(p: local, return: local) | 191, 192 with per-function escape summaries | no pointer into R is live when e returns | e resets R with one store; allocation is a bump with no growth path | checked and tested; not applied in the node (below) |
| uniqueness (unique/aliased) | @mode(p: unique) on a @span parameter | 193 at every call | p's bytes overlap no other span argument | loads through p kept in registers across stores through the other spans | done; micro-benchmark -10.5% instructions |
| contention (uncontended/shared/contended) | @mode(contended) var, @mode(shared) var, @atomic fn | 194, 195 | shared memory is touched only by its declared accessors | (none: x86 word accesses are already atomic; the accessors are the audit list) | done on exec/par_ahead.tl's shared table |
| linearity (once/many) | @mode(t: once) | 190: once only on a linear session token | tl0c/session.tl's tokens (120-127) are the linear values | none | mapped onto sessions, not duplicated |
| zero_alloc (strict, relaxed) | @zero_alloc, @zero_alloc(strict) | 196, summaries over the call graph | nothing reachable allocates | none (a check) | done; applied to word arithmetic and the fast lane's lookups |
| vox ghost mode | @ghost(p) parameters, let x = ghost(e) | 197 (a ghost is never a local of the generated code) | ghosts feed @pre and other ghosts only | erased: no register, slot or argument; same bytes as without | done |
| vox refinement types | type Idx = u64 where self < N | 198 at every call, assumed in the body | the parameter is in range wherever it is used | the parameter starts with its bound: a[i] with N <= len(a) has no bounds check | done; applied to handler_ft.tl |
| vox borrows and slices | split_at as f(p, k, p + k, m) with a unique span | 193 proves the two halves disjoint | parallel use of disjoint sub-spans | as uniqueness | partial (below) |
| layouts (void kind, unboxed pairs) | | | | | skipped (below) |

### Locality

A region item names its allocators and its ender. A value is local to R
when it comes from an allocator of R (or a function declared to return
local, from local arguments); a parameter declared local is local to every
region inside its function. Memory never holds a local pointer (a store of
one is 191), so a loaded word is always global and the analysis needs no
heap model. The escape summaries (md_summaries) find, for every function,
the parameters that may reach a global, memory, a non-local result or an
escaping parameter of a callee, to a fixed point over the call graph, so a
helper that only reads a buffer needs no annotation to take a local one.
Together with 192 this is the invariant a bump arena needs: when the ender
returns no pointer into the region is live, so the reset is a single store
of the bump pointer and nothing is ever freed piecemeal
(tests/modes/ok_region.tl's tx_reset). Not applied in the node: the
transaction handler's scratch (hd_w, hd_b, hd_x, ...) is fixed buffers
allocated once and reused, not an arena that a transaction fills and resets,
so there is no region to declare without first redesigning that scratch.

### Uniqueness and the kept loads

At every call of a function with a unique span parameter the argument is
proven disjoint from every other span argument (md_unique_call): distinct
global arrays, a fresh allocation (arena_alloc, mmap, a region's
allocator) against anything else, the caller's own unique parameter
against its other span parameters, or one root with offsets that end
before the other starts (constants, or the split f(p, k, p + k, m)). The
code generator relies on it (md_cse_*, gen.tl gen_call): in such a function
each load64(P) or load64(P + C) inside P's constant span that the body names
twice gets a hidden local; the first load keeps its value there and a later
one reads it back, unless a call, a store to a global, a syscall, call2 or
read, a store that is not provably inside another span parameter's bytes,
a store through P, or a label (a join) came since. Only the noalias fact
makes the stores through the other spans harmless.

tests/modes/ok_unique_mac.tl, a 4-word schoolbook multiply-accumulate into d
written plainly (each word of a and b loaded where it is used): with
@mode(a: unique, b: unique) mac4 is 323 instructions, without (the same
body) 361, -38 (-10.5%); the code is straight-line, so that is also the
count executed per call, and both give the same sums. On the node's own hot
word and field routines (exec/word.tl's w_add_c_s, w_sub_s, w_mul, the
crypto field code) the kept loads find nothing to keep: their authors
already load every word once into a let, which is the transformation the
noalias fact makes safe, and a scan of src-tl for functions that load the
same span word twice around a store found none on a hot path. So no node
function is annotated unique and no production code changes.

### Contention

exec/par_ahead.tl's shared mapping (MAP_SHARED, forked into the TL_PARX
workers) is @mode(contended) var pax_tab. Its word accessors (pax_g_tab,
pax_tld, pax_tst, pax_hld, pax_hst, pax_sld, pax_sst) are @atomic: on x86
each is one aligned 8-byte access, single-copy atomic under TSO, and they
are the audit list for the control page and the headers. The four places
that hand a worker or the committer a slice it owns by partition (a
worker's record region and its senders' slots, written only by the worker
g % n == w; the headers worker 0 groups between the phase-1 barrier and
PAX_SCHED; import.tl's imp_pa_tab and imp_pa_hdr, the committer's view of
published headers) go through pax_own, an @atomic accessor whose declared
uncontended result is that claim; pax_g_own is the same claim over the
whole table as a span, for the summary's counters (main's checked
imp_px_sched_put takes the table as a span). Any other plain load or store
through pax_tab is now 194, and the address flowing anywhere else is 195.
The follower's check0: 3 moded functions, 9 atomic accessors, 0
violations. Not covered:
import.tl's own loads through imp_pa_hdr (they are behind pax_own's claim),
store/r3.tl's rings and store/v3_rt.tl's record table (their writers are
already units minted by MADV_WIPEONFORK handles, 118).

### zero_alloc

As OxCaml's checker: a per-function summary, composed over the call graph
to a fixed point, strict (any path) or relaxed (paths that do not end in a
call that never returns, as OxCaml's relaxed meaning exempts paths that
raise; never-returning functions come from safety.tl's divergence facts).
tlc check0 lists every offending call of an annotated function, not only
the first. Applied: @zero_alloc(strict) on exec/word.tl's w_add_c_s,
w_sub_s, w_mul, w_divcore_s, w_shl and w_shr_fill (the EVM's word
arithmetic), @zero_alloc on handler_ft.tl's hd_ftg_find, hd_ftg_ring,
hd_ftg_limb (the memoised lookups) and hd_ftp_parse. Found, and left
unannotated: the TIP-20 fast lane's entries (hd_ftf_pre, hd_ftf_post,
hd_ftt_call) are not allocation-free. Every scratch getter allocates on
first use (hd_ftfb, hd_fttb, hd_ftcb, hd_ftb behind hd_map, hd_fp_init,
np_init, np_noncred_init: if g == 0 { g = nd_alloc(..) }), a new state entry
grows the tables (hd_ftf_ent, hd_ftt_ent), a log grows its buffer
(hd_lg_add), and keccak256 (hd_ftk_hh, hd_ftk_seen, hd_ftn_seen_slot)
allocates in its own setup. The first-use allocations happen once per
process; making the lane zero_alloc means moving them to init or to static
arrays and pre-sizing the entry tables.

### Ghosts

@ghost(p) marks parameters and let x = ghost(e) marks lets that exist only
for proofs: @pre, other ghosts, ghost arguments. The code generator erases
them (no register, no frame slot, no argument pushed or passed; a call
evaluates no ghost argument, an inlined call binds none), so ghostliness is
checked where the code generator resolves names: a ghost named in real code
has no place to load from and is 197. Because the argument is not
evaluated, a ghost argument or initializer must be effect-free and total
(pure arithmetic, no call, no load: 197). The interval prover values
ghost(e) as e, so a ghost let proves a @pre at a call. A @pre that names a
ghost must be proven at every call: an unproven @pre becomes a check on
entry, which would read the ghost, so it is 197. tests/modes/ok_ghost.tl
and ghost_plain.tl (the same program with the ghosts removed, its @pre
naming the ghost's value: a function with a @pre compiles differently from
one without) compile to the same bytes, inlined calls included
(scripts/test.sh checks it). Struct
fields are not done: tl0 has one struct, and node records are pv/fld arrays
typed at their accessors.

### Refinements

type Idx = u64 where self < N declares a refined u64 (to the units pass a
unit, so it does not mix with other units; a plain u64 or literal flows in
when proven). An argument for a parameter of type Idx is proven in range at
every call by safety.tl's interval prover (md_ty_site, from the call's
argument intervals), in every function, checked or @legacy: unlike @pre,
whose unproven sites become a check on entry, a refinement is a hard error,
because the code generator relies on it. The body assumes it
(sf_md_refine) and gen.tl starts the parameter (and an inlined copy's) with
the bound, so the existing bound marks drop the a[i] check. Applied:
handler_ft.tl's kept-slot index (type FtcIx = u64 where self < HD_FTC_N on
hd_ftc_get, hd_ftc_put, hd_ftc_drop, replacing their @pre) and lane counter
(type FtLane = u64 where self < 4 on hd_ft_count, hd_ft_take).

### Borrows and slices

Partial. A split is proven, not trusted: f(p, k, p + k, m) passes the two
halves of a span to a function whose @mode(a: unique) parameter takes one
of them, and 193 proves [p, p + k) and [p + k, p + k + m) disjoint from the
offsets (tests/modes/ok_unique.tl's split, reject_unique_split.tl). The
parent is frozen while the children live because the children exist only
for the call; there is no borrow that outlives a call, no rejoin operation
and no ghost model of the contents (vox's Slice.current/final). The
parallel workers' slices of the shared buffer (a worker's record region at
PAX_REG0 + w * PAX_WREG) are disjoint across processes, by w, which a
call-site proof cannot see; they stay behind pax_own's audited claim.

### On main

modes came over from hillclimb/modes (on hillclimb/all) after main had made
the compiler checked and gens had been ported and made checked there. What
changed on the way:

- The attribute words: main's @budget, @insns and @cost sit before gens'
  words and the determinism pass's five words follow them, so @mode,
  @atomic, @zero_alloc and @ghost are words 32 to 35 of sf_words (256
  bytes, 246 used). Error
  numbers stay apart: sugar 180-184, modes 190-198, determinism 200-209.
- The stage axis replaces main's checked gn_stages; main's version differed
  from the branch's only in halting guards, so md_stage_flow keeps its
  rules and adds the same guard on gn_nsites (a @capacity counter on main).
- The inliner: main binds a lone number or const argument to its parameter
  (il_sa 2). A ghost argument now uses its own mark (il_sa 3) and is
  decided first, so a constant ghost argument is erased, not bound.
- gen_func_body: the kept loads' hidden locals are taken after main's check
  of an unproven @pre on entry (t0_pre_entry).
- Ghosts and main's @pre check on entry: the interval prover values ghost(e)
  as e (md_ghost_fn), so tests/modes/ok_ghost.tl's @pre is proven at both
  calls, and ghost_plain.tl keeps a @pre with the ghost's value, since a
  function with a @pre compiles differently from one without.
- exec/par_ahead.tl: main made pax_sched_put checked, with imp_px_sched_put
  taking the table as a span, so it goes through pax_g_own (a checked
  @atomic accessor whose uncontended span result is the claim) instead of
  the branch's @trusted wrapper over pax_own. Every other annotation of the
  branch applies to main's node files as it was (exec/word.tl, handler_ft.tl:
  none dropped).
- tests/crypto/ctlint/run.sh and src-tl/tests/modes.files list
  tl0c/modes.tl with main's file lists (errs.tl).

### Layouts (skipped)

A void kind: ghosts already have no layout (no register, slot or argument),
which is the use the task names. Session tokens are not zero-size in tl0:
a token is a handle or flag whose 0 means the step failed (127 checks it),
so erasing them would change the protocol's code. Unboxed two-word results
in rax:rdx: tl0c returns one word in rax at every call site, inlined bodies
included (il_call's return slots), and the language has no pair type or
two-value let; adding them touches the parser, both calling conventions
(stack and register arguments), the inliner and the safety walk's return
intervals, which is more than a cheap change, so it is left out.

### Tests

- tests/modes (src-tl/tests/modes.run, scripts/test.sh's drivers group):
  43 reject programs, one per rule and form (190 malformed words, axes,
  unique without a span, once and many, a region naming no function, an
  empty refinement, an unknown ghost; 191 global, memory, return, inferred
  escaping parameter, declared local parameter, a local result from
  elsewhere; 192 read after the ender, in a loop, through a callee, a local
  parameter; 193 same array, overlap, two plain parameters, a wrong split;
  194 load, shared store, contended array; 195 escape to a parameter, a
  shared global, a result; 196 direct, through callees, strict, raw mmap
  syscall, a loop; 197 branch, store, real value, effectful argument,
  loading ghost let; 198 unproven, one past the bound, below the lower
  bound; 156 through an unstaged helper), and 9 ok programs that also run
  to exit 0 (ok_region, ok_contended, ok_unique, ok_unique_mac,
  ok_unique_kept, ok_once, ok_zero_alloc, ok_ghost, ok_refine, and
  ghost_plain); scripts/test.sh also checks that ok_ghost.tl and
  ghost_plain.tl compile to the same bytes.
- tests/gens: 27 of 27 with the stage axis re-hosted.
- tests/modes/fuzz_stage.py: random staged programs against main's seed
  (gens.tl's checked gn_stages, REF): 2,300 programs (seeds 11 and 3),
  1,775 rejected with 156, 0 differences in exit, error or line. Once the
  seed carries modes.tl, REF must name a compiler built before it.
- tests/modes/mutants.py, hand mutants of modes.tl and gen.tl's hooks,
  each built and run against tests/modes, tests/gens, the ghost erasure
  and the stage fuzz: 23 mutants, 23 killed (subsumption always true, the
  escape check and its summaries, the loop and call forms of 192, shared
  stores, contended loads, the disjointness of one root and of two
  parameters, the adjacency bound, both refinement bounds, both ghost purity
  checks, the exit-path rule, the mmap syscall, strict read as relaxed, the
  kept load across a store through the span itself, across a join, across
  a call, across a store to a global, the stage join through unstaged
  calls, the inliner evaluating a ghost argument). The kept loads' mutants are killed
  because ok_unique_kept.tl puts main first (so its calls are not inlined
  away) and md_cse_begin binds a label, so every hit is decided on the
  pass that emits it, not against a bind left by gen_func's rewound first
  pass.
- scripts/mutate.sh gains a modes area; its schemata cannot run on a
  checked file yet (a dropped loop step breaks the fuel proof, so every
  build fails at that line), which is why the mutants above are by hand.

### Measured

On main before sugar and determinism (base e15c154, the hosted Hand,
BUILD_JOBS=2); the tests below were run again after the rebase onto them:

- The compiler: the seed rebuilds to a fixed point with modes.tl
  (1,760,099 to 1,871,075 bytes, sha256 32ae3c82...; sh
  scripts/bootstrap.sh: seed == stage1 == stage2).
- Zero cost where nothing is declared: main's sources (seed/FILES) built by
  the new compiler give main's seed byte for byte (sha256 69c860e5...), and
  main's follower (scripts/node-follow/build.sh) and validator
  (scripts/node-devnet/build-validator.sh) built by main's seed and by the
  new one are identical (5,835,997 bytes, 53da3669...; 6,755,389 bytes,
  ae2999ef...). The kept loads run only in a function with a
  @mode(unique) parameter, ghosts and refinements only where declared.
- With the annotations the follower and the validator keep their sizes
  (5,835,997 and 6,755,389 bytes) and change code: the refined FtcIx and
  FtLane parameters drop their bounds checks and pax_own's slices are
  calls. tests/node/check0/run.sh: follow, follow_full, validator and
  validator_xe 0 violations each; the follower's modes line: 3 moded
  functions, 9 atomic, 10 zero_alloc, 2 refined types.
  tests/node/par/sched.sh (TL_PARX 2 and 3 with TL_PX_SCHED 0, 1 and 2 on
  the mixed devnet run and the synthetic one-ring and mint/burn chains,
  through pax_own and pax_g_own): all_ok on every run, both canaries
  caught, "par sched: ok".
- scripts/test.sh: ONLY=modes GROUP=drivers 63 passed, 0 failed; ONLY=gens
  27 passed; ONLY=safety 605 passed; the tests/tl0 programs 305 passed.
  scripts/meter.sh --check ok (checked 91.8%, trusted table current, no
  @trusted added); scripts/scorecard.sh --check ok, with the same counts
  as the base (modes moves none).
- After the rebase onto sugar and determinism (a compiler built from the
  sources to a fixed point, stage2 == stage3): ONLY=modes 63 passed,
  ONLY=gens 27, ONLY=det 46, ONLY=safety 609, the tests/tl0 programs 305,
  0 failed each; the determinism branch's sources build to the same bytes
  with it as with their own compiler; fuzz_stage 2,000 programs against
  the pre-modes seed, 0 differences; scripts/scorecard.sh --check reports
  the same counts as the determinism branch alone.
- Kept loads (uniqueness), from the branch: tests/modes/ok_unique_mac.tl's
  4-word multiply-accumulate, 361 to 323 instructions per call (-10.5%),
  straight line; tests/modes/ok_unique.tl's addto 112 to 108. No node
  function is annotated unique (see Uniqueness), so no production code
  changes and no box run was made.
## Implemented: size taint

Status: on main. A length, count or depth read from outside the program
reaches an allocation, a mapping, a write or a long loop only after a guard
bounds it. The check is src-tl/tl0c/taint.tl, with hooks in safety.tl
(the attribute word, the summaries before the walks, and one call each in
sf_call and sf_while, where the interval prover has already turned every
dominating guard into a range) and parse.tl (the item hooks). It adds no
code: every ELF is byte for byte what it was.

### Syntax

    @untrusted fn rq_qty(a: u64, n: u64) -> u64    its result is read from input
    @untrusted var rd_val: u64;                     every read of the global is

Annotations are needed only at the sources: the few primitive readers.
Everything else is inferred.

### Rules and error numbers (210-211)

Taint flows through lets and assignments (each local joined over all its
assignments, to a fixed point), arithmetic and the arithmetic intrinsics,
calls (a function's result summary: tainted, and which parameters flow to
it, solved over the call graph to a fixed point), scalar globals (a global
assigned a tainted value, "g = e;", is tainted in every function) and
returns. A sink is checked on the safety walk against the prover's upper
bound for its value at that point:

| error | rule |
|---|---|
| 210 | a tainted value (or arithmetic over one, a product included) whose proven upper bound is above 2^32 sizes arena_alloc, arena_reserve, mmap or an mmap syscall6, is write's length, or is the argument for a callee's sink parameter |
| 211 | a loop whose trip count is tainted runs more than 2^32 times: the smaller of its fuel and its proven iteration bound is above 2^32. The trip count is what sets each counted conjunct of a top-level && (sf_iters' shapes: T in x < T with x stepped up, x itself in T < x with x stepped down); another conjunct only ends the loop sooner. With no counted conjunct, the whole condition |

A callee's sink parameters are found on the same walk (postorder, so a
callee is done before its callers): a parameter whose value reaches a sink
(an intrinsic above, a long loop, or a callee's sink parameter) with no
bound below 2^32 at that point. A @pre on it, or a guard in the callee,
bounds it there, so it is not one; nor is the length of a @span(p, n) pair,
which every call proves to be bytes that exist. A guard against a constant
(if n > MAX { return E; }) or a @capacity counter's bound gives the range;
a guard against another tainted value does not. @untrusted takes no
arguments and stands before a fn or alone before a var; anything else is
60. check0 prints "taint: S sources, K sinks, P tainted proven, F
sink-parameter functions, V flagged" when the program names a source.

Not followed, so their readers are marked instead: a load (the readers that
load input are the sources), a table element or memory a tainted value is
stored into, and a global a callee stores one of its parameters into.
Followed, that last one spread the taint of lengths already bounded by
bytes in memory into the RLP decoder's and the block keeper's scratch
globals (rd_off, rd_end, vt_tip_cap): 8 sinks on the validator, all false
(hashes and copies of bytes that exist, an arena block grown to a block
already received). Table indexes and raw memory offsets are not sinks: in
checked code the safety walk already proves each in bounds (65), tainted or
not.

### Applied to the node

Sources (13): rlp.tl's rd_len and rd_val (every RLP length and integer),
node/codec.tl's pool_l (a decoded item's length or element count),
consensus/codec.tl's cw_uint_s, net/p2p.tl's pp_varint and
net/p2p_fetch.tl's pf_varint (commonware varints), net/stream.tl's
ns_v0_len and ns_v1_open_hdr (frame lengths read before the frame),
net/rlpx.tl's rx_open_hdr (the RLPx frame size), net/snappy.tl's sn_v (a
snappy block's declared length), node/rpc_json.tl's rq_qty and rq_elems
(a JSON-RPC quantity and an array's element count) and node/witness.tl's
wt_be.

tlc check0 on the validator: 11 sources, 4,635 sinks checked, 109 tainted
sinks proven bounded, 70 functions with sink parameters (the arena and
mapping wrappers, the hash and copy helpers, the block keeper), 0 flagged;
on the follower: 7, 3,435, 97, 42, 0. The one site a first version
flagged, once drivers/node_follow.tl became checked code, was the
follower's Y sender waiting for room in its ring for a block's records
(nt from pool_l, already guarded by nt * YS_REC <= YS_HREG): the wait is
counted by its own step (s3 < 2^40) and the tainted conjunct only ends it
sooner, which is why the trip count is taken from the counted conjuncts. Every size from those readers
reaches its sinks through a guard that was already there (rlp_hdr's checks
against the enclosing item, the callees' @pre caps, snappy's 2^32 @range,
rx_open_hdr's 24 bits), so no real bug was found and no node code changed
but the 13 attributes. tests/node/check0/run.sh: 0 violations on all four
builds.

EVM words are left to gas: with exec/word.tl's w_low64 and
exec/pc_modexp.tl's pcm_word marked, three sites are flagged, all bounded
by gas rather than by a constant: KECCAK256's and CREATE2's lengths (the
memory expansion checked them against EV_MEMCAP and charged before, on a
read of the same stack word the prover does not connect) and modexp's
exponent walk (es < 2^40 by its mask, its cost charged before the walk).
Those are charge-before-touch questions, not size bounds, and are not
marked.

### Tests

- tests/taint (src-tl/tests/taint.run, the drivers group, built with
  src-tl/tests/taint.files; scripts/test.sh runs the ok programs): 21
  reject programs (210: an allocation through a sink parameter, directly,
  under a guard against another tainted value, a product of guarded
  factors, mmap, an mmap syscall6, arena_reserve, write, a span function's
  other parameter, one past 2^32, a flow through a result, a scalar global,
  a second argument and a sink parameter two calls deep, a global whose
  writer the summaries see after its reader, a local tainted by a later
  assignment, a loop with no counted conjunct through its parameter; 211: a
  loop over an unchecked count, counted down, written n > i, and counted
  by both a tainted count and a large constant; 60: @untrusted with
  arguments, before a const, and another function attribute alone before
  a var) and 10 ok programs that build and run to exit 0 (a constant
  guard, a @capacity bound, a callee's @pre, a @span length, a @span
  length against a region of any size, exactly 2^32, an unrelated local, a
  size not from input, a wait counted by its own step with a tainted
  conjunct, the same in a function called with input), plus two check0
  goldens for the counts.
- bugrev/pool_al_taint (docs/BUGS.md, the pool intrinsic gas row): the
  access-list walk of node/rpc_pool.tl pl_intrinsic bounded by the count
  alone (k < na, na from pool_l) under a fuel too large to run out has no
  open trap site for 65 to see, and is 211 at that line.
- scripts/mutate.sh gains a taint area (tests/taint against the mutant
  compiler). The tool cannot drop a mutant of a loop's step (the build
  fails with 65 at the while, not at the mutated line), so the runs used
  SITES lists without them. Two samples of 70 lines: 54 mutants, 35 killed
  after the test additions (from 27); 56 mutants, 30 killed. Every survivor
  is equivalent: the result of a function its callers ignore (tn_attr_var,
  tn_local, tn_locals_clear, the report's), an internal-error code or an
  index guard no input reaches (fail_at's arguments, n >= SYM_CAP made >),
  a flag set to 2 instead of 1, a fixed point that runs more rounds
  (deleting "ch = 0" or reporting a change always), or a redundant clear.
  The trip-count conjuncts (one site per line, 18 mutants): 7 killed at
  first; reject_loop_down, reject_loop_flip, reject_loop_uncounted and
  ok_loop_param were added for the survivors that were not equivalent (the
  flipped and stepped-down forms, the fallback with no counted conjunct, a
  stray parameter bit); the rest are index guards and a depth count for
  parentheses no test shape tells apart.

### Measured

- The validator, the xe validator, the follower and the full-state
  follower built by this compiler from this tree (with the attributes) are
  byte-identical to main's (cbec8957) built by main's seed (sha256
  d738f939..., e6355822..., e4d99e9a..., b13a43ca...).
- The analysis is within the noise of the validator's check0 on the shared
  Hand: 6.9, 7.4, 7.3 s with it against 7.2, 11.6, 7.5 s for main's seed
  on main's source, interleaved.

## Implemented: revocable authorizations

Status: on main. An authorization proven against a key is a value only its
verifier makes, valid until the key's generation ends: revocation is the
generation's ender (gens.tl's "gen ... ends by"). The item is read by
units.tl; the check is gens.tl's, reported under its own numbers by
src-tl/tl0c/taint.tl. No code changes.

### Syntax

    gen Kc ends by kc_revoke;          revocation ends a key's generation
    unit KcAuth = kc_verify until Kc;  an authorization only kc_verify makes,
                                        valid until Kc's ender may run

"unit NAME = f until fork;" (units.tl's process facts) keeps its meaning;
any other name after until must be a generation (150 otherwise).

### Rules and error numbers (212-213, and 115)

The unit is sealed by its maker (as "unit NAME = f;": a plain value turned
into one elsewhere is 115) and is a value of the generation (as "unit
NAME@G;"), so gens.tl's rules apply:

| error | rule |
|---|---|
| 212 | an authorization (a local or parameter of the unit) read after a call that may reach the generation's ender (call-graph reachability; a loop whose body may reach it makes an earlier value stale at entry) without a new value since: gens' 154 |
| 213 | an authorization stored into a global, an element or memory that is not a @cache of the generation (which the ender empties): it would outlive the key; gens' 155 |

### Applied to the node

node/handler_key.tl declares gen KcKey and unit KcRow = hd_kc_row until
KcKey: what hd_kc_row read of the signing access key (whether it enforces
spending limits, and its limit row) is an authorization. The keychain
precompile's revokeKey is generated code (node/pc_lg_account_keychain.tl,
reached only through tlg_account_keychain_abi), so the ender is the
hand-written dispatcher every precompile call passes, node/pc.tl's np_dispatch
(conservative: any precompile call may revoke). Naming the generated
tlg_account_keychain_revoke_key itself as the ender makes it a non-inlined
ender, and the region proofs of its raw loads, discharged by its callers'
requirements, open again (30 sites of 65 in check0), so it is not used.

Sites checked: hd_kc_row's three callers. hd_kc_spend (the fee's spend, in
the transaction's prologue, before any call) and hd_noncred_set use the
row at once; the fee refund after the transaction's calls (hd_fee_post ->
hd_kc_refund) calls hd_kc_row anew rather than keeping the prologue's,
and a revoked key's record (revoke_key writes enforce_limits false, expiry
0) reads as a key with no limits, so the refund is skipped, as the
reference's refund_spending_limit skips a revoked key. The rest of the
keychain keeps its authorization as handler globals (hd_kid, hd_kc_on)
checked once in the prologue (hd_kc_validate) and as storage the
generated precompile re-reads on every op (authorize_transfer requires
the key unrevoked at each spend), so there is no other value to type
without changing code. No session or subscription state outlives a key in
the node (the RPC's subscriptions hold filters, not keys). check0: 0
violations on the follower and validator builds; the validator, the xe
validator, the follower and the full-state follower are byte-identical to
main's (cbec8957).

### Tests

tests/taint: reject_auth_stale (212: a use after a helper that reaches the
revocation), reject_auth_loop (212: a loop whose body revokes),
reject_auth_store (213: kept in a global), reject_auth_forge (115: made
outside its verifier), ok_auth_fresh (proven again after the revocation;
a plain "unit NAME = f" beside it is untouched). No past bug of this shape
is in docs/BUGS.md, so there is no bugrev case. Mutants of the new lines
(one per line, three samples of 17): 5, 7 and 7 killed at first, then
units.tl's "else if uf" branch (if0, if1) killed after ok_auth_fresh
gained its plain sealed unit; the survivors are index guards no input
reaches, fail_at's codes, the return of a hook whose result is unused,
units.tl's own lines for "until fork" and sealed items (killed by
tests/units, outside the taint area) and gens' plain 154/155 numbers
(killed by tests/gens).

## Implemented: a Lean semantics of core tl0 (lean/)

lean/ is a Lake project (Lean pinned in lean/lean-toolchain, no
dependencies) with a small-step semantics of core tl0 (Tl0/Semantics.lean),
a parser for the core subset (Tl0/Parse.lean), a random program generator
and a mutator of real modules (Tl0/Gen.lean, Tl0/Mutate.lean), and
determinism and word_add proofs (Tl0/Determinism.lean, Tl0/WordAdd.lean).
scripts/lean-diff.sh runs each program in the Lean evaluator and as the
ELF tl0c builds and compares how it ended and every byte it wrote;
GROUP=lean in scripts/test.sh runs 200 programs and is opt-in (it needs
elan; no network at test time). lean/README.md has the details.

Landed on main f37d377d. The core-subset parser took main's tl0 with no
change to Parse.lean. Runs with seed/tlc as tl0c:

| Run | main | Programs | Agree | Diverge | ub, not compared | Rejected by tl0c |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| GROUP=lean (grammar, seed 1) | 9862a6c1, 74f1781b, 04a058ab, 1345a977, f37d377d | 200 | 200 | 0 | 0 | 0 |
| grammar, seed 7 | 9862a6c1, 04a058ab | 2,000 | 2,000 | 0 | 0 | 0 |
| mutants of word.tl, u256.tl, lib/mem.tl, seed 7 | 9862a6c1, 04a058ab | 498 | 455 | 0 | 35 | 8 |
| grammar with calldepth(), seed 777000 | 9862a6c1 | 300 | 298 | 2 (both D1) | 0 | 0 |

The seed-7 grammar runs ended in exit 629 times and in traps 1,371 times
(sub 403, fuel 266, bounds 256, div 158, u8 95, carry-in 54, shift 45,
write 32, add 30, mul 23, depth 9), the same on both bases. The mutants'
ub runs load or store outside every object (not compared); the 8 rejected
mutants are tl0c error 30. The corpus parsed: word.tl 55 core functions
(53 targets), u256.tl 9, lib/mem.tl 5 (3 targets).

Divergences: only D1, a codegen bug still on main. calldepth() in an
inlined body reads the caller's depth: gen_call's S_CALLDEPTH case emits
mov rax, r10 without adding the inline level (src-tl/tl0c/gen.tl). Both
seed-777000 divergences minimise to it: a helper that returns calldepth()
(or stores it to a global and writes it) reads the caller's depth natively
and its own in Lean when inlined (lean/examples/d1_calldepth_inline.tl is
the hand-reduced case). The fuzzer leaves calldepth() out unless given
--calldepth, so GROUP=lean stays green. No Lean semantics bug and no new
unspecified behaviour showed up.
