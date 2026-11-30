# Properties

How a tempolang program states what must be true, and how the compiler
proves it. The rule (Georgios): every bug class we hit is either
unwritable by construction (syntax, types, typestate) or ruled out by a
property the compiler proves at compile time, with a bugrev test that puts
the original bug back and shows the build fails. This page is the property
half. Construction rules (gas charged inside a storage access, fork gates
as typed values, records that clear unused bytes, session types) live in
their own sections of ARCHITECTURE.md; docs/BUGS.md maps each bug to one
or the other.

Properties come at two levels, because the code does:

- **tl-ledger** (`examples/*.tl`, `examples/precompiles/*.tl`, and the
  `src-tl/node/pc_lg_*` modules gen0 generates from them): straight-line
  operations over scalars and maps. `src-tl/check.tl` already executes
  every op symbolically over every alias case and path and proves
  linear facts with `src-tl/prover.tl` (Fourier-Motzkin over the
  integers). Properties here are exact and path-sensitive.
- **tl0** (the node, the compiler, everything else): functions, loops,
  raw memory. `src-tl/tl0c/safety.tl`'s interval prover already proves
  `@pre`, `@range`, `@capacity`, `@bound`, `@total` and `@must`, and
  `effects.tl` proves `@effect`/`@grant` over the call graph.
  Properties here are modular: each function is checked against its own
  contract and its callees' contracts, never by inlining.

Every property is checked by default: a program that states one and breaks
it does not build. Nothing here is a runtime assertion.

## What exists

| construct | level | meaning | discharged by |
|---|---|---|---|
| `invariant N: C` | ledger | C holds at genesis and after every op | check.tl, per path |
| `invariant N[v: T]: C` | ledger | C holds for every key v | check.tl, keyed instances |
| `sum(m) == x` | ledger | conservation | check.tl, sum deltas |
| `guard g: C before s1, s2` | ledger | every path writing s1/s2 has established C | check.tl, path facts |
| require-before-write | ledger | reverts are atomic (DK_RAE) unless `rollback` | check.tl |
| `cost N` | ledger | storage accesses on the worst path <= N | check.tl |
| `secret(Z)`, `zone(Z)` | ledger | information flow | flow.tl |
| `@pre(C)`, `@range(N)` | tl0 | precondition / global bound | safety.tl |
| `@capacity(N, policy)` | tl0 | fill counter bound and full policy | capck.tl |
| `@total`, `@bound(N)`, `@must`, `@roots` | tl0 | no trap, cost bound, result used, every root bounded | safety.tl |
| `@effect(e)`, `@grant(e)` | tl0 | only granted callers reach e | effects.tl (90) |
| `@ensures(C)`, `@modifies(g, ...)` | tl0 | postcondition with `old(x)`, frame over the call graph | ensures.tl (130, 131) |

Missing, and added by this page: two-state postconditions (`old`), frame
conditions, two-state (step) invariants, read-set and path properties,
and refinement against a reference model.

Status: ledger `ensures`/`old`/`when`/`modifies`, `read(x)` and step
invariants are implemented (ARCHITECTURE.md, tl-ledger, Properties), and tl0
`@after` (132, 134, tl0c/after.tl) and `@ensures`/`@modifies` (130, 131,
134, tl0c/ensures.tl); the rest is design.

## Ledger properties

### `ensures` and `old`

```
op increment_nonce(account: address, nonce_key: bytes32)
    modifies nonces[account][nonce_key], nonce_out
    ensures nonces[account][nonce_key] == old(nonces[account][nonce_key]) + 1
{ ... }
```

Clauses follow the parameters and the existing `zone`, `rollback` and
`cost` words, before the body. `ensures C [when P];` (one per clause,
several allowed): on every path of every alias case that returns, C holds
of the post-state, where `old(e)` is e in the pre-state. C and P are
conditions in the invariant grammar (comparisons joined by `&&`); `when P`
makes it an implication, P read in the pre-state, so a property that holds
only under a fork gate or a role is still one clause. A path on which P is
infeasible owes nothing.

Discharge: check.tl already keeps both states per path: the pre-state as
atoms (`c_satom`, an entry's initial atom) and the post-state as linear
forms (`ck_sc`, the entry's current value). `old(x)` evaluates to the
atom, `x` to the form, and the clause is one more proof obligation at
each path end, next to the invariants (diagnostic kind `ensures`, naming
the op, clause, alias case and path, with a counterexample like lang3's
checked products). Revert paths leave the pre-state, so they owe only
clauses that hold of it; `ensures ... on revert` is not needed.

### `completes` and `reverts`

`ensures` binds only the paths that complete, so it cannot see a call that
reverts when the reference succeeds (a narrowed `require`), nor a call that
completes when the reference reverts (a dropped one). Two clauses state
when an op must succeed or fail, both read in the pre-state:

```
op mint(to: address, amount: u256)
    completes when amount <= U64_MAX && supply + amount <= cap
    reverts when supply + amount > cap
{ ... }
```

`completes [when P]`: at every `require` on a path where P held, the
require's condition is proven from the path's facts, so the op does not
revert there (check.tl ck_completes, at each require). `reverts when P`:
a path that completes must contradict P (checked with the ensures, at the
path's end). Both fail as `error[completes]` with the require's line or
the clause. Tests: tests/lang3/prop_completes*.tl, prop_reverts.tl.

### `modifies`

`modifies L`: the op writes no cell outside L. L lists scalars, maps
(every key) and cells with key terms (`balance[from]`). Discharge: every
write on every path (the checker already records each) must be a listed
scalar or map, or its key must be proven equal to a listed key term under
the path's facts and alias case (diagnostic kind `modifies`). An op
without `modifies` is unconstrained, as today. gen0 can then emit the
op's write set as a node-side contract (below).

### `read(x)`: read-set properties

Gas follows reads. A spec that skips a storage read the reference performs
charges too little (#670: setPolicyAdmin and modifyPolicy*list skipped the
counter read for builtin policies 0 and 1). `read(cell)` is a
predicate true on a path that read that cell, usable in `ensures` goals
(not inside `old()` or `when`; externs are inputs, not storage). A path
reads what `cost` counts, with `&&` short-circuiting: an `if`'s then
branch read every comparison of its condition, its else path only up to
the one that failed (check.tl runs the else of `A && B` as the exact paths
`!A` and `A && !B` in an op with `ensures`), and a `require` on a path
that completes read all of its. Revert paths also pay for their reads;
checking `read` there is not done yet:

```
op set_policy_admin(sender: address, policy_id: u64, admin: address)
    ensures read(policy_id_counter)
        when !pre_t2 && policy_type[policy_id] == WHITELIST && policy_admin[policy_id] == ZERO
{ ... }
```

This is the reference's read rule stated once (get_policy_data reads the
counter whenever the record is default), and every op that goes through
it must satisfy it on every path: putting #670 back fails this clause.

### Step invariants

`invariant N: C [when P]` where C mentions `old`, or that has a `when`,
is a step invariant: it holds across every op rather than in every state
(there is no genesis check, and no op assumes it of its pre-state; it is
about transitions). P is read in the pre-state, and a transition from a
state where P fails owes nothing. Keyed forms work as for state invariants,
instantiated at every key the op writes:

```
invariant seq_mono: old(order_seq) <= order_seq;
invariant nonce_mono[a: address]: old(nonces[a]) <= nonces[a];
invariant kind_once[id: u64]: kind[id] == old(kind[id]) when old(kind[id]) >= 1;
invariant init_once: is_init when old(is_init);
```

Monotone nonces and counters, write-once fields and one-way flags are step
invariants (implemented: inv_kind 3 scalar, 4 keyed; failures are
`error[invariant]`; tests `tests/lang3/prop_step*.tl`). Conditions stay
conjunctive; `!=` is allowed in `when` only. "Only role R changes x" is
a guard (`guard admin: sender == admin before x`).

A keyed step invariant must also hold at keys the op leaves alone (its
cells keep their values), so the checker proves it at a fresh key too: a
non-reflexive one such as `old(n[a]) < n[a]` is rejected. Two bound
variables, `invariant N[a: T][b: U]: C when P`, range over every pair,
for maps keyed by account and key; every state the invariant reads must be
a cell `m[a][b]`, and only step invariants take two variables (79, 80).
account_keychain.tl states them: a burned authorization witness stays
burned (no replay), a revoked key stays revoked and never gets an expiry
back (no resurrection). Deleting `require !key_revoked[sender][key_id]`
from authorize_key fails `revoked_once`.

### Every precompile spec states its invariants

Each `examples/precompiles/*.tl` states the properties a reviewer would
check by hand: supply and escrow conservation (tip20, channel reserve,
receive_policy_guard, stablecoin_dex already do), counter and nonce
monotonicity (nonce, tip403 policy_id_counter, stablecoin_dex order_seq,
current_committee epoch), write-once records (address_registry master,
tip403 policy types), role and policy rules as guards or step invariants,
and the read rules of the reference as `ensures read(...)`. A spec PR
that changes behaviour changes its properties in the same diff.

Status: every op of every spec in examples/precompiles, examples/fees.tl
and examples/tip20.tl states what the reference (oracle/src/precompiles,
tempoxyz/tempo) does: the cells it writes and the values it leaves
(`ensures`), the cells it must not touch (`modifies`), and the program's
bounds, conservation, monotone counters and one-way flags. The measure is
the oracle's planted bugs: `sh tests/oracle/static.sh` applies each source
mutant of tests/oracle/mutants.txt and runs `tlc check`; 130 of 143 are
now rejected at compile time: 115 of the 128 against the model specs (3
before properties, 96 before `completes` and `reverts`) and all 15 against
the node-linked `*_node.tl` specs, which compiled before those stated
their conservation and per-op effects; tests/oracle/static.txt
lists them as a ratchet (scripts/test.sh's oracle/static fails when one
compiles again; the oracle reports them as SKIP, the front end rejects).
Of the 13 still caught only at run time, 6 change only a revert reason,
which no clause names yet; a narrowed `require`, which `ensures`
cannot state, is a `completes when P` clause's (above). The properties cost check time: tip403
40 s to 98 s, account_keychain 33 s to 60 s, fees 2.5 s to 10 s.

gen0 ignores properties: parse.tl marks every expression of an op's
property clauses (e_prop), and gen0 skips them where it scans expressions
(its list-cell rules), so current_committee states `ids == public_keys` and
the generated code is unchanged; the gen0 regeneration check guards that.

The node-bound specs (examples/precompiles/*_node.tl, the programs the
node's tip20, fee manager, DEX, channel reserve, factory and validator
config v2 modules are generated from) state their own properties, so
tlc check proves them on exactly the code the node links, not only on the
oracle's models. Where the node splits an op between its generated module
and a host step (a token move on another contract, a hand-written
selector), a spec states what its module does: tip20_node's ops never
write balances or total_supply (the moves are tip20_core's, which proves
conserve), fee_manager_node keeps sum(liquidity_balances) <=
sum(total_supply) and each op's exact pool, LP and fee effect,
stablecoin_dex_node never credits an internal balance, and the channel
reserve's views write no channel cell. Their mutants are tests/oracle/
mutants.txt's lines whose names hold `-node-`.

## tl0 properties

### `@ensures` and `@modifies`

Implemented in src-tl/tl0c/ensures.tl, hooked into safety.tl's walk:

```
@ensures(np_lg_mw == 0 && np_lg_rw == 0)
fn np_lg_mint(...) -> u64 { ... }

@ensures(count == old(count) + 1 && result <= 1)
@modifies(count, tab)
fn push(v: u64) -> u64 { ... }
```

`@pre(...)` is tl0's precondition (the name stays). `@ensures(C)`: C is
conjuncts `a op b` joined by `&&`, op one of `< <= > >= == !=`, each side
one term: `result` (the returned value), a parameter (its value on entry), a
scalar global (its value at the return), a number or const, or `old(x)`,
`old(x) + K` or `old(x) - K` (x a parameter or scalar global on entry, K
a number or const).

- What is proven: C at every `return` and at a fall off the end, from the
  walk's interval and relation facts (error 130, naming the clause). A
  global nothing stored keeps `g == old(g)`; while every store to g is
  `g = g + e;`, `g >= old(g)` holds (`g = g - e;`: `g <= old(g)`), and with
  e a number or const the exact change is kept (`g == old(g) + 1` after one
  `g = g + 1;`). Every function's clause is checked, `@trusted` and
  `@legacy` ones included.
- What callers assume: after the call, the result and the named globals
  are narrowed to the clause, a relation between a global and an argument
  is kept, and a global the clause keeps (`g == old(g)`) keeps the
  caller's facts across the call.
- Paths, copies and joins: a return past a statement that leaves on the
  same path (`exit`, or a call of a function declared `-> !`, as in
  `rt_fatal(99); return 0;`) is not reached and owes no clause. After
  `let j = g;` (or `j = g;`) with no store to g since, j == g is kept as two
  relations, so `g = j + 1;` keeps the exact change `g == old(g) + 1` and a
  comparison on j narrows g; `g1 = g2;` keeps `g1 == g2` while neither is
  stored again or clobbered by a call (the callee's `@modifies` or the
  program's store map decides), and an if condition `g1 == g2` (an atom of
  its `&&`) gives it in the branch. `g = v;` where `g <= v` is known (the
  max ratchet `if v > g { g = v; }`) keeps `g >= old(g)`, and at an if's
  end a global keeps `g >= old(g)`, `g <= old(g)` or its exact change when
  every branch that reaches the end had it. The else path starts from the
  state before the then block: nothing the then block learned (an exact
  change, a copy, an open when-clause) reaches it, which closes a false
  proof where an else branch's return took the then block's
  `g = g + 1;` as its own (main before #908 accepted it). Past 64 nested
  ifs (ES_IFD) or 32 clause symbols (ES_SL) the else path drops what the
  then block moved to unknown rather than keep it. A while loop's body is
  walked from the head's state (everything the body or its calls may store
  havocked), and the way out of the loop (no iteration, the condition
  failing at the head, a break) holds that state, not the body's: nothing
  the body learned at its own versions (an open when-clause, an exact
  change, a copy) reaches the code after it, and a return inside the body
  proves its clause from the head's state, which covers every iteration.
  In every function, clauses or not, a when-clause opened on a local in a
  then block or loop body is closed on the else path and past the loop:
  main and #908 both let `r = f(i);` in a loop body (or then block) give r
  f's `result < 8 when result != 0` after the loop with no iteration (or on
  the else path), which proved `t[r]` in bounds and the built program read
  past t (reject_ensures_loop_index, reject_ensures_loop_else_index), and
  the same leak proved `@ensures(result == 5)` from a loop that never ran
  (reject_ensures_loop_{when,break,param}). A call in a short-circuit
  condition narrows only in the branch where every atom of its `&&` holds,
  never through `||`, and loop fuel that runs out traps. No clause on the
  node depended on an unsound join: every node clause proves with these
  rules, and the validator (full, xe, disk3, pipelined propose) and
  follower ELFs are byte-identical. The node's one when-clause assumption
  that came through one (pr_end in node/propose.tl took pr_build_retry's
  `pr_gas == imp_b_gas` on the path that skips the fallback block, where
  pr_build_retry did not run) backed no proof: check0 now assumes 32
  when-clauses on the validator where it assumed 33, with the same
  violations.
- Array elements (cell terms): `g[x]` is element x of an array global g
  of integers (any unit) at the return, x a parameter (its value on entry),
  a number or a const; `old(g[x])`, `old(g[x]) + K` and `old(g[x]) - K` are
  that element on entry. Proven from cell facts the walk keeps: after
  `g[x] = e;` the element has e's interval, equals e when e is a bare local
  or parameter (so `sx_nonce[i] == n` after `sx_nonce[i] = n;`), and keeps
  its exact change since entry when e is `g[x] +/- K` or `y +/- K` with y a
  local read by `let y = g[x];` (so `g[x] == old(g[x]) + 1`); `g[x] ==
  old(g[x])` holds while nothing wrote it, and `result == g[x]` after
  `return g[x];` or a return of the local read from it. A store to g at
  another or unknown index, a call that may store g (one without
  `@modifies`, one whose list names g, a `call2`), a branch or loop doing
  either, or g's address taken by any mention but a `@modifies` name ends
  g's facts. A read of `g[x]` gets the fact's interval, and after a call
  whose clause names `g[x]` with x bound to a local or constant argument,
  the caller keeps the fact for that element. Cell terms are not allowed in
  a when-condition; a malformed one (g no integer array global, x neither a
  parameter nor a constant) is 134. `tlc check0` prints `ensures cells N
  assumed K` (cell terms, and the cell facts callers took from them).
- `@modifies(g, ...)`: the function and everything it calls store no global
  outside the list: a scalar assigned, an array or struct global stored
  through an index or field, or a non-scalar global whose address is taken
  (`bufaddr(g)`, or g passed bare). A store outside the list, or a
  `call2` (unknown callee), is 131 at the store, naming the global and the
  function it is in. A `@span` parameter's bytes are the caller's and are not
  part of the frame.
- 134 at the attribute: a term that is none of the above, `old()` of
  anything else, `result` in a function without a return type, or a
  `@modifies` name that is no global. `tlc check0` prints `ensures fns N
  returns M calls K` and `modifies fns N reached M` when a program uses them.

Tests: tests/safety/ok_ensures, ok_ensures_delta, ok_ensures_cell,
reject_ensures_cell_{value,index,after,call,term} and
reject_{ensures_path,ensures_old,ensures_delta,ensures_term,modifies,modifies_addr},
ok_ensures_{dead,copy,copy_cap,ratchet,gcopy,loop} and
reject_ensures_{dead,copy,copy_stale,ratchet,gcopy,else},
reject_ensures_loop_{when,break,param,deep,index,else_index},
tests/tl0/ensures and ensures_reject. On the node: np_lg_init
(`np_lg_kn == 0`, and a `@modifies` of the glue state it sets) and np_lg_mint
in node/pc_tip20.tl, and rpc_pool.tl's pl_free_slot, pl_put and pl_remove
counters, and exec/state.tl's nonce accessors (acct_nonce: `result ==
sx_nonce[i]`, acct_set_nonce and sx_set_nonce: `sx_nonce[i] == n`); exec/state.tl's jr_push (`jr_n == old(jr_n) + 1 when
result != 0`, through its copy `let j = jr_n;`) and sx_tx_begin
(`result == 0 && jr_n == 0 && sx_refund == 0`, its `rt_fatal(99); return 0;`
paths unreached), node/propose.tl's pr_build_retry (`pr_gas == imp_b_gas
when result == 0`), node/import.tl's imp_lanes_end (`imp_lane_np_gas_max >=
old(imp_lane_np_gas_max)`, the max ratchet) and imp_hf_at
(`imp_hf_c_gen == imp_hf_gen`: the cache hit's condition and the fill's
copy); bugrev/lg_mint_rw_owed (130), bugrev/lg_init_hidden_store (131),
bugrev/sx_set_nonce_plus1, bugrev/acct_set_nonce_index,
bugrev/jr_push_copy_kept, bugrev/build_retry_gas_kept and
bugrev/lane_max_lowered (130) put plausible bugs back into them.

Gas and fork state on the node path (each proven on every validator
build, modular per function, from the walk's intervals and relations; none
is a whole-block or whole-chain statement):

- node/import.tl imp_tx_gas_fits: `result` <= 1`, and
  `used <= gl when result != 0` (a transaction admitted to a block was
  admitted while the block's gas so far was within its limit).
  bugrev/gas_fits_over.
- imp_lanes_begin: the block's section is `ImpSec.Start` and every block
  lane total (incentive gas, payment and non-payment counts and gas) is 0
  at its return, with a `@modifies` of the lane state.
  bugrev/lanes_incentive_kept.
- imp_lanes_tx: `imp_section != ImpSec.Start` after any committed
  transaction (the section never goes back to Start), same frame.
  bugrev/lanes_section_back. imp_lanes_end: `@modifies` of the run totals
  only (it never writes the block's lane state or the gas sum).
- imp_exec_system_tx: `if_gas_used == 0 && if_success == 1 when
  result == 0` (a system transaction adds no gas to the block's sum).
  bugrev/sysgas_used_kept.
- exec/evm.tl ev_use: `result <= 1 && cf_gas <= old(cf_gas)` and
  `cf_gas == old(cf_gas) when result == 0`, `@modifies(cf_gas)` (a charge
  only lowers the gas left, and a refused one changes nothing).
  bugrev/ev_use_wrap.
- imp_hf_at: `imp_hf_gen == old(imp_hf_gen)` and
  `@modifies(imp_hf_c_gen, imp_hf_c_lo, imp_hf_c_hi, imp_hf_c_f)` (a fork
  lookup writes only its one-entry cache, never the schedule).
  bugrev/hf_at_schedule_write (131).

Not stated, because today's fragment cannot: the block sum's rise
(`imp_gas_sum = wadd(imp_gas_sum, if_gas_used)`: only `g = g + e` keeps
`g >= old(g)`, and a wadd may wrap), the header compare (the header's gas
used is a call, `imp_u(hdr, I_GAS_USED)`, not a term), per-transaction
`used <= gl` and the refund cap (gl, used and the cap are locals of hd_aa;
tz_apply has gl as a parameter but its trap paths return `TxErr(0)` after
`rt_fatal`, which the return check still visits), a max ratchet such as
imp_lanes_end's `imp_lane_np_gas_max >= old(..)` (old(g) loses its symbol
once g is stored), relations between two scalar globals (`pr_gas ==
imp_b_gas` after `pr_gas = imp_b_gas;`), and any clause on a gated enum
(Hardfork, Fork: error 161 on `result == imp_hf_c_f`), so fork
monotonicity (imp_hf_at monotone in ts) is a two-call property with no
form here.

### Cells: specs by default

Implemented in src-tl/tl0c/specs.tl (after es_check in safety.tl's checks),
error 139. A *cell* is state whose every write must state its effect:

- `@cell(nonce)` (or `balance`, `supply`) before a `var`: the global is a
  cell. A function writes it when it assigns it, stores an element or field
  of it, or takes the address of a non-scalar one (what @modifies counts as
  a store, es_store_at). Every Nonce-unit global in node/, exec/ and xe/
  carries `@cell(nonce)`; scripts/meter.d/specs.sh fails on one without.
- `@cell(K, G)` or `@cell(K)` before a `fn`: a cell primitive, the one
  place a cell kept in raw memory (a heap word, a storage slot, a store
  record) is stored. The primitive and every function that calls it write
  that cell. G, a global, is the name an @ensures states the cell by
  (`sx_nonce` for acct_set_nonce and sx_set_nonce); without G the cell has
  no name a term can state yet, so its writers escape.

Rule: a function that writes a cell carries an `@ensures` whose clause
names each cell it writes (the global, or the primitive's G), or
`@unspecced("why")`, else 139 at the function: `F writes the K cell C
with no @ensures naming G and no @unspecced(reason)`. The clause is proven
at every build like any other (130), so a writer whose clause names its
cell has a checked claim about it. Only direct writers owe one: a caller of
a writer relies on the writer's clause. gen0's host hooks (named `tlg_*`)
owe nothing: their module is the TIP-20 ledger compiled from its spec, and
meter.sh proves it regenerates byte for byte; the meter counts them as
generated. `tlc check0` prints `spec NAME KINDS STATUS` per writer
(ensured, unspecced, generated, missing; stale for an `@unspecced` that
nothing needs) and `specs cells C writers W ensured E unspecced U
generated G missing M stale S`.

Declared today: the Nonce globals (exec/state.tl sx_nonce;
node/state_store.tl sv_nonce, sj_nonce, ws_nonce; node/rpc_pool.tl
pl_nonce, plf_nonce; node/rpc_proof.tl pf_nonce; node/rpc_override.tl
ro_nonce; node/iface.tl and exec/tempo_iface_stub.tl if_nonce), the nonce
primitives acct_set_nonce, sx_set_nonce (G sx_nonce) and xe/xe_x3.tl
x3_put_nonce, the balance primitives exec/state.tl sx_set_bal, xe/xe_x3.tl
x3_put_bal and node/pc_tip20.tl np_lg_bst, and the supply primitive
np_lg_tsst. Not seen yet: a write through a pointer accessor that both
reads and writes (acct_balance, node/state_store.tl's sv_bp, xe's
xe_cell), and TIP-20 balance or supply slots stored with np_sstore outside
np_lg_bst and np_lg_tsst (the fee manager, rewards, the burns' glue).
acct_set_nonce and sx_set_nonce are proven writers (`@ensures(sx_nonce[i]
== n && result == 0)`); every other current writer escapes, most because
the element's index or value is no parameter, a call or loop ends the cell
fact, or the cell is a heap word. A name in a `@cell(K, G)` list, like one
in a `@modifies` list, takes no address, so it leaves G's cell facts on.
Tests: tests/safety/ok_cell_specs, ok_cell_elem and reject_cell_unspecced.

### Atomic revert on the exec journal

exec/state.tl keeps the execution state's journal: jr_push appends an entry
(kind jr_k, place jr_a, old scalar jr_b, old 32-byte word at jr_w + 32 * j)
at jr_n, a snapshot is the value of jr_n, jr_revert(snap) pops entries back
to snap and restores each, and sx_tx_end empties it. What is stated and
proven, per function by safety.tl's interval and relation walk (modular:
each function once, from its own body and its callees' clauses, so it holds
for every input and every journal length, with no bound on entries or loop
trips):

- jr_push: `@ensures(jr_n >= 1 when result != 0)` and
  `@modifies(jr_k, jr_a, jr_b, jr_n, sx_dln, sx_dlen)`: a push that returns
  its entry's address has moved the counter past an entry, and it stores no
  global but the journal and the dirty lists' fill counters. With its copy
  `let j = jr_n;` it also states `@ensures(jr_n == old(jr_n) + 1 when
  result != 0)` (the exact change through a copy of a global, above); the
  full journal's `rt_fatal(94); return 0;` is a return the walk no longer
  visits.
- jr_revert: `@ensures(result == 0)` and `@modifies(jr_n, sx_nonce,
  sx_code, sx_clen, sx_warm, sx_live, sx_new, sx_dead, sx_touch, sx_refund,
  sx_cmask, tp_cc, tp_reg)`: a revert, with everything it calls (sx_unmask,
  tp_cc_undo, tp_cc_alloc, sx_ef_set, w_copy), stores no global outside the
  tables the journal's kinds restore: never sx_gone (sx_tx_end's deletion
  marks), the account and entry counts, the hash tables, the dirty lists or
  anything of the node's.
- sx_tx_end: `@ensures(result == 0 && jr_n == 0)`: every path ends the
  transaction with the journal empty, so no revert in the next one reaches
  back into it.

Caveats, and what proving more would need:

- The frame is over globals. What the journal restores through memory
  (balances at sx_bal, storage words in sx_sto's entries, transient values
  in sx_ts, tp_cc's commitment words, the journal's own old words at jr_w)
  is arena bytes written by w_copy and sx_ef_set; `@modifies` frames bytes
  only through a function's `@span` parameters and jr_revert has none, so
  it says nothing about which of those bytes a revert writes.
- jr_revert's counter is not proven. `jr_n == snap when old(jr_n) >= snap`
  and `jr_n == old(jr_n) when old(jr_n) <= snap` fail (130): the walk now
  keeps `let j = jr_n;` equal to jr_n, but the loop stores `jr_n = j;`
  after `j = j - 1;` on every trip, it has no loop invariant over trips
  (`jr_n >= snap`), and the fall off after the SX_JMAX-fuel loop knows
  nothing of jr_n. It would take a fuel loop's invariant
  (`c + jr_n == old(jr_n)`). So a revert loop that stops one entry early is
  not caught. (jr_push's `jr_n == old(jr_n) + 1` is proven now.)
- Not proven: that each popped entry's old value goes back to the place it
  names. That needs terms for the journal's contents and a quantifier over
  the popped range: for every j in [snap, old(jr_n)), newest first,
  `jr_k[j] == Nonce` gives `sx_nonce[old(jr_a[j])] == old(jr_b[j])` (the
  oldest entry for a place wins), and the word kinds a term for the
  32-byte word at `jr_w + 32 * j` on entry. Array-element terms (`g[x]`,
  `old(g[x])`) name one entry; the range needs the quantifier, which the
  fragment does not have.
- sx_tx_begin: `@ensures(result == 0 && jr_n == 0 && sx_refund == 0)`.
  Its dirty-list loops' `rt_fatal(99); return 0;` are returns after a call
  that never returns, which the walk no longer visits.

bugrev/jr_push_no_bump (130), bugrev/tx_end_journal_kept (130) and
bugrev/jr_revert_gone_store (131) plant a bug against each clause
(docs/BUGS.md). The node's ELFs are unchanged (the attributes sit on each
function's own line, so no line moves). check0 over the validator
(one 6.2 MB program, three runs each on a shared 5-CPU host under load):
11.4, 11.4 and 12.2 s before, 10.0, 12.1 and 13.1 s with them, within
the noise; it reports `ensures fns 35 returns 141 calls 87` (32, 124 and
56 before) and `modifies fns 8 reached 40` (6 and 21).

### Path properties over the call graph

A path property says what must, or must not, come before a call on every
path. They are checked like `@effect`: modularly, over every function,
`@trusted` and `@legacy` ones included.

- `@after(A)` on function B (implemented, src-tl/tl0c/after.tl): every
  call to B comes after a call to A on every path from the start of the
  calling function, or the caller is itself `@after(A)`, which moves the
  obligation to its callers. Paths are over the structured body: an if's
  branches join (A on both, or a branch that never falls through, such as
  `if ev_use(g) == 0 { return NP_OOG; }`), a while body may run zero
  times, a call after a `&&` or `||` in the same condition may not run,
  and a call's arguments run before it. Error 132 at the call; 134 when A
  is no function. tlc check0 prints `after reqs N sites M`. Tests:
  tests/safety/ok_after.tl and reject_after_{branch,loop,short,order,name}.
  On the node: `@after(ev_use)` on np_cold_skip (from T4 the static warm
  charge comes before the cold check). The raw storage readers (hd_ent,
  hd_peek, hd_sload, hd_sstore) are an effect instead, @effect(rawstate),
  since their audited uncharged uses are a list of grants, not an order.
- `@not_after(A)` on B: no path calls B after a call to A in the same
  activation or a caller's continuation (error 133). Examples: no
  `require`-style revert after a journal write, no mempool removal
  after finalization other than the hook.
- A function that calls A on all its paths (proven by the same dominance
  pass, inferred, not written) counts as A at its call sites, so wrappers
  such as `np_sload` satisfy `@after(ev_use)` for their callers.

The gas workstream builds the by-construction API (a storage access that
cannot be called without its charge); the path checker is the general
tool for every "X before Y" rule that has no type yet, and the proof that
the by-construction API is the only way in.

### Refinement: `@refines(spec.op)`

`@refines(ledger.op)` on a tl0 function says its result, every state
cell it writes and the gas it charges equal the tl-ledger op's on every
input (error 135). Discharge is translation validation, as
`src-tl/tv0.tl` does for gen0's modules against `interp.tl`:
both sides run symbolically over u256 terms per alias case and path,
and must agree on outcome, cells and reads. gen0 emits `@refines` on every
`pc_lg_*` function it generates, so "proven-generated" is a checked
property of the output rather than of the generator; hand-written node
code that replaces a spec (the scorecard's hand_written_lines) can carry
the same contract. The reference itself (the Rust node) is outside the
proof: the spec is the reference model, and the oracle, pcvec vectors and
replay keep the spec equal to the Rust node.


Applied to gas (G2-D): node/pc.tl's np_ent_c and np_find_c, the raw
lookups behind np_sload, np_tload, np_tstore and np_credit_read, are
`@after(ev_use)`, and those accessors hold no rawstate grant: a
charged accessor that reads before its charge is 132
(bugrev/sload_uncharged, bugrev/tload_charge_late), and one that reads
around the wrappers is 90. np_sstore reads first and prices the write from
the slot, so it keeps the grant.

### State-transition properties on the node path

What is proven of the node's state transitions, by property, as of the
specs lane's PRs (#845, #855, #856, #874, #875, #908, #919). #908 and #919 also closed three false proofs main's walk accepted (an else path, a loop exit and a clause-free caller kept facts their block learned); no node clause or bounds check rested on them (ELFs byte-identical). "Unbounded" means inductive per
op or modular per function over every input; "bounded" a checker that
enumerates within a stated bound; "tested" run-time checks and tests only.

| property | statement | prover, fragment | scope | caveats | rejects |
|---|---|---|---|---|---|
| TIP-20 supply | `sum(balances) == total_supply && total_supply <= supply_cap` (examples/tip20_core.tl, examples/precompiles/tip20_node.tl), per-op ensures/modifies | check.tl per op, alias case and path; prover.tl FM over the integers; gen0 + tv0 carry it to node/pc_lg_tip20_* | unbounded (spec); tv0 exhaustive per op within its path budget | tip20_node's ops move nothing themselves, tip20_core's module does; the glue in node/pc_tip20.tl that wires them is outside the proof (its 4 tl0 clauses only clear glue flags); tv0 checks cells and outcome, not reads or gas | t20-node-* mutants, bugrev/tip20_credit_from |
| fee collection and refunds | fee_manager_node.tl: `sum(liquidity_balances) <= sum(total_supply)`; mint, burn, rebalance_swap and distribute_fees state their exact cell changes | same | unbounded (spec) | fees.tl's `moves` and `solvent` sums are model-only: the node spec has no TIP-20 balance cells, token moves are host steps, and collected_fees is credited in hand-written node/pc_fee.tl: tested only | fm-node-* mutants |
| DEX credits | stablecoin_dex_node.tl: `old(balances[u][t]) >= balances[u][t]` across ops it owns, withdraw debits exactly amount | same | unbounded (spec) | place, cancel, swap and deposits are hand-written (np_dex_rest): tested only | dex-node-* mutants |
| 2D and expiring nonces | nonce.tl `nonce_mono[a][k]: old(nonces[a][k]) <= nonces[a][k]`, increment_nonce `+ 1`, expiring window guard and ring bound | check.tl step invariants | unbounded (spec), tv0 to the node | none beyond tv0's | n-* mutants |
| protocol nonce | setters: `sx_nonce[i] == n` (acct_set_nonce, sx_set_nonce), `result == sx_nonce[i]` (acct_nonce) | ensures.tl cell facts over the safety.tl walk | unbounded per function | the +1 per included tx (hd_aa, tz_apply, ev_create) is escaped (139's @unspecced): tested only | bugrev/sx_set_nonce_plus1, acct_set_nonce_index (130) |
| no balance goes negative | ledger: every subtraction proven not to underflow and every cell within its width, on every path (diag underflow, overflow) | check.tl | unbounded (spec) | the exec state's 256-bit balance words (sx_bal via w_sub, heap words) have no clause: tested only | - |
| failed tx reverts atomically | ledger: require-before-write (DK_RAE) unless `rollback`; exec journal: jr_revert writes only its frame (`@modifies` of 13 globals), jr_push leaves `jr_n == old(jr_n) + 1`, sx_tx_begin and sx_tx_end leave `jr_n == 0` | check.tl; ensures.tl frames and scalar globals | unbounded (spec, per function) | that jr_revert writes each entry's old value back, and its counter equalities (`jr_n == snap`), are unproven: tested only; frames cover globals, not the arena words balances and storage live in | bugrev/jr_push_no_bump, tx_end_journal_kept (130), jr_revert_gone_store (131) |
| gas | imp_tx_gas_fits: `used <= gl when result != 0`; ev_use: `cf_gas <= old(cf_gas)`, unchanged when refused; imp_exec_system_tx: `if_gas_used == 0` on success; imp_lanes_begin resets the block's lane state, imp_lanes_end's max only rises, pr_build_retry hands the proposer the imported block's gas (`pr_gas == imp_b_gas`) | ensures.tl, scalar globals | unbounded per function | block gas_used == sum of the txs' is the run-time ImpErr.GasSum at import (none in build mode): tested only; the exact charge (cf_gas == old(cf_gas) - g) needs old(x) minus a parameter | bugrev/gas_fits_over, ev_use_wrap, sysgas_used_kept, lanes_incentive_kept, lanes_section_back (130) |
| receipts and roots | none static | - | tested: root equality at import, replay in Rust tempo, bounded refck_* refinements | nothing states that receipts commit to exactly the executed txs | - |
| fork-gate monotonicity | imp_hf_at writes only its one-entry cache (`@modifies`); Fork and Hardfork compare only through exec/gas.tl's gates (161) and reach imp_init only as a SchedChain (163) | ensures.tl frames; tl0c enums | unbounded per function | monotonicity across blocks compares two calls, which a single-call clause cannot state: tested (tests/node/fork_schedule) | bugrev/hf_at_schedule_write (131) |

## Errors

Ledger diagnostics are kinds, as today: `diag ensures`, `diag modifies`,
step invariants as `diag invariant`; parse errors name the clause.
tl0c reserves 130 to 139 for properties:

| error | rule |
|---|---|
| 130 | `@ensures` not proven at a return |
| 131 | `@modifies`: a store, or a callee's store, outside the list |
| 132 | `@after(A)`: a call not preceded by A on some path |
| 133 | `@not_after(A)`: a call reachable after A |
| 134 | a malformed property (unknown function, a bad `@ensures` term, `old` of something other than a parameter or scalar global, a `@modifies` name that is no global) |
| 135 | `@refines`: the function and the spec op differ |
| 139 | a cell writer (it stores a `@cell` global or calls a `@cell` primitive) with no `@ensures` naming the cell and no `@unspecced("why")` |

## Bug classes and bugrev

Every class docs/BUGS.md marks *property* gets a bugrev test that applies
the original bug to the real tree (`scripts/test.sh`'s `bugrev`, or a
spec edit for the ledger) and requires the build to stop with the rule's
error or diagnostic. The first ones:

| bug | property | bugrev |
|---|---|---|
| #674 a compound's recipient base word not read when the sender failed (before T2) | `ensures read(policy_type[compound_recipient[policy_id]]) when pre_t2 ...` on is_authorized_as | `bugrev/recipient_read_674` (landed) |
| #670 builtin policy admin ops skip the counter read | `ensures read(policy_id_counter) when ...` on set_policy_admin, modify_policy_*list | `bugrev/counter_read_670` (landed) |
| #677 gen0's cached let skipped the reference's second read of a compound's policy word | `@refines` on the generated function (reads are part of refinement) | revert #677's `node fresh`, expect 135 |
| nonce or counter moved backwards | step invariant `old(n) <= n` | an op that decrements, expect `diag invariant` |

## Hydro

Hydro (hydro-project/hydro) puts distributed properties in types:
`Stream<T, Location, Bounded|Unbounded, TotalOrder|NoOrder,
ExactlyOnce|AtLeastOnce>`, typed locations (`Process`, `Cluster`,
`Tick`, `Atomic`), a `nondet!` guard on every API whose result
timing or duplication can change, and a simulator that exhaustively
explores exactly those marked points. What fits tempolang:

- **Adopted: properties in the signature, defaulting to the strong
  one.** Hydro's stream parameters are what `@bound`, `@capacity` and
  `@must` are for us; `ensures`/`modifies`/`@after` extend the same
  style: stated where the function is declared, checked at every use.
- **Adopted: explicit non-determinism.** Hydro makes non-determinism
  impossible to introduce silently. Our version is an effect: clocks,
  randomness, thread scheduling and hash-order iteration are
  `@effect(nondet)`, and nothing `@consensus` reaches them without a
  `@grant(nondet)` that says why the result cannot reach consensus state
  (effects.tl, no new checker).
- **Adopted: AtLeastOnce inputs need idempotent handlers.** Network
  messages (votes, certificates, dealings, acks) arrive at least once.
  A handler of such input states `@ensures` that a second delivery leaves
  the state unchanged (the #227 re-ack class), checked by the tl0 prover
  where it can and by the exhaustive simulators (cons_fuzz, simplex_dst)
  where it cannot.
- **Adopted: exhaustive simulation at the marked points.** cons_fuzz part D
  and simplex_dst's exhaustive mode already enumerate every delivery and
  failure choice up to a depth; `@effect(nondet)` sites are where new
  choices come from.
- **Not adopted: the DFIR dataflow IR and stream algebra.** The node is
  sequential handlers over shared state, not a dataflow graph; a tick is a
  ledger op (atomic by require-before-write or `rollback`), which we have.
  Locations map to node roles and zones, which `secret(Z)` and
  `@effect` already separate.

## Order of work

1. ledger `ensures`/`old`/`modifies` in check.tl, with tests/lang3-style
   reject/ok programs and the #670 bugrev;
2. step invariants and `read(x)`, then the invariants of every precompile
   spec;
3. tl0 path properties (`@after`, `@not_after`) over tl0c's call graph,
   with the #676 bugrev, coordinated with the gas workstream;
4. tl0 `@ensures`/`@modifies`; then `@refines` on gen0 output.
