# tl0 in Lean 4

An executable, deterministic operational semantics for the core of tl0
(docs/ARCHITECTURE.md, "tl0"), differentially fuzzed against the native code
tl0c emits, with proofs about it. It is meant as the specification a
translation validator for tl0c's x86-64 output proves refinement against.

There is no interpreter for the tl0 language in tempolang (`tlc run` and
src-tl/interp.tl interpret tl-ledger; tv0 validates gen0's tl-ledger
modules). Until now tl0's meaning was tl0c's code generator itself
(src-tl/tl0c/gen.tl, src-tl/x86.tl); this is its first independent statement.

```
lean/
  lean-toolchain        leanprover/lean4:v4.34.1 (the pin of the Janus/Lean x86 proofs)
  lakefile.toml         no dependencies: builds offline
  Tl0/Syntax.lean       the core AST
  Tl0/Semantics.lean    the evaluator (gas-indexed big step), traps, events
  Tl0/Determinism.lean  gas monotonicity and determinism (proved)
  Tl0/Logic.lean        gas-free judgments and rules for proofs about tl0 code
  Tl0/WordAdd.lean      exec/word.tl's w_add_c_s computes the 256-bit sum (proved)
  Tl0/WordAddAst.lean   its AST, checked against the parser at build time
  Tl0/Parse.lean        tl0 source (core subset) to the AST: the bridge
  Tl0/Print.lean        the AST back to tl0 source tl0c compiles
  Tl0/Gen.lean          random core programs
  Tl0/Mutate.lean       mutants of real functions (word.tl, u256.tl, lib/mem.tl)
  Tl0/Diff.lean         Lean vs native: compare, classify, minimise
  Main.lean             the tl0lean binary
  examples/word_add.tl  the word.tl functions WordAdd.lean is about, verbatim
```

## Build and run

```
cd lean && lake build                      # library, proofs and tl0lean (~3 min, WordAdd's proof is most of it)
.lake/build/bin/tl0lean run prog.tl        # evaluate; prints the halt and stdout as hex
.lake/build/bin/tl0lean ast prog.tl        # the Tl0.Program term, pasteable into a proof
.lake/build/bin/tl0lean gen 42             # the generated program for seed 42
sh scripts/lean-diff.sh 1000 7 /tmp/ld     # 1000 programs from seed 7 (+250 mutants) vs native
GROUP=lean sh scripts/test.sh              # the same, 200 programs, as a test (opt-in: needs elan)
```

Lean comes from elan (`~/.elan/bin`); nothing is fetched at build or test
time. `tl0lean fuzz TL0C N SEED OUT [--calldepth] [CORPUS.tl ...]` is the
underlying command.

## The core subset

u64 words; globals that are u64 or u8 scalars or fixed arrays of them;
functions over words; `let`, assignment, `g[i] = e`, `if`/`else if`/`else`,
`while c fuel N`, `break`, `continue`, `return`; every binary operator;
`!`; the intrinsics load8, load64, store8, store64, wadd, wsub, wmul, mulhi,
sar, slt, neg, not, rotl, rotr, bswap, adc, sbb, carry, arena_alloc, exit,
calldepth, prefetch, write and bufaddr; consts (folded by the parser).
Attributes (`@total`, `@span`, `@pre`, ...), `@legacy;` and `priv` are read
and dropped. Out of the core: structs, initialized globals, enums and match,
read/mmap/argc/argv/mprotect/call2/syscall6/arena_reserve, and the
Rust-style sugar (tl0c desugars it first; desugar before handing code here).

## The semantics

`evalExpr`, `evalArgs`, `callFn`, `execStmts`, `execStmt` and `execWhile`
are one structurally recursive evaluator over gas: every step spends one unit
and running out is `Halt.gas`, the evaluator's limit rather than a tl0
behaviour. A result is a value or a `Halt` (`exit c`, `trap kind`, `ub why`,
`gas`) together with the state it ended in, so events before a halt count.
The state is memory (`Nat → BitVec 8`, zero where nothing was stored),
locals (innermost first; a block drops what it declared), the adc/sbb carry,
the arena's bump pointer, the call depth and the events (`write fd bytes`).

What it says, each read from tl0c (gen.tl, x86.tl) and checked by the fuzzer:

- `+ - *` trap on carry, borrow, overflow; `/ %` on a zero divisor; `<< >>`
  on a count above 63 (and `<<` drops the high bits); `& | ^`, comparisons
  (0 or 1) and `wadd wsub wmul mulhi` never trap; `&& ||` short-circuit to 0
  or 1; operands and arguments run left to right.
- A u8 load zero-extends; a u8 store traps above 255; `g[i]` traps when
  `i >= N`, before the stored value runs.
- `while c fuel n`: `c` runs before every iteration and the (n+1)-th entry
  into the body traps (`continue` goes back to `c`).
- A call runs its arguments, then traps when the depth would pass 10000
  (rt.tl's ASM_MAX_DEPTH); main runs at depth 1; `calldepth()` is the depth.
- `adc(a, b, c)`/`sbb` trap on `c > 1` and set the carry `carry()` reads.
- `arena_alloc(n)` rounds n up to 8 (trapping on overflow), hands out the
  next bytes of a 16 GiB arena (trapping when full) and they read 0.
- `write(fd, buf, off, len)` traps when `off + len` overflows or passes
  buf's length, else is an event and returns len (fd 1 or 2).
- main's value is the exit status (the kernel keeps its low 8 bits); `exit`
  ends the run. Natively every trap is one SIGILL (ud2); here it has a kind.
- Globals are laid out as parse.tl's layout_vars does: 8-byte aligned at
  0x10000000, the ones up to 1 MiB in declaration order, then each larger
  size class. The arena's base is a parameter (`Env.arenaBase`): natively it
  is an mmap address, which the fuzzer pins by running with ASLR off.
- `ub` is what native code does without a defined meaning: memory outside
  every object (a global, or arena bytes already handed out), a write to an
  fd other than 1 or 2, a name the checker rejects. tl0c's @total checks prove
  exactly these and the traps unreachable; the fuzzer never compares a ub run.

## Differential fuzzing

A generated program (Tl0/Gen.lean: globals, up to three functions calling
earlier ones, arena words, counted and free loops with fuel that is
sometimes too small, every operator and intrinsic, values biased to small
numbers and edge cases, an occasional 10,000-deep recursion) is printed as
tl0 source; tl0c builds it and the ELF runs with ASLR off; the same text is
parsed back by Tl0/Parse.lean and evaluated. Programs write their effects:
`put(v)` writes v's 8 bytes and main writes every global at the end, so the
comparison covers how the run ended (exit status, or SIGILL for a trap) and
every byte written. Mutants (Tl0/Mutate.lean) take a real function from
exec/word.tl, u256.tl or lib/mem.tl, change operators, constants, operand
order, wrapping against checked arithmetic, statements or loop fuel, and call
it on arena words with random limbs. A divergence is shrunk greedily
(statements dropped, branches spliced, expressions replaced by operands or
small numbers) while it diverges the same way, and written to OUT/div<k>.tl
with both sides' results.

### Results

Fuzzed against seed/tlc (the committed tl0c, sha256 238a1747...f29) on main
2211b723. Every
compared run agreed on how it ended and on every byte it wrote, except the
calldepth() runs (D1).

| Run | Programs | Agree | Diverge | ub, not compared | Rejected by tl0c |
| --- | ---: | ---: | ---: | ---: | ---: |
| grammar, seed 20261129 | 10,000 | 10,000 | 0 | 0 | 0 |
| grammar, seed 20261130 (signal-exact, u8 bound values) | 10,000 | 10,000 | 0 | 0 | 0 |
| mutants of word.tl, u256.tl, lib/mem.tl | 2,499 | 2,251 | 0 | 172 | 76 |
| grammar with calldepth(), seed 777000 | 1,000 | 997 | 3 (all D1) | 0 | 0 |

The second grammar run's programs ended in exit 3,218 times and in traps
6,782 times: sub 1,925, fuel 1,469, bounds 1,162, div 745, u8 485, carry-in
240, shift 228, add 189, mul 161, write 160, depth 18. 668,193 bytes of output
were compared. Its exit statuses are told apart from signals (a status of 132
from SIGILL), which the first run's were not. The 76 rejected mutants had a
statement deleted that declared a name used later (error 30); the 172 ub
mutants load or store outside every object (below).

Negative controls: the same 300 programs (seed 4242) against a copy of the
semantics with one deliberate bug each: `<=` computed as `<` diverged on 15,
a loop body allowed n + 1 times on 30, a u8 store bound of 256 instead of 255
on 0 with the first generator and 1 once u8 stores draw values at the bound.

### Divergences

- **D1, a codegen bug (inliner): calldepth() in an inlined body reads the
  caller's depth.** examples/d1_calldepth_inline.tl: `small()`, whose body
  is `return calldepth();`, returns 1 when inlined into main, where the
  same body too large to inline returns 2. The semantics (and every real call)
  says 2. gen.tl keeps the depth guard of an inlined call in step with a real
  call (depth + inline level), but `calldepth()` emits `mov rax, r10`
  without adding the level (gen_call's S_CALLDEPTH case). The compiler's own
  t0_deep guard reads calldepth() through the small t0_depth_now, so it sees
  a depth up to the inline level low, inside its 256-call margin. Fix: add
  il_lvl to rax there when il_lvl != 0. The fuzzer leaves calldepth() out
  unless given --calldepth.
- **Unspecified, should trap or stay a checker obligation: raw memory outside
  every object** (the 172 ub mutants). Natively a load or store past the
  bytes arena_alloc handed out, but within its 16 GiB mapping, reads 0 or
  writes silently, and one into the data segment's padding or its hidden
  words (the arena's pointers, the carry word after the globals) corrupts the
  runtime. Here it is `ub`, which tl0c's @total checks prove unreachable
  (@span, @pre); @trusted and @legacy code has no such guarantee.
- No bug in this semantics turned up: it agreed with tl0c from its first
  run, apart from D1.

## Theorems

- `Tl0.deterministic` (Determinism.lean): `Terminates E s o` (some gas runs
  main to `o`, not `.gas`) has at most one `o`. It rests on `mono`: one
  more unit of gas never changes a result that did not run out, for all six
  evaluator functions at once.
- `Tl0.Examples.w_add_c_s_correct` (WordAdd.lean): for 32-byte words a, b,
  d in the arena (d may alias a or b) and depth to spare, word.tl's
  `w_add_c_s(d, a, b)` as parsed from the source returns normally, d's limbs
  hold (a + b) mod 2^256, the value is the carry (a + b) / 2^256, and the
  caller's locals, depth and events are unchanged.

Both use only propext, Quot.sound and Classical.choice (`#print axioms`):
no `sorry`, no `native_decide`, no `bv_decide`.

Logic.lean has what such proofs need: judgments `EvE`, `EvA`, `EvC`,
`EvS`, `EvSs` (some gas gives this result, and by `mono` every larger gas
does), one rule per construct, and memory lemmas (`read64_write64_same`,
`read64_write64_far`). WordAdd.lean's `ev` tactic applies the rules goal by
goal; a straight-line function goes through in seconds, leaving only the
arithmetic.

## Using this as the validator's specification (hillclimb/cert)

The validator should prove, per function of a program tl0c accepts, that the
machine code refines `callFn`:

1. **Values and memory.** `Word` is `BitVec 64`, Janus's W64. Relate this
   `Mem` to Janus's `Memory` byte for byte over the data segment
   (0x10000000 + layout) and the arena; `Mem.read64 m a` is Janus's
   `readLE a 8` when the bytes agree (both little endian). Run the semantics
   with `Env.arenaBase` = the machine's arena base: a refinement proof
   quantifies over it.
2. **Machine state.** `State.depth` is r10, `State.carry` r11 (when the
   program uses adc/sbb/carry), `State.events` the write syscalls in order.
   Locals map to frame slots or the registers tl0c's allocator chose: the
   relation is per function and comes from the validator's own analysis of
   the code, not from tl0c.
3. **Outcomes.** `R.ok v s'` from `callFn` ↔ the function returns with
   rax = v and the related state; `Halt.trap _` ↔ control reaches the shared
   ud2 (tl0c emits one trap label); `Halt.exit c` ↔ the exit syscall with
   rdi = c. `Halt.ub` is outside the refinement: the validator may assume it
   unreachable for code tl0c's @total checks accepted, and must not for
   @trusted or @legacy code.
4. **Statement.** Use the gas-free judgments: for every s related to the
   machine state at f's entry with arguments vs, `EvC E f vs s v s'` implies
   the machine returns related to (v, s'), and a trap halt implies it reaches
   ud2. Calls compose through the callee's proven statement (inlined calls
   too: the semantics has no inlining, the code must match it). Determinism
   means the spec never offers two answers to choose between.
5. **Programs into Lean.** `tl0lean ast FILE` prints the AST to paste; keep
   a `#guard` that the parser still reads that AST from the source, as
   WordAddAst.lean does, so the proof and the source cannot drift apart.

Known gaps between this spec and tl0c, which the validator must treat as
open: D1 below (`calldepth()` under inlining); @pre conditions tl0c checks
on entry when a caller did not prove them (dropped here); and everything
outside the core.
