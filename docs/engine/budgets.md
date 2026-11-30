# Serial stage budgets: the pipelined node's per-block stages as budgeted functions

Status: 2026-11-28, W3. The pipeline's per-block serial stages (node/pipe.tl's session BlockPipe and the
functions around it) each carry a budget in us per included transaction, written on the function itself. Each
budget has two numbers: the **target** (what M3 must reach, from docs/ENGINE.md section 4) and the **ratchet** (the
measured value plus a margin, so a regression fails now). scripts/engine/budget.py reads the budgets from the binary's syms (or src-tl),
measures every stage from a node log and fails when a stage's median is over its ratchet. When a win lands and a
box run shows it, lower the ratchet the way docs/scorecard.txt's caps move: never raise one.

## The attribute

A tl0c attribute on a line of its own directly above the function (several may be stacked; nothing but
other @budget lines between them and the fn line); tl0c checks it (src-tl/tl0c/effects.tl, error 60,
docs/ARCHITECTURE.md "Hot-path budgets (@budget)") and carries it to the build's syms file:

    @budget(stage=execute, us_tx=5.0, ratchet=26, field=PP.exe_us|P.x*1000, per=PP.nt)
    @trusted("...") fn pp_xbuild(b: Selected, view: u64) -> u64 { ... }

Grammar (scripts/engine/budget.py's header and tl0c hold the same):

    line   := ws "@budget(" kv { "," ws kv } ")" ws
    kv     := "stage=" name | "us_tx=" num | "ratchet=" num | "field=" expr | "per=" ref   (each once, all five)
    name   := [a-z_]+ [ "." [a-z_]+ ]     a.b is a part of stage a: checked, not summed in the total
    num    := digits [ "." digits ]
    expr   := sum { "|" sum }             the first alternative whose fields the record has
    sum    := term { ("+" | "-") term }
    term   := ref [ "*" num ]
    ref    := line "." key ; line := "P" | "PP" | "PD" | "F" ; key := [a-z_0-9]+

field and per name the node's own per-block lines (node/val_glue.tl's P and F lines, node/pipe_glue.tl's PP
line, node/state_disk3_pipe.tl's PD line). PD's counters are running totals, read by name: wait_us (the 9th
number after "PD", r3's wait), keep_us (12th) and commit_us (13th), each taken as the difference from the previous
PD line. F.txs is the transactions of the blocks an F line committed. A field may not mix F with P, PP or PD.

Offline stages have no such field yet: xe's intake front end (src-tl/xe/xe_fe.tl: xe_fe_stage with xe_fe_answer 1.5
us/tx, xe_fe_batch's four keccaks 0.35, docs/engine/xe_intake.md section 2.3) carries its targets as comment lines
("// budget (comment): stage=fe_stage us_tx=1.5 ..."), which the attribute's grammar would refuse (no P, PP, PD or
F field measures them), and scripts/engine/xe_intake_bench.sh measures them (its fe_parse and fe_keccak lines). They
become @budget lines when the xe node prints a per-block line with the front workers' times.

## Measurement

One record per P line (block number), joined with that number's PP and PD lines, or one per F line. A record
counts when its block number is over 20 (r3's warm-up), its per is at least 1,000 transactions (full blocks) and,
for P records, its call was piped (PP piped=1: the block was executed in the call before, the steady state). A log
without PP lines is not the pipelined node and is skipped. The pipelined P line's s=, x=, cls_us, merge_us and
ft_* fields, and PP's sel_us, exe_us, dfr_us and psl_us, are the next block's (executed in the same call; its
count is PP nt), while t=, root_us, seal_us, wait_us and send_us are the sealed block's: each stage divides by the
block its field measured. Each stage's value is the median over every counted record of every log given, with N
and sd.

## The budgets

| Stage | Function | Field / per | Target | Ratchet | Measured: build bench / load / load, cadence kept |
|---|---|---|---|---|---|
| select | pp_xbegin (pipe.tl) | PP sel_us (P s= x 1000 in older logs) / PP nt | 0.5 | 16 | 13.09 / 8.05 / 8.35 |
| select.merge | pp_xbegin | P merge_us / PP nt | 0.3 | 12.5 | 10.31 / 6.08 / 7.51 |
| select.cls | pp_xbegin | P cls_us / PP nt | 0.1 | 4.0 | 3.19 / 0.03 / 0.16 |
| select.pick | pp_xbegin (pipe.tl; propose.tl pr_select's own walk) | PP sel_us (P s= x 1000) - P cls_us - P merge_us / PP nt | 0.1 | 0.9 | 0.30 / 0.71 / - (the fixture's two runs); bench box, 150k offered, AdmOk arm N=3: 0.19-0.31 |
| execute | pp_xbuild (pipe.tl) | PP exe_us (P x= x 1000) / PP nt | 5.0 | 26 | 16.43 / 21.58 / 20.49 |
| post | pp_post (pipe.tl) | PP dfr_us + psl_us / PP nt | 0.5 | 0.35 | - / 0.28 / 0.27 |
| attach | pp_attach (pipe.tl) | P root_us / P t | 0.3 | 5.3 | 4.38 / 3.24 / 1.68 |
| attach.wait | pp_attach | PD wait_us / P t | 0 | 0.5 | 0.00 / 0.00 / 0.00 |
| attach.keep | pp_attach | PD keep_us / P t | 0.2 | 3.9 | - / 3.23 / 1.67 |
| seal | pp_seal (pipe.tl) | P seal_us / P t | 1.0 | 0.55 | 0.45 / 0.22 / 0.21 |
| done | pp_done (pipe.tl) | PP call_us - sel_us - exe_us - dfr_us - psl_us - wait_us - seal_us / P t | 0.2 | 0.65 | - / 0.52 / 0.48 |
| glue | vgl_vt_node_propose (pipe_glue.tl) | P wait_us - PP call_us / P t | 0.3 | 0.5 | - / 0.38 / 0.24 |
| broadcast | node_propose (val_glue.tl) | P send_us / P t | 0.2 | 1.3 | 0.77 / 1.06 / 1.05 |
| finalize | node_finalized (val_glue.tl) | F fin_us / F txs | 1.0 | 4.8 | - / 4.00 / 3.45 |
| finalize.commit | node_finalized | PD commit_us / P t | 0.5 | 3.0 | - / 2.48 / 2.18 |
| **total (stages)** | | | **9.0** | 55.45 | 35.1 (partial) / 39.3 / 36.2 |

**Targets** split ENGINE.md's serial chain (section 1: at most 10 us of serial work per transaction on the EPYC
9254) by section 4's cost model: selection 0.5 (a ring pop once admission classifies: merge 0.3, classification
0.1), execution 5 (the tip20 + fee + expiring-nonce target; it includes the receipts and transactions roots
pp_xbuild computes today, which section 4 puts on the sealer), write-set emit 0.5 (post: the deferral handing the
block's writes to the store, and the provisional seal), root 0 on the thread (attach 0.3 for the hand-off: r3
never makes the thread wait, attach.wait 0, and the keep into v2's layer, attach.keep 0.2, moves to the stager),
seal about 1, the call's bookkeeping 0.2 (done), node_propose around the pipeline 0.3 (glue: the pool poll and
JOURNAL.cand's keep), broadcast 0.2, finalize about 1 (its store commit 0.5). That is 9.0; the last 1.0 is
consensus (vote persistence, 2.9% of the thread in docs/engine/disk3_profile.md at d1534377, ~0.8 us/tx), the
poll loop and the intake pump, on no budgeted function yet.

**Ratchets** are the worst arm's median times 1.2, rounded up (attach.wait: 0.5, since its median is 0 and a
median over 0 means most blocks waited on r3). The arms, all bench-box m4-metal-large EPYC 9254 runs:

- build bench: docs/REAL_STATE.md "Pipelined disk3", box a bench box, main e32d73e0, the three d3pp runs (older
  lines: PP without sel_us/exe_us, F without fin_us, so post, done, glue and finalize have no data there; select
  and execute fall back to P s= and x= ms). Its selection is the slowest: the build bench's pool holds ~40,000
  entries, and the lane merge walks them.
- load: docs/REAL_STATE.md "Pipelined disk3 under load", box a bench box, main 04433a8f, the d3pp runs (no
  cadence: few blocks reach 1,000 transactions).
- load, cadence kept: the same section's d3pk test build, which main's pipeline now matches (db532afa keeps the
  node's cadence).

Cross-check: docs/engine/disk3_profile.md at d1534377 (non-pipelined, shipped config, 32.9 us/tx of wall time per
transaction) measured selection 3.9, execution 17.5 with its roots, seal 2.5 (the pipeline's attach.keep plus
seal), finalize 3.2 and broadcast 0.7 us/tx, all under their ratchets; by share of the thread: execution 51.9%,
selection 14.1%, finalize 13.2%, seal 7.9%, consensus 2.9%.

## Running it

    python3 -I scripts/engine/budget.py LOG...          # the table, exit 1 when a stage is over its ratchet
    python3 -I scripts/engine/budget.py --gap LOG...    # measured against the targets: gap and factor
    python3 -I scripts/engine/budget.py --list          # every @budget in src-tl
    python3 -I scripts/engine/budget.py --trim --from 21 --to 60 LOG   # fixture lines

LOG is a node log with the P, PP, PD and F lines: scripts/storage/buildbench.sh's $SD/logs/buildbench-*.log (not
its blocks file, which holds only P lines) or load.sh's $SD/logs/load-*.log. Options: --skip (20), --min-txs
(1000), --min-n (5: fewer counted records is n/a, not a failure), --strict (n/a fails).

On a box, scripts/storage/buildbench.sh runs it over every round's log after the last round (BUDGET=auto: when
the logs have PP lines; BUDGET=1 always, BUDGET=0 never), writes $SD/logs/budget-<impl>-<ds>-<time>.txt, emits
budget_ok, and fails the run when a stage is over its ratchet. The ratchets are read from the checkout's src-tl,
so run it from the tree the bundle was built from. For load.sh runs: python3 -I scripts/engine/budget.py
$SD/logs/load-*.log.

tests/node/pipe_budget/run.sh (GROUP=val_full, ONLY=pipe) checks the attribute's placement and grammar, that the
targets sum to at most 10, that trimmed lines of two box runs are within every ratchet, and canaries (execution
three times slower, finalization twice slower) fail. Lowering a ratchet means replacing those fixture lines with the
box run's that justify it.

## The compiler request (tl0c)

Items 1 and 2 are built (the attribute and the syms lines, above); item 3, the static check, is a
design in docs/ARCHITECTURE.md "Hot-path budgets (@budget)". The request as posted to tl0c's owners:

> W3 needs tl0c to carry per-stage performance budgets on session-state transition functions, the way @bound and
> @rec carry termination. Today they are comment lines that scripts/engine/budget.py reads; the request is to make
> them an attribute that converts mechanically:
>
> 1. Parse @budget(stage=<name>, us_tx=<num>, ratchet=<num>, field=<expr>, per=<ref>) as a function attribute
>    (src-tl/tl0c/safety.tl's attribute table), with the grammar in docs/engine/budgets.md: several per function,
>    each key once, stage names unique program-wide, a.b a part of stage a. The comment form
>    "// @budget(...)" directly above "fn" becomes the attribute by deleting the leading "// " and joining it to
>    the fn line. Allowed on any fn; first users are node/pipe.tl's BlockPipe and Build transitions (pp_xbegin,
>    pp_xbuild, pp_post, pp_attach, pp_seal, pp_done) plus vgl_vt_node_propose, node_propose and node_finalized.
> 2. Carry it to the symbol table output (the syms file the build writes): one line per budget with the function's
>    symbol, its address range, stage, us_tx, ratchet, field and per, so the bench checker reads budgets from the
>    built binary rather than the tree (the box then checks what it runs).
> 3. Later, check it statically: a cost model from a machine description of the EPYC 9254 (instructions and
>    memory accesses per call, latencies per class), the function's cost per transaction bounded from its loops'
>    @bound/fuel and its callees' budgets, and a compile error when the bound exceeds us_tx x clock (target mode)
>    or the ratchet (ratchet mode), with @trusted callees taking their declared budget, as @trusted takes a
>    property on trust today.
