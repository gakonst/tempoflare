# Session types (typestate) in tl0

A protocol (a transaction's lifecycle, a request and its response, a block
being built) is declared once as states and the functions that move
between them; tl0c (src-tl/tl0c/session.tl, run with tl0c/units.tl in
build0 and check0) then rejects any program that takes an undeclared step,
takes a step twice, or forgets one. It is zero-cost: a state is a u64 to
the code generator, so a build with sessions is byte-identical to the same
program with every state written as u64 (tests/session/ok_*.tl were
checked that way, and the validator and follower build byte-identical
with the compiler that has it).

## Declaring a protocol

    session Tx {
        -> Pending by tx_open;              a start: tx_open makes a Pending
        Pending -> Validated by tx_validate;
        Validated -> Executed by tx_exec;
        Executed -> Committed by tx_commit;
        Pending -> by tx_drop;              an end: tx_drop takes a Pending
        Validated: tx_gas;                  a use: tx_gas reads a Validated
    }

Each state is a type whose value is a token: a handle (a slot, an index) or
a flag, with 0 meaning a step failed. The signatures must match the lines:
a transition from A takes an A, one to B returns a B, a use of A takes an
A. A function that takes a state but is neither a transition from it nor
a use of it does not compile (122), so the declaration is the complete
list of what may be done in each state. "session" and "by" are plain
words outside a session item. A session may be declared in pieces: a later
`session Build { ... }` adds its lines to the first, so a file declares the
steps it defines and a program built without that file keeps the rest.

## The rules

A state with a transition out of it is linear. Its tokens are followed
through each function's paths (ifs, else-if chains, loops with break and
continue, early returns):

| error | what it rejects |
|---|---|
| 120 | a malformed session line, or one that names no function |
| 121 | a token made outside its transitions (a plain u64 becomes a B only in a function declared `-> B by f`; the literal 0 is any state, since it holds nothing) |
| 122 | an undeclared operation: a function taking a state it neither leaves nor uses, a transition whose signature does not match, a global of a state type, or a live token passed, stored or returned as a plain u64 |
| 123 | a token used after a transition consumed it (or after it was moved) |
| 124 | a token dropped: live at a return, break, continue or its block's end; a transition's result never bound (used as an operand, compared, discarded); a live token overwritten or shadowed |
| 125 | a token consumed on some paths only: an if's branches disagree, or a loop body consumes a token from outside the loop |
| 126 | a use consumes what it was lent: a function declared `A: f` passes its A on to a transition, returns it or overwrites it |
| 127 | a token passed to a transition or a use before it is checked non-zero: the 0 of a failed step cannot be advanced (a function's own token parameters were checked by its caller; a start that cannot fail, whose one return is its last statement and gives a non-zero literal, makes a checked token) |

The type rules of units and sealed types (110-116) apply too: a Pending
goes only where a Pending is expected (112 for tx_exec(pending)). A token
known to be 0 (inside `if x == 0 { }`, or after `if x != 0 { ...; return; }`)
holds nothing and may be dropped, and each step's result is checked
before the next step takes it (127), which is how failed steps are
handled:

    let ok = tx_validate(p);
    if ok == 0 {
        return 2;          ok is 0 here: nothing to end
    }
    let e = tx_exec(ok);   ok is consumed; using it again is 123

A call that never returns (`exit`, a function whose body starts with
it, such as rt.tl's rt_fatal, or one whose only return is its last
statement and calls such a function, such as witness_fix's wf_die) ends
its path as a return does: a live token there is not dropped, since the
process's exit ends what most tokens stand for. A session whose tokens
stand for something the exit does not end (a child process, which keeps
running and holding its pipes) says so with a line `outlives;`: then a
call that never returns with one of its tokens live or owned is a dropped
token (124), so every exit path ends the token first (ok_outlives,
reject_outlives_exit; #665, #651).

A transition owns its source parameter: it may return it as the target
(`return p;` in tx_validate), hand it to another transition, or end it by
returning. A final state (no transition out) is a plain sealed value:
copied and dropped freely. Request/response pairing is a two-state
session: `-> Sent by send; Sent -> by on_response; Sent -> by on_timeout;`
makes every sent request end exactly once, by a response or a timeout.

Tokens cannot live in globals or arrays as states (122). A protocol that
parks a token (a queue, a pending-request table) declares the parking as
transitions: `Pending -> by queue_push; -> Pending by queue_pop;`.

## Parking

A token that waits in a table between steps (a child process in a job
slot) names the table with a line `parks T;`, where T is a global array of
u64, and, when the session is `outlives;`, the function that empties it before
the process exits with `drain D;`. Without `outlives;` (tokens that end
with the process, such as a WebSocket subscription) there is no drain and
no exit check: only the stores into T are the session's (122;
tests/session ok_park_noout, reject_park_noout_store,
reject_park_noout_drain) (#669: a cancellation exited with a curl
child still in fetch_witness's job table):

    session FwChild {
        -> FwLive by fw_fork;
        FwLive -> by fw_park;          fw_pid[s] = c: the token is parked
        -> FwLive by fw_unpark;        c = fw_pid[s]; fw_pid[s] = 0
        FwLive -> by fw_finish;
        parks fw_pid;
        drain fw_abort;
        callers;
        outlives;
    }

| error | what it rejects |
|---|---|
| 120 | `parks` with `outlives;` but no `drain D;`, `parks` without `outlives;` but with a drain, `callers;` or `callees;`, `callers;` or `callees;` without `parks`, `callees;` without `callers;`, or a drain that returns (its body must end in a call that never returns, as fw_abort's `return wf_die(code);`) |
| 122 | a store into T outside the session's own transitions (clearing a slot elsewhere forgets a running child) |
| 124 | a call that never returns in a function that reaches T (its body names T, or, with `callers;`, names a function that reaches T: it runs while tokens are parked), unless it calls D; in D itself, unless D empties T first |

Storing a token of the session into T inside one of its transitions parks
it (the token is moved, as into a transition). D empties T when its body
has a loop `I = 0; while I < N ... { ... U(I ...) ... I = I + 1; }` over
the length N of T's declaration, calling a start U of the session (the
unpark) outside any inner block: every slot is taken out, and the token
rules make each taken token end.

Callers of the table: in a session with a line `callers;`, a function that
names a function reaching T reaches T as well (rounds to a fixed point; the drain and the session's own
transitions are not followed, since naming the drain is how such a
function ends, and a transition's caller holds the token it moves, which
the token rules follow, so a fork's child branch is not a caller). Its
exits are then the drain's too: a base fetch that gives up on its child
by exiting from fw_fetch_base, which reaches fw_pid only through fw_step,
is 124 (FwChild declares it: bugrev/fetch_base_exit_669; tests/session
reject_park_caller, ok_park_caller). It is a line rather than the default
because store/kv.tl's KvCkpt reaches its table from 50 functions through
its status query kv_ck_flying, seven of whose exits it would reject.

Always-ends: a function that leaves none of the tokens it parked in T when
it returns does not make its callers reach T. tl0c calls it so when it is
an emptier (its body has the drain's loop, over T's length taking every
slot out with an unpark, and no return before it, such as a worker stop),
or when, naming T no other way, each of its returns and its end is clean:
every call that parks (a transition that stores into T, or a function that
may return with tokens parked) that can run before it, earlier or later in
a loop around it, is followed on every path by a call to an emptier, as a
statement of a block that holds the return. Otherwise it may return with
tokens parked and its callers reach T. A function that parks but names T
no other way (fw_spawn, ys_start) is itself checked only as before: its
fork's child branch exits holding nothing. The follower's yf_import starts
the Y workers and stops them (ys_stop) before each return, so its callers,
the follower's main among them, exit freely (tests/session ok_park_aend,
reject_park_aend: a return inside the loop past the stop is 124 at main's
exit).

Callees: with a line `callees;` (and `callers;`), a function of T's own
file called while tokens may be parked reaches T too, and so do the
functions of that file it calls: any call in a function that names T or
was reached this way, and, in a function that reaches T only by naming a
function that parks, a call that can run past such a call (no emptier
since). Its exits are then the drain's, unless the call that never returns
is to a function of another file (a stub's exit, a failed flush: that
file's fatal paths know nothing of T, as above). This is #651's shape: the
follower's do_block names no worker slot, but yf_import calls it for each
block while the workers run, and its exit 7 on a first bad block skipped
their teardown (tests/session ok_park_callee, reject_park_callee;
bugrev/ys_exit_651).

An unpark, in the drain's loop or an emptier's, is a start of the session
whose body names T (a start that forks, such as ys_fork, names none, so a
loop that forks a token per slot does not empty the table).

A drain may end in another table's drain: a function whose one call that
never returns is its last statement, `return D(...);` (its only return),
counts as D at a call site, so the follower's ys_exit, YsWorker's drain,
which ends in `return px_exit(code);`, drains PxWorker's table as well
where do_block reaches both (tests/session ok_park_tail; a second exit
before its tail makes it no drain of the other table: reject_park_tail).

A function that names two tables is checked against the outlives one (the last outlives table it names, else the last one): its exits are that table's drain's, so naming a parked-only table such as the voter's vt_st after the build child's pr_fx_pid does not hide them (tests/session reject_park_two).

Exits in callees of other files that reach neither T nor a token (a JSON
or allocation failure deep in a parser, a flush that fails) are not
covered: a static rule over every callee would flag the shared libraries'
fatal paths too (in drivers/node_follow.tl, 1,464 functions may exit
through flush alone) (tests/session ok_park, reject_park_exit,
reject_park_drain, reject_park_store).

## From Hydro

Hydro (github.com/hydro-project/hydro) types distributed dataflow by where
a value lives (Process, Cluster, External locations), by stream
guarantees (Bounded/Unbounded, TotalOrder/NoOrder, ExactlyOnce/AtLeastOnce
retries) and by tick/atomic batching. What tl0 takes from it:

- **Exactly-once as linearity.** Hydro's ExactlyOnce stream marker is a
  token here: a Sent request or a Pending transaction is consumed exactly
  once on every path (123/124/125), checked per function rather than per
  dataflow edge.
- **Locations as states.** Data from a peer is a location-tagged value in
  Hydro; in tl0 it is a state that only a check moves into the consensus
  side (`-> Received by p2p_read; Received -> Checked by verify;`), the
  multi-state form of the sealed BodyOk and CertOk types, so peer bytes
  cannot reach consensus state without the check.
- **Not adopted (yet):** ordering markers on node queues (NoOrder vs
  TotalOrder) and tick/atomic; tl0 has no stream type to carry them. The
  queues that need them (the mempool, the resolver's request table) are
  recorded as candidates once their protocols are declared as sessions.

## Applied

Each node protocol becomes a session in its own pull request, with the
past bug it would have prevented as a reject test (tests/bugrev, rows in
docs/BUGS.md): the tx lifecycle (exec/tx.tl, node/handler.tl), block
building (node/propose.tl), consensus phases (src-tl/consensus), the p2p
handshake and request/response flows (src-tl/net: rlpx, resolver) and
storage handles (store/).

| session | where | states and steps | bug it keeps out |
|---|---|---|---|
| FrontReq | node/rpc_fw.tl | `-> Staged by rfr_staged; Staged -> by fw_answer;` a front worker's pending request is answered from its ring entries once, only when it staged some | #644 (bugrev/rfr_unstaged: 127) |
| FwChild | fetch_witness/process.tl, drivers/fetch_witness.tl | `-> FwLive by fw_fork; FwLive -> by fw_park; -> FwLive by fw_unpark; FwLive: fw_drain; FwLive -> by fw_finish; parks fw_pid; drain fw_abort; callers; outlives;` a transport child waits in the fw_pid job table between scheduler steps; only fw_park and fw_unpark write the table, only fw_finish (group kill, leader reap, group drain) ends a child, and the scheduler and the base fetch exit only through fw_abort, which takes every slot out and finishes it | #669 (bugrev/fetch_cancel_669: 124 at the drain's exit; bugrev/fetch_retry_exit_669: 124 at the scheduler's exit) |
| YsWorker | drivers/node_follow.tl | `-> YsLive by ys_fork; YsLive -> by ys_park; -> YsLive by ys_unpark; YsLive -> by ys_end; YsLive -> by ys_reaped; parks ys_pid; drain ys_exit; callers; callees; outlives;` a Y sender worker waits in ys_pid from its fork until ys_end (SIGKILL, reap) or ys_reaped (ys_take's poll reaped it); yf_import, which starts them, stops them (ys_stop, an emptier) before each return, and its block loop's callees in the follower's file (do_block, pipe_fork) exit only through ys_exit, which ends every slot | #651 (bugrev/ys_exit_651: 124 at do_block's exit 7); #518's class (bugrev/ys_import_leak_518: 124 when the loop's stop is missing); the follower's ELF keeps its 4,398,141 bytes (text +1,525 bytes: the transitions and the drain are calls) |
| WfChild | witness_fix/process.tl wf_run | `-> WfLive by wf_fork; WfLive: wf_exited; WfLive: wf_group_drain; WfLive -> by wf_end; outlives;` a tool child, once forked, ends only by wf_end: SIGKILL to its process group, the leader reaped, the group drained, also before any exit | #665 (bugrev/witness_group_wait: 122; bugrev/witness_exit_live: 124) |
| WfParse | witness_fix/process.tl, witness_fix/rpc.tl, fetch_blocks/rpc.tl | `-> WfParsing by wf_parse_fork; WfParsing -> by wf_schema_wait; outlives;` a batch's schema child (its JSON parsed in a fork so the parent's memory is untouched until it validates) is reaped, or killed and reaped past its deadline, on every path and before any exit | none fixed yet (preventive: an exit or retry between the fork and its wait leaves the child running, the class of #665; 124; the ELFs keep their sizes, 153,294 and 107,594 bytes) |
| WsSub | node/rpc_ws.tl | `-> WsSubOn by rw_sub_on; WsSubOn -> by rw_sub_park; -> WsSubOn by rw_sub_unpark; WsSubOn -> by rw_sub_end; parks rw_kind;` a subscription (its kind) waits in rw_kind from eth_subscribe until eth_unsubscribe or its connection's close takes it out and rw_sub_end counts it out; no `outlives;`, so no drain | none fixed yet (preventive: a slot freed elsewhere would leave rw_nsub counting a subscription that is gone; 122). Validator text +1,107 bytes (0x4b5b8a to 0x4b5fdd), all in eth_subscribe, eth_unsubscribe and the connection close; notification paths only read rw_kind |
| TxJournal | node/handler.tl hd_aa, node/handler_ft.tl | `-> TxOpen by hd_tx_open; TxOpen -> by hd_tx_drop; TxOpen -> by hd_tx_close; TxOpen: hd_aa_collect; TxOpen: hd_ka_apply; TxOpen: hd_auth_apply;` (handler_ft.tl adds `TxOpen: hd_ftt_call; TxOpen: hd_ftf_post;`) a transaction's journal, once opened, is on every path either reverted and ended (22 invalid or unavailable exits) or kept; it opens only with validate_chain_id's `AaChainOk` and the intrinsic gas check's `IntrOk` (hd_tx_open's ghost parameters), and the steps that write the transaction's state (the fee collection, apply_key_authorization, apply_authorization_list, the fast lanes' TIP-20 call and fee settlement) are uses of the open journal, their `TxOpen` a ghost parameter too. exec/tx.tl's fee settlement hook tz_tempo_tx_post takes tz_apply's `ChainOk` the same way, as tz_tempo_tx_pre does | none fixed yet (preventive): a forgotten revert would let a rejected transaction's writes reach the block (124 for a forgotten end, 123 for a second); state written before the chain id or intrinsic gas check passed is 115 (a plain value where the token goes: tests/session reject_ghost_open_plain), a write step after the journal ended is 123 (reject_ghost_token_closed), one before it opened names no token. Every token is a ghost (tl0c/modes.tl), erased: the validator ELFs (full 6,598,069, xe 6,923,213, disk3 7,346,477, PIPE_PROPOSE=1 6,635,260 bytes) and the follower's (5,320,333) are byte for byte those without them. hd_ftf_pre keeps no TxOpen: tl0c's register choice counts ghost parameters (gen.tl rc_np is fn_np, not the real count), so a ghost that takes a function past three parameters while its real ones fit in registers moves its locals (hd_ftf_pre grew 8 bytes) |
| AfOk, KeyId, MpIn | node/adm_fast.tl af_admit, node/sighash.tl tx_keyid, node/mempool.tl mp_add | `sealed AfOk = af_admit; sealed KeyId = tx_keyid; sealed MpIn = mp_add;` the transaction path's admission verdicts as sealed values (1 yes, 0 no): the fast lane's acceptance of a 0x76 transaction, the RPC's keychain key id (node/rpc_tx.tl's rx_kid_ok is a KeyId, so the keyId the RPC prints is set only from tx_keyid's verdict) and the mempool's add; each is made only by its validator | none fixed yet (preventive): a verdict written by hand (`rx_kid_ok = 1`, a literal 0 too) is 115 (tests/units reject_keyid_forged); sealed values are erased: the validator ELFs (full, PIPE_PROPOSE=1, xe, disk3) and the follower's are byte for byte those without them |
| DwPeer | net/dpeers.tl (the validator's devp2p peers) | `-> DwFree by dw_slot;` peeks `-> DwDial by dw_dial_of; ... -> DwLive by dw_live_of; -> DwUp by dw_up_of;` (a token is the slot + 1, 0 unless the slot is in that state); steps `DwFree -> by dw_go_dial | dw_go_accept; DwDial -> by dw_go_auth; DwAckW -> by dw_go_ack; DwAuthW -> by dw_go_authed; DwHelloW -> by dw_go_status; DwStatusW -> by dw_go_live;` a close per state (`dw_end_*`, DwLive's counts it out of dw_n_live); `DwUp: dw_send_eth; parks dw_st;` and dw_send `@effect(dwframe)`, granted to the steps, dw_send_p2p (Ping, Pong, Disconnect once frames are keyed) and dw_send_eth | none fixed yet (preventive): Hello only after ack or auth derived the secrets, Status only after the peer's Hello, live only from Status (112: bugrev/dw_status_before_hello, dw_live_unchecked), no frame but through the session's senders and no eth or tempo/1 message to a slot that is not live (90: bugrev/dw_eth_unlive), dw_st stored only by the steps (122), a refused handshake step closes its slot (124: tests/session reject_handshake_drop). Validator ELF 5,202,637 -> 5,206,733 bytes (+1 page); net_dpeers 39/39; check0 unproven sites unchanged (737) |
| PfPeer | net/p2p_fetch.tl (sync from peers) | `-> PfNew by pf_open; PfNew -> PfSec by pf_handshake; PfSec -> PfHelloW by pf_hello_out; PfHelloW -> PfPeerOk by pf_hello_in; PfPeerOk -> PfTheirs by pf_status_first; PfTheirs -> PfStatusOk by pf_status_reply; PfPeerOk -> PfStatusW by pf_status_out; PfStatusW -> PfStatusOk by pf_status_got; PfStatusOk -> by pf_go_up; -> PfUp by pf_up_of; PfUp: pf_send_eth; parks pf_ph;` pf_dial threads the tokens (a failed step gives 0 and pf_why); pf_send `@effect(pfframe)` | found by the rule: with GENESISHEX "-" the peer's Status was read before ours was sent and its eth requests meanwhile were answered, an eth message ahead of our Status (fixed: pf_send_eth sends nothing before pf_go_up; bugrev/pf_eth_before_status: 90). Also fixed: the standalone p2p_fetch build had not linked since 6126a59f moved its message accessor into dpeers.tl (dw_in_msg now lives in devp2p.tl; build-p2p.sh reads src-tl/net/p2p_fetch.list) |
| SyRun | net/resolver.tl (the catch-up window), drivers/sx_validator.tl vd_sync, drivers/cons_fuzz.tl, drivers/sync_bench.tl | `-> SyRun by rv_sy_cut; SyRun: rv_sy_len; SyRun -> by rv_sy_refuse; SyRun -> SyOk by rv_sy_accept; SyOk: rv_sy_apply; SyOk: rv_sy_unapplied;` with `sealed SyFin = rv_sy_fin;` a run of held heights (rv_sy_run's, cut after its last finalization) ends once: refused at a SyFin, which rv_sy_fin makes only for a height of the run that holds a finalization (a gap block, fetched by digest, holds none), or accepted for its first ok heights, which the caller applies from base one at a time (SyOk is final: copied freely). rv_sy_done, rv_sy_done_anc and rv_sy_fail_at are `@effect(syend)`, granted to rv_sy_refuse, rv_sy_apply and rv_sy_unapplied | #192 (bugrev/sync_stall: 90 for the base failed with rv_sy_done(0) above a gap; bugrev/sync_fail_index_192: 115 for the base's index as the failing height; a run left unended is 124). Validator ELF 5,206,733 -> 5,210,829 bytes (+1 page; the steps are calls on the catch-up path, once per run and once per applied block) |
| Build | node/propose.tl, node/val_glue.tl, node/pipe.tl, drivers/node_build.tl | `-> Selected by pr_begin; Selected -> by pr_end;` (val_glue adds its vgl_ wrappers, pipe.tl pp_xbegin and pp_xbuild, as the same steps) a block's selection is executed and sealed once, only when pr_begin succeeded. The builder's execution and seal belong to the steps alone: pr_build, pr_build_retry and pr_seal are `@effect(build)` (pr_seal_t passes it up), granted to the Build steps pr_end and pp_xbuild, the pipeline's provisional seal pp_xseal (called from BlockPipe's pp_post, which takes an Executed) and the offline builder's pipelined executor and sealer, which execute a selection another side made (pr_pipe_build, drivers/node_build.tl nbk_sealer). A new path that executes or seals a block with neither a Selected nor an audited grant does not compile | none fixed yet (preventive: sealing a failed or previous selection, or a build left half done: 127, 123, 124; an execution or seal outside the steps: 90). The effect adds no code: with and without it, the validator (at 8202b934: full 6,606,477, PIPE_PROPOSE=1 6,643,668, xe 6,931,597, disk3 7,358,973 bytes) and drivers/node_build (full 4,693,937, pipe 4,722,727) are byte-identical, and at 334739a9 so were the follower, node_build's xe build, node_valrpc and node_voter |
| VtSlot | node/voter.tl (the validator's block slots), node/propose.tl | `-> VtFree by vt_free_of; -> VtHeld by vt_held_of; -> VtOcc by vt_occ_of;` peeks (a token is the slot + 1, 0 unless the slot is empty, holds a block not judged invalid, or is taken), steps `VtFree -> by vt_hold; VtHeld -> by vt_ok; VtHeld -> by vt_bad; VtOcc -> by vt_drop; parks vt_st;` a block's bytes go only into a free slot, a verdict (verified by vt_at, vt_node_verify, finalization or our own build, or invalid) only to a slot still holding a block not judged invalid, and only a taken slot is freed (eviction, at or below the tip); vt_mark_ok and vt_mark_bad take the peek and the step together for the verdict sites (vt_at, vt_node_verify, finalization, propose.tl's own build and speculative child) | none fixed yet (preventive; #119's held block is the exhaustive match on VtSt): vt_st stored outside the steps is 122 (bugrev/vt_verdict_store), a verdict on a slot not checked to still hold its block is 127 (bugrev/vt_verdict_unchecked), an invalid block marked verified is 112 (bugrev/vt_invalid_to_valid) |
| VtLink (minted unit) | node/voter.tl (the finalization and verification chain) | `unit VtLink = vt_link;` vt_link mints a slot of vt_chain, the chain vt_path filled from the tip's child up to the block asked for, in order; vt_apply (execute a block on its parent's state) and vt_set_tip (make it the finalized tip, `@effect(final)`) take a VtLink, so only a slot on that chain, reached after its ancestors, is executed or finalized: vt_at (verification), vt_fin_ovl and vt_node_finalized (finalization) | none fixed yet (preventive): executing the slot vt_find found in place of the chain's link is 115 (bugrev/vt_apply_unlinked), moving the tip to it is 115 (bugrev/vt_tip_unlinked). A minted unit is erased: the validator (full, PIPE_PROPOSE=1, xe, disk3) and the follower build byte-identical with and without it |
| SvNotar, SvNull, SvFin | consensus/simplex.tl (our votes per view slot) | `-> SvOpenT by sx_open_t; SvOpenT -> by sx_vote_notarize; SvOpenT -> by sx_jr_notar; -> SvSetT by sx_sett_of; SvSetT -> by sx_clear_t; parks sv_mynotar;` (one notarize per view, none after our nullify), and `-> SvOpenN by sx_open_n; SvOpenN -> by sx_vote_nullify; SvOpenN -> by sx_jr_null; -> SvSetN by sx_setn_of; SvSetN -> by sx_clear_n; parks sv_mynull;` and the same for SvFin over sv_myfin (sx_open_f, sx_vote_finalize, sx_jr_fin, sx_setf_of, sx_clear_f): the open tokens exist only while the slot holds neither our nullify nor our finalize, so a validator never finalizes a view it nullified nor nullifies one it finalized, live or replaying its journal; a slot reused for a new view ends what it held. The DST's SXM_FIN_AFTER_NULL mutant now lives in sx_open_f | none fixed yet (preventive; the safety rules, one of which the DST's mutant plants): a notarize by a plain slot, past our notarize or nullify, is 121 (bugrev/sx_notar_twice), our finalize by a plain slot, past a nullify, is 121 (bugrev/sx_fin_after_null), a deadline's nullify by a plain slot, past a finalize, is 121 (bugrev/sx_null_after_fin), a store into sv_mynull or sv_myfin outside the steps is 122 |
| RvWant | net/resolver.tl (the catch-up resolver's want table) | `-> RvFree by rv_free_of; -> RvWait by rv_wait_of; -> RvSent by rv_sent_of; -> RvLive by rv_live_of;` peeks (the entry + 1, 0 unless free, waiting, in flight, or either), steps `RvFree -> by rv_go_want; RvWait -> by rv_go_send; RvSent -> by rv_retry_t; RvLive -> by rv_go_done; parks rv_st;` a request goes out only for a waiting entry, only one in flight is asked again (timeout, error answer, bad block), a want takes only a free entry (rv_alloc drops the oldest waiting one first), and an entry ends by its answer (rv_take, a notarization) or is dropped (had by other means, aged out) | none fixed yet (preventive): rv_st stored outside the steps is 122 (bugrev/rv_want_store), a retry of an entry not in flight is 112 (bugrev/rv_retry_waiting); tests/net_bstore takes the steps too |
| PxWorker | node/import.tl (the table), exec/par_ahead.tl, node/vpx.tl, node/fpx.tl | `-> PxLive by px_pid; PxLive -> by px_park; -> PxLive by px_unpark; PxLive -> by px_reaped; PxLive -> by px_not_ours; PxLive -> by px_kill; parks imp_px_pid; drain px_exit; callers; outlives;` a parallel worker's pid waits in imp_px_pid from its fork (or its tree forker's report) until px_unpark takes it out, and that token ends: reaped (wait4, or its group) or, in a forked child's copy of the table, not this process's; TL_PAR's, TL_PARX's, the verifier's and the follower's workers all go through px_set, px_gone and px_forget. `outlives;` with the drain px_exit: every exit of code that reaches the table (its callers: the validator's import and verify tree in node/voter.tl, node/val_glue.tl and drivers/sx_validator.tl vd_sync, the offline builder's nb_pipe and main, the follower's, the import, voter and valrpc witnesses' mains, the follower's do_block through ys_exit, which ends in px_exit, and the snapshot stubs) kills and reaps every worker first (px_kill), in the process that parked them (imp_px_opid; a forked copy only forgets them), so none outlives the process even without its death signal (each worker's entry still takes a PdArmed: 115, 118) | #518's class: a slot emptied by a direct store is 122 (bugrev/px_slot_store), a slot taken out without ending its worker is 124 (bugrev/px_unpark_drop). Found: a forked process's reset of its parent's table (imp_px_own) cleared PX_MAXW (16) of its PX_MAXK (64) slots, leaving TL_PARX's slots 16-63 naming the parent's workers; it now forgets all 64. An exit in that tree past the drain (rt_fatal or exit for px_exit) is 124 (bugrev/px_exit_518, and bugrev/ys_exit_px for the follower's Y drain that stops short of it) |
| FxChild | node/propose.tl (the build child), node/import.tl (the slot and its drain), node/val_glue.tl, node/vpx.tl | `-> FxLive by pr_fx_spawn; FxLive -> by pr_fx_park; FxLive -> by pr_fx_zpark; FxLive -> by pr_fx_reaped;` (propose.tl) and `-> FxLive by pr_fx_unpark; FxLive -> by pr_fx_end; FxLive -> by pr_fx_not_ours; parks pr_fx_pid; drain fx_exit; callers; outlives;` (import.tl) the speculative build child's pid waits in pr_fx_pid[0] from pr_fork's fork until pr_fx_reap takes it out, and its token ends by pr_fx_end (SIGKILL, wait4), or, a child that finished, is parked again in slot 1.. (pr_fx_zpark) until pr_fx_zpoll's wait4 (WNOHANG) finds it gone (pr_fx_reaped), so the leader no longer waits for the child's teardown before its broadcast, or, in a process forked while it builds (not pr_fx_opid), pr_fx_not_ours; val_glue's and vpx's checks only read slot 0. fx_exit drains every slot, so a finished child not reaped yet does not outlive the exit either. `outlives;` with the drain fx_exit, which px_exit ends in (`return fx_exit(code);`), so every px_exit drains the child too and an exit of code that reaches the slot (its callers) other than through px_exit or fx_exit is 124; the slot lives in import.tl so that every build with px_exit has its drain, the follower's included (an empty slot there). The child still takes a PdArmed | #518's class: a slot cleared without its kill and reap is 122 (bugrev/fx_slot_store), a child forked and never parked is 124 (bugrev/fx_fork_drop), an exit with the child parked is 124 (bugrev/fx_exit_cut)., and an exit from pr_fx_take before its reap is 124 (bugrev/fx_take_exit): pr_fx_take names pr_fx_pid and then vt_st, and tl0c kept only the last park table a function names, so its exits were checked as VtSlot's (no outlives) until a function naming two tables kept the outlives one (tests/session reject_park_two) |
| RcWorker | node/propose.tl (the sender recovery workers) | `-> RcLive by rcw_fork; RcLive -> by rcw_park; -> RcLive by rcw_unpark; RcLive -> by rcw_not_ours; parks rcw_pid;` each worker rcw_start forks is parked in rcw_pid (before, its pid was dropped); the build child's copy names its parent's workers and forgets them (rcw_own). They run until the validator dies (PdArmed), so no `outlives;` and no stop | #518's class: a worker forked and not recorded is 124 (bugrev/rcw_fork_drop); a store into rcw_pid outside the steps is 122 |
| XqBatch | xe/xe_ring.tl (xe's cross-core SPSC rings) | `-> RgFree by xq_reserve; RgFree: xq_slot; RgFree: xq_free_n; RgFree: xq_put; RgFree: xq_wseg; RgFree: xq_wbase; RgFree: xq_putn; RgFree -> by xq_pub; -> RgFull by xq_peek; RgFull: xq_at; RgFull: xq_full_n; RgFull: xq_rseg; RgFull: xq_rbase; RgFull -> by xq_rel;` a producer's reserved batch is written through xq_slot (or as at most two contiguous pieces split where the ring wraps: xq_wseg, xq_wbase) and published once by one head store (xq_pub, of its first k entries); a consumer's peeked run is read through xq_at and released once by one tail store (xq_rel). The endpoints are `unit XqP = xq_prod until fork` and `unit XqC = xq_cons until fork`, minted per process after its fork from the plain ring id against the caller's role (a MADV_WIPEONFORK word; exit 94 outside it) | none fixed yet (preventive): a reservation never published is 124 (bugrev/xq_batch_unpublished), a run released twice or read after its release is 123 (bugrev/xq_batch_twice), a token read in a child past its parent's fork is 118 (bugrev/xq_fork_token) |
| XnChild | xe/xe_topo.tl (the topology's supervisor) | `-> XnLive by xn_live; XnLive -> by xn_park; -> XnLive by xn_unpark; XnLive -> by xn_reaped; XnLive -> by xn_kill; XnLive -> by xn_not_ours; parks xn_pid; drain xn_exit; callers; outlives;` each role process forked once by xn_start waits in xn_pid until the supervisor reaps it (xn_supervise's wait4) or kills and reaps it (xn_died, xn_exit); a role's copy of the table is forgotten right after its fork | none fixed yet (preventive, #518's class): an exit of code that starts the topology other than through xn_exit is 124 (tests/xe_topo's run part had one: its exit after the run now goes through xn_exit) |
| X4Fin (a minted unit) | xe/xe_x4.tl, xe/xe_x3.tl x3_after (TL_XE=4's sealer) | `unit X4Fin = x4_fin;` x4_fin, after the block's last round, posts its FIN to the sealer Z (or confirms the one x4_leave posted) and answers the clock at its start, else 0; x4_take, which waits for Z's answer and copies Z's receipts root and hot bloom into the import's, takes only an X4Fin. A minted unit, not a linear state: x3_after passes x4_fin's answer on unchecked (x4_take tests its 0), and a linear token would need a new test there (127), which changes the code | none fixed yet (preventive): Z's root taken with any value but x4_fin's (a block whose FIN no step posted) is 115 (bugrev/xe_x4_take_unposted). Types only: the STATE_FILES=xe validator (6,923,213 bytes), the full, disk3 and PIPE_PROPOSE=1 validators and the follower are byte-identical (cmp) |
| GasReady (a sealed type) | xe/xe_in.tl (xe's head facts for the front workers) | `sealed GasReady = xin_gas_ready;` the head's base gas, gp(GP_TX), 0 until exec/gas.tl gas_set_fork filled the table; the facts' base-gas store xin_facts_gas (the slot's third word, between the sequence word's odd and even stores) takes one, so xin_pub_facts publishes only after ruling out its 0 (its decision's `gtx == 0` disjunct: tl0c's units pass now counts a top-level `||` disjunct `X == 0` of a decision whose then block leaves) | 8208c413 (bugrev/xe_gas_unset_8208: the pre-fix condition, chain id only, is 116 at the store's call; bugrev/xe_gas_table_early, refck_xein's run-time case, puts the plain store back as well) |
| XnEpoch, XnBlock | xe/xe_topo.tl (the shard pool) | `-> XnShOwn by xn_epoch_begin; XnShOwn: xn_ep_block; XnShOwn: xn_ep_base; XnShOwn: xn_ep_n; XnShOwn -> XnShMerge by xn_phase_a; XnShMerge -> by xn_epoch_end;` (a shard's block, minted in the shard from L's posted command, phase A, the barrier, phase B, done) and `-> XnPosted by xn_blk_post; XnPosted -> by xn_blk_join;` (L's block: posted, joined once every shard ended it). The pool's command and done words carry plain numbers; each token is minted in its own process (its high byte the role that minted it; a step under another role halts, XN_HALT) | none fixed yet (preventive): a block posted and never joined, or a shard that skips the barrier or ends a block twice, does not compile (124, 112, 123) |
| SxParentOk | consensus/simplex.tl (the voter's verify of a proposal) | `sealed SxParentOk = sx_parent_ok;` sx_node_verify (the node's verify hook) takes a parent digest only sx_parent_ok made: the proposal's parent is notarized (or the anchor, an older anchor, genesis or the finalized view) and every view between it and the proposal is nullified, checked non-zero first (116) | none fixed yet (preventive; the DST's SXM_NO_GAP plants the class inside the check): a verify on the parent's notarization alone (sx_notarized_dig) is 115 (bugrev/sx_verify_no_gap). Annotations only: the full, xe, pipelined and disk3 validators and the follower are byte-identical (cmp) |
| V2MJob (path properties) | store/v2_merge.tl (the forked merge) | four `@after` edges around the job's tokens: v2m_tt_clean `@after(v2m_fork)` (the TT pages' dirty flags are cleared in the parent only once the child holds them: the child writes only dirty pages), v2m_adopt `@after(v2m_reap)` (the superblock the child flipped is adopted only from a reaped child, never while it may still write), v2m_fork `@after(v2r_ah_wait)` (the child forks only once every root-ahead round planned over the old index is answered) and v2g_adopt `@after(v2m_adopt)` (the given finalizations' export is applied only over the adopted superblock). tl0c allows AF_T = 32 distinct `@after` targets in a program (after.tl; it was 8, which the disk3 validator had reached) | none fixed yet (preventive): an adoption on the poll that finds the child still running is 132 (bugrev/v2m_adopt_running), the dirty flags cleared before the fork is 132 (bugrev/v2m_tt_clean_early), a fork ahead of the root-ahead wait is 132 (bugrev/v2m_fork_ahead), the export applied before the adoption is 132 (bugrev/v2g_adopt_first). Annotations only: the disk3 validator and the rest are byte-identical (cmp) |
| datadir v2 open order (path properties) | store/v2_wal.tl v2w_open; node/state_disk3.tl sb_store_load (the disk3 node's open) | `@after` edges along the open: v2w_recover `@after(v2_open)` (the WAL is replayed only from the position and sequence of a superblock v2_open read), d3c_open `@after(d3_open)` (the build child's reader slot is reserved only in an open store) and d3x_open `@after(d3c_open)` (the stager, which owns the store from there, forks only once that slot is reserved). The open store itself stays process-wide state (the not-yet row below) | none fixed yet (preventive): a replay before the open is 132 (bugrev/v2w_recover_unopened), the slot reserved before the open is 132 (bugrev/d3c_open_unopened), the stager forked before the slot is 132 (bugrev/d3x_open_early). Annotations only: byte-identical (cmp) |
| CertOk forward (path property) | consensus/certs.tl cct_got (a certificate from the network, counted and sent on once per view and kind) | cct_got `@after(cwv_cert)`: the validator's certificate handler (drivers/sx_validator.tl vd_on_cert) forwards a certificate only after cwv_cert verified it against the identity | none fixed yet (preventive): a forward before the check is 132 (bugrev/cct_got_unverified). Annotations only: byte-identical (cmp) |
| RootOk, AllOkN | drivers/node_follow.tl, drivers/rpc_call_check.tl (do_block) | `sealed RootOk = fol_root_ok;` (from the block's imp_execute or imp_genesis error code: 0 when its state root was compared with the header's and did not match; a deferred or unavailable root is not refuted there) and `unit AllOkN = fol_all_ok;` over n_all_ok: a block counts all ok only through fol_all_ok, which takes a checked RootOk; the pipelined verifier's reset and the async verifier's unchecked blocks at EOF are taken back through n_all_ok_off, never by writing the count | the summary's all_ok counted a block whose compared root did not match, so a pipelined verifier with the stop off passed a chunk that printed state=bad (bugrev/allok_root_mismatch: 116 at the count; a count written outside fol_all_ok is 115). Validator ELFs byte-identical; the follower keeps its size (5,599,381 bytes) |
| V2MJob (path properties) | store/v2_merge.tl (the forked merge) | two `@after` edges around the job's tokens: v2m_tt_clean `@after(v2m_fork)` (the TT pages' dirty flags are cleared in the parent only once the child holds them: the child writes only dirty pages) and v2m_adopt `@after(v2m_reap)` (the superblock the child flipped is adopted only from a reaped child, never while it may still write). More edges (v2m_fork after v2r_ah_wait, v2g_adopt after v2m_adopt, disk3's open order d3_open, d3c_open, d3x_open) wait on tl0c: after.tl allows AF_T = 8 distinct `@after` targets in a program, and the disk3 validator holds 6 with these two (cr_resume, ev_use, pr_fee_own, vt_node_finalized; error 60 past 8) | none fixed yet (preventive): an adoption on the poll that finds the child still running is 132 (bugrev/v2m_adopt_running), the dirty flags cleared before the fork is 132 (bugrev/v2m_tt_clean_early). Annotations only: the disk3 validator and the rest are byte-identical (cmp) |
| TsOk (sealed) | node/import.tl | `sealed TsOk = imp_ts_ok;` a header's millis part < 1000 (TempoConsensus::validate_header) is a token only its check makes: imp_header_limits (the shared and general gas limits the fork at the timestamp selects) takes one, so the standalone checks cannot read the fork for an unchecked timestamp; the reference's check order is kept (the strictly increasing timestamp stays the last parent check, after the base fee, as in validate_header_against_parent). No local-clock bound, as in the reference (reth's TimestampIsInFuture is pre-merge only; Tempo's application waits for the clock before voting: voter.tl vt_node_certify) | none fixed (planted: bugrev/ts_millis_unchecked: 116) |
| (error results) | every enum whose first variant is Ok (IfRes, PcStatus, XeStat, ...), tl0c/enum.tl | not a session: a call returning one is never a dropped statement, and `f(x) == E.Ok` never heads an else-less branch that does not leave (237); `@ignore("why")` escapes are counted | #782 (bugrev/tx_root_fallthrough) |
| DefRoot | drivers/node_follow.tl (root_settle, root_eof) | `-> DefBad by fol_root_bad; DefBad -> by fol_all_off;` a deferred state root (Q's root every) that settled bad, by the executor's own root (root_settle, before a snapshot or at EOF) or as the async verifier's first bad block at EOF (root_eof): fol_root_bad prints 'deferred_root <n> bad' and stops snapshots, and its token ends only in fol_all_off, which takes the block out of all_ok (n_all_ok_off); a settle that settled bad fails the run at EOF (exit 44) | the follower printed 'deferred_root 39 bad' and still counted block 39 all ok (40 of 40, exit 0); a bad verdict that leaves the block counted is 124 (bugrev/allok_deferred_root). A behaviour change in the follower's summary and exit only: validator ELFs byte-identical |
| SenderOk (a sealed type with a valid value) | node/sighash.tl recover_sender, node/adm_fast.tl af_wpre, node/rpc_fw.tl fw_sender | `sealed SenderOk = recover_sender == IfRes.Ok;` recover_sender's code is the token, valid when it is IfRes.Ok (0), the form for a validator whose success is 0 (docs/ARCHITECTURE.md, "Units and sealed types"); the front worker's stateless admission (af_wpre) takes it as a ghost, so it runs only past the check of that code | none fixed yet (preventive: af_wpre's stamp for a transaction whose recovery failed; bugrev/fw_sender_unchecked: 116). Erased: validator and follower ELFs byte-identical. Not yet: the pool's other sender makers (rpc_pool.tl pl_sc_take, pl_claim_take, pl_rec_take) and the admission steps mp_add, pl_admit, af_admit, ak_take |

### Lifecycle coverage

docs/lifecycle.list names the steps of the transaction and block path
(decode, recover and check a transaction, admit it, apply it; select,
build, seal, finalize and commit a block; compute, attach and compare its
state root; log and apply it in the datadir; xe's intake and block; the
consensus side's peer blocks, certificates and votes), one function per
line with its stage. scripts/meter.d/lifecycle.sh (scripts/lifecycle.awk,
lexing only) counts a listed step as typed when a session line or a sealed
or minted declaration names it (a start, transition, use, peek, end or
drain, or the validator that mints), or when its signature takes or
returns a session state, a sealed type or a minted unit. It prints the
share per stage and overall (LIFECYCLE_ALL=1 lists every step not typed
yet), and meter.sh --check holds it to ARCHITECTURE.md's "Lifecycle
ratchet: lifecycle >= N" line. A listed function missing from its file
fails the meter, so the list follows renames and deletions.

### Multi-step protocols not yet sessions

The protocols in src-tl that still move through steps with no token, in
the order they would land (those with past bugs first). Each names what
guards it today.

| protocol | where | past bugs | guard today | why not yet a session |
|---|---|---|---|---|
| parallel import barriers (phase 1, phase 2, fallback push) | node/import.tl imp_po | #654 (workers at the barrier never recovered from a dead sibling; push too early) | the push: 132, imp_po_push `@after(cr_resume)` (bugrev/fallback_push_654); the recovery: run-time tests (tests/node/parx_recovery) | the bug was liveness, not an undeclared step: the committer's wait for a record whose owner sat at the phase-1 barrier (exec/par_ahead.tl pax_bar) gave up only on that owner's death, not a sibling's. A session can say how a wait ends (a give-up only through one witness that consults every worker), never that it ends, so a missing give-up still compiles; and the counters are words in the shared mapping, not a global array `parks` can name. The rule that would close it is a liveness one (every unbounded wait on a shared word has an exit on a sibling's loss). Same class, not yet fixed: import.tl imp_px_bar (TL_PAR's sharded-commit barriers at 256 and 512) has no exit at all: its waiters never leave on their own when a sibling dies; per-block trees are killed at the block's end (imp_px_stop), and whether node/fpx.tl's persistent workers, which run it only under TL_PAR_TRUST=0 or TL_PAR_SHARD=2 or 3, recover is not checked yet |
| consensus view and vote phases (notarize, nullify, finalize per view) | consensus/simplex.tl | #119 (certify without verifying a held block) | 80: exhaustive match on VtSt (bugrev/certify_held_119); the voter's slot table is session VtSlot; our notarize, nullify and finalize per view are SvNotar, SvNull and SvFin; the verify's parent is SxParentOk | the per-view tallies of others' votes (vt_notar, vt_null, vt_fin) count signers, not a protocol's steps; the rest of a view's round is state in per-slot tables read on later rounds (sv_certify: 0 not asked, 1 certified, 2 pending, 3 refused, gates our finalize or nullify; sv_rep: reported once; sp_ver: a proposal's verify verdict), so certify-before-finalize is a table read, not a path (`@after(sx_node_certify)` on the finalize fails on every later round, which reads the verdict instead of asking again), and a token for it would be a new peek like sx_open_f's, a branch the ELF does not have |
| DKG dealer and player (deal, ack, log, outcome) | consensus/dkg.tl, node/dkg.tl | #269 (ack again without the match check), #217, #229 (timing) | 90 @effect(ack) | #217/#229 are liveness; #269's order is held by the effect. The fresh dealing's take, journal and ack (dk_take, dk_persist, dk_put_ack in dk_fresh) pass the dealer index, not a token (dk_take answers 1 or 0), and a re-ack (dk_reack) sends an ack journaled in an earlier call, so neither a session nor `@after(dk_persist)` fits without changing the calls |
| snapshot sync and shipping (fetch, verify, ship, settle the root) | node/snap.tl, drivers/node_follow.tl ta_* | #428 (root recomputed from tries after shipping) | a run-time refusal (ta_stale) | the stale read is one flag per process, not per token |
| RPC batch lifecycle (parse, admit, answer each element) | node/rpc.tl, node/rpc_workers.tl, node/rpc_fw.tl | #644 (FrontReq) | FrontReq, WsSub | the per-element answer order is one loop over a buffer; no past bug left |
| datadir v2 open, flush, close (and the superblock write's meta chain) | store/v2.tl v2_open, v2_load_chain, v2_sb_write; store/v2_wal.tl v2w_open, v2w_close, v2w_drop; node/state_disk3.tl sb_store_load | b1dd9c68 (v2_load_chain read the meta chain without setting v2_meta_pid/np/cs, so v2w_open's superblock on a datadir without a WAL named meta page 0) | run-time test (bugrev/v2_meta_reopen); the run-time flags v2_isopen (v2_open 6, v2_commit and v2m_plan 12), v2w_on (v2w_close), d3_store (d3x_open returns with the stager off; exit 89); the per-block flush is Blk, the merge Merge and V2MJob (with its path properties above), the open's order its own path properties above | the open store is process-wide state in globals, and a token cannot live in a global (122): parking it in a one-slot table turns the check into a run-time peek, a branch the ELF does not have. b1dd9c68's bug is a missing assignment inside the loader, not a step order: only a token that flows by value from v2_load_chain through v2_load and v2_open to v2w_open's superblock write (session `-> SbNamed by v2_meta_name; SbNamed -> by v2_sb_write;`, v2_load_chain returning v2_meta_name's token, v2_meta_write the same for v2_durable and the merge) makes it 121, and that changes v2_load_chain's, v2_load's and v2_open's results (0 ok, 2 corrupt today) and v2_sb_write's arguments: not byte-identical, so it waits on a bench-box A/B |
| state-root verdict (compute, compare with the header's or defer to a covering check) in the import and the store, and r3's root hand-off | node/import.tl imp_execute1's tail, node/state_disk3.tl state_root_pre / d3_close, node/state_disk3_r3.tl d3s_post / d3s_take, node/state_disk3_pipe.tl and node/pipe_st_full.tl pp_st_defer / pp_st_attach | #428 (a root read from stale tries after shipping) | the drivers' count is typed (RootOk, AllOkN, above); the rest run-time: imp_root_deferred and the error code e (a compared root and a deferred one both leave imp_execute as 0), ta_stale, ta_shipped - ta_checked at EOF, d3_root_ok, d3_pre_bn with d3_pre_ok, d3p_blk / d3p_have / d3p_stale, ppf_num, and r3_root's slot check (R3_E_SEQ) | not byte-identical: a token's 0 means a failed step, but every step here returns 0 for success (a sealed type with a valid value, `sealed N = f == IfRes.Ok;`, now types such a code at no cost: SenderOk above) (IF_OK, pp_st_defer, pp_st_attach, r3_close, r3_root, imp_execute's e), so a token minted by the comparison inside node/import.tl needs a new return value or a global, which every validator links; d3s_post's close number is kept as close + 1 (d3_pre_bn, 0 for none) and taken back by arithmetic, which turns a minted unit plain (115 at d3s_take). Each needs a code change and a bench A/B |

Not a session: #629 (a vpx worker read the build generation after the
fork instead of before) is an order between a read and fork(2); a token
does not stop the worker from reading the mailbox again itself. It is an
effect instead: the mailbox accessor (node/vpx.tl vpx_boxp) is
`@effect(wmbox)` and the worker's body holds no grant, so it reaches the
mailbox only through vpx_bpoll, its loop's poll (bugrev/vpx_bseen_629).
The other out-of-order rows of docs/BUGS.md close the same way where the
fix made one function the right way in (`@effect`: #549's lane note,
#573's strike), with `@after` where one step must precede another (#159's
F line after the commit) and with an exhaustive `match` where a state was
forgotten (#119's held block in vt_node_certify).
