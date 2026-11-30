// xe_pool.tl: the shard pool under xe's parallel kernel (src-tl/xe/xe_par.tl,
// docs/engine/xe_parallel.md): processes forked once, each pinned to one
// CPU, that sleep on a futex between blocks and step through a block in
// lockstep with the leader L (the calling process, which is shard 0). It is
// kept small and apart (prefix xh_) because the TPC lane replaces it with
// src-tl/xe/xe_topo.tl; xe_par.tl uses only the calls below.
//
// The control page is one xo_map mapping made before any fork. Every word
// has one writer (x86 keeps stores in order; xe_sys.tl's header):
//   L writes the round's arguments, then its op, then the epoch (the futex
//   word a resting shard sleeps on); at each step it writes the decision,
//   then the step released (the go word, which a shard at a step waits on).
//   Shard s writes its own 128-byte line: the last step it reached (the
//   word L waits on), its asleep flag, its pid and its wait time.
// Steps are numbered across rounds: step k of epoch e is 16 e + k, so no
// word is ever reset and a late reader compares with >=. Step 15 is rest:
// a shard there has finished the round and waits for the next epoch.
//
// A wait polls with pause for xh_spin TSC ticks, then sleeps in futex waits
// of at most 200 us with its asleep flag raised (the writer, after its
// store and a fence, wakes the word when a flag is up; the timeout bounds
// any wake lost to the flag's store-then-load race).
//
// Tokens (docs/TYPESTATE.md): XhOwn is a process's own shard identity, made
// by xh_own in the process that uses it and stale past a fork (118), so a
// worker cannot act on the identity of the leader it was forked from. A
// round is a session on each side: L posts it (XhLive), gathers and
// releases its steps and finishes it on every path (124 otherwise); a
// shard takes it (XhGot), arrives at its steps and rests at its end.

@deterministic;

const XH_PMAX = 16;               // processes in a pool, the leader included
const XH_CTLB = 4096;
const XH_LASTW = 4088;            // the last word offset in the page
const XH_C_EPOCH = 0;             // L: the round's epoch (futex word)
const XH_C_OP = 8;                // L: XH_OP_*
const XH_C_ARG = 16;              // L: argument words 0..7 (16..79)
const XH_C_GO = 128;              // L: the last step released (futex word)
const XH_C_DEC = 136;             // L: the decision released with it
const XH_C_LSLP = 256;            // L: 1 + the shard whose done word it sleeps on, 0 awake
const XH_C_LWAIT = 264;           // L: TSC ticks L waited at steps
const XH_C_SH = 1024;             // + 128 * s: shard s's line
const XH_S_DONE = 0;              // the last step reached (futex word)
const XH_S_SLP = 8;               // 1 while asleep on the epoch or go word
const XH_S_PID = 16;
const XH_S_WAIT = 24;             // TSC ticks waited at steps, cumulative
const XH_NARG = 8;

const XH_OP_RUN = 1;
const XH_OP_STOP = 2;
const XH_K_REST = 15;
const XH_SLEEP_NS = 200000;
const XH_HALT = 88;

var xh_ctl: u64;                  // the control page (shared), 0 before xh_open
@range(16) var xh_np: u64;        // processes in the pool (1..XH_PMAX)
@range(15) var xh_me: u64;        // this process's shard (0: the leader)
var xh_spin: u64;                 // TSC ticks to poll before sleeping
var xh_args: [u64; 8];            // the next round's arguments (the leader's)
var xh_pids: [u64; 16];           // pid of shard s (the leader's copy)

@span(return, XH_CTLB) fn xh_cp() -> u64 {
    if xh_ctl == 0 {
        exit(XH_HALT);
    }
    return xh_ctl;
}

@span(return, 8) fn xh_word(off: Off) -> u64 {
    if xh_ctl == 0 || off > XH_LASTW {
        exit(XH_HALT);
    }
    return xh_ctl + off;
}

@total @pre(off <= XH_LASTW) fn xh_rd(off: Off) -> u64 {
    return load64(xh_cp() + off);
}

@total @pre(off <= XH_LASTW) fn xh_wr(off: Off, v: u64) -> u64 {
    store64(xh_cp() + off, v);
    return 0;
}

// Shard s's line (s < XH_PMAX: inside the page).
@total fn xh_line(s: u64) -> u64 {
    if s >= XH_PMAX {
        return XH_C_SH + 128 * (XH_PMAX - 1);
    }
    return XH_C_SH + 128 * s;
}

// Map the control page for np processes (np - 1 workers forked later with
// xh_fork); spin is the poll budget in TSC ticks. The caller is the leader,
// shard 0. 0, or 1 when np is out of range or a pool is open.
fn xh_open(np: u64, spin: u64) -> u64 {
    if xh_ctl != 0 || np == 0 || np > XH_PMAX {
        return 1;
    }
    xh_ctl = xo_map(XH_CTLB, XO_POP);
    xh_np = np;
    xh_me = 0;
    xh_spin = spin;
    xo_jit_init();
    xh_wr(xh_line(0) + XH_S_PID, xo_getpid());
    return 0;
}

// The fork itself: 0 in the child, its pid in the parent (a fork wrapper as
// tl0c knows one, so an XhOwn read past a call of it is 118).
fn xh_fork() -> u64 {
    return xo_fork();
}

// In the child just forked as shard s (1 <= s < XH_PMAX): die with the
// leader (ppid), pin to cpu, record the pid. The child then makes its own
// XhOwn.
fn xh_child(s: u64, cpu: u64, ppid: u64) -> u64 {
    if s == 0 || s >= XH_PMAX || cpu >= 1024 {
        exit(XH_HALT);
    }
    xo_pdeath(ppid);
    xh_me = s;
    xo_pin(cpu);
    xh_wr(xh_line(s) + XH_S_PID, xo_getpid());
    return 0;
}

// In the leader after forking shard s.
fn xh_forked(s: u64, pid: u64) -> u64 {
    if s < XH_PMAX {
        xh_pids[s] = pid;
    }
    return 0;
}

unit XhOwn = xh_own until fork;

// This process's shard identity (shard + 1). Halts when the process is not
// the one recorded for xh_me (a forked process that did not become a shard
// through xh_child still has its parent's xh_me, whose line names another
// pid).
fn xh_own() -> XhOwn {
    if xh_ctl == 0 {
        exit(XH_HALT);
    }
    if xh_rd(xh_line(xh_me) + XH_S_PID) != xo_getpid() {
        exit(XH_HALT);
    }
    return xh_me + 1;
}

@total fn xh_shard(o: XhOwn) -> u64 {
    if o == 0 || o > XH_PMAX {
        return 0;
    }
    return o - 1;
}

// Wait until the word at off reaches want (>=), polling, then sleeping with
// the asleep flag at slp raised to sv; the TSC ticks waited.
fn xh_until(off: Off, want: u64, slp: u64, sv: u64) -> u64 {
    if off > XH_LASTW || slp > XH_LASTW {
        exit(XH_HALT);
    }
    let x = xh_rd(off);
    if x >= want {
        return 0;
    }
    let t0 = xo_tsc();
    let k = 0;
    while x < want fuel 18446744073709551615 {
        xo_pause();
        k = wadd(k, 1);
        if (k & 63) == 0 && wsub(xo_tsc(), t0) > xh_spin {
            xh_wr(slp, sv);
            xo_fence();
            x = xh_rd(off);
            if x < want {
                xo_wait(xh_word(off), x, XH_SLEEP_NS);
                xh_alive(slp, sv);
            }
            xh_wr(slp, 0);
        }
        x = xh_rd(off);
    }
    return wsub(xo_tsc(), t0);
}

// After a store to the word at off that shards wait on: wake it when any
// shard sleeps.
fn xh_wake_sh(off: Off) -> u64 {
    xo_fence();
    let s = 1;
    while s < xh_np && s < XH_PMAX fuel XH_PMAX {
        if xh_rd(xh_line(s) + XH_S_SLP) != 0 {
            xo_wake(xh_word(off), XH_PMAX);
            return 1;
        }
        s = s + 1;
    }
    return 0;
}

// The next round's argument word i.
fn xh_setarg(i: u64, v: u64) -> u64 {
    if i < XH_NARG {
        xh_args[i] = v;
    }
    return 0;
}

// ---- the leader's side of a round ----

session XhRound {
    -> XhLive by xh_post;
    XhLive: xh_gather;
    XhLive: xh_release;
    XhLive -> by xh_finish;
    XhLive -> by xh_stopped;
}

// Publish a round: its arguments (xh_setarg), its op, then the epoch, which
// is the token.
fn xh_post(o: XhOwn, op: u64) -> XhLive {
    if xh_shard(o) != 0 {
        exit(XH_HALT);
    }
    let i = 0;
    while i < XH_NARG fuel XH_NARG {
        xh_wr(XH_C_ARG + 8 * i, xh_args[i]);
        i = i + 1;
    }
    xh_wr(XH_C_OP, op);
    let e = wadd(xh_rd(XH_C_EPOCH), 1);
    xh_wr(XH_C_EPOCH, e);
    xh_wake_sh(XH_C_EPOCH);
    return e;
}

// Wait until every worker has reached step k of the round; the ticks waited.
fn xh_gather(lv: XhLive, k: u64) -> u64 {
    let want = wadd(wmul(lv, 16), k);
    let w = 0;
    let s = 1;
    while s < xh_np && s < XH_PMAX fuel XH_PMAX {
        w = wadd(w, xh_until(xh_line(s) + XH_S_DONE, want, XH_C_LSLP, s + 1));
        s = s + 1;
    }
    xh_wr(XH_C_LWAIT, wadd(xh_rd(XH_C_LWAIT), w));
    return w;
}

// Release step k with decision dec.
fn xh_release(lv: XhLive, k: u64, dec: u64) -> u64 {
    xh_wr(XH_C_DEC, dec);
    xh_wr(XH_C_GO, wadd(wmul(lv, 16), k));
    xh_wake_sh(XH_C_GO);
    return 0;
}

// Wait until every worker rests: the round is over.
fn xh_finish(lv: XhLive) -> u64 {
    return xh_gather(lv, XH_K_REST);
}

// A stop round ends without steps: the workers exit (reaped by xh_stop).
fn xh_stopped(lv: XhLive) -> u64 {
    return 0;
}

// ---- a shard's side ----

session XhTurn {
    -> XhGot by xh_take;
    XhGot: xh_arrive;
    XhGot -> by xh_rest;
}

// Wait for the round after epoch last: its epoch, or 0 for a stop.
fn xh_take(o: XhOwn, last: u64) -> XhGot {
    let s = xh_shard(o);
    if s == 0 || s >= XH_PMAX {
        exit(XH_HALT);
    }
    xh_until(XH_C_EPOCH, wadd(last, 1), xh_line(s) + XH_S_SLP, 1);
    if xh_rd(XH_C_OP) == XH_OP_STOP {
        return 0;
    }
    return xh_rd(XH_C_EPOCH);
}

// Argument word i of the round.
@total fn xh_arg(i: u64) -> u64 {
    if i >= XH_NARG {
        return 0;
    }
    return xh_rd(XH_C_ARG + 8 * i);
}

fn xh_mark(s: u64, step: u64) -> u64 {
    if s == 0 || s >= XH_PMAX {
        exit(XH_HALT);
    }
    xh_wr(xh_line(s) + XH_S_DONE, step);
    xo_fence();
    if xh_rd(XH_C_LSLP) == s + 1 {
        xo_wake(xh_word(xh_line(s) + XH_S_DONE), 1);
    }
    return 0;
}

// Shard s reaches step k and waits until L releases it: L's decision.
fn xh_arrive(g: XhGot, s: u64, k: u64) -> u64 {
    let step = wadd(wmul(g, 16), k);
    xh_mark(s, step);
    let w = xh_until(XH_C_GO, step, xh_line(s) + XH_S_SLP, 1);
    xh_wr(xh_line(s) + XH_S_WAIT, wadd(xh_rd(xh_line(s) + XH_S_WAIT), w));
    return xh_rd(XH_C_DEC);
}

// The round is over for shard s: its epoch (the next take's last).
fn xh_rest(g: XhGot, s: u64) -> u64 {
    // L posts no epoch before every shard rests, so this is g's
    let e = xh_rd(XH_C_EPOCH);
    xh_mark(s, wadd(wmul(g, 16), XH_K_REST));
    return e;
}

// Shard s's wait ticks so far (s 0: the leader's).
fn xh_waited(s: u64) -> u64 {
    if s == 0 {
        return xh_rd(XH_C_LWAIT);
    }
    return xh_rd(xh_line(s) + XH_S_WAIT);
}

// Stop the pool: every worker leaves its loop and exits; reaped here.
fn xh_stop(o: XhOwn) -> u64 {
    let lv = xh_post(o, XH_OP_STOP);
    if lv == 0 {
        return 1;
    }
    xh_stopped(lv);
    let s = 1;
    while s < xh_np && s < XH_PMAX fuel XH_PMAX {
        if xh_pids[s] != 0 {
            xo_reap(xh_pids[s]);
            xh_pids[s] = 0;
        }
        s = s + 1;
    }
    return 0;
}

// L, back from a nap on worker sv - 1's done word (slp is L's asleep flag,
// sv 1 + the shard: xh_gather's wait): a worker that exited halts L, whose
// gather would otherwise wait on that done word for good (a round's step is
// never skipped silently; the other workers die with L, PDEATHSIG). A
// worker exits only after L posts the stop, which no gather follows.
fn xh_alive(slp: u64, sv: u64) -> u64 {
    if slp != XH_C_LSLP || sv < 2 || sv > XH_PMAX {
        return 0;
    }
    let pid = xh_pids[sv - 1];
    if pid != 0 && xo_wait4(pid, 1) == pid {
        exit(XH_HALT);
    }
    return 0;
}
