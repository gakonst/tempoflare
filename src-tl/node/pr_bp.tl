// node/pr_bp.tl: the build's block parts (TL_BP=1, "I 1" on the node
// input): the block this validator proposes now leaves for its tempolang
// peers as it executes, through node/val_glue.tl's vg_bp_open / vg_bp_emit /
// vg_bp_close / vg_bp_abort (net/bparts.tl's parts on channel 6), so a peer
// holds most of it before the channel 3 block comes. Linked into the
// validator only (scripts/node-devnet/build-validator.sh, with net/bparts.tl,
// ahead of the glue it calls); every other build that links node/import.tl and
// node/propose.tl links node/pr_bp_none.tl's no-ops (node/sources.sh
// BP_HOOK).
//
// The calls (node/propose.tl and node/import.tl hold only these):
//   pb_open(view, ts_ms)  pr_end, before its first pr_build: the parent is
//     loaded (imp_p_*) and the glue set the consensus context, fee
//     recipient and extra data; opens while node_propose builds the block
//     it proposes now (pb_now, the glue's) or a speculative build streams
//     (pb_spec, pb_kid: below), never for the pipelined path's provisional
//     builds (they call pr_build alone).
//   pb_tick(k)  node/import.tl imp_b_clock, the build's deadline check at
//     the top of tx k of imp_execute1's loop (a skipping build with a
//     deadline, once a transaction ran and while none was cut; pr_build
//     gives a streaming build a deadline), while imp_bp_on and k reached
//     imp_bp_k: pr_sel[0..k) have executed or been left out (a later cut
//     only ends the block), so they are emitted
//     every PB_TXS transactions or PB_MS ms, and the part filling goes
//     out every PB_FLUSH_MS ms; until part 0 went out, at every tick
//     (every PB_STEP transactions), so it leaves with the first executed
//     ones rather than PB_MS into the build (a short block's stream led
//     its channel 3 block by about its execution less PB_MS).
//   pb_built(e)  pr_build, after imp_execute and before it compacts pr_sel:
//     e == 0 emits the rest; else the stream is aborted.
//   pb_again(view, ts_ms)  pr_end's retry round, before it executes again:
//     aborted, opened again for the same view.
//   pb_abort()  pr_end's fallback (pr_build_retry) and failures.
//   pb_close(out)  pr_end's success: the final part with the sealed
//     block's digest, only when the stream carried exactly pr_sel's
//     pr_nsel transactions; else aborted.
//   pb_end()  the glue, after node_propose's build: a stream still open
//     is aborted.
//
// TL_BP_CUT=<n> (tests/node/tlnet/bp.sh): of the streams whose first part
// went out before the build ended (the e-th such, counted from 1), with
// c = (e + this validator's index) % (n + 1), each with c == 1 is cut there
// as a retry round cuts it and left aborted (a miss), each with c == 0 cut,
// opened again and its executed transactions emitted again (a hit), the
// rest not cut (n = 1: every such stream is cut, by turns each way); the
// block is sealed and broadcast as always.
//
// Speculative builds (TL_BP=1; TL_BP_SPEC=0 leaves them unstreamed): the
// block node/val_glue.tl's vg_spec_run builds for view v + 1 once it
// verified view v's block streams too, for view v + 1, when this validator
// is that view's known leader (the early seed elected it; a build for a
// view whose leader is not known yet is counted unled and not streamed, so
// no two validators stream one view):
//   in this process (pr_sp_build: disk3, whose record table has one writer,
//     or a fork that failed): pb_sp_begin before its pr_propose sets
//     pb_spec, so pr_end's hooks open its stream, but nothing goes out
//     during the build (no ticks: it executes as an unstreamed build, as
//     each part's seal and queueing to every peer cost the build thread
//     ~1 us per transaction); pb_close keeps the sealed block's digest, and
//     pb_sp_end, once pr_propose returned and the block is kept, sends the
//     whole stream (pb_sp_send: pr_sel's transactions, then the final
//     part) while the validator waits for view v + 1, still a view ahead
//     of the block. A block not kept sends nothing.
//   in the forked child (pr_fork, full state): pb_fx_fork arms the stream
//     before the fork; the child (pb_fx_kid: pb_kid) writes what pb_open /
//     pb_emit / pb_close / pb_abort would send into a shared mapping
//     (pb_xm, below) as it executes, and the validator sends it as parts
//     from node_idle (pb_idle), every hook (val_glue vg_dl_run) and while
//     pr_fx_take waits for the child (pb_fx_pump), the final part once the child sealed the block. A child
//     reaped before that (vg_spec_cut, a new parent, the proposal not
//     taking it) ends its stream aborted (pb_fx_gone). Only the validator
//     sends.
// A speculative stream that ended with its final part waits (pb_sp_on)
// for its view's proposal: proposed (pb_sp_used), else its abort part goes
// out after the final part (pb_sp_drop; the peers drop an ended stream on
// it), when another stream of ours opens, a new speculative build starts,
// the view or epoch moves past it, or it is PR_SP_AGE_MS + PB_SP_GRACE old.
// TL_BP_SPDROP=<n> (tests/node/tlnet/bp.sh SPDROP): every n-th such block
// is not proposed (pb_sp_skip), so its stream is dropped.
// The stats line's "bp spec open/close/used/drop/abort/unled" counts them
// (pb_stats).
//
// The mapping (PBX_SZ bytes): the validator zeroes words 2..7 before the
// fork, and only the child writes them after it: 16 the state (run * 4 +
// st: st 1 open, 2 closed, 3 aborted; run counts the child's opens, as a
// retry round opens again), 24 the run's first record's offset, 32 the
// records' end, 40 the closed run's transaction count, 48 the env's length
// (BP_ENV and the extra data's), 64 the sealed block's digest; at PBX_ENV
// the env record (BP_ENV bytes in 136) and the extra data, at PBX_REC the
// records (u64 length, the raw transaction) in execution order. The child
// writes a record before the end that covers it, the end and count before
// a close, and a new run's env only after the last run's abort; the
// validator takes a run's env only when the state word it reads after it
// is the one it read before, and its records only up to an end read while
// that run's state stood.

@deterministic;

const PB_STEP = 64;                // imp_bp_k's stride (transactions)
const PB_TXS = 512;                // emit after this many transactions ...
const PB_MS = 10;                  // ... or this many ms
const PB_FLUSH_MS = 20;            // a part goes out at least this often

var pb_now: u64;                   // 1: node_propose builds the block it proposes now (the glue)
var pb_try: u64;                   // 1: this pr_end's build streams
var pb_live: u64;                  // 1: its stream is open
var pb_pid: u64;
var pb_view: View;
var pb_ts: Millis;
var pb_k: u64;                     // pr_sel[0..pb_k) emitted
var pb_t: Millis;                  // the last emit (ms)
var pb_tf: Millis;                 // the last part out (ms)
var pb_si: u64;                    // vg_bp_si then
var pb_cfg: u64;
var pb_cut: u64;                   // TL_BP_CUT
var pb_force: u64;                 // 1: this stream may be cut (TL_BP_CUT)
var pb_n_elig: u64;                // streams that could be cut
var pb_n_open: u64;
var pb_n_close: u64;
var pb_n_abort: u64;
var pb_n_again: u64;
var pb_n_cut: u64;
var pb_k_cut: [u8; 16] = "TL_BP_CUT=";
var pb_k_spec: [u8; 16] = "TL_BP_SPEC=";
var pb_k_spdrop: [u8; 16] = "TL_BP_SPDROP=";
var pb_spdrop: u64;                // TL_BP_SPDROP
var pb_n_sp_seen: u64;
var pb_spec_on: u64;               // TL_BP_SPEC (default 1)
var pb_spec: u64;                  // 1: pr_sp_build's build in this process streams
var pb_kid: u64;                   // 1: the forked build child, its stream into pb_xm
var pb_dq: u64;                    // 1: pr_sp_build's sealed block's stream waits for pb_sp_end (digest pb_dd)
var pb_dd: [u8; 32];
const PBX_SZ = 33554432;           // the speculative child's stream mapping
const PBX_W = 4194304;             // its words
const PBX_ENV = 128;
const PBX_REC = 131072;
const PB_SP_GRACE = 500;           // ms past PR_SP_AGE_MS an unproposed stream waits
var pb_xm: u64;                    // the mapping (pb_xinit at startup: nd_region(PBX_SZ, 1), its only assignment)
var pb_xext: u64;                  // the last child's stream end (word 4): the next child pre-faults that much
@span(return, PBX_SZ) fn pb_xmap() -> u64 { if pb_xm == 0 { exit(95); } return pb_xm; }
var pb_xrun: u64;                  // the child: its run,
var pb_xoff: u64;                  // its records' end and
var pb_xn: u64;                    // the run's transactions
var pb_fx_arm: u64;                // the validator: 1 while the child's stream may still send
var pb_fx_run: u64;                // the run it sends
var pb_fx_live: u64;               // 1: that stream is open
var pb_fx_off: Off;                // the next record to send
var pb_fx_ep: Epoch;               // the build's epoch and view
var pb_fx_view: View;
var pb_fx_t0: Millis;              // the fork (ms)
var pb_fx_si: u64;
var pb_fx_tf: Millis;              // the last part out (ms)
var pb_sp_on: u64;                 // 1: a speculative stream ended, its block not proposed yet
var pb_sp_ep: Epoch;
var pb_sp_v: View;
var pb_sp_si: u64;
var pb_sp_t: Millis;               // its build's start (ms)
var pb_sp_t0: Millis;              // pb_sp_begin's
var pb_n_sp_open: u64;             // speculative builds streamed
var pb_n_sp_close: u64;            // ... ended with their final part
var pb_n_sp_used: u64;             // ... and proposed
var pb_n_sp_drop: u64;             // ... not proposed: aborted after the final part
var pb_n_sp_abort: u64;            // ... aborted before it (a cut build, a child reaped or lost)
var pb_n_sp_unled: u64;            // speculative builds not streamed: their view's leader not known to be us
var pb_m2: [u8; 48] = " bp spec open/close/used/drop/abort/unled ";
var pb_m: [u8; 48] = " bp build open/close/abort/again/cut ";

@total fn pb_ms() -> Millis {
    return imp_now_us() / 1000;
}

// The stream is gone (closed or aborted): the loop stops calling.
@total fn pb_off() -> u64 {
    pb_live = 0;
    imp_bp_on = 0;
    return 0;
}

// Opens the stream (vg_bp_open's env from the build's context).
fn pb_start(view: View, ts_ms: Millis) -> u64 {
    if pb_kid == 1 {
        return pb_xstart(ts_ms);
    }
    if vg_bp_open(view, ts_ms) != 1 {
        return pb_off();
    }
    pb_live = 1;
    pb_k = 0;
    pb_t = pb_ms();
    pb_tf = 0;
    pb_si = 0;
    imp_bp_k = PB_STEP;
    imp_bp_on = 1;
    if pb_spec == 1 {
        imp_bp_on = 0;               // pr_sp_build's: sent whole after it (pb_sp_send)
    }
    return 1;
}

// TL_BP_CUT and TL_BP_SPEC, read once.
fn pb_conf() -> u64 {
    if pb_cfg == 0 {
        pb_cfg = 1;
        pb_cut = imp_env(bufaddr(pb_k_cut), 10, 0);
        pb_spec_on = imp_env(bufaddr(pb_k_spec), 11, 1);
        pb_spdrop = imp_env(bufaddr(pb_k_spdrop), 13, 0);
    }
    return 0;
}

fn pb_open(view: View, ts_ms: Millis) -> u64 {
    pb_try = 0;
    pb_force = 0;
    if pb_live == 1 {
        pb_abort();
    }
    if pb_kid == 1 {
        return pb_xopen(view, ts_ms);
    }
    if vg_bp != 1 || (pb_now == 0 && pb_spec == 0) {
        return 0;
    }
    pb_fx_gone();                    // a child's stream ends before ours opens,
    pb_sp_drop();                    // and an unproposed speculative block's
    pb_conf();
    if pb_start(view, ts_ms) == 0 {
        return 0;
    }
    pb_try = 1;
    pb_pid = nd_getpid();
    pb_view = view;
    pb_ts = ts_ms;
    pb_n_open = wadd(pb_n_open, 1);
    if pb_cut > 0 {
        pb_force = 1;
    }
    return 1;
}

fn pb_abort() -> u64 {
    if pb_live == 0 {
        return 0;
    }
    pb_off();
    pb_n_abort = wadd(pb_n_abort, 1);
    if pb_kid == 1 {
        return pb_xend(3);
    }
    return vg_bp_abort();
}

fn pb_again(view: View, ts_ms: Millis) -> u64 {
    if pb_try == 0 {
        return 0;
    }
    pb_abort();
    pb_n_again = wadd(pb_n_again, 1);
    if view != pb_view || ts_ms != pb_ts || pb_start(view, ts_ms) == 0 {
        pb_try = 0;
        return 0;
    }
    return 1;
}

// pr_sel[pb_k..k) executed: emitted; a part due by time goes out. 0 when the
// stream is gone.
fn pb_emit(k: u64, now: u64) -> u64 {
    if pb_kid == 1 {
        return pb_xemit(k);
    }
    if nd_getpid() != pb_pid {
        return pb_off();             // a forked child never sends
    }
    if k > pb_k && vg_bp_emit(pb_k, k) == 0 {
        pb_abort();
        return pb_off();
    }
    pb_k = k;
    pb_t = now;
    if vg_bp_si != pb_si {
        pb_si = vg_bp_si;
        pb_tf = now;
    }
    if vg_bp_son == 1 && vg_bp_sk > 0 && wsub(now, pb_tf) >= PB_FLUSH_MS {
        if vgb_bp_flush(0, bufaddr(vga_bp_z32)) == 0 {
            pb_abort();
            return pb_off();
        }
        pb_si = vg_bp_si;
        pb_tf = now;
    }
    if pb_force == 1 && vg_bp_si > 0 {
        pb_force = 0;
        pb_n_elig = wadd(pb_n_elig, 1);
        let n = pb_cut;
        let m = 1001;
        if n < 1000 {
            m = n + 1;
        }
        let c = wadd(pb_n_elig, vd_me) % m;
        if c <= 1 {
            pb_cut1(k, c);
        }
    }
    return pb_live;
}

// TL_BP_CUT: the stream cut as a retry round cuts it (c == 0: opened again).
fn pb_cut1(k: u64, c: u64) -> u64 {
    pb_n_cut = wadd(pb_n_cut, 1);
    pb_abort();
    if c != 0 {
        pb_try = 0;
        return 0;
    }
    if pb_start(pb_view, pb_ts) == 0 {
        pb_try = 0;
        return 0;
    }
    if k > 0 && vg_bp_emit(0, k) == 0 {
        pb_abort();
        return pb_off();
    }
    pb_k = k;
    return 1;
}

fn pb_tick(k: u64) -> u64 {
    imp_bp_k = wadd(k, PB_STEP);
    if pb_live == 0 {
        return pb_off();
    }
    if pb_kid == 1 {
        return pb_xemit(k);          // the validator batches the child's records into parts
    }
    let now = pb_ms();
    if vg_bp_si != 0 && wsub(k, pb_k) < PB_TXS && wsub(now, pb_t) < PB_MS {
        return 1;
    }
    return pb_emit(k, now);   // part 0 at the first tick that has a transaction for it
}

fn pb_built(e: u64) -> u64 {
    if pb_live == 0 || imp_bp_on == 0 {
        return 0;
    }
    if e != 0 {
        return pb_abort();
    }
    return pb_emit(pr_nsel, pb_ms());
}

@span(out, 32) fn pb_close(out: u64) -> u64 {
    pb_try = 0;
    if pb_live == 0 {
        return 0;
    }
    if pb_kid == 1 {
        return pb_xclose(out);
    }
    if nd_getpid() != pb_pid {
        return pb_abort();
    }
    if pb_spec == 1 {
        pb_off();                    // nothing went out: pb_sp_end sends it
        mem_copy(bufaddr(pb_dd), out, 32);
        pb_dq = 1;
        return 1;
    }
    if vg_bp_stot != pr_nsel {
        return pb_abort();
    }
    pb_off();
    if vg_bp_close(out) == 1 {
        pb_n_close = wadd(pb_n_close, 1);
        if pb_spec == 1 {
            pb_sp_mark(vg_bp_sep, vg_bp_sv, vg_bp_si, pb_sp_t0);
        }
        return 1;
    }
    return 0;
}

fn pb_end() -> u64 {
    pb_now = 0;
    pb_try = 0;
    return pb_abort();
}

// The stat line's sender counts (vg_bp_stats, TL_BP=1).
fn pb_stats() -> u64 {
    if vg_bp != 1 {
        return 0;
    }
    na_eputs(bufaddr(pb_m), 37);
    na_enum(pb_n_open);
    na_eput(47);
    na_enum(pb_n_close);
    na_eput(47);
    na_enum(pb_n_abort);
    na_eput(47);
    na_enum(pb_n_again);
    na_eput(47);
    na_enum(pb_n_cut);
    na_eputs(bufaddr(pb_m2), 42);
    na_enum(pb_n_sp_open);
    na_eput(47);
    na_enum(pb_n_sp_close);
    na_eput(47);
    na_enum(pb_n_sp_used);
    na_eput(47);
    na_enum(pb_n_sp_drop);
    na_eput(47);
    na_enum(pb_n_sp_abort);
    na_eput(47);
    na_enum(pb_n_sp_unled);
    return 0;
}

// ---- speculative builds ----

// 1 when this validator is view's known leader and TL_BP=1 streams its
// speculative build (TL_BP_SPEC); counted unled when TL_BP=1 does not.
fn pb_sp_lead(view: View) -> u64 {
    if vg_bp != 1 || nd_getpid() != vg_bp_pid {
        return 0;
    }
    pb_conf();
    if pb_spec_on == 0 {
        return 0;
    }
    let l = sx_leader(view);
    if l == SX_NOLEADER || l >= SX_NMAX || l != sx_me[sx_inst] {
        pb_n_sp_unled = wadd(pb_n_sp_unled, 1);
        return 0;
    }
    return 1;
}

// The speculative stream of view (epoch), its last part's index si, ended
// with its final part: it waits for its view's proposal.
fn pb_sp_mark(ep: u64, v: u64, si: u64, t0: u64) -> u64 {
    pb_sp_on = 1;
    pb_sp_ep = ep;
    pb_sp_v = v;
    pb_sp_si = si;
    pb_sp_t = t0;
    pb_n_sp_close = wadd(pb_n_sp_close, 1);
    return 1;
}

// The ended speculative stream's block will not be proposed: its abort
// part goes out (node/val_glue.tl vg_bp_unsend).
fn pb_sp_drop() -> u64 {
    if pb_sp_on == 0 {
        return 0;
    }
    pb_sp_on = 0;
    pb_n_sp_drop = wadd(pb_n_sp_drop, 1);
    return vg_bp_unsend(pb_sp_ep, pb_sp_v, pb_sp_si);
}

// vt_node_propose (pr_fx_take, or pr_sp_build's block) proposes the
// speculative block of view: its ended stream was the block's.
fn pb_sp_used(view: View) -> u64 {
    if pb_sp_on == 0 || pb_sp_v != view {
        return 0;
    }
    pb_sp_on = 0;
    pb_n_sp_used = wadd(pb_n_sp_used, 1);
    return 1;
}

// TL_BP_SPDROP=<n> (tests/node/tlnet/bp.sh SPDROP): of the proposals of a
// view whose speculative block streamed (its stream ended, or the child's
// still going out), every n-th does not take that block (vt_node_propose
// builds the view's block again), so its stream is dropped: aborted after
// its final part, or before it. 1: not taken.
fn pb_sp_skip(view: View) -> u64 {
    if vg_bp != 1 || nd_getpid() != vg_bp_pid {
        return 0;
    }
    pb_conf();
    if pb_spdrop == 0 {
        return 0;
    }
    if (pb_sp_on == 1 && pb_sp_v == view) || (pb_fx_arm == 1 && pb_fx_view == view) {
        pb_n_sp_seen = wadd(pb_n_sp_seen, 1);
        if pb_n_sp_seen % pb_spdrop == 0 {
            return 1;
        }
    }
    return 0;
}

// pr_sp_build, before its pr_propose for view: the last speculative block
// is replaced; this one streams when we lead view.
fn pb_sp_begin(view: View) -> u64 {
    pb_spec = 0;
    pb_fx_gone();
    pb_sp_drop();
    if pb_sp_lead(view) == 0 {
        return 0;
    }
    pb_spec = 1;
    pb_sp_t0 = pb_ms();
    pb_n_sp_open = wadd(pb_n_sp_open, 1);
    return 1;
}

// pr_sp_build, after it: kept 1 when its block is kept for the proposal.
fn pb_sp_end(kept: u64) -> u64 {
    if pb_spec == 0 {
        return 0;
    }
    pb_spec = 0;
    if pb_live == 1 {
        pb_abort();
    }
    if pb_dq == 1 {
        pb_dq = 0;
        if kept == 1 {
            pb_sp_send();
        } else {
            vg_bp_abort();           // nothing went out
        }
    }
    if pb_sp_on == 0 {
        pb_n_sp_abort = wadd(pb_n_sp_abort, 1);
        return 0;
    }
    if kept == 0 {
        return pb_sp_drop();
    }
    return 1;
}

// pb_sp_end, its block kept: pr_sel's pr_nsel transactions (the sealed
// block's, in order) into the open stream, its parts going out as they
// fill, then the final part with the digest pb_close kept. 1 sent.
fn pb_sp_send() -> u64 {
    let k = 0;
    while k < pr_nsel && k < PR_MAXTX fuel PR_MAXTX {
        let s = pr_sel[k];
        if s >= MP_N || vg_bp_put(mp_raw[s], mp_len[s]) == 0 {
            vg_bp_abort();
            return 0;
        }
        k = k + 1;
    }
    if vg_bp_stot != pr_nsel || vg_bp_close(bufaddr(pb_dd)) != 1 {
        vg_bp_abort();
        return 0;
    }
    pb_n_close = wadd(pb_n_close, 1);
    return pb_sp_mark(vg_bp_sep, vg_bp_sv, vg_bp_si, pb_sp_t0);
}

// node_idle (node/val_glue.tl): the child's stream sent on; an ended
// speculative stream whose block can no longer be proposed dropped. 1
// while the child's stream may still send (node_idle then has the loop
// wait 1 ms, not 20, for its next records: a child the cadence forked just
// before its view, its records sent only by pr_fx_take, streamed its block
// as one final part with no lead), else 0.
fn pb_idle() -> u64 {
    if vg_bp != 1 {
        return 0;
    }
    pb_fx_pump();
    if pb_sp_on == 1 && (pb_sp_ep != sx_hook_epoch || sx_view[sx_inst] > pb_sp_v || wsub(pb_ms(), pb_sp_t) > PR_SP_AGE_MS + PB_SP_GRACE) {
        pb_sp_drop();
    }
    return pb_fx_arm;
}

// -- the forked child (pr_fork) --

// The stream mapping at startup (node/val_glue.tl, before any fork),
// mapped and pre-faulted once (node/hex.tl nd_region).
fn pb_xinit() -> u64 {
    if pb_xm == 0 {
        pb_xm = nd_region(PBX_SZ, 1);
    }
    return pb_xm;
}

// pr_fork, before it forks the child that builds view's block: armed when
// we lead view.
fn pb_fx_fork(view: View) -> u64 {
    pb_fx_gone();
    pb_sp_drop();
    if pb_sp_lead(view) == 0 {
        return 0;
    }
    if pb_xm == 0 {
        return 0;                      // no mapping (pb_xinit): the child does not stream
    }
    let m = pb_xmap();
    pb_xext = mem_ld64(m, PBX_W, 4);
    if pb_xext > PBX_SZ - PBX_REC {
        pb_xext = PBX_SZ - PBX_REC;
    }
    let i = 2;
    while i < 8 fuel 8 {
        mem_st64(m, PBX_W, i, 0);
        i = i + 1;
    }
    pb_fx_arm = 1;
    pb_fx_run = 0;
    pb_fx_live = 0;
    pb_fx_off = 0;
    pb_fx_ep = vt_ctx_epoch;
    pb_fx_view = view;
    pb_fx_t0 = pb_ms();
    pb_n_sp_open = wadd(pb_n_sp_open, 1);
    return 1;
}

// pr_fx_child, first: the child streams into the mapping when the fork was
// armed, and never sends.
fn pb_fx_kid() -> u64 {
    if pb_fx_arm == 1 && pb_xm != 0 {
        // the stream's pages, mapped in one call (a shared mapping's page
        // tables are not copied at fork: docs/ENGINE.md 10.10)
        let k = wadd(PBX_REC, pb_xext);
        if k > PBX_SZ {
            k = PBX_SZ;
        }
        nd_prefault(mem_sl(pb_xmap(), PBX_SZ, 0, k), k, 0);
    }
    pb_kid = pb_fx_arm;
    pb_fx_arm = 0;
    pb_fx_live = 0;
    pb_sp_on = 0;
    pb_live = 0;
    pb_now = 0;
    pb_spec = 0;
    pb_xrun = 0;
    pb_xoff = 0;
    pb_xn = 0;
    vg_bp_son = 0;
    return 0;
}

// The child: a run opens (its env record into the mapping).
fn pb_xstart(ts_ms: Millis) -> u64 {
    let m = pb_xmap();
    let x = vgb_bp_env(mem_sl(m, PBX_SZ, PBX_ENV, 136), mem_sl(m, PBX_SZ, PBX_ENV + 136, BP_XMAX), ts_ms);
    if x == 0 || x > BP_XMAX + 1 {
        return pb_off();
    }
    mem_st64(m, PBX_W, 6, BP_ENV + x - 1);
    mem_st64(m, PBX_W, 3, pb_xoff);
    pb_xrun = wadd(pb_xrun, 1);
    pb_xn = 0;
    mem_st64(m, PBX_W, 2, wadd(wmul(pb_xrun, 4), 1));
    pb_live = 1;
    pb_k = 0;
    pb_t = pb_ms();
    imp_bp_k = PB_STEP;
    imp_bp_on = 1;
    return 1;
}

fn pb_xopen(view: View, ts_ms: Millis) -> u64 {
    if pb_xstart(ts_ms) == 0 {
        return 0;
    }
    pb_try = 1;
    pb_view = view;
    pb_ts = ts_ms;
    return 1;
}

// The child: the run ends (st 2 closed, 3 aborted).
fn pb_xend(st: u64) -> u64 {
    let m = pb_xmap();
    mem_st64(m, PBX_W, 2, wadd(wmul(pb_xrun, 4), st));
    return 0;
}

// The child: pr_sel[k0..k1) executed, their records written (those the
// build left out are not), then the end. 0 when they do not fit.
fn pb_xput(k0: u64, k1: u64) -> u64 {
    let m = pb_xmap();
    let o = pb_xoff;
    let k = k0;
    while k < k1 && k < pr_nsel && k < PR_MAXTX fuel PR_MAXTX {
        let s = pr_sel[k];
        let left = 0;
        if imp_n_skip > 0 && k < IMP_MAX_TX && load8(imp_skip_m() + k) == 1 {
            left = 1;
        }
        if left == 0 && s < MP_N {
            let n = mp_len[s];
            let t = mp_raw[s];
            if n == 0 || t == 0 || o > PBX_SZ - PBX_REC - 8 || n > PBX_SZ - PBX_REC - 8 - o {
                return 0;
            }
            store64(mem_sl(m, PBX_SZ, PBX_REC + o, 8), n);
            mem_copy(mem_sl(m, PBX_SZ, PBX_REC + o + 8, n), t, n);
            o = o + 8 + n;
            pb_xn = wadd(pb_xn, 1);
        }
        k = k + 1;
    }
    pb_xoff = o;
    mem_st64(m, PBX_W, 4, o);
    return 1;
}

fn pb_xemit(k: u64) -> u64 {
    if k > pb_k && pb_xput(pb_k, k) == 0 {
        pb_abort();
        return pb_off();
    }
    pb_k = k;
    pb_t = pb_ms();
    return pb_live;
}

// The child: the block sealed (digest at out) with exactly the records
// written: closed.
@span(out, 32) fn pb_xclose(out: u64) -> u64 {
    if pb_xn != pr_nsel {
        return pb_abort();
    }
    pb_off();
    let m = pb_xmap();
    mem_copy(mem_sl(m, PBX_SZ, 64, 32), out, 32);
    mem_st64(m, PBX_W, 5, pb_xn);
    pb_n_close = wadd(pb_n_close, 1);
    return pb_xend(2);
}

// The validator: the child's stream aborted.
fn pb_fx_cut() -> u64 {
    pb_fx_live = 0;
    pb_n_sp_abort = wadd(pb_n_sp_abort, 1);
    return vg_bp_abort();
}

// The validator: run w / 4 (state word w) opens its stream from the env
// the child wrote, unless the child moved on as it was read. 1 opened.
fn pb_fx_open(w: u64) -> u64 {
    let m = pb_xmap();
    let st = w % 4;
    let en = mem_ld64(m, PBX_W, 6);
    let s0 = mem_ld64(m, PBX_W, 3);
    if st == 0 || st == 3 || en < BP_ENV || en > BP_ENV + BP_XMAX {
        if st == 3 && mem_ld64(m, PBX_W, 2) == w {
            pb_fx_run = w / 4;           // aborted before it was seen: nothing to send
            pb_n_sp_abort = wadd(pb_n_sp_abort, 1);
        }
        return 0;
    }
    let xn = en - BP_ENV;
    mem_copy(bufaddr(vga_bp_env), mem_sl(m, PBX_SZ, PBX_ENV, BP_ENV), BP_ENV);
    if xn > 0 {
        mem_copy(mem_sl(bufaddr(vga_bp_sx), BP_XMAX, 0, xn), mem_sl(m, PBX_SZ, PBX_ENV + 136, xn), xn);
    }
    if mem_ld64(m, PBX_W, 2) != w {
        return 0;
    }
    pb_fx_run = w / 4;
    vg_bp_xn = xn;
    if vgb_bp_start(pb_fx_ep, pb_fx_view) == 0 {
        pb_n_sp_abort = wadd(pb_n_sp_abort, 1);
        return 0;
    }
    pb_fx_live = 1;
    pb_fx_off = s0;
    pb_fx_si = 0;
    pb_fx_tf = pb_ms();
    return 1;
}

// The validator: the child's records up to offset e sent into parts. 0
// when the stream was aborted.
fn pb_fx_send(e: u64) -> u64 {
    let m = pb_xmap();
    if e > PBX_SZ - PBX_REC {
        pb_fx_cut();
        return 0;
    }
    let o = pb_fx_off;
    let i = 0;
    while o < e && i < PR_MAXTX fuel PR_MAXTX {
        let r = wsub(e, o);
        if r < 8 {
            pb_fx_cut();
            return 0;
        }
        let n = load64(mem_sl(m, PBX_SZ, wadd(PBX_REC, o), 8));
        if n == 0 || n > r - 8 {
            pb_fx_cut();
            return 0;
        }
        if vg_bp_put(mem_sl(m, PBX_SZ, wadd(PBX_REC + 8, o), n), n) == 0 {
            pb_fx_live = 0;              // vg_bp_put aborted it
            pb_n_sp_abort = wadd(pb_n_sp_abort, 1);
            return 0;
        }
        o = wadd(o, 8 + n);
        i = i + 1;
    }
    pb_fx_off = o;
    return 1;
}

// The validator (node_idle, pr_fx_take's wait): what the child published
// goes out; a part filling for PB_FLUSH_MS (part 0 at once) is sent; a
// closed run ends with the final part, an aborted one with its abort.
fn pb_fx_pump() -> u64 {
    if pb_fx_arm == 0 || nd_getpid() != vg_bp_pid {
        return 0;                        // (a forked process never sends)
    }
    let m = pb_xmap();
    let w = mem_ld64(m, PBX_W, 2);
    let run = w / 4;
    if run == 0 {
        return 0;
    }
    if run != pb_fx_run {
        if pb_fx_live == 1 {
            pb_fx_cut();                 // the last run's stream (a retry round's)
        }
        if pb_fx_open(w) == 0 {
            return 0;
        }
    }
    if pb_fx_live == 0 {
        return 0;
    }
    let e = mem_ld64(m, PBX_W, 4);
    let w2 = mem_ld64(m, PBX_W, 2);
    if w2 / 4 != run {
        return 0;                        // a newer run: the next pump
    }
    let st = w2 % 4;
    if st == 2 {
        e = mem_ld64(m, PBX_W, 4);       // written before the close: final
    }
    if pb_fx_send(e) == 0 {
        return 0;
    }
    if st == 3 {
        return pb_fx_cut();
    }
    if st == 2 {
        pb_fx_live = 0;
        pb_fx_arm = 0;
        if vg_bp_son == 0 || vg_bp_stot != mem_ld64(m, PBX_W, 5) {
            pb_n_sp_abort = wadd(pb_n_sp_abort, 1);
            return vg_bp_abort();
        }
        let si = vg_bp_si;
        if vg_bp_close(mem_sl(m, PBX_SZ, 64, 32)) == 1 {
            return pb_sp_mark(pb_fx_ep, pb_fx_view, si, pb_fx_t0);
        }
        pb_n_sp_abort = wadd(pb_n_sp_abort, 1);
        return 0;
    }
    let now = pb_ms();
    if vg_bp_si != pb_fx_si {
        pb_fx_si = vg_bp_si;
        pb_fx_tf = now;
    }
    if vg_bp_son == 1 && vg_bp_sk > 0 && (vg_bp_si == 0 || wsub(now, pb_fx_tf) >= PB_FLUSH_MS) {
        if vgb_bp_flush(0, bufaddr(vga_bp_z32)) == 0 {
            return pb_fx_cut();
        }
        pb_fx_si = vg_bp_si;
        pb_fx_tf = now;
    }
    return 1;
}

// The validator (pr_fx_reap, pb_open, a new speculative build): the child
// is gone or no longer needed: what it published goes out, and a stream
// it left open is aborted.
fn pb_fx_gone() -> u64 {
    if pb_fx_arm == 0 {
        return 0;
    }
    pb_fx_pump();
    if pb_fx_arm == 0 {
        return 0;                        // it closed
    }
    pb_fx_arm = 0;
    if pb_fx_live == 1 {
        pb_fx_cut();
    } else if pb_fx_run == 0 {
        pb_n_sp_abort = wadd(pb_n_sp_abort, 1);   // gone before its stream opened: nothing went out
    }
    return 0;
}


unitless pb_off "turns the stream off (a verb): clears pb_live and imp_bp_on and returns 0, not an offset";
