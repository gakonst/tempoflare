// state_disk3_pipe.tl: STATE_FILES=disk3's store side of the pipelined
// node (prefix d3p_; node/pipe.tl's pp_st_* interface, as
// node/state_disk2_pipe.tl is disk2's; docs/engine/disk3.md section 10).
// On with TL_PIPE=1 at the store's open and r3's roots (TL_D3_R3=1,
// node/state_disk3_r3.tl); otherwise pp_st_defer refuses every block and
// the caller roots it at once as before (v2's roots are made on this
// thread anyway, so deferring them would overlap nothing).
//
// A pending block is just an overlay slot: r3 streams its writes as it
// executes, so its root is one r3_close away, and r3 queues the next
// block's writes behind that close while its workers root it (store/r3.tl:
// block N + 1's writes may follow at once, before root N is read).
//
//   pp_st_defer(block)   with block open (d3_number == block) where build
//                        mode would ask for its root, before ovl_seal: r3
//                        closed at the open block (d3s_post), its root not
//                        waited for; 0, or 1 when not deferred (nothing
//                        changed: root it with state_root as before)
//   pp_st_ready(block)   1 when pp_st_attach(block) would not wait
//   pp_st_attach(block, out32)
//                        r3's root of that close (d3s_take, waiting while
//                        the workers root it): the sealed slot's root, and
//                        the slot kept as v2's next unfinalized layer with
//                        r3's storage roots (d3s_keep, as a seal with its
//                        root keeps it), so its finalization roots nothing.
//                        The next block is open on the slot by then: the
//                        keep stages the slot's own writes with the open
//                        block veiled (store/v3_rt.tl v3t_veil). The root
//                        at out32: 0, or 9 when block is not the deferred
//                        one, or the block was written after its deferral
//                        (the close no longer its state)
//   pp_st_drop(block)    the deferral forgotten (its close's root is never
//                        read: r3 closes in order and reads roots in any)
//   pp_st_rename(old32, new32)
//                        the sealed overlay old32's digest becomes new32
//                        (the slot's digest only, never its versions): 1
//                        when renamed
//
// Settling (the root collected early, never a wrong one): a root of a
// position the deferred slot is on (state_disk3.tl d3_close), the
// finalization of the slot (d3_commit1), an r3 restart and a close 32
// past the deferred one (d3s_post: r3 keeps 64 roots) take its root
// first; pp_st_attach later returns the root taken. A drop or an abort of
// the slot forgets it.
//
// Checked.

@deterministic;

var d3p_on: u64;                   // 1: TL_PIPE=1 at the store's open
var d3p_blk: u64;                  // the deferred block + 1 (0: none)
var d3p_x: u64;                    // its overlay slot
var d3p_bn: R3Close;                   // its r3 close
var d3p_have: u64;                 // 1: its root collected (d3p_root)
var d3p_stale: u64;                // 1: the deferred block was written after its close
var d3p_root: [u8; 32];
var d3p_key: [u8; 16] = "TL_PIPE=";
// counters
var d3p_n_defer: u64;
var d3p_n_refuse: u64;
var d3p_n_attach: u64;
var d3p_n_keep: u64;               // slots kept at their attach
var d3p_n_settle: u64;             // roots collected before the attach
var d3p_n_drop: u64;
var d3p_n_wait: u64;               // collections that waited for r3
var d3p_waitns: u64;
var d3p_keepns: u64;               // ns in the keeps at attaches (d3p_keep: the slot's writes staged into v2)
var d3p_commitns: u64;             // ns in the store's commits (state_disk3.tl ovl_commit)

@total fn d3p_clear() -> u64 {
    d3p_blk = 0;
    d3p_have = 0;
    d3p_stale = 0;
    return 0;
}

// At the store's open (sb_store_load): the switch read, nothing deferred.
fn d3p_open() -> u64 {
    d3p_on = 0;
    if d3_env_num(bufaddr(d3p_key), 8, 0, 0) == 1 {
        d3p_on = 1;
    }
    // the test builds' canary knob (tests/d3_canary.tl; a no-op here)
    d3t_p_env();
    d3p_clear();
    return 0;
}

// state_disk3.tl d3_wrote: a write in the deferred block after its close.
@total fn d3p_wrote() -> u64 {
    if d3p_blk != 0 && d3p_x < D3_OV && d3p_x == v3t_open_slot() {
        d3p_stale = 1;
    }
    return 0;
}

// The deferred slot dropped or aborted (ovl_drop, bk_state_abort, a
// commit of another fork): forgotten.
fn d3p_gone() -> u64 {
    if d3p_blk != 0 && d3p_x < D3_OV && v3t_state(d3p_x) == 0 {
        d3p_clear();
        d3p_n_drop = wadd(d3p_n_drop, 1);
    }
    return 0;
}

// Slot x committed (d3_commit1): when it is the deferred one, its root was
// taken first and stays for pp_st_attach, the slot no longer named (it is
// free for another block); else the deferred slot may be gone with
// another fork.
fn d3p_committed(x: u64) -> u64 {
    if d3p_blk != 0 && d3p_x == x {
        d3p_x = D3_OV;
        return 0;
    }
    return d3p_gone();
}

// 1 when a root of the current position needs the deferred block's.
fn d3p_on_path() -> u64 {
    if d3p_blk != 0 && d3p_have == 0 && v3t_onpath(d3p_x) == 1 {
        return 1;
    }
    return 0;
}

// The deferred slot kept as v2's next layer with r3's root (d3s_keep), from
// the slot's own state: with no block open, positioned at it for the keep
// (only path marks move) and back; with a block open on it, that block
// veiled. With a block open elsewhere, nothing: the slot is then finalized
// from staging (correct, two closes).
fn d3p_keep(x: u64) -> u64 {
    let t0 = r3s_now();
    d3p_keep1(x);
    d3p_keepns = wadd(d3p_keepns, wsub(r3s_now(), t0));
    return 0;
}

fn d3p_keep1(x: u64) -> u64 {
    let k0 = d3_nk;
    let o = v3t_open_slot();
    let t = v3t_tip_slot();
    if o == V3T_NONE {
        if t == x {
            d3s_keep(x);
        } else {
            v3t_position(x);
            d3s_keep(x);
            v3t_position(t);
        }
    } else {
        if t != x {
            return 0;
        }
        if v3t_par(o) != x {
            return 0;
        }
        if d3t_p_shown() == 0 {
            v3t_veil(0);
        }
        d3s_keep(x);
        v3t_veil(1);
    }
    if d3_nk > k0 {
        d3p_n_keep = wadd(d3p_n_keep, 1);
    }
    return 0;
}

// The collected root given to the deferred slot once it is sealed (its
// sealed root, and the position's root when it stands there), and the
// slot kept when keep is 1.
fn d3p_apply(keep: u64) -> u64 {
    let x = d3p_x;
    if d3p_have == 0 || d3p_stale == 1 || x >= D3_OV || v3t_state(x) != 2 || d3_onum[x] != wsub(d3p_blk, 1) {
        return 0;
    }
    if d3_oroot_ok[x] == 1 {
        return 0;
    }
    v3t_cp32(d3_orootp(x), 32, 0, bufaddr(d3p_root), 32, 0);
    d3_oroot_ok[x] = 1;
    if v3t_open_slot() == V3T_NONE && v3t_tip_slot() == x {
        v3t_cp32(bufaddr(d3_root), 32, 0, bufaddr(d3p_root), 32, 0);
        d3_root_ok = 1;
    }
    if keep == 1 {
        d3p_keep(x);
    }
    return 0;
}

// The deferred block's root collected from r3 (waiting while its workers
// root it), then applied (d3p_apply).
fn d3p_take(keep: u64) -> u64 {
    if d3p_blk == 0 {
        return 0;
    }
    if d3p_have == 0 {
        let t0 = r3s_now();
        if r3_ready(d3p_bn) == 0 {
            d3p_n_wait = wadd(d3p_n_wait, 1);
        }
        d3s_take(d3p_bn, bufaddr(d3p_root));
        d3p_waitns = wadd(d3p_waitns, wsub(r3s_now(), t0));
        d3p_have = 1;
        // the test builds' canary: a root off by a bit (tests/d3_canary.tl)
        d3t_p_root(d3p_n_defer, bufaddr(d3p_root));
    }
    return d3p_apply(keep);
}

// Collected early (a root, a finalization or an r3 restart needs it).
fn d3p_settle(keep: u64) -> u64 {
    if d3p_blk == 0 || d3p_have == 1 {
        return 0;
    }
    d3p_n_settle = wadd(d3p_n_settle, 1);
    return d3p_take(keep);
}

@refines(ppk_ref_step, ppk_store_abs) fn pp_st_defer(block: u64) -> u64 {
    // TL_D3_SHADOW: the timed block's end (node/state_disk3_sh.tl)
    d3sh_end();
    d3_init();
    let x = v3t_open_slot();
    if d3_rd() == 1 || d3p_on == 0 || d3s_up == 0 || d3p_blk != 0 || d3_inblk == 0 || x >= D3_OV || d3_number != block || d3_root_ok == 1 {
        d3p_n_refuse = wadd(d3p_n_refuse, 1);
        return 1;
    }
    d3_owner();
    d3p_bn = d3s_post();
    d3p_x = x;
    d3p_blk = wadd(block, 1);
    d3p_have = 0;
    d3p_stale = 0;
    d3p_n_defer = wadd(d3p_n_defer, 1);
    return 0;
}

@refines(ppk_ref_step, ppk_abs) fn pp_st_ready(block: u64) -> u64 {
    if d3p_blk == 0 || d3p_blk != wadd(block, 1) {
        return 0;
    }
    if d3p_have == 1 || r3_ready(d3p_bn) == 1 {
        return 1;
    }
    return 0;
}

@refines(ppk_ref_step, ppk_store_abs) fn pp_st_attach(block: u64, out32: u64) -> u64 {
    if d3p_blk == 0 || d3p_blk != wadd(block, 1) {
        return 9;
    }
    d3_owner();
    d3p_take(1);
    if d3p_stale == 1 {
        d3p_clear();
        return 9;
    }
    v3t_cp32(d3_raw(out32, 32), 32, 0, bufaddr(d3p_root), 32, 0);
    d3p_clear();
    d3p_n_attach = wadd(d3p_n_attach, 1);
    d3p_line(block);
    return 0;
}

// The node's line after each pp_st_attach (running totals):
//   PD <block> <deferred> <refused> <attached> <kept at the attach>
//      <settled early> <dropped> <collections that waited> <us waited>
//      <finalized from a kept layer> <r3 restarts> <us in the keeps>
//      <us in the store's commits (ovl_commit)>
// so a pipelined run's log shows that its roots came from r3's closes,
// how long the node waited for them and that finalizations came from
// kept layers.
fn d3p_line(block: u64) -> u64 {
    put('P');
    put('D');
    put(' ');
    put_num(block);
    let i = 0;
    while i < 7 fuel 7 {
        put(' ');
        put_num(d3p_stat(i));
        i = i + 1;
    }
    put(' ');
    put_num(d3p_waitns / 1000);
    put(' ');
    put_num(d3_n_kfin);
    put(' ');
    put_num(d3s_n_restart);
    put(' ');
    put_num(d3p_keepns / 1000);
    put(' ');
    put_num(d3p_commitns / 1000);
    put(10);
    return 0;
}

@refines(ppk_ref_drop, ppk_store_abs) fn pp_st_drop(block: u64) -> u64 {
    if d3p_blk != 0 && d3p_blk == wadd(block, 1) {
        d3p_clear();
        d3p_n_drop = wadd(d3p_n_drop, 1);
    }
    return 0;
}

@refines(ppk_ref_rename, ppk_abs) fn pp_st_rename(old32: u64, new32: u64) -> u64 {
    d3_init();
    let x = d3_find(d3_raw(old32, 32));
    if x == D3_NONE || d3_find(d3_raw(new32, 32)) != D3_NONE {
        return 0;
    }
    v3t_cp32(d3_digp(x), 32, 0, d3_raw(new32, 32), 32, 0);
    return 1;
}

// Counters: 0 deferred, 1 refused, 2 attached, 3 kept at the attach, 4
// collected early, 5 dropped, 6 collections that waited, 7 ns waited.
@total fn d3p_stat(i: u64) -> u64 {
    if i == 0 {
        return d3p_n_defer;
    }
    if i == 1 {
        return d3p_n_refuse;
    }
    if i == 2 {
        return d3p_n_attach;
    }
    if i == 3 {
        return d3p_n_keep;
    }
    if i == 4 {
        return d3p_n_settle;
    }
    if i == 5 {
        return d3p_n_drop;
    }
    if i == 6 {
        return d3p_n_wait;
    }
    return d3p_waitns;
}
