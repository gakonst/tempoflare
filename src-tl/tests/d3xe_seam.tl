// d3xe_seam.tl: drivers/node_state_xe.tl's store calls over disk3's cold
// tier for xe (node/state_disk3_xe.tl, D3_XE=1): the driver plays xe's
// leader L. xs_plan, xm_open and xs_open map xe's key table, write-set ring
// and control page before the store opens (its stager and r3's workers fork there); every
// key is interned once; a block is an xw_begin .. xw_put (value and old
// value) .. xw_end range, its account groups and slots streamed into r3 in
// two parts (d3_r3_range, then xc_block for the rest), closed, rooted and
// registered (d3_block_ws); a rejected block is the same range streamed,
// closed and rooted, then undone with xc_undo and never registered; a fork
// switch is xc_undo and xc_block of the blocks' ranges; the watermark goes
// to xs_set_committed. Once the store is open a forked reader answers the
// kids the driver posts (d3_fv_post), and the driver takes its answers
// (d3_fv_take) before it loads keys.

var dz_kid: [u64; 520];            // the driver's key -> xe's kid
var dz_off: [u64; 40];             // each pending block's ring range
var dz_n: [u64; 40];
var dz_num: [u64; 40];             // and its number
var dz_rg: [u8; 16];
var dz_kb: [u8; 8];
var dz_c: [u8; 32];

@total fn dz_mode() -> u64 {
    return 1;
}

fn dz_xk(k: u64) -> u64 {
    if k >= DX_NK {
        return pf_halt(DX_E);
    }
    return dz_kid[k];
}

fn dz_init() -> u64 {
    // 8192 kids: the driver's 40 accounts and their slots, with room
    if xs_plan(8192, 1048576) != 0 || xm_open(XO_POP) != 0 || xs_open(8192, 1048576) != 0 {
        return pf_halt(DX_E);
    }
    let o = xs_own(1);
    let z = bufaddr(dx_zero);
    let k = 0;
    while k < DX_NK fuel 520 {
        let a = dx_ap(dx_kacct(k));
        if k < DX_NA {
            dz_kid[k] = xk_intern(o, a, z, XsKind.ABal);
        } else {
            dz_kid[k] = xk_intern(o, a, dx_sp(dx_kslotj(k)), XsKind.Slot);
        }
        if dz_kid[k] == 0 {
            return pf_halt(DX_E);
        }
        k = k + 1;
    }
    xk_hseal(o);
    return d3_xe_attach();
}

@span(d32, 32) fn dz_head(d32: u64) -> u64 {
    return d3_xe_head(d32, 0);
}

var dz_fvpid: u64;                 // the forked reader's pid (0: none)
var dz_kb1: [u8; 8];

// Once the store is open: the forked reader started (its rings mapped
// before, its reader slot reserved), unless TL_D3E_FV=0.
fn dz_ready() -> u64 {
    if d3s_env(bufaddr(dz_k_fv), 10, d3_env_read(), 1) == 0 {
        return 0;
    }
    d3_fv_open();
    let slot = d3_xe_reserve();
    if slot == 0 {
        return pf_halt(DX_E);
    }
    flush();
    let me = xo_getpid();
    let pid = xo_fork();
    if pid == 0 {
        xo_pdeath(me);
        d3_fv_reader(slot);
        d3_fv_loop();
        flush();
        xo_exit(0);
    }
    if pid >= 9223372036854775808 {
        return pf_halt(DX_E);
    }
    dz_fvpid = pid;
    return 0;
}
var dz_k_fv: [u8; 16] = "TL_D3E_FV=";

// Driver key k asked of the reader.
fn dz_post(k: u64) -> u64 {
    if dz_fvpid == 0 {
        return 0;
    }
    pf_zero(bufaddr(dz_kb1), 8);
    pf_w32(bufaddr(dz_kb1), 8, 0, dz_xk(k));
    return d3_fv_post(bufaddr(dz_kb1), 4);
}

// Until the reader answered every request (its answers not taken).
fn dz_sync() -> u64 {
    if dz_fvpid == 0 {
        return 0;
    }
    if d3_fv_sync(500000) == 0 {
        return pf_halt(DX_E);
    }
    return 0;
}

// The reader's answers taken (wait 1: after it answered every request).
fn dz_take(wait: u64) -> u64 {
    if dz_fvpid == 0 {
        return 0;
    }
    if wait == 1 && d3_fv_sync(500000) == 0 {
        return pf_halt(DX_E);
    }
    return d3_fv_take();
}

// The fill bench (the driver's fifth argument, rounds): L's time to fill
// every key once none is resident, by the old paths (d3_fill_ahead's miss
// path, or admission's batch with TL_V3_PF=1: L reads the store) and with
// the forked reader's answers (posted and answered first; then L's
// d3_fill_ahead takes them, probes, inserts and marks: no store read).
// Lines "B <round> keys=<n> old_ns=<per key> fv_ns=<per key> take_ns=<per
// key> fill_ns=<per key> taken=<n>"; every fill still checked by the
// driver's model (fail=).
var dz_bk: [u8; 2080];             // the 520 kids
var dz_bo: [u8; 66560];            // their answers (128 bytes each)
var dz_bm: [u8; 128] = "B | keys=| old_ns=| fv_ns=| take_ns=| fill_ns=| taken=|";
fn dz_bsay(id: u64, v: u64) -> u64 {
    let seg = 0;
    let i = 0;
    while i < 128 fuel 128 {
        let c = dz_bm[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            seg = wadd(seg, 1);
            if seg > id {
                break;
            }
        } else if seg == id {
            put(c);
        }
        i = i + 1;
    }
    return put_num(v);
}

// Every key handed back (its committed value) and every entry eviction may
// drop evicted: none of the driver's keys resident.
fn dz_bcold() -> u64 {
    let k = 0;
    while k < DX_NK fuel 520 {
        if dx_held[k] == 1 {
            dx_release(k);
        }
        k = k + 1;
    }
    d3_xe_evict_all();
    return 0;
}

// Every key filled with d3_fill_ahead, held after, each checked: ns.
fn dz_bfill() -> u64 {
    let t0 = xo_now();
    d3_fill_ahead(bufaddr(dz_bk), 2080, bufaddr(dz_bo), 66560);
    let t1 = xo_now();
    let k = 0;
    while k < DX_NK fuel 520 {
        dx_held[k] = 1;
        if dx_same(k, mpt_sl(bufaddr(dz_bo), 66560, k * 128, 128), 0) == 0 {
            dx_bad(73, k);
        }
        k = k + 1;
    }
    return wsub(t1, t0);
}

fn dz_bench(rounds: u64) -> u64 {
    let k = 0;
    while k < DX_NK fuel 520 {
        pf_w32(bufaddr(dz_bk), 2080, k * 4, dz_xk(k));
        k = k + 1;
    }
    let r = 0;
    while r < rounds && r < 1000 fuel 1000 {
        dz_bcold();
        let old = dz_bfill();
        dz_bcold();
        let t0 = d3_xe_stat(14);
        d3_fv_post(bufaddr(dz_bk), 2080);
        dz_sync();
        let a = xo_now();
        d3_fv_take();
        let b = xo_now();
        let fill = dz_bfill();
        let taken = wsub(d3_xe_stat(14), t0);
        dz_bsay(0, r);
        dz_bsay(1, DX_NK);
        dz_bsay(2, old / DX_NK);
        dz_bsay(3, wadd(wsub(b, a), fill) / DX_NK);
        dz_bsay(4, wsub(b, a) / DX_NK);
        dz_bsay(5, fill / DX_NK);
        dz_bsay(6, taken);
        put(10);
        flush();
        r = r + 1;
    }
    return 0;
}

// The reader stopped and reaped; its counters as one line (xe mode only:
// "F posted= full= taken= resident= stale= key= owner= ").
var dz_fvm: [u8; 64] = "F posted=| full=| taken=| resident=| stale=| key=| owner=|";
fn dz_fv_end() -> u64 {
    if dz_fvpid == 0 {
        return 0;
    }
    d3_fv_stop();
    xo_reap(dz_fvpid);
    dz_fvpid = 0;
    let seg = 0;
    let i = 0;
    while i < 64 fuel 64 {
        let c = dz_fvm[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            put_num(d3_xe_stat(wadd(12, seg)));
            seg = wadd(seg, 1);
        } else {
            put(c);
        }
        i = i + 1;
    }
    put(10);
    return flush();
}

@span(out, 32) fn dz_head_root(out: u64) -> u64 {
    return d3_head_root(out);
}

// The initial loads: d3_fill_ahead of one key.
@span(o, 128) fn dz_load(kid: u64, o: u64) -> u64 {
    pf_zero(bufaddr(dz_kb), 8);
    pf_w32(bufaddr(dz_kb), 8, 0, dz_xk(kid));
    return d3_fill_ahead(bufaddr(dz_kb), 4, o, 128);
}

@span(pd, 32, pr, 32, w, wb, d32, 32, out32, 32) fn dz_block(x: u64, num: u64, ph: u64, pd: u64, pr: u64, w: u64, wb: u64, n: u64, d32: u64, out32: u64) -> u64 {
    if x >= DX_MB {
        return pf_halt(DX_E);
    }
    dz_range(num, w, wb, n, out32);
    dz_off[x] = dz_roff;
    dz_n[x] = dz_rn;
    dz_num[x] = num;
    return d3_block_ws(d32, pd, dz_roff, dz_rn);
}

// A rejected block: its range streamed, closed and rooted as dz_block's,
// then undone (xc_undo) without d3_block_ws.
@span(pd, 32, pr, 32, w, wb, out32, 32) fn dz_reject(num: u64, ph: u64, pd: u64, pr: u64, w: u64, wb: u64, n: u64, out32: u64) -> u64 {
    dz_range(num, w, wb, n, out32);
    if xc_undo(xs_own(7), dz_roff, dz_rn) != IfRes.Ok {
        dx_bad(85, num);
    }
    return 0;
}

var dz_roff: u64;                  // dz_range's ring range
var dz_rn: u64;

// The n writes (w, wb bytes) as a write-set range, streamed into r3 in two
// parts, closed and rooted (its root into out32): dz_roff, dz_rn.
@span(w, wb, out32, 32) fn dz_range(num: u64, w: u64, wb: u64, n: u64, out32: u64) -> u64 {
    let o = xs_own(2);
    let b = xw_begin(o, num);
    if b == 0 {
        return pf_halt(DX_E);
    }
    let first = n;
    let bad = 0;
    let k = 0;
    while k < n && k < DX_WMAX fuel DX_WMAX {
        let at = wmul(k, DX_WE);
        if at > wb || wb - at < DX_WE {
            bad = 1;
            break;
        }
        let e = mpt_sl(w, wb, at, DX_WE);
        let kind = XsKind(pf_r32(e, DX_WE, 4));
        if kind == XsKind.Slot && first == n {
            first = k;
        }
        if xw_put(b, dz_xk(pf_r32(e, DX_WE, 0)), kind, mpt_sl(e, DX_WE, 8, 32), mpt_sl(e, DX_WE, 40, 32)) != 0 {
            bad = 1;
            break;
        }
        k = k + 1;
    }
    // the range closed before a halt (the token ends on every path)
    let cnt = xw_end(b);
    if bad == 1 {
        return pf_halt(DX_E);
    }
    let off = xw_off();
    // the account part as it becomes final (L's own entries), then the rest
    d3_r3_range(off, first);
    xc_block(o, off, cnt);
    let bn = d3_xe_close(num);
    d3_xe_root(bn, out32);
    dz_roff = off;
    dz_rn = cnt;
    return 0;
}

fn dz_undo(x: u64) -> u64 {
    if x >= DX_MB {
        return pf_halt(DX_E);
    }
    if xc_undo(xs_own(3), dz_off[x], dz_n[x]) != IfRes.Ok {
        dx_bad(84, x);
    }
    return 0;
}

fn dz_redo(x: u64) -> u64 {
    if x >= DX_MB {
        return pf_halt(DX_E);
    }
    return xc_block(xs_own(4), dz_off[x], dz_n[x]);
}

@span(d32, 32) fn dz_commit(d32: u64) -> u64 {
    if d3t_ecan == 6 {
        dz_can6(d32);
    }
    return d3_commit(d32);
}

// Canary 6: the committed block's first kid freed in the block before it,
// as an owner that frees a key still in a pending block's range would: the
// stager must stop (95, named) before it stages under keys that may change.
@span(d32, 32) fn dz_can6(d32: u64) -> u64 {
    if d3_ws_of(d32, bufaddr(dz_rg)) != 0 {
        return 0;
    }
    let off = pf_r64(bufaddr(dz_rg), 16, 0);
    let x = 0;
    while x < DX_MB && x < 40 fuel 40 {
        let f = dz_num[x];
        if dz_off[x] == off && dz_n[x] > 0 && f > 1 && xk_freed(xw_kid(off)) == 0 {
            xk_free(xs_own(7), xw_kid(off), f - 1);
            return 1;
        }
        x = x + 1;
    }
    return 0;
}

@span(d32, 32) fn dz_drop(d32: u64) -> u64 {
    return d3_xe_drop(d32);
}

// A load through xe's cold-tier fill, field by field (v3t_rd_a's layout).
@span(o, 128) fn dz_fill(kid: u64, o: u64) -> u64 {
    pf_zero(o, 128);
    let xo = xs_own(5);
    let xk = dz_xk(kid);
    if kid >= DX_NA {
        return xc_fill(xo, xk, XsKind.Slot, mpt_sl(o, 128, 0, 32));
    }
    xc_fill(xo, xk, XsKind.ABal, mpt_sl(o, 128, 16, 32));
    let c = bufaddr(dz_c);
    xc_fill(xo, xk, XsKind.ANonce, c);
    pf_w64(o, 128, 8, dx_bdec(c));
    xc_fill(xo, xk, XsKind.ACh, mpt_sl(o, 128, 48, 32));
    xc_fill(xo, xk, XsKind.Acc, mpt_sl(o, 128, 80, 32));
    if v3t_zero(mpt_sl(o, 128, 48, 32)) == 0 {
        pf_w64(o, 128, 0, 1);
    }
    return 0;
}

@span(bal, 32, ch, 32, cc, 32) fn dz_release(kid: u64, ex: u64, nonce: u64, bal: u64, ch: u64, cc: u64) -> u64 {
    if kid < DX_NA {
        return d3_release_acct(dz_xk(kid), ex, nonce, bal, ch, cc);
    }
    return d3_release(dz_xk(kid), bal);
}

@span(o, 128) fn dz_read(kid: u64, o: u64) -> u64 {
    return d3_read(dz_xk(kid), o, 128);
}

// A forked reader over a reserved v2 reader slot (d3_xe_reserve,
// d3_xe_reader) reads every key through d3_read while this process waits:
// the keys that differ from the committed state, or u64 max when no slot
// or fork was to be had.
fn dz_rdfork() -> u64 {
    let slot = d3_xe_reserve();
    if slot == 0 {
        return 18446744073709551615;
    }
    let pid = r3s_fork();
    if pid == 0 {
        d3_xe_reader(slot);
        let bad = dx_rdkeys();
        if bad > 100 {
            bad = 100;
        }
        exit(bad);
        return 0;
    }
    if pid > 18446744073709547520 {
        v2e_release(slot);
        return 18446744073709551615;
    }
    let st = dz_wait(pid);
    v2e_release(slot);
    if (st & 127) != 0 {
        return 200;
    }
    return (st >> 8) & 255;
}

var dz_wst: [u8; 16];

@trusted("wait4(2) of the child pid with its status into the 16-byte dz_wst, again while it returns -EINTR") fn dz_wait(pid: u64) -> u64 {
    pf_zero(bufaddr(dz_wst), 16);
    while syscall6(61, pid, bufaddr(dz_wst), 0, 0, 0, 0) == wsub(0, 4) fuel 1048576 {
    }
    return load64(bufaddr(dz_wst)) & 4294967295;
}

// The stager's store root once it took every block: 0.
@span(out, 32) fn dz_store_root(out: u64) -> u64 {
    d3_store_root(out);
    return 0;
}

// The watermark, published as xe's owner does.
fn dz_wm() -> u64 {
    let n = d3_xe_committed();
    xs_set_committed(xs_own(6), n);
    return xs_committed();
}

fn dz_idle() -> u64 {
    return d3_xe_idle();
}

fn dz_xo_n() -> u64 {
    return d3_xe_stat(10);
}

// Accounts r3 rebuilt after an undone destroy (xc_undo, d3_r3_rebuild).
fn dz_rebuilds() -> u64 {
    return d3_xe_stat(9);
}

// --- what the disk3 build's fronts (tests/d3pf_front.tl, d3c_front.tl) read of
// drivers/node_state_disk.tl, which this build links in place of: the same
// declarations, never set here (d_addrs 0: the fronts draw nothing). The
// checker takes a pool pointer's span from its assignments, as there
// (rt_alloc of D_ADDRB and D_GSB bytes): dz_pools is never called.

var d_rng: u64;
var d_writes: u64;
var d_addrs: u64;
const D_NADDR = 256;
const D_NGS = 512;
const D_ADDRB = 5120;
const D_GSB = 26624;
var d_sum: u64;
var d_gs: u64;
@capacity(D_NGS, drop) var d_gsn: u64;

fn dz_pools() -> u64 {
    d_addrs = rt_alloc(D_ADDRB);
    d_gs = rt_alloc(D_GSB);
    return 0;
}

// The genesis lines: disk3's datadir holds the genesis already (stdin unread).
fn dz_genesis() -> u64 {
    return 0;
}
