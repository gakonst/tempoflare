// The xe engine's process topology (src-tl/xe/xe_topo.tl) end to end: a
// small topology F x2 -> A -> L -> S x2 (phase-A barrier, phase-B credit
// deltas between the shards) -> Z on whatever CPUs this machine has (the
// table is folded onto them when it names more: xn_init says so), pushing
// synthetic records through every handoff with per-front ordering and
// per-record checksums, the shards' debits and credits checked per block
// by L and the totals by Z against the generator's, each shard's write-set
// entries (one per record of its stripe, in xe_st.tl's XS_SLE slot layout)
// published on its xn_pool_ws ring and taken by L per block with counts
// and checksums checked; then the same
// topology with shard 1 killing itself at a block, which must take every
// role down with XN_DEAD naming it; then a role step minted in the wrong
// process (no role, a shard posting L's block, a front worker taking A's
// ring), each of which must halt.
//
//   xe_topo [records per front worker] [block at which S1 dies]
// Prints a summary line per part; exit 0 iff every check passed.

const XU_NF = 2;
const XU_NSLOT = 65536;        // record slots A fills, L gives back
const XU_BMAX = 1024;          // refs per block
const XU_REC = 64;
const XU_MAXN = 268435456;
const XU_MARK = 18446744073709551615;
const XU_FUEL = 1099511627776;
const XU_WARM = 64;            // blocks before a shard's page faults count
const XU_SLE = 128;            // a write-set ring slot: xe_st.tl's XS_SLE layout
                               // (kid | kind << 32 @0, value 32 @8, old value 32 @40)
var xu_wsn: u64;               // L: write-set entries taken
var xu_wck: u64;               // checksum of the write-set entries just published or taken

var xu_spec: [u8; 32] = "F:0,1 A:2 L:3 S:4,5 Z:6";
var xu_qf: [u64; 2];
var xu_qa: u64;
var xu_ql: u64;
var xu_qz: u64;
var xu_slots: u64;
var xu_refs: u64;
var xu_n: u64;
var xu_killb: u64;
var xu_fs: [u64; 65536];       // A: free slots
var xu_nfs: u64;
var xu_next: [u64; 2];         // A: the next sequence number per front worker
var xu_err: u64;
var xu_od: [u64; 1024];        // a shard's credits for the other shard
var xu_oa: [u64; 1024];
var xu_arg: [u8; 64];
var xu_bad: u64;

// ---- shared data ----

@trusted("xu_slots is the XU_NSLOT * XU_REC-byte shared mapping xu_run made before the forks; s is masked by XU_NSLOT - 1") @span(return, 64) fn xu_slot(s: u64) -> u64 {
    return xu_slots + XU_REC * (s & (XU_NSLOT - 1));
}

@trusted("xu_refs is the 8 * XU_BMAX-byte shared mapping xu_run made before the forks; i is masked by XU_BMAX - 1") @span(return, 8) fn xu_ref(i: u64) -> u64 {
    return xu_refs + 8 * (i & (XU_BMAX - 1));
}

@total fn xu_mix(x: u64) -> u64 {
    let z = wadd(x, 11400714819323198485);
    z = wmul(z ^ (z >> 30), 13787848793156543929);
    z = wmul(z ^ (z >> 27), 10723151780598845931);
    return z ^ (z >> 31);
}

@total fn xu_dest(f: u64, s: u64) -> u64 {
    return xu_mix(wadd(wmul(f, 4294967296), s)) % 4096;
}

@total fn xu_amt(f: u64, s: u64) -> u64 {
    return (xu_mix(wadd(s, wmul(wadd(f, 7), 40503))) & 65535) + 1;
}

@total fn xu_chk(s: u64, f: u64, d: u64, a: u64) -> u64 {
    return xu_mix(s ^ xu_mix(f ^ xu_mix(d ^ xu_mix(a))));
}

@total fn xu_fail(what: u64, a: u64, b: u64) -> u64 {
    if xu_err < 8 {
        put('M'); put(' ');
        put_num(what); put(' ');
        put_num(a); put(' ');
        put_num(b); put(10);
        flush();
    }
    xu_err = wadd(xu_err, 1);
    return 0;
}

// ---- F: synthetic records into its ring to A ----

fn xu_front(me: XnMe, f: u64) -> ! {
    let q = xu_qf[f % XU_NF];
    let p = xq_prod(q, 100);
    let cs = xn_cq(me, q, 1);
    let seq = 1;
    let it = 0;
    let nn = xu_n;
    while seq <= nn && seq < XU_MAXN && it < XU_FUEL fuel XU_FUEL {
        it = it + 1;
        let want = wadd(nn - seq, 1);
        if want > 64 {
            want = 64;
        }
        let fr = xq_reserve(p, want);
        if fr == 0 {
            xq_wait_room(p, want, xn_polls(xq_role()));
            continue;
        }
        let t0 = xn_busy0(me);
        let k = xq_free_n(fr);
        let i = 0;
        while i < k && i < 64 fuel 64 {
            let e = xq_slot(p, fr, i, 64);
            let s = wadd(seq, i);
            let d = xu_dest(f, s);
            let a = xu_amt(f, s);
            store64(e, s);
            store64(e + 8, f);
            store64(e + 16, d);
            store64(e + 24, a);
            store64(e + 32, xu_chk(s, f, d, a));
            i = i + 1;
        }
        xq_pub(p, fr, k);
        xn_cq_add(me, cs, k);
        xn_busy1(me, t0);
        seq = wadd(seq, k);
    }
    return xn_leave(me, 0);
}

// ---- A: records into slots, slot refs to L; refs back from L ----

// Give back every slot L finished with. The refs taken.
fn xu_a_fin(me: XnMe, c: XqC, cs: u64) -> u64 {
    let fr = xq_peek(c, 256);
    if fr == 0 {
        return 0;
    }
    let n = xq_full_n(fr);
    let i = 0;
    while i < n && i < 256 fuel 256 {
        let s = load64(xq_at(c, fr, i, 8));
        let m = xu_nfs;
        if m < XU_NSLOT {
            xu_fs[m] = s;
            xu_nfs = m + 1;
        } else {
            xu_fail(1, s, 0);
        }
        i = i + 1;
    }
    xq_rel(c, fr, n);
    xn_cq_add(me, cs, n);
    return n;
}

// Records of front worker f into slots, their refs to L. The records taken.
fn xu_a_take(me: XnMe, c: XqC, f: u64, pa: XqP, cs: u64, ps: u64) -> u64 {
    let fr = xq_peek(c, 64);
    if fr == 0 {
        return 0;
    }
    let n = xq_full_n(fr);
    if n > xu_nfs {
        n = xu_nfs;
    }
    let ra = xq_reserve(pa, n);
    if ra == 0 {
        xq_rel(c, fr, 0);
        return 0;
    }
    let m = xq_free_n(ra);
    if m > n {
        m = n;
    }
    let i = 0;
    while i < m && i < 64 fuel 64 {
        let e = xq_at(c, fr, i, 64);
        let s = load64(e);
        let d = load64(e + 16);
        let a = load64(e + 24);
        if load64(e + 8) != f || s != xu_next[f % XU_NF] {
            xu_fail(2, f, s);
        }
        if load64(e + 32) != xu_chk(s, f, d, a) {
            xu_fail(3, f, s);
        }
        xu_next[f % XU_NF] = wadd(s, 1);
        if xu_nfs == 0 {
            xu_fail(4, f, s);
        } else {
            xu_nfs = xu_nfs - 1;
            let sl = xu_fs[xu_nfs % XU_NSLOT];
            let o = xu_slot(sl);
            store64(o, s);
            store64(o + 8, f);
            store64(o + 16, d);
            store64(o + 24, a);
            store64(o + 32, load64(e + 32));
            store64(xq_slot(pa, ra, i, 8), sl);
        }
        i = i + 1;
    }
    xq_pub(pa, ra, m);
    xq_rel(c, fr, m);
    xn_cq_add(me, cs, m);
    xn_cq_add(me, ps, m);
    return m;
}

fn xu_adm(me: XnMe) -> ! {
    let c0 = xq_cons(xu_qf[0], 200);
    let c1 = xq_cons(xu_qf[1], 201);
    let pa = xq_prod(xu_qa, 202);
    let cl = xq_cons(xu_ql, 203);
    let s0 = xn_cq(me, xu_qf[0], 0);
    let s1 = xn_cq(me, xu_qf[1], 0);
    let sa = xn_cq(me, xu_qa, 1);
    let sl = xn_cq(me, xu_ql, 0);
    let i = 0;
    while i < XU_NSLOT fuel 65536 {
        xu_fs[i] = i;
        i = i + 1;
    }
    xu_nfs = XU_NSLOT;
    xu_next[0] = 1;
    xu_next[1] = 1;
    let total = wmul(xu_n, XU_NF);
    let got = 0;
    let idle = 0;
    let polls = xn_polls(xq_role());
    let it = 0;
    while got < total && it < XU_FUEL fuel XU_FUEL {
        it = it + 1;
        let t0 = xn_busy0(me);
        let p = xu_a_fin(me, cl, sl);
        let k0 = xu_a_take(me, c0, 0, pa, s0, sa);
        let k1 = xu_a_take(me, c1, 1, pa, s1, sa);
        got = wadd(got, wadd(k0, k1));
        if wadd(p, wadd(k0, k1)) != 0 {
            xn_busy1(me, t0);
            idle = 0;
        } else {
            idle = wadd(idle, 1);
            if idle <= polls {
                xo_pause();
            } else {
                xn_idle(me, idle);
                idle = 0;
                if (it & 1) == 0 {
                    xq_wait(c0, 0);
                } else {
                    xq_wait(c1, 0);
                }
            }
        }
    }
    xn_user_set(me, 4, xu_err);
    return xn_leave(me, 0);
}

// ---- L: blocks of refs to the shard pool, then back to A and on to Z ----

fn xu_lead(me: XnMe) -> ! {
    let ca = xq_cons(xu_qa, 300);
    let pl = xq_prod(xu_ql, 301);
    let pz = xq_prod(xu_qz, 302);
    let cw0 = xq_cons(xn_wsring(0), 303);
    let cw1 = xq_cons(xn_wsring(1), 304);
    let sw0 = xn_cq(me, xn_wsring(0), 0);
    let sw1 = xn_cq(me, xn_wsring(1), 0);
    let sa = xn_cq(me, xu_qa, 0);
    let sl = xn_cq(me, xu_ql, 1);
    let sz = xn_cq(me, xu_qz, 1);
    let polls = xn_polls(xq_role());
    let total = wmul(xu_n, XU_NF);
    let got = 0;
    let blk = 0;
    let it = 0;
    while got < total && it < XU_FUEL fuel XU_FUEL {
        it = it + 1;
        // gather up to XU_BMAX refs
        let n = 0;
        let sum = 0;
        let wck = 0;
        let t0 = xn_busy0(me);   // busy: everything but the waits
        let j = 0;
        while n < XU_BMAX && wadd(got, n) < total && j < XU_FUEL fuel XU_FUEL {
            j = j + 1;
            let fr = xq_peek(ca, XU_BMAX - n);
            if fr == 0 {
                if n > 0 {
                    break;
                }
                xn_busy1(me, t0);
                xq_wait(ca, polls);
                t0 = xn_busy0(me);
                continue;
            }
            let k = xq_full_n(fr);
            let i = 0;
            while i < k && n + i < XU_BMAX && i < XU_BMAX fuel 1024 {
                let s = load64(xq_at(ca, fr, i, 8));
                store64(xu_ref(wadd(n, i)), s);
                let a = load64(xu_slot(s) + 24);
                sum = wadd(sum, a);
                wck = wadd(wck, xu_wsum(wadd(s, 1), a, load64(xu_slot(s) + 16)));
                i = i + 1;
            }
            xq_rel(ca, fr, i);
            xn_cq_add(me, sa, i);
            n = wadd(n, i);
        }
        if n == 0 {
            continue;
        }
        got = wadd(got, n);
        blk = wadd(blk, 1);
        let t = xn_blk_post(me, blk, 0, n);
        if t != 0 {
            xn_busy1(me, t0);
            let w = 0;
            while w < XU_FUEL fuel XU_FUEL {
                if xn_blk_wait(me, xu_pl()) == 1 {
                    break;
                }
                w = w + 1;
            }
            xn_blk_join(t);
            t0 = xn_busy0(me);
        } else {
            xu_fail(10, blk, 0);
        }
        // every shard's result for the block
        let deb = 0;
        let cre = 0;
        let cnt = 0;
        let k2 = 0;
        while k2 < xn_count(XnRole.Shard) && k2 < XN_SMAX fuel 16 {
            let r = xn_rid(XnRole.Shard, k2);
            if xn_user(r, 0) != blk {
                xu_fail(11, blk, k2);
            }
            deb = wadd(deb, xn_user(r, 1));
            cre = wadd(cre, xn_user(r, 2));
            cnt = wadd(cnt, xn_user(r, 3));
            k2 = k2 + 1;
        }
        if deb != sum || cre != sum || cnt != n {
            xu_fail(12, blk, n);
        }
        // every shard's write-set entries for the block, from its ring
        let w0 = xn_user(xn_rid(XnRole.Shard, 0), 7);
        let w1 = xn_user(xn_rid(XnRole.Shard, 1), 7);
        let g0 = xu_ws_take(me, cw0, sw0, w0);
        let c0 = xu_wck;
        let g1 = xu_ws_take(me, cw1, sw1, w1);
        let c1 = xu_wck;
        if wadd(g0, g1) != n || c0 != xn_user(xn_rid(XnRole.Shard, 0), 8) || c1 != xn_user(xn_rid(XnRole.Shard, 1), 8) || wadd(c0, c1) != wck {
            xu_fail(14, blk, wadd(g0, g1));
        }
        xu_wsn = wadd(xu_wsn, wadd(g0, g1));
        // the refs back to A
        let sent = 0;
        let w = 0;
        while sent < n && w < XU_FUEL fuel XU_FUEL {
            w = w + 1;
            let rf = xq_reserve(pl, n - sent);
            if rf == 0 {
                xq_wait_room(pl, n - sent, polls);
                continue;
            }
            let m = xq_free_n(rf);
            let i = 0;
            while i < m && i < XU_BMAX fuel 1024 {
                store64(xq_slot(pl, rf, i, 8), load64(xu_ref(wadd(sent, i))));
                i = i + 1;
            }
            xq_pub(pl, rf, i);
            xn_cq_add(me, sl, i);
            sent = wadd(sent, i);
        }
        // the block to Z
        let z = 0;
        let w2 = 0;
        while z == 0 && w2 < XU_FUEL fuel XU_FUEL {
            w2 = w2 + 1;
            let rz = xq_reserve(pz, 1);
            if rz == 0 {
                xq_wait_room(pz, 1, polls);
                continue;
            }
            let e = xq_slot(pz, rz, 0, 32);
            store64(e, blk);
            store64(e + 8, n);
            store64(e + 16, sum);
            xq_pub(pz, rz, 1);
            xn_cq_add(me, sz, 1);
            z = 1;
        }
        xn_busy1(me, t0);
    }
    xn_user_set(me, 0, blk);
    xn_user_set(me, 4, xu_err);
    xn_user_set(me, 7, xu_wsn);
    xn_stop(me);
    return xn_leave(me, 0);
}

// ---- S: phase A on its stripe, phase B the other shard's credits ----

// Send the nout credits for the other shard and an end mark; take the
// other's until its mark. The credits taken.
fn xu_xchg(me: XnMe, pd: XqP, cd: XqC, nout: u64, sp: u64, sc: u64) -> u64 {
    let sent = 0;
    let gotend = 0;
    let credit = 0;
    let recv = 0;
    let idle = 0;
    let it = 0;
    while (sent <= nout || gotend == 0) && it < XU_FUEL fuel XU_FUEL {
        it = it + 1;
        let prog = 0;
        if sent <= nout {
            let want = wadd(nout - sent, 1);
            if want > 64 {
                want = 64;
            }
            let fw = xq_reserve(pd, want);
            if fw != 0 {
                let k = xq_free_n(fw);
                let i = 0;
                while i < k && i < 64 fuel 64 {
                    let x = wadd(sent, i);
                    let dv = XU_MARK;
                    let av = nout;
                    if x < nout {
                        dv = xu_od[x % 1024];
                        av = xu_oa[x % 1024];
                    }
                    let es = xq_slot(pd, fw, i, 16);
                    store64(es, dv);
                    store64(es + 8, av);
                    i = i + 1;
                }
                xq_pub(pd, fw, k);
                xn_cq_add(me, sp, k);
                sent = wadd(sent, k);
                prog = 1;
            }
        }
        if gotend == 0 {
            let fq = xq_peek(cd, 64);
            if fq != 0 {
                let k = xq_full_n(fq);
                let i = 0;
                while i < k && gotend == 0 && i < 64 fuel 64 {
                    let e = xq_at(cd, fq, i, 16);
                    if load64(e) == XU_MARK {
                        gotend = 1;
                        if load64(e + 8) != recv {
                            xu_fail(20, recv, load64(e + 8));
                        }
                    } else {
                        credit = wadd(credit, load64(e + 8));
                        recv = wadd(recv, 1);
                    }
                    i = i + 1;
                }
                xq_rel(cd, fq, i);
                xn_cq_add(me, sc, i);
                prog = 1;
            }
        }
        if prog == 0 {
            idle = wadd(idle, 1);
            if idle > xn_polls(xq_role()) {
                xq_wait(cd, 0);
                idle = 0;
            } else {
                xo_pause();
            }
        }
    }
    return credit;
}

// The write-set entry of slot s (an amount a to account d), and its checksum.
@total fn xu_wsum(kk: u64, a: u64, d: u64) -> u64 {
    return xu_mix(kk ^ xu_mix(a ^ xu_mix(d)));
}

// Publish one write-set entry per record of this shard's stripe of the
// block on its ring to L (never full: it holds a block's worth, and L takes
// them all before the next block). The entries published; their checksum
// in xu_wck.
fn xu_ws_pub(me: XnMe, p: XqP, cs: u64, base: u64, n: u64, k: u64) -> u64 {
    let ck = 0;
    let sent = 0;
    let i = 0;
    let it = 0;
    while i < n && i < XU_BMAX && it < XU_FUEL fuel XU_FUEL {
        it = it + 1;
        let fw = xq_reserve(p, 64);
        if fw == 0 {
            xq_wait_room(p, 64, xn_polls(xq_role()));
            continue;
        }
        let m = xq_free_n(fw);
        let j = 0;
        while j < m && i < n && i < XU_BMAX && j < 64 fuel 1024 {
            if (i & 1) == k {
                let s = load64(xu_ref(wadd(base, i)));
                let e = xu_slot(s);
                let a = load64(e + 24);
                let d = load64(e + 16);
                let kk = wadd(s, 1);
                let w = xq_slot(p, fw, j, XU_SLE);
                store64(w, kk);
                store64(w + 8, a);
                store64(w + 16, 0);
                store64(w + 24, 0);
                store64(w + 32, 0);
                store64(w + 40, d);
                store64(w + 48, 0);
                store64(w + 56, 0);
                store64(w + 64, 0);
                ck = wadd(ck, xu_wsum(kk, a, d));
                j = j + 1;
            }
            i = i + 1;
        }
        xq_pub(p, fw, j);
        xn_cq_add(me, cs, j);
        sent = wadd(sent, j);
    }
    xu_wck = ck;
    return sent;
}

// L: take want write-set entries from shard ring c, checking each against
// its record slot. The entries taken; their checksum in xu_wck.
fn xu_ws_take(me: XnMe, c: XqC, cs: u64, want: u64) -> u64 {
    let ck = 0;
    let got = 0;
    let it = 0;
    while got < want && it < XU_FUEL fuel XU_FUEL {
        it = it + 1;
        let fq = xq_peek(c, wsub(want, got));
        if fq == 0 {
            xq_wait(c, xn_polls(xq_role()));
            continue;
        }
        let m = xq_full_n(fq);
        let j = 0;
        while j < m && j < XU_BMAX fuel 1024 {
            let w = xq_at(c, fq, j, XU_SLE);
            let kk = load64(w);
            let a = load64(w + 8);
            let d = load64(w + 40);
            let s = wsub(kk, 1);
            let e = xu_slot(s);
            if kk == 0 || load64(e + 24) != a || load64(e + 16) != d {
                xu_fail(13, kk, a);
            }
            ck = wadd(ck, xu_wsum(kk, a, d));
            j = j + 1;
        }
        xq_rel(c, fq, j);
        xn_cq_add(me, cs, j);
        got = wadd(got, j);
    }
    xu_wck = ck;
    return got;
}

// This role's polls before a wait sleeps, at most XN_PMAX.
@total fn xu_pl() -> u64 {
    let p = xn_polls(xq_role());
    if p > XN_PMAX {
        return XN_PMAX;
    }
    return p;
}

fn xu_shard(me: XnMe, k: u64) -> u64 {
    let ns = xn_count(XnRole.Shard);
    if ns != 2 {
        return xn_leave(me, 3);
    }
    let o = 1 - (k & 1);
    let b = xq_btok(xn_pool_bar(), 400);
    let pd = xq_prod(xn_dring(k, o), 401);
    let cd = xq_cons(xn_dring(o, k), 402);
    let sp = xn_cq(me, xn_dring(k, o), 1);
    let sc = xn_cq(me, xn_dring(o, k), 0);
    let pw = xq_prod(xn_wsring(k), 404);
    let sw = xn_cq(me, xn_wsring(k), 1);
    // page faults per block: none once the rings' pages were first touched
    xm_fault_warm(XU_WARM);
    let it = 0;
    while it < XU_FUEL fuel XU_FUEL {
        it = it + 1;
        let w = 0;
        while w < XU_FUEL fuel XU_FUEL {
            if xn_epoch_wait(me, xu_pl()) == 1 {
                break;
            }
            w = w + 1;
        }
        let t = xn_epoch_begin(me, 403);
        if t == 0 {
            break;
        }
        xm_fault_begin();
        let t0 = xn_busy0(me);
        let blk = xn_ep_block(t);
        let base = xn_ep_base(t);
        let n = xn_ep_n(t);
        let deb = 0;
        let cre = 0;
        let cnt = 0;
        let nout = 0;
        let i = 0;
        while i < n && i < XU_BMAX fuel 1024 {
            if (i & 1) == k {
                let s = load64(xu_ref(wadd(base, i)));
                let e = xu_slot(s);
                let sq = load64(e);
                let f = load64(e + 8);
                let d = load64(e + 16);
                let a = load64(e + 24);
                if load64(e + 32) != xu_chk(sq, f, d, a) {
                    xu_fail(21, blk, i);
                }
                deb = wadd(deb, a);
                cnt = wadd(cnt, 1);
                if (d & 1) == k {
                    cre = wadd(cre, a);
                } else if nout < 1024 {
                    xu_od[nout] = d;
                    xu_oa[nout] = a;
                    nout = wadd(nout, 1);
                }
            }
            i = i + 1;
        }
        let nws = xu_ws_pub(me, pw, sw, base, n, k);
        xn_user_set(me, 7, nws);
        xn_user_set(me, 8, xu_wck);
        if k == 1 && blk == xu_killb {
            xo_kill(xo_getpid(), 9);
        }
        let m = xn_phase_a(t, b);
        if m != 0 {
            let w2 = 0;
            while w2 < XU_FUEL fuel XU_FUEL {
                if xn_phase_wait(m, b, xu_pl()) == 1 {
                    break;
                }
                w2 = w2 + 1;
            }
        }
        cre = wadd(cre, xu_xchg(me, pd, cd, nout, sp, sc));
        xn_user_set(me, 0, blk);
        xn_user_set(me, 1, deb);
        xn_user_set(me, 2, cre);
        xn_user_set(me, 3, cnt);
        xn_user_set(me, 4, xu_err);
        xm_fault_end();
        xn_user_set(me, 5, xm_fault_bad());
        xn_user_set(me, 6, xm_fault_sum());
        if m != 0 {
            xn_epoch_end(m);
        }
        xn_busy1(me, t0);
    }
    return xn_leave(me, 0);
}

// ---- Z: blocks in order ----

fn xu_seal(me: XnMe) -> ! {
    let cz = xq_cons(xu_qz, 500);
    let sz = xn_cq(me, xu_qz, 0);
    let want = 1;
    let recs = 0;
    let sum = 0;
    let done = 0;
    let it = 0;
    while it < XU_FUEL fuel XU_FUEL {
        it = it + 1;
        let fr = xq_peek(cz, 64);
        if fr != 0 {
            let t0 = xn_busy0(me);
            let k = xq_full_n(fr);
            let i = 0;
            while i < k && i < 64 fuel 64 {
                let e = xq_at(cz, fr, i, 32);
                if load64(e) != want {
                    xu_fail(30, want, load64(e));
                }
                want = wadd(want, 1);
                recs = wadd(recs, load64(e + 8));
                sum = wadd(sum, load64(e + 16));
                i = i + 1;
            }
            xq_rel(cz, fr, i);
            xn_cq_add(me, sz, i);
            xn_busy1(me, t0);
        } else if done == 1 {
            break;
        } else if xn_stopped() != 0 {
            done = 1;
        } else {
            xq_wait(cz, 0);
        }
    }
    xn_user_set(me, 0, wsub(want, 1));
    xn_user_set(me, 1, recs);
    xn_user_set(me, 2, sum);
    xn_user_set(me, 4, xu_err);
    return xn_leave(me, 0);
}

// ---- the supervisor's side ----

fn xu_role(r: u64) -> u64 {
    let me = xn_me(600);
    let kind = xn_kind_of(r);
    if kind == XnRole.Front {
        return xu_front(me, xn_index_of(r));
    }
    if kind == XnRole.Adm {
        return xu_adm(me);
    }
    if kind == XnRole.Lead {
        return xu_lead(me);
    }
    if kind == XnRole.Shard {
        return xu_shard(me, xn_index_of(r));
    }
    if kind == XnRole.Seal {
        return xu_seal(me);
    }
    return xn_leave(me, 0);
}

@total fn xu_expect() -> u64 {
    let sum = 0;
    let f = 0;
    while f < XU_NF fuel 2 {
        let s = 1;
        while s <= xu_n && s < XU_MAXN fuel XU_MAXN {
            sum = wadd(sum, xu_amt(f, s));
            s = s + 1;
        }
        f = f + 1;
    }
    return sum;
}

// Exit status of the last xo_wait4: its code, 128 + signal when killed.
@total fn xu_st() -> u64 {
    let s = xo_wstat;
    if (s & 127) != 0 {
        return 128 + (s & 127);
    }
    return (s >> 8) & 255;
}

var xu_m_run: [u8; 24] = "xe_topo run records=";
var xu_m_kill: [u8; 24] = "xe_topo kill dead=";
var xu_m_tok: [u8; 24] = "xe_topo tokens halts=";

@total fn xu_lit(s: u64) -> u64 {
    let i = 0;
    while i < 24 fuel 24 {
        let c = 0;
        if s == 0 {
            c = xu_m_run[i];
        } else if s == 1 {
            c = xu_m_kill[i];
        } else {
            c = xu_m_tok[i];
        }
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

// A role step in the wrong process must halt: case 0 no role, 1 a shard
// posting L's block, 2 a front worker taking A's ring. Its exit status.
fn xu_wrong(c: u64) -> u64 {
    let pid = xo_fork();
    if pid == 0 {
        if c == 0 {
            let me = xn_me(700);
            xn_stop(me);
            return xo_exit(0);
        }
        if c == 1 {
            xq_set_role(xn_rid(XnRole.Shard, 0));
            let me = xn_me(701);
            let t = xn_blk_post(me, 1, 0, 1);
            if t != 0 {
                xn_blk_join(t);
            }
            return xo_exit(0);
        }
        xq_set_role(xn_rid(XnRole.Front, 0));
        let ca = xq_cons(xu_qa, 702);
        xq_avail(ca);
        return xo_exit(0);
    }
    if xo_bad(pid) == 1 {
        return 255;
    }
    xo_wait4(pid, 0);
    return xu_st();
}

// One topology run (in its own process, the supervisor): 0 when every
// check passed, XN_DEAD when a role died as asked (kill), else 1.
fn xu_run(kill: u64) -> u64 {
    let i = 0;
    while i < 32 && xu_spec[i] != 0 fuel 32 {
        xn_spec_put(i, xu_spec[i]);
        i = i + 1;
    }
    if xn_init() != 0 {
        return 1;
    }
    xu_killb = kill;
    xu_qf[0] = xq_new(4096, 64, xn_rid(XnRole.Front, 0), xn_rid(XnRole.Adm, 0), 0);
    xu_qf[1] = xq_new(4096, 64, xn_rid(XnRole.Front, 1), xn_rid(XnRole.Adm, 0), 0);
    xu_qa = xq_new(65536, 8, xn_rid(XnRole.Adm, 0), xn_rid(XnRole.Lead, 0), 0);
    xu_ql = xq_new(65536, 8, xn_rid(XnRole.Lead, 0), xn_rid(XnRole.Adm, 0), 0);
    xu_qz = xq_new(1024, 32, xn_rid(XnRole.Lead, 0), xn_rid(XnRole.Seal, 0), 0);
    if xn_pool(4096, 16, XQ_FLAT) != 0 || xn_pool_ws(XU_BMAX, XU_SLE) != 0 {
        return 1;
    }
    // the record slots and the block's refs: xe_mem.tl regions, which
    // every role attaches after its fork
    if xm_plan(XM_R_RING, XU_NSLOT * XU_REC, 2097152) != 0 || xm_plan(XM_R_RING + 1, 8 * XU_BMAX, 64) != 0 {
        return 1;
    }
    if xm_open(XO_HUGETLB | XO_POP) != 0 {
        return 1;
    }
    xu_slots = xm_at(XM_R_RING, XU_NSLOT * XU_REC);
    xu_refs = xm_at(XM_R_RING + 1, 8 * XU_BMAX);
    let r = xn_start();
    if r != 0 {
        return xu_role(r);
    }
    let st = xn_supervise(120000000000);
    let L = xn_rid(XnRole.Lead, 0);
    let Z = xn_rid(XnRole.Seal, 0);
    if kill != 0 {
        let gone = 0;
        let q = 1;
        while q <= xn_roles() && q < XN_RMAX fuel 64 {
            let p = xn_counter(q, XN_W_PID);
            if p != 0 && xo_bad(xo_kill(p, 0)) == 1 {
                gone = wadd(gone, 1);
            }
            q = q + 1;
        }
        xu_lit(1);
        put_num(xn_dead());
        put(' '); put('s'); put('t'); put('='); put_num(st);
        put(' '); put('g'); put('o'); put('n'); put('e'); put('='); put_num(gone);
        put('/'); put_num(xn_roles());
        put(10);
        flush();
        if st != XN_DEAD || xn_dead() != xn_rid(XnRole.Shard, 1) || gone != xn_roles() {
            return 1;
        }
        return XN_DEAD;
    }
    // a role step in the wrong process halts
    let h0 = xu_wrong(0);
    let h1 = xu_wrong(1);
    let h2 = xu_wrong(2);
    let want = xu_expect();
    let errs = 0;
    let q = 1;
    while q <= xn_roles() && q < XN_RMAX fuel 64 {
        errs = wadd(errs, xn_user(q, 4));
        q = q + 1;
    }
    let fbad = 0;
    let fsum = 0;
    let s = 0;
    while s < xn_count(XnRole.Shard) && s < XN_SMAX fuel 16 {
        fbad = wadd(fbad, xn_user(xn_rid(XnRole.Shard, s), 5));
        fsum = wadd(fsum, xn_user(xn_rid(XnRole.Shard, s), 6));
        s = s + 1;
    }
    let recs = xn_user(Z, 1);
    let wall = wsub(xn_counter(L, XN_W_T1), xn_counter(L, XN_W_T0));
    xn_prof();
    xu_lit(0);
    put_num(recs);
    put(' '); put('b'); put('l'); put('o'); put('c'); put('k'); put('s'); put('='); put_num(xn_user(Z, 0));
    put(' '); put('m'); put('s'); put('='); put_num(wall / 1000000);
    if wall > 0 {
        put(' '); put('k'); put('r'); put('e'); put('c'); put('_'); put('s'); put('='); put_num(wmul(recs, 1000000) / wall);
    }
    put(' '); put('s'); put('u'); put('m'); put('_'); put('o'); put('k'); put('=');
    if xn_user(Z, 2) == want {
        put('1');
    } else {
        put('0');
    }
    put(' '); put('e'); put('r'); put('r'); put('='); put_num(errs);
    put(' '); put('f'); put('o'); put('l'); put('d'); put('e'); put('d'); put('='); put_num(xn_is_folded());
    put(' '); put('w'); put('s'); put('='); put_num(xn_user(L, 7));
    put(' '); put('c'); put('r'); put('o'); put('s'); put('s'); put('='); put_num(xn_cross(xn_rid(XnRole.Front, 0), L));
    put(' '); put('s'); put('h'); put('a'); put('r'); put('d'); put('_'); put('f'); put('a'); put('u'); put('l'); put('t'); put('s'); put('='); put_num(fsum);
    put(' '); put('f'); put('a'); put('u'); put('l'); put('t'); put('y'); put('_'); put('b'); put('l'); put('o'); put('c'); put('k'); put('s'); put('='); put_num(fbad);
    put(' '); put('s'); put('t'); put('='); put_num(st);
    put(10);
    xu_lit(2);
    put_num(h0); put(','); put_num(h1); put(','); put_num(h2);
    put(10);
    flush();
    if st != 0 || errs != 0 || recs != wmul(xu_n, XU_NF) || xn_user(L, 7) != recs || xn_user(Z, 2) != want || xn_user(Z, 0) != xn_user(L, 0) {
        return 1;
    }
    if h0 != XN_HALT || h1 != XN_HALT || h2 != XQ_HALT || fbad != 0 {
        return 1;
    }
    return 0;
}

@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte xu_arg; its length") fn xu_argv(i: u64) -> u64 {
    return argv(i, xu_arg, 0, 60);
}

fn xu_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = xu_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 60 fuel 60 {
        let c = xu_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000000 {
            v = v * 10 + (c - '0');
        }
        j = j + 1;
    }
    return v;
}

// Run part kill (0: the full run) in a process of its own: its exit status.
fn xu_part(kill: u64) -> u64 {
    let pid = xo_fork();
    if pid == 0 {
        return xn_exit(xu_run(kill));
    }
    if xo_bad(pid) == 1 {
        return 255;
    }
    xo_wait4(pid, 0);
    return xu_st();
}

fn main() -> u64 {
    xu_n = xu_num(1, 500000);
    let kb = xu_num(2, 3);
    if xu_n < 1 || xu_n > 100000000 || kb < 1 {
        return 2;
    }
    let a = xu_part(0);
    let b = xu_part(kb);
    if a != 0 || b != XN_DEAD {
        put('F'); put('A'); put('I'); put('L'); put(' '); put_num(a); put(' '); put_num(b); put(10);
        flush();
        return 1;
    }
    return 0;
}
