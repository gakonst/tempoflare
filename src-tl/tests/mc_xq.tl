// mc_xq: the xe engine's cross-core handoffs (src-tl/xe/xe_ring.tl, run
// instrumented by tests/conc/inst.pl) under the model checker
// (src-tl/tests/mc.tl). Every schedule up to PB preemptions:
//
//   mc_xq pair N CAP POLLS OPT B PB RUNS TOUT   a producer and a consumer
//       pass N entries of 8 bytes (batches of at most B) through a CAP-entry
//       ring: every entry read holds its sequence number (check 1), the
//       entries are data (races), the ring's words have one writer each,
//       and with TOUT 0 no futex wait times out, so a lost wake deadlocks.
//   mc_xq bar P G KIND STEP PB RUNS TOUT   P participants pass G
//       generations of a barrier (KIND 0 flat, 1 central; STEP 1 waits with
//       xq_bstep): each writes its slot of a data array, passes the
//       barrier, reads every slot (check 2: all at this generation), and
//       passes it again before the next write.
//   mc_xq arena N SIZE LEN PB RUNS TOUT   a byte arena of SIZE bytes with a
//       record ring: the producer reserves LEN bytes (xq_aput, padding at
//       the arena's end), writes the record's first and last words,
//       publishes the offset in the ring; the consumer reads them (check
//       3) and releases them (xq_arel).

var mx_mode: u64;
var mx_n: u64;
var mx_cap: u64;
var mx_polls: u64;
var mx_opt: u64;
var mx_b: u64;
var mx_kind: u64;
var mx_step: u64;
var mx_len: u64;
var mx_q: u64;
var mx_a: u64;
var mx_chk: u64;
var mx_arg: [u8; 16];

@trusted("mc harness: registers the header page of region q (4096 bytes, xq_reg) as synchronization words and its counters as quiet") fn mx_reg_hdr(q: u64) -> u64 {
    let b = xq_reg(q);
    mc_shared(b, 4096);
    mc_quiet(b + XQ_CWAITS, 16);
    mc_quiet(b + XQ_PWAITS, 16);
    mc_quiet(b + XQ_PWAKES, 8);
    mc_quiet(b + XQ_CWAKES, 8);
    mc_quiet(b + XQ_KIND, 64);
    return b;
}

@trusted("mc harness: the run root's setup with the real xe_ring code") fn mch_setup() -> u64 {
    xq_roleinit();
    if mx_mode == 'p' {
        mx_q = xq_new(mx_cap, 8, 1, 2, mx_opt);
        if mx_q == XQ_NONE {
            exit(96);
        }
        let b = mx_reg_hdr(mx_q);
        mc_data(b + XQ_HDR, mx_cap * 8);
    } else if mx_mode == 'b' {
        mx_q = xq_bnew(mx_n, 10, mx_kind);
        if mx_q == XQ_NONE {
            exit(96);
        }
        let b = xq_reg(mx_q);
        mc_shared(b, 4096);
        let i = 0;
        while i < mx_n && i < 16 fuel 16 {
            mc_quiet(b + XQ_BP + 128 * i + 16, 24);
            i = i + 1;
        }
        mx_chk = xo_map(4096, XO_POP);
        mc_data(mx_chk, 4096);
    } else if mx_mode == 'a' {
        mx_q = xq_new(4, 8, 1, 2, 0);
        mx_a = xq_anew(mx_cap, 1, 2, 0);
        if mx_q == XQ_NONE || mx_a == XQ_NONE {
            exit(96);
        }
        let b = mx_reg_hdr(mx_q);
        mc_data(b + XQ_HDR, 32);
        let ab = mx_reg_hdr(mx_a);
        mc_data(ab + XQ_HDR, mx_cap);
    }
    return 0;
}

@trusted("mc harness") fn mch_np() -> u64 {
    if mx_mode == 'b' {
        return mx_n;
    }
    return 2;
}

@trusted("mc harness: the producer of the pair, on the real xe_ring code") fn mx_produce() -> u64 {
    xq_set_role(1);
    let p = xq_prod(mx_q, 5);
    let s = 0;
    let it = 0;
    while s < mx_n && it < 100000 fuel 100000 {
        it = it + 1;
        let want = mx_b;
        if want > mx_n - s {
            want = mx_n - s;
        }
        let f = xq_reserve(p, want);
        if f == 0 {
            xq_wait_room(p, want, mx_polls);
            continue;
        }
        let k = xq_free_n(f);
        let i = 0;
        while i < k && i < 4096 fuel 4096 {
            mc_hst(xq_slot(p, f, i, 8), s + i + 1);
            i = i + 1;
        }
        xq_pub(p, f, k);
        s = s + k;
    }
    return 0;
}

@trusted("mc harness: the consumer of the pair, on the real xe_ring code") fn mx_consume() -> u64 {
    xq_set_role(2);
    let c = xq_cons(mx_q, 6);
    let s = 0;
    let it = 0;
    while s < mx_n && it < 100000 fuel 100000 {
        it = it + 1;
        if xq_wait(c, mx_polls) == 0 {
            continue;
        }
        let f = xq_peek(c, mx_b);
        if f == 0 {
            continue;
        }
        let k = xq_full_n(f);
        let i = 0;
        while i < k && i < 4096 fuel 4096 {
            let v = mc_hld(xq_at(c, f, i, 8));
            if v != s + i + 1 {
                mc_fail(1, s + i + 1, v);
            }
            i = i + 1;
        }
        xq_rel(c, f, k);
        s = s + k;
    }
    mc_result(s);
    return 0;
}

@trusted("mc harness: barrier participant i on the real xe_ring code; its slot of the 4096-byte data page at mx_chk") fn mx_bar(i: u64) -> u64 {
    xq_set_role(10 + i);
    let t = xq_btok(mx_q, 7);
    let k = 1;
    while k <= mx_cap && k < 1000 fuel 1000 {
        mc_hst(mx_chk + 128 * i, k);
        let r = 0;
        while r < 2 fuel 2 {
            if mx_step == 1 {
                let g = xq_barrive(t);
                let st = 0;
                while xq_bstep(t, g, mx_polls) == 0 && st < 100000 fuel 100000 {
                    st = st + 1;
                }
            } else {
                xq_bar(t, mx_polls);
            }
            if r == 0 {
                let j = 0;
                while j < mx_n && j < 16 fuel 16 {
                    let v = mc_hld(mx_chk + 128 * j);
                    if v != k {
                        mc_fail(2, j, v);
                    }
                    j = j + 1;
                }
            }
            r = r + 1;
        }
        k = k + 1;
    }
    mc_result(k);
    return 0;
}

@trusted("mc harness: the arena's producer: LEN bytes per record, their offset through the record ring") fn mx_aprod() -> u64 {
    xq_set_role(1);
    let p = xq_prod(mx_q, 5);
    let ap = xq_prod(mx_a, 5);
    let s = 0;
    let it = 0;
    while s < mx_n && it < 100000 fuel 100000 {
        it = it + 1;
        let off = xq_aput(ap, mx_len);
        if off == XQ_NONE {
            xq_await(ap, mx_len, mx_polls);
            continue;
        }
        let f = xq_reserve(p, 1);
        if f == 0 {
            xq_wait_room(p, 1, mx_polls);
            continue;
        }
        // the record's first and last words (the arena's ends and its
        // padding are what can go wrong; the words between are alike)
        let w = xq_aw(ap, off, mx_len);
        mc_hst(w, wmul(s, 1000));
        mc_hst(w + mx_len - 8, wadd(wmul(s, 1000), 1));
        mc_hst(xq_slot(p, f, 0, 8), off);
        xq_pub(p, f, 1);
        s = s + 1;
    }
    return 0;
}

@trusted("mc harness: the arena's consumer") fn mx_acons() -> u64 {
    xq_set_role(2);
    let c = xq_cons(mx_q, 6);
    let s = 0;
    let it = 0;
    while s < mx_n && it < 100000 fuel 100000 {
        it = it + 1;
        if xq_wait(c, mx_polls) == 0 {
            continue;
        }
        let f = xq_peek(c, 1);
        if f == 0 {
            continue;
        }
        let off = mc_hld(xq_at(c, f, 0, 8));
        let r = xq_ar(mx_a, off, mx_len);
        if mc_hld(r) != wmul(s, 1000) {
            mc_fail(3, s, 0);
        }
        if mc_hld(r + mx_len - 8) != wadd(wmul(s, 1000), 1) {
            mc_fail(3, s, 1);
        }
        xq_arel(xq_cons(mx_a, 6), off + mx_len);
        xq_rel(c, f, 1);
        s = s + 1;
    }
    mc_result(s);
    return 0;
}

@trusted("mc harness") fn mch_proc(p: u64) -> u64 {
    if mx_mode == 'p' {
        if p == 0 {
            return mx_produce();
        }
        return mx_consume();
    }
    if mx_mode == 'a' {
        if p == 0 {
            return mx_aprod();
        }
        return mx_acons();
    }
    return mx_bar(p);
}

@trusted("the argv intrinsic: at most 12 bytes of argument 1 into the 16-byte mx_arg; its length") fn mx_argv1() -> u64 {
    return argv(1, mx_arg, 0, 12);
}

fn main() -> u64 {
    if argc() < 2 || mx_argv1() == 0 {
        return 2;
    }
    mx_mode = mx_arg[0];
    let pb = 2;
    let runs = 1000000;
    let tout = 0;
    if mx_mode == 'p' {
        mx_n = mv_argnum(2, 3);
        mx_cap = mv_argnum(3, 2);
        mx_polls = mv_argnum(4, 0);
        mx_opt = mv_argnum(5, 0);
        mx_b = mv_argnum(6, 1);
        pb = mv_argnum(7, 2);
        runs = mv_argnum(8, 1000000);
        tout = mv_argnum(9, 0);
        xq_set_canary(mv_argnum(10, 0));
    } else if mx_mode == 'b' {
        mx_n = mv_argnum(2, 2);
        mx_cap = mv_argnum(3, 2);
        mx_kind = mv_argnum(4, 0);
        mx_step = mv_argnum(5, 0);
        pb = mv_argnum(6, 2);
        runs = mv_argnum(7, 1000000);
        tout = mv_argnum(8, 0);
        xq_set_canary(mv_argnum(9, 0));
    } else if mx_mode == 'a' {
        mx_n = mv_argnum(2, 3);
        mx_cap = mv_argnum(3, 4096);
        mx_len = mv_argnum(4, 1536);
        if mx_len < 16 || mx_len > 4096 || (mx_len & 7) != 0 {
            return 2;
        }
        pb = mv_argnum(5, 2);
        runs = mv_argnum(6, 1000000);
        tout = mv_argnum(7, 0);
        xq_set_canary(mv_argnum(8, 0));
    } else {
        return 2;
    }
    if mx_b == 0 {
        mx_b = 1;
    }
    if runs == 0 {
        runs = 1000000;
    }
    mc_set_shard(mv_argnum(18, 0), mv_argnum(19, 1));
    let r = mc_explore(pb, runs, tout, 1);
    if mv_argnum(20, 0) == 1 {
        mc_dump_cov(2);
    }
    return r;
}
