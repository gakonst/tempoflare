// Exact enumeration of the closed outcomes of src-tl/proto/dkg.tl (full DKG,
// reshare 0) that its invariants can tell apart, for sizes BFS cannot finish
// (n = 7, f = 2). Build:
//   tlc build0 src-tl/rt.tl src-tl/proto/dkg.tl src-tl/proto/mc.tl
//              src-tl/proto/mc_hooks.tl src-tl/drivers/proto_dkg_enum.tl
// (mc.tl is used only by the BFS cross-check.)
//
// Why it is exact, for the protocol and the mutants enumerated here (0, 1, 2,
// 4, 7; the others change what deliveries, acks, restarts or chain states
// can do and stay with the BFS at n = 4):
//  - codes 5 and 9 hold on every state: an honest player receives at most one
//    dealing per dealer (deliver/bsend need rcv = 0, restart replays the
//    journal, so rcv never returns to 0), and dk_st = 3 needs mutant 14;
//  - every other check reads only the closed outcome: which logs are usable
//    (on chain, at least t acks), the first t of them in dealer order, their
//    ack and reveal masks, and the shares of the players in each selected
//    ack mask. A player in a selected mask holds a share valid for the
//    log's commitment (an honest one acked exactly that commitment; dk_post
//    forgets shares outside the mask), so it never fails code 3;
//  - logs reach the chain independently (cmode 1 only delays an honest log
//    until its dealer leads, which may happen any time before close, or
//    never), deliveries and bsends can give any honest player the dealing a
//    mask needs, and byzantine players ack freely, so every dealer can post
//    any ack mask: honest dealers with commitment 0, byzantine ones with 0
//    or 1, which differ only by label (dk_ack_ok compares the label,
//    dk_shares_ok compares rcv with com + 1, nothing else reads it), so 0 is
//    enumerated;
//  - a log that is absent, off chain or unusable is never selected and is not
//    counted by code 8 (which counts usable logs), so those are one case;
//  - selection takes the first t usable logs in dealer order, so dealers
//    after the t-th selected one cannot change the outcome.
// The enumerator walks the dealers in order. Each one is absent, or posts one
// usable ack mask. At t selected logs, or after the last dealer, it closes
// with the model's own dk_close and runs its proto_check. Each configuration
// is explored once without hashing: no omission, constant memory.
//
// Modes: argv[1] = 'g' (gate): n = 4, f = 1, byzantine index 3 and 0: the
// protocol holds and mutants 1, 2, 4 and 7 are caught. 'b': as 'g', plus the
// unreduced BFS (mc.tl) of every one of those runs, requiring the same
// verdict and the BFS's first violation code among the enumerator's codes.
// 'o' n f byzmask mutant [part parts]: one run, split by the choices of
// dealers 0 and 1 into parts (add the lines of parts 0..parts-1). Prints
// "dkgenum n f byz mutant part parts outcomes N ok N fail N codes c0 .. c9",
// then the first configuration of each violating code. Exit 0 iff the run
// holds (o) or every expectation is met (g, b).

const EN_OMAX = 128;

var en_tally: [u64; 10];
var en_shown: [u64; 10];
var en_total: u64;
var en_ok: u64;
var en_fail: u64;
var en_part: u64;
var en_parts: u64;
var en_opt: [u64; 896];
var en_nopt: [u64; 7];
var en_muts: [u64; 5];

// Dealer d posts its log with ack mask mask on chain: the honest players in
// it hold a dealing of commitment 0 (byzantine players' shares are never
// read).
@pre(d < 7) fn en_set(d: u64, mask: u64) -> u64 {
    let p = 0;
    while p < dk_n fuel DK_NMAX {
        if (mask >> p) & 1 == 1 {
            dk_rcv[d * DK_NMAX + p] = 1;
        }
        p = p + 1;
    }
    dk_post(d, 0, mask, 2);
    return 0;
}

@pre(d < 7) fn en_clear(d: u64) -> u64 {
    let p = 0;
    while p < dk_n fuel DK_NMAX {
        dk_rcv[d * DK_NMAX + p] = 0;
        dk_ackd[d * DK_NMAX + p] = 0;
        p = p + 1;
    }
    dk_st[d] = 0;
    dk_com[d] = 0;
    dk_amask[d] = 0;
    dk_rmask[d] = 0;
    return 0;
}

// The usable ack masks of each dealer.
fn en_options() -> u64 {
    let d = 0;
    while d < dk_n fuel DK_NMAX {
        let k = 0;
        let m = 0;
        while m < dk_m fuel 128 {
            en_set(d, m);
            if dk_usable(d) == 1 && k < EN_OMAX {
                en_opt[d * EN_OMAX + k] = m;
                k = k + 1;
            }
            en_clear(d);
            m = m + 1;
        }
        en_nopt[d] = k;
        d = d + 1;
    }
    return 0;
}

fn en_put_cfg() -> u64 {
    put_word(0x203a676663202020);
    let d = 0;
    while d < dk_n fuel DK_NMAX {
        put('d');
        put_num(d);
        put('=');
        if dk_st[d] == 2 {
            put_num(dk_amask[d]);
        } else {
            put('-');
        }
        put(' ');
        d = d + 1;
    }
    put_word(0x3d6c657320);
    put_num(dk_out_sel);
    put('\n');
    return 0;
}

// Close the current configuration, check it, and undo the close.
fn en_leaf() -> u64 {
    dk_close();
    let c = proto_check();
    if c >= 10 {
        rt_fatal(70);
        return 0;
    }
    en_total = wadd(en_total, 1);
    if dk_out_ok == 1 {
        en_ok = wadd(en_ok, 1);
    } else {
        en_fail = wadd(en_fail, 1);
    }
    en_tally[c] = wadd(en_tally[c], 1);
    if c != 0 && en_shown[c] == 0 {
        en_shown[c] = 1;
        put_word(0x2065646f63202020);
        put_num(c);
        put('\n');
        en_put_cfg();
    }
    dk_closed = 0;
    dk_out_ok = 0;
    dk_out_sel = 0;
    let p = 0;
    while p < DK_NMAX fuel DK_NMAX {
        dk_fdone[p] = 0;
        dk_fok[p] = 0;
        dk_fsel[p] = 0;
        p = p + 1;
    }
    return 0;
}

// Walk dealers d.. with k logs selected so far; code numbers the choices of
// dealers 0 and 1 (part = code % parts). Each level walks the next dealer,
// so dep (DK_NMAX + 1 at the top) never runs out.
@rec(8) fn en_walk(dep: u64, d: u64, k: u64, code: u64) -> u64 {
    if dep == 0 || en_parts == 0 {
        rt_fatal(70);
        return 0;
    }
    if k == dk_required() || d == dk_n {
        if code % en_parts == en_part {
            en_leaf();
        }
        return 0;
    }
    if d == 2 && code % en_parts != en_part {
        return 0;
    }
    if d >= DK_NMAX {
        rt_fatal(70);
        return 0;
    }
    let no = en_nopt[d];
    if no >= 129 {
        rt_fatal(70);
        return 0;
    }
    let nc = no + 1;
    let ch = 0;
    while ch < nc fuel 129 {
        let ncode = code;
        if d < 2 {
            ncode = wadd(wmul(code, 129), ch);
        }
        if ch == 0 {
            en_walk(dep - 1, d + 1, k, ncode);
        } else {
            en_set(d, en_opt[d * EN_OMAX + ch - 1]);
            en_walk(dep - 1, d + 1, wadd(k, 1), ncode);
            en_clear(d);
        }
        ch = ch + 1;
    }
    return 0;
}

// One enumeration; returns the number of violating outcomes.
fn en_run(n: u64, f: u64, byzm: u64, mutant: u64, part: u64, parts: u64) -> u64 {
    if parts == 0 || part >= parts {
        rt_fatal(70);
        return 1;
    }
    dk_setup(mutant, byzm, n, f, 0, 0);
    proto_reset();
    en_part = part;
    en_parts = parts;
    en_total = 0;
    en_ok = 0;
    en_fail = 0;
    let i = 0;
    while i < 10 fuel 10 {
        en_tally[i] = 0;
        en_shown[i] = 0;
        i = i + 1;
    }
    en_options();
    en_walk(DK_NMAX + 1, 0, 0, 0);
    put_word(0x6d756e65676b64);
    put(' ');
    put_num(n);
    put(' ');
    put_num(f);
    put(' ');
    put_num(byzm);
    put(' ');
    put_num(mutant);
    put(' ');
    put_num(part);
    put(' ');
    put_num(parts);
    put_word(0x656d6f6374756f20);
    put_word(0x2073);
    put_num(en_total);
    put_word(0x20206b6f20);
    put_num(en_ok);
    put_word(0x206c69616620);
    put_num(en_fail);
    put_word(0x207365646f6320);
    let bad = 0;
    i = 0;
    while i < 10 fuel 10 {
        put_num(en_tally[i]);
        put(' ');
        if i != 0 {
            bad = wadd(bad, en_tally[i]);
        }
        i = i + 1;
    }
    put('\n');
    flush();
    return bad;
}

fn main() -> u64 {
    let mode = 'g';
    if argc() > 1 {
        sys_argv_raw(1);
        mode = sys_arg[0];
    }
    if mode == 'o' {
        let bad = en_run(mc_arg(2, 7), mc_arg(3, 2), mc_arg(4, 96), mc_arg(5, 0), mc_arg(6, 0), mc_arg(7, 1));
        if bad != 0 {
            return 1;
        }
        return 0;
    }
    en_muts[0] = 0;
    en_muts[1] = 1;
    en_muts[2] = 2;
    en_muts[3] = 4;
    en_muts[4] = 7;
    let fails = 0;
    let b = 0;
    while b < 2 fuel 2 {
        let byzm = 8;
        if b == 1 {
            byzm = 1;
        }
        let j = 0;
        while j < 5 fuel 5 {
            let m = en_muts[j];
            let bad = en_run(4, 1, byzm, m, 0, 1);
            let want = 1;
            if m == 0 {
                want = 0;
            }
            let got = 0;
            if bad != 0 {
                got = 1;
            }
            if got != want {
                fails = wadd(fails, 1);
                put_word(0x4843544d5349204d);
                put('\n');
            }
            if mode == 'b' {
                let i = 0;
                while i < 10 fuel 10 {
                    en_shown[i] = en_tally[i];
                    i = i + 1;
                }
                dk_setup(m, byzm, 4, 1, 0, 0);
                let v = mc_run(16777216);
                put_word(0x2073666220202020);
                put_num(mc_n);
                put(' ');
                put_num(mc_code);
                if mc_truncated == 1 {
                    put_word(0x434e55525420);
                    fails = wadd(fails, 1);
                }
                put('\n');
                if v != got || (v == 1 && (mc_code >= 10 || en_shown[mc_code] == 0)) {
                    fails = wadd(fails, 1);
                    put_word(0x4843544d5349204d);
                    put('\n');
                }
                flush();
            }
            j = j + 1;
        }
        b = b + 1;
    }
    put_word(0x6d756e65676b64);
    put_word(0x2073726f72726520);
    put_num(fails);
    put('\n');
    flush();
    if fails != 0 {
        return 1;
    }
    return 0;
}
