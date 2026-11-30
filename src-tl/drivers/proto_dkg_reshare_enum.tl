// Exhaustive enumeration of the closed states of src-tl/proto/dkg_reshare.tl
// that its invariants can tell apart, for the sizes BFS cannot finish (n = 7,
// differing old/new player sets). Build:
//   tlc build0 src-tl/rt.tl src-tl/proto/dkg_reshare.tl src-tl/proto/mc.tl
//              src-tl/drivers/proto_dkg_reshare_enum.tl -o rs_enum
//
// Why it is exact. Every check in proto_check reads only the closed outcome:
// the selected logs (commitment, ack mask, reveal mask), the shares the
// players in each selected log's ack mask hold, and Output.revealed. In the
// automaton:
//  - logs are posted independently, so a close can see any combination of
//    posted logs;
//  - a player in an ack mask holds that log's share (it acked it), and a share
//    outside the mask is never read (rs_post forgets it). So deliver/bsend
//    order is irrelevant: honest dealer d can post any ack mask that contains
//    its own player (self-delivery), and a byzantine dealer any mask of
//    players that accept commitment c;
//  - a log that is absent or unusable is never selected, so the two are one
//    case. Of each byzantine dealer's commitments only 0 and 2 are enumerated:
//    1 differs from 0 only by its label;
//  - selection takes the first req usable logs in dealer order, so a dealer
//    after the req-th selected one cannot change the outcome.
// The enumerator walks the dealers in order. Each one is absent, or posts one
// usable (commitment, mask). At req selected logs, or after the last dealer,
// it closes with the model's own rs_close and runs proto_check. It counts the
// result codes and prints the first configuration of each code. Each enumerated
// configuration is one closed outcome, explored without hashing, so nothing is
// omitted (an omission bound of 0) and memory stays constant.
// tests/n4 (no arguments) checks the reduction at n = 4 against the
// unreduced BFS (drivers/proto_dkg_reshare_mc.tl): the protocol holds, the
// leak (code 8) appears with dealer 0 previously revealed, revealed' (code 9)
// holds, the async bound reaches exactly 2f, and every mutant 1..8 is caught.
// One run: rs_enum one <no> <fo> <nn> <fn> <byzd> <byzp> <prevrev> <flags>
//   <mutant> [part parts] (flags as proto_dkg_reshare_mc; 8 = count code 7
//   as cov over instead of checking it). The work splits by the choices of
//   dealers 0 and 1: run parts 0..parts-1 and add the lines.
// Exit status of one run: 0 when every closed outcome passes, else 1.

const EN_OMAX = 512;

var en_tally: [u64; 10];
var en_first: [u64; 10];
var en_total: u64;
var en_part: u64;
var en_parts: u64;
var en_k0: u64;
var en_opt_c: [u64; 3584];
var en_opt_m: [u64; 3584];
var en_nopt: [u64; 7];
var en_flags: u64;

// Dealer d posts (c, mask): the players in mask hold its share.
@pre(d < 7 && c < 3) fn en_set(d: u64, c: u64, mask: u64) -> u64 {
    let p = 0;
    while p < rs_nn fuel RS_NMAX {
        if (mask >> p) & 1 == 1 {
            rs_rcv[d * RS_NMAX + p] = c + 1;
        }
        p = p + 1;
    }
    rs_post(d, c, mask);
    return 0;
}

@pre(d < 7) fn en_clear(d: u64) -> u64 {
    let p = 0;
    while p < rs_nn fuel RS_NMAX {
        rs_rcv[d * RS_NMAX + p] = 0;
        p = p + 1;
    }
    rs_posted[d] = 0;
    rs_com[d] = 0;
    rs_amask[d] = 0;
    rs_rmask[d] = 0;
    return 0;
}

// Is (c, mask) a usable log dealer d can post?
@pre(d < 7 && c < 3) fn en_valid(d: u64, c: u64, mask: u64) -> u64 {
    if rs_bd(d) == 0 && d < rs_nn && rs_bp(d) == 0 && (mask >> d) & 1 == 0 {
        return 0;
    }
    let p = 0;
    while p < rs_nn fuel RS_NMAX {
        if (mask >> p) & 1 == 1 && rs_bp(p) == 0 {
            if rs_checks_const() == 1 && rs_const_ok(d, c) == 0 {
                return 0;
            }
        }
        p = p + 1;
    }
    en_set(d, c, mask);
    let u = rs_usable(d);
    en_clear(d);
    return u;
}

fn en_options() -> u64 {
    let d = 0;
    while d < rs_no fuel RS_NMAX {
        let n = 0;
        let c = 0;
        while c < 3 fuel 3 {
            let take = 0;
            if c == 0 {
                take = 1;
            }
            if c == 2 && rs_bd(d) == 1 {
                take = 1;
            }
            if take == 1 {
                let m = 0;
                while m < rs_mn fuel 128 {
                    if en_valid(d, c, m) == 1 && n < EN_OMAX {
                        en_opt_c[d * EN_OMAX + n] = c;
                        en_opt_m[d * EN_OMAX + n] = m;
                        n = n + 1;
                    }
                    m = m + 1;
                }
            }
            c = c + 1;
        }
        en_nopt[d] = n;
        d = d + 1;
    }
    return 0;
}

fn en_put_cfg() -> u64 {
    let d = 0;
    while d < rs_no fuel RS_NMAX {
        put(' ');
        if rs_posted[d] == 1 {
            put_num(d);
            put(':');
            put_num(rs_com[d]);
            put('/');
            put_num(rs_amask[d]);
        } else {
            put_num(d);
            put(':');
            put('-');
        }
        d = d + 1;
    }
    return 0;
}

fn en_eval() -> u64 {
    rs_closed = 0;
    rs_out_ok = 0;
    rs_out_sel = 0;
    rs_out_rev = 0;
    let p = 0;
    while p < RS_NMAX fuel RS_NMAX {
        rs_fdone[p] = 0;
        rs_fok[p] = 0;
        rs_fsel[p] = 0;
        p = p + 1;
    }
    let leak0 = rs_cov_leak;
    rs_close();
    let c = proto_check();
    if c >= 10 {
        rt_fatal(70);
        return 0;
    }
    en_tally[c] = wadd(en_tally[c], 1);
    en_total = wadd(en_total, 1);
    let ex = c;
    if c == 0 && rs_cov_leak > leak0 {
        // First leak seen with code 8 unchecked: print it under code 8.
        ex = 8;
    }
    if ex != 0 && en_first[ex] == 0 {
        en_first[ex] = 1;
        put_word(0x207865202020);
        put_num(ex);
        put_word(0x203a676663);
        en_put_cfg();
        put_word(0x6c6573203e2d20);
        put(' ');
        put_num(rs_out_sel);
        put_word(0x2076657220);
        put_num(rs_out_rev);
        put('\n');
    }
    return 0;
}

// Each level walks the next dealer, so dep (RS_NMAX + 1 at the top) never
// runs out.
@rec(8) fn en(dep: u64, d: u64, nsel: u64) -> u64 {
    if dep == 0 || en_parts == 0 {
        rt_fatal(70);
        return 0;
    }
    if nsel == rs_req || d == rs_no {
        en_eval();
        return 0;
    }
    if d >= RS_NMAX {
        rt_fatal(70);
        return 0;
    }
    let no = en_nopt[d];
    if no > EN_OMAX {
        rt_fatal(70);
        return 0;
    }
    let k = 0;
    // k = 0: absent; k = 1..nopt: option k - 1.
    while k <= no fuel 513 {
        let go = 1;
        if d == 0 {
            en_k0 = k;
        }
        if d == 1 && wadd(wmul(en_k0, 513), k) % en_parts != en_part {
            go = 0;
        }
        if d == 0 && rs_no == 1 && k % en_parts != en_part {
            go = 0;
        }
        if go == 1 {
            if k == 0 {
                en(dep - 1, d + 1, nsel);
            } else {
                let oc = en_opt_c[d * EN_OMAX + k - 1];
                if oc >= 3 {
                    rt_fatal(70);
                    return 0;
                }
                en_set(d, oc, en_opt_m[d * EN_OMAX + k - 1]);
                en(dep - 1, d + 1, wadd(nsel, 1));
                en_clear(d);
            }
        }
        k = k + 1;
    }
    return 0;
}

// enum mutant <k> closes <n> no <no> nn <nn> byzd <m> byzp <m> prevrev <m>
//   flags <f> part <p> of <q> codes <c0> <c1> .. <c9> cov ok .. byzsel ..
//   rev .. known .. leak .. maxrev .. maxknown .. over ..
fn en_run(mutant: u64, no: u64, fo: u64, nn: u64, fnn: u64, byzd: u64, byzp: u64, prevrev: u64, flags: u64) -> u64 {
    rs_setup(mutant, no, fo, nn, fnn, byzd, byzp, prevrev, flags);
    proto_reset();
    let d = 0;
    while d < RS_NMAX fuel RS_NMAX {
        en_clear(d);
        d = d + 1;
    }
    let i = 0;
    while i < 10 fuel 10 {
        en_tally[i] = 0;
        en_first[i] = 0;
        i = i + 1;
    }
    en_total = 0;
    en_options();
    en(RS_NMAX + 1, 0, 0);
    put_word(0x74756d206d756e65);
    put_word(0x20746e61);
    put_num(mutant);
    put_word(0x207365736f6c6320);
    put_num(en_total);
    put_word(0x206f6e20);
    put_num(no);
    put_word(0x206e6e20);
    put_num(nn);
    put_word(0x20647a796220);
    put_num(byzd);
    put_word(0x20707a796220);
    put_num(byzp);
    put_word(0x7665727665727020);
    put(' ');
    put_num(prevrev);
    put_word(0x207367616c6620);
    put_num(flags);
    put_word(0x207472617020);
    put_num(en_part);
    put_word(0x20666f20);
    put_num(en_parts);
    put_word(0x7365646f6320);
    i = 0;
    while i < 10 fuel 10 {
        put(' ');
        put_num(en_tally[i]);
        i = i + 1;
    }
    put_word(0x206b6f20766f6320);
    put_num(rs_cov_ok);
    put_word(0x206c65737a796220);
    put_num(rs_cov_byzsel);
    put_word(0x2076657220);
    put_num(rs_cov_rev);
    put_word(0x206e776f6e6b20);
    put_num(rs_cov_known);
    put_word(0x206b61656c20);
    put_num(rs_cov_leak);
    put_word(0x2076657278616d20);
    put_num(rs_cov_maxrev);
    put(' ');
    put_word(0x6e776f6e6b78616d);
    put(' ');
    put_num(rs_cov_maxknown);
    put_word(0x207265766f20);
    put_num(rs_cov_over);
    put('\n');
    flush();
    if en_total == en_tally[0] {
        return 0;
    }
    return 1;
}

fn main() -> u64 {
    en_part = 0;
    en_parts = 1;
    if argc() > 1 {
        en_part = mc_arg(11, 0);
        en_parts = mc_arg(12, 1);
        return en_run(mc_arg(10, 0), mc_arg(2, 4), mc_arg(3, 1), mc_arg(4, 4), mc_arg(5, 1), mc_arg(6, 8), mc_arg(7, 8), mc_arg(8, 0), mc_arg(9, 0));
    }
    // n = 4 cross-check against the unreduced BFS.
    let bad = 0;
    bad = wadd(bad, en_run(0, 4, 1, 4, 1, 8, 8, 0, 0));
    if rs_cov_maxknown != 2 || rs_cov_maxrev != 1 {
        bad = wadd(bad, 1);
    }
    bad = wadd(bad, en_run(0, 4, 1, 4, 1, 1, 1, 0, 0));
    bad = wadd(bad, en_run(0, 4, 1, 4, 1, 8, 8, 0, 4));
    let caught = 0;
    let k = 1;
    while k <= 8 fuel 8 {
        let fl = 0;
        if k == 7 {
            fl = 4;
        }
        caught = wadd(caught, en_run(k, 4, 1, 4, 1, 8, 8, 0, fl));
        k = k + 1;
    }
    // Leak: found as code 8 when checked; with it off, code 9 and all else hold.
    let lk = en_run(0, 4, 1, 4, 1, 8, 8, 1, 1);
    if lk != 1 || en_tally[8] == 0 {
        bad = wadd(bad, 1);
    }
    bad = wadd(bad, en_run(0, 4, 1, 4, 1, 8, 8, 1, 0));
    if rs_cov_leak == 0 {
        bad = wadd(bad, 1);
    }
    bad = wadd(bad, en_run(0, 4, 1, 4, 1, 1, 1, 2, 0));
    put_word(0x6d756e65);
    put_word(0x2064616220);
    put_num(bad);
    put_word(0x73746e6174756d20);
    put_word(0x207468677561635f);
    put_num(caught);
    put_word(0x3820666f20);
    put('\n');
    flush();
    if bad != 0 || caught != 8 {
        return 1;
    }
    return 0;
}
