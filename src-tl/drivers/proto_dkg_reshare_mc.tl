// Model-checks src-tl/proto/dkg_reshare.tl. Build:
//   tlc build0 src-tl/rt.tl src-tl/proto/dkg_reshare.tl src-tl/proto/mc.tl src-tl/proto/mc_hooks.tl
//              src-tl/drivers/proto_dkg_reshare_mc.tl -o rs_mc
// No arguments: the suite at n = 4, f = 1 (old and new player sets equal).
// The protocol (mutant 0) with the byzantine party at index 3 and at 0, and
// after a carried-forward failed ceremony; every planted bug rs_mutant 1..8;
// the previously-revealed dealer leak (dealer 0's old share public): must
// be found as code 8 when checked, and with code 8 off (counted as cov leak)
// the strengthened revealed' (code 9) and all else must hold. Exits 1 unless
// all of that holds and no run truncated.
// One run: rs_mc one <no> <fo> <nn> <fn> <byzd> <byzp> <prevrev> <flags>
//   <mutant> [cap]; flags: 1 check code 8, 2 disable codes 5 and 8,
//   4 carried-forward failed round (code 9 is always checked). Exit status: 0 holds, 1 violation,
//   2 truncated. E.g. rs_mc one 7 2 7 2 96 96 0 2 0 (n = 7, async bound).

const RS_CAP = 8388608;
const RS_MUTANTS = 8;

var rs_total: u64;
var rs_cap: u64;

// dkg_reshare mutant <k> states <n> violation <code> no <no> nn <nn> byzd <m>
//   byzp <m> prevrev <m> flags <f> edges <e> cov ok <n> fail <n> byzsel <n>
//   rev <n> known <n> leak <n> maxrev <n> maxknown <n> [truncated]
fn rs_line(k: u64, flags: u64) -> u64 {
    put_word(0x687365725f676b64);
    put_word(0x6174756d20657261);
    put_word(0x20746e);
    put_num(k);
    put_word(0x2073657461747320);
    put_num(mc_n);
    put_word(0x6974616c6f697620);
    put_word(0x206e6f);
    put_num(mc_code);
    put_word(0x206f6e20);
    put_num(rs_no);
    put_word(0x206e6e20);
    put_num(rs_nn);
    put_word(0x20647a796220);
    put_num(rs_byzd);
    put_word(0x20707a796220);
    put_num(rs_byzp);
    put_word(0x7665727665727020);
    put_word(0x20);
    put_num(rs_prevrev);
    put_word(0x207367616c6620);
    put_num(flags);
    put_word(0x20736567646520);
    put_num(mc_edges);
    put_word(0x206b6f20766f6320);
    put_num(rs_cov_ok);
    put_word(0x206c69616620);
    put_num(rs_cov_fail);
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
    if mc_truncated == 1 {
        put_word(0x7461636e75727420);
        put_word(0x6465);
    }
    put('\n');
    return 0;
}

fn rs_run(mutant: u64, no: u64, fo: u64, nn: u64, fnn: u64, byzd: u64, byzp: u64, prevrev: u64, flags: u64) -> u64 {
    rs_setup(mutant, no, fo, nn, fnn, byzd, byzp, prevrev, flags);
    let v = mc_run(rs_cap);
    rs_total = wadd(rs_total, mc_n);
    rs_line(mutant, flags);
    if v == 1 {
        mc_put_trace();
    }
    flush();
    return v;
}

fn main() -> u64 {
    rs_cap = RS_CAP;
    if argc() > 1 {
        rs_cap = mc_arg(11, RS_CAP);
        let v = rs_run(mc_arg(10, 0), mc_arg(2, 4), mc_arg(3, 1), mc_arg(4, 4), mc_arg(5, 1), mc_arg(6, 8), mc_arg(7, 8), mc_arg(8, 0), mc_arg(9, 0));
        if mc_truncated == 1 {
            return 2;
        }
        return v;
    }
    let honest_viol = 0;
    let trunc = 0;
    honest_viol = honest_viol + rs_run(0, 4, 1, 4, 1, 8, 8, 0, 0);
    trunc = trunc + mc_truncated;
    honest_viol = honest_viol + rs_run(0, 4, 1, 4, 1, 1, 1, 0, 0);
    trunc = trunc + mc_truncated;
    honest_viol = honest_viol + rs_run(0, 4, 1, 4, 1, 8, 8, 0, 4);
    trunc = trunc + mc_truncated;
    let caught = 0;
    let k = 1;
    while k <= RS_MUTANTS fuel RS_MUTANTS {
        let fl = 0;
        if k == 7 {
            fl = 4;
        }
        caught = wadd(caught, rs_run(k, 4, 1, 4, 1, 8, 8, 0, fl));
        k = k + 1;
    }
    // Previously-revealed dealer leak (dealer 0's old share public; confirmed
    // in commonware 92a2f68 Observe::reckon, which never reads
    // previous.revealed()). Regression check: with code 8 on, the leak must
    // still be found (code 8); with it off, the strengthened revealed'
    // (code 9) and every other invariant must hold.
    let leak = rs_run(0, 4, 1, 4, 1, 8, 8, 1, 1);
    let leak_code = mc_code;
    trunc = trunc + mc_truncated;
    honest_viol = honest_viol + rs_run(0, 4, 1, 4, 1, 8, 8, 1, 0);
    trunc = trunc + mc_truncated;
    honest_viol = honest_viol + rs_run(0, 4, 1, 4, 1, 1, 1, 2, 0);
    trunc = trunc + mc_truncated;
    if leak != 1 || leak_code != 8 {
        honest_viol = honest_viol + 1;
    }
    put_word(0x687365725f676b64);
    put_word(0x7461747320657261);
    put_word(0x207365);
    put_num(rs_total);
    put_word(0x6974616c6f697620);
    put_word(0x20736e6f);
    put_num(honest_viol);
    put_word(0x73746e6174756d20);
    put_word(0x207468677561635f);
    put_num(caught);
    put_word(0x20666f20);
    put_num(RS_MUTANTS);
    put_word(0x7461636e75727420);
    put_word(0x206465);
    put_num(trunc);
    put('\n');
    flush();
    if honest_viol != 0 || caught != RS_MUTANTS || trunc != 0 {
        return 1;
    }
    return 0;
}
