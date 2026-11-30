// Model-checks src-tl/proto/dkg_chain.tl: the protocol (mutant 0) with the
// byzantine party at index 3 and at index 0, then each planted bug
// (dc_mutant 1..4) with the byzantine party at index 3. Exits 1 unless the
// protocol holds, every mutant is caught and no run was truncated.
// Build: tlc build0 src-tl/rt.tl src-tl/proto/dkg_chain.tl src-tl/proto/mc.tl src-tl/proto/mc_hooks.tl
//        src-tl/drivers/proto_dkg_chain_mc.tl -o dkg_chain_mc

const DC_CAP = 14000000;
const DC_MUTANTS = 4;

var dc_total: u64;

// dkg_chain mutant <k> states <n> violation <c> byz <b> edges <e> depth <d>
//   [cov end <n> end_ok <n> prev_ok <n> prev_fail <n> restarted <n>] [truncated]
fn dc_line(k: u64) -> u64 {
    put_word(0x696168635f676b64);
    put_word(0x746e6174756d206e);
    put_word(0x20);
    put_num(k);
    put_word(0x2073657461747320);
    put_num(mc_n);
    put_word(0x6974616c6f697620);
    put_word(0x206e6f);
    put_num(mc_code);
    put_word(0x207a796220);
    put_num(dc_byz);
    put_word(0x20736567646520);
    put_num(mc_edges);
    put_word(0x20687470656420);
    put_num(mc_depth_max);
    if k == 0 {
    put_word(0x646e6520766f6320);
    put_word(0x20);
        put_num(dc_cov_end);
    put_word(0x206b6f5f646e6520);
        put_num(dc_cov_end_ok);
    put_word(0x6b6f5f7665727020);
    put_word(0x20);
        put_num(dc_cov_prev_ok);
    put_word(0x61665f7665727020);
    put_word(0x206c69);
        put_num(dc_cov_prev_fail);
    put_word(0x7472617473657220);
    put_word(0x206465);
        put_num(dc_cov_restarted);
    }
    if mc_truncated == 1 {
    put_word(0x7461636e75727420);
    put_word(0x6465);
    }
    put('\n');
    return 0;
}

fn dc_run(mutant: u64, byz: u64) -> u64 {
    dc_setup(mutant, byz);
    let v = mc_run(DC_CAP);
    dc_total = wadd(dc_total, mc_n);
    dc_line(mutant);
    if v == 1 {
        mc_put_trace();
    }
    flush();
    return v;
}

fn main() -> u64 {
    let honest_viol = 0;
    let trunc = 0;
    honest_viol = honest_viol + dc_run(0, 3);
    trunc = trunc + mc_truncated;
    honest_viol = honest_viol + dc_run(0, 0);
    trunc = trunc + mc_truncated;
    let caught = 0;
    let k = 1;
    while k <= DC_MUTANTS fuel DC_MUTANTS {
        caught = wadd(caught, dc_run(k, 3));
        k = k + 1;
    }
    put_word(0x696168635f676b64);
    put_word(0x736574617473206e);
    put_word(0x20);
    put_num(dc_total);
    put_word(0x6974616c6f697620);
    put_word(0x20736e6f);
    put_num(honest_viol);
    put_word(0x73746e6174756d20);
    put_word(0x207468677561635f);
    put_num(caught);
    put_word(0x20666f20);
    put_num(DC_MUTANTS);
    put('\n');
    flush();
    if honest_viol != 0 || caught != DC_MUTANTS || trunc != 0 {
        return 1;
    }
    return 0;
}
