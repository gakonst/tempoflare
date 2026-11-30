// Model-check Simplex finalization with the hash-compaction checker (built
// from rt.tl proto/simplex.tl proto/mc.tl HOOKS proto/mc_hc.tl
// drivers/proto_mc_hc.tl, HOOKS = proto/simplex_sym.tl for symmetry and
// action pruning or proto/mc_hooks.tl for none). Arguments as drivers/
// proto_mc.tl: views (3), mutant (99 = all), offset (99 = all), vmin (1),
// then lg (log2 table slots, 24), qlg (log2 frontier ring states, 20),
// verbose (1 prints a line per BFS layer) and por (1: partial-order
// reduction through proto_ample, see mc.tl; default 0).
// Each line adds the peak frontier, the fingerprint comparisons and the
// omission bound: expected omitted states <= cmp / 2^48, printed x 1e9.

fn main() -> u64 {
    let views = mc_arg(1, 3);
    let only_m = mc_arg(2, 99);
    let only_off = mc_arg(3, 99);
    let vmin = mc_arg(4, 1);
    if views > VMAX || vmin == 0 {
        rt_fatal(70);
        return 1;
    }
    let lg = mc_arg(5, 24);
    let lq = mc_arg(6, 20);
    if lq > 40 {
        rt_fatal(70);
        return 1;
    }
    let qcap = 1 << lq;
    hc_verbose = mc_arg(7, 0);
    mc_por = mc_arg(8, 0);
    let total = 0;
    let viol = 0;
    let caught = 0;
    let trunc = 0;
    let m = 0;
    while m <= N_MUTANTS fuel 64 {
        let found = 0;
        let off = 0;
        while off < N && (only_m == 99 || only_m == m) fuel N {
            let v = vmin;
            while v <= views && (only_off == 99 || only_off == off) fuel VMAX {
                proto_setup(v, off, m);
                let bad = mc_hc_run(lg, qcap);
                put_word(0x2074756d20636d);
                put_num(m);
                put_word(0x206461656c20);
                put_num(leader(1));
                put_word(0x20737765697620);
                put_num(v);
                put_word(0x2073657461747320);
                put_num(mc_n);
                put_word(0x20736567646520);
                put_num(mc_edges);
                put_word(0x20687470656420);
                put_num(mc_depth_max);
                put_word(0x206c6f697620);
                put_num(bad);
                put_word(0x20746e6f726620);
                put_num(hc_qmax);
                put_word(0x20706d6320);
                put_num(hc_cmp);
                put_word(0x39655f74696d6f20);
                put(0x20);
                put_num(hc_cmp / 281475);
                if mc_truncated == 1 {
                    put_word(0x434e55525420);
                    trunc = wadd(trunc, 1);
                }
                put('\n');
                flush();
                if m == 0 {
                    total = wadd(total, mc_n);
                    viol = wadd(viol, bad);
                }
                if bad == 1 && found == 0 {
                    found = 1;
                    mc_hc_put_trace(lg, qcap);
                }
                flush();
                v = v + 1;
            }
            off = off + 1;
        }
        if m > 0 && found == 1 {
            caught = wadd(caught, 1);
        }
        m = m + 1;
    }
    put_word(0x636d206f746f7270);
    put_word(0x2073657461747320);
    put_num(total);
    put_word(0x206c6f697620);
    put_num(viol);
    put_word(0x2074686775616320);
    put_num(caught);
    put_word(0x20666f20);
    put_num(N_MUTANTS);
    put_word(0x20636e75727420);
    put_num(trunc);
    put('\n');
    flush();
    return 0;
}
