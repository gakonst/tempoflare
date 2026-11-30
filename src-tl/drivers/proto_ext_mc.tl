// Model-check the Simplex coverage extension (built from rt.tl
// proto/simplex_ext.tl proto/mc.tl drivers/proto_ext_mc.tl).
// argv: cfg (default 99 = all), views (0 = the config's default), only
// mutant (99 = all), only leader offset (99 = all), vmin (default 1).
// Configurations (term length, epochs, certify failure):
//   0  T1 E1 cf0  simplex.tl's model plus late finalize (default views 2)
//   1  T2 E1 cf0  stable-leader terms (default views 3)
//   2  T1 E1 cf1  certify failure (default views 2)
//   3  T1 E2 cf0  two epochs, boundary height 1 (default views 2 per epoch)
//   4  T1 E2 cf1  Tempo's configuration: epochs and certify failure (2)
// A mutant runs only in the configurations that exercise it. Prints one line
// per run, the first counterexample of each mutant, and a summary line; exits
// 1 if the protocol (mutant 0) violates an invariant, 2 if a run was cut off.

const CAP = 8388608;
const NCFG = 5;
var caught_m: [u64; 32];

fn cfg_apply(c: u64) -> u64 {
    if c == 0 {
        ext_config(1, 1, 0, 1);
    } else if c == 1 {
        ext_config(2, 1, 0, 1);
    } else if c == 2 {
        ext_config(1, 1, 1, 1);
    } else if c == 3 {
        ext_config(1, 2, 0, 1);
    } else {
        ext_config(1, 2, 1, 1);
    }
    return 0;
}

fn cfg_views(c: u64) -> u64 {
    if c == 1 {
        return 3;
    }
    return 2;
}

// Whether mutant m changes anything in configuration c.
fn applies(c: u64, m: u64) -> u64 {
    if m == M_AMNESIA {
        return 0;
    }
    if m == M_NO_FIN_GATE || m == M_COVER_BACK {
        if c == 1 {
            return 1;
        }
        return 0;
    }
    if m == M_FIN_UNCERT || m == M_BUILD_UNCERT {
        if c == 2 || c == 4 {
            return 1;
        }
        return 0;
    }
    if m == M_EPOCH_NULL_REPLAY || m == M_OLD_SCHEME || m == M_EARLY_EPOCH {
        if c == 3 || c == 4 {
            return 1;
        }
        return 0;
    }
    return 1;
}

fn main() -> u64 {
    let only_c = mc_arg(1, 99);
    let views_arg = mc_arg(2, 0);
    let only_m = mc_arg(3, 99);
    let only_off = mc_arg(4, 99);
    let vmin = mc_arg(5, 1);
    let total = 0;
    let viol = 0;
    let trunc = 0;
    let m = 0;
    while m <= N_MUTANTS fuel 64 {
        caught_m[m] = 0;
        m = m + 1;
    }
    let c = 0;
    while c < NCFG fuel NCFG {
        if only_c == 99 || only_c == c {
            cfg_apply(c);
            let views = views_arg;
            if views == 0 {
                views = cfg_views(c);
            }
            if views > VMAX || vmin == 0 {
                rt_fatal(70);
                return 1;
            }
            m = 0;
            while m <= N_MUTANTS fuel 64 {
                if (only_m == 99 || only_m == m) && applies(c, m) == 1 {
                    let off = 0;
                    while off < 4 fuel 4 {
                        let v = vmin;
                        while v <= views && (only_off == 99 || only_off == off) fuel VMAX {
                            if proto_setup(v, off, m) == 0 {
                                let bad = mc_run(CAP);
                                put_word(0x206766632063786d);
                                put_num(c);
                                put_word(0x2074756d20);
                                put_num(m);
                                put_word(0x2066666f20);
                                put_num(off);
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
                                if bad == 1 {
                                    put_word(0x2065646f6320);
                                    put_num(mc_code);
                                }
                                if mc_truncated == 1 {
                                    put_word(0x434e55525420);
                                    trunc = 1;
                                }
                                put('\n');
                                if m == 0 {
                                    total = wadd(total, mc_n);
                                    viol = wadd(viol, bad);
                                }
                                if bad == 1 && caught_m[m] == 0 {
                                    caught_m[m] = c + 1;
                                    mc_put_trace();
                                }
                                flush();
                            }
                            v = v + 1;
                        }
                        off = off + 1;
                    }
                }
                m = m + 1;
            }
        }
        c = c + 1;
    }
    let caught = 0;
    put_word(0x203a746867756163);
    m = 1;
    while m <= N_MUTANTS fuel 64 {
        if caught_m[m] != 0 {
            caught = wadd(caught, 1);
            put('m');
            put_num(m);
            put(' ');
        }
        m = m + 1;
    }
    put('\n');
    put_word(0x6d207478652d6370);
    put_word(0x2073657461747320);
    put_num(total);
    put_word(0x206c6f697620);
    put_num(viol);
    put_word(0x2074686775616320);
    put_num(caught);
    put_word(0x20666f20);
    put_num(N_MUTANTS);
    put('\n');
    flush();
    if viol > 0 {
        return 1;
    }
    if trunc == 1 {
        return 2;
    }
    return 0;
}
@kinds("a test or tool driver: compares its M_ kinds as numbers");
