// Model-check Simplex finalization (built from rt.tl proto/simplex.tl
// proto/mc.tl drivers/proto_mc.tl). argv: max views (default 3), only
// mutant, only leader offset (99 = all), min views (default 1), crash budget
// per run (default 1).
// For the protocol and each planted bug, every leader schedule
// (leader(v) = (v + off) % 4) is explored to the view bound. Prints one line
// per run, a counterexample trace for the first violation of each mutant, and
// a summary line. Exits 1 when the protocol violates safety or fewer than
// N_EXPECT mutants are caught (only when all mutants and offsets ran), else 0.

const CAP = 8388608;

fn main() -> u64 {
    let views = mc_arg(1, 3);
    let only_m = mc_arg(2, 99);
    let only_off = mc_arg(3, 99);
    let vmin = mc_arg(4, 1);
    if views > VMAX || vmin == 0 {
        rt_fatal(70);
        return 1;
    }
    let crashes = mc_arg(5, 1);
    let total = 0;
    let viol = 0;
    let caught = 0;
    let m = 0;
    while m <= N_MUTANTS fuel 64 {
        let found = 0;
        let off = 0;
        while off < N && (only_m == 99 || only_m == m) fuel N {
            let v = vmin;
            while v <= views && (only_off == 99 || only_off == off) fuel VMAX {
                proto_setup(v, off, m);
                crash_max = crashes;
                let bad = mc_run(CAP);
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
                if mc_truncated == 1 {
                    put_word(0x434e55525420);
                }
                put('\n');
                if m == 0 {
                    total = wadd(total, mc_n);
                    viol = wadd(viol, bad);
                }
                if bad == 1 && found == 0 {
                    found = 1;
                    mc_put_trace();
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
    put_word(0x2074636570786520);
    put_num(N_EXPECT);
    put('\n');
    flush();
    if viol != 0 {
        return 1;
    }
    if only_m == 99 && only_off == 99 && caught < N_EXPECT {
        return 1;
    }
    return 0;
}
