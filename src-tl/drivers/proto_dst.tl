// DST driver (built from rt.tl proto/simplex.tl proto/mc.tl proto/mc_hooks.tl proto/dst.tl
// drivers/proto_dst.tl). argv: seeds (default 200), views (default 4),
// base seed (default 0x5eed0000), only mutant (default all). Prints one line
// per mutant and the first failing seed of each, which replays with
// proto_dst 1 <views> <seed> <mutant>. argv[5] = mutants that must be caught
// (default DST_EXPECT). Exits 1 when the protocol violates safety, or (when
// all mutants ran) fewer than that many mutants are caught.
//
// Progress: each run also checks liveness after GST (proto/dst.tl: every
// honest-led view entered after GST finalizes a block, so the finalized
// height grows within K = 2 views). The line's "live" counts runs that
// missed it, "pviews" the honest-led views it checked. Exits 1 when the protocol misses progress in any run, or when
// the liveness mutant M_LEADER_SILENT (run after the safety mutants) is not
// caught (no run missing progress).
//
// DST_EXPECT is lower than the model checker's N_EXPECT: at 400 seeds and 4
// views the random network catches 1..5 and 7 (M_FIN_AFTER_NULL,
// M_QUORUM_2F, M_NO_GAP_CHECK, M_NO_PARENT_NOTAR, M_NULL_AFTER_FIN,
// M_FINALIZED_F1). M_AMNESIA needs ~5000 seeds (first at 3 views: seed
// 1592596199 of 10000); M_FIN_ON_WEAK and M_STALE_VOTE need byzantine
// schedules the random adversary rarely builds; the model checker catches
// all three at 2 views.
const DST_EXPECT = 6;

fn main() -> u64 {
    let seeds = mc_arg(1, 200);
    let views = mc_arg(2, 4);
    let base = mc_arg(3, 1592590336);
    let only_m = mc_arg(4, 99);
    let expect = mc_arg(5, DST_EXPECT);
    if seeds > 1073741824 {
        rt_fatal(70);
        return 1;
    }
    let caught = 0;
    let honest_viol = 0;
    let honest_live = 0;
    let live_caught = 1;
    let runs = 0;
    let m = 0;
    while m <= M_LEADER_SILENT fuel 64 {
        if only_m == 99 || only_m == m {
            let live = 0;
            let pviews = 0;
            let bad = 0;
            let first = NONE;
            let fin = 0;
            let sent = 0;
            d_crashes = 0;
            d_mid_crashes = 0;
            let s = 0;
            while s < seeds fuel 1073741824 {
                d_sent = 0;
                if dst_run(base + s, views, m, 20000) == 1 {
                    bad = wadd(bad, 1);
                    if first == NONE {
                        first = base + s;
                    }
                }
                live = wadd(live, d_live_fail);
                pviews = wadd(pviews, d_live_views);
                fin = wadd(fin, d_fin_height);
                sent = wadd(sent, d_sent);
                s = s + 1;
            }
            runs = wadd(runs, seeds);
            put_word(0x2074756d20747364);
            put_num(m);
            put_word(0x20736465657320);
            put_num(seeds);
            put_word(0x206c6f697620);
            put_num(bad);
            put_word(0x20686e696620);
            put_num(fin);
            put_word(0x207367736d20);
            put_num(sent);
            put_word(0x20687361726320);
            put_num(d_crashes);
            put_word(0x2064696d20);
            put_num(d_mid_crashes);
            put_word(0x206576696c20);
            put_num(live);
            put_word(0x2073776569767020);
            put_num(pviews);
            if first != NONE {
                put_word(0x206465657320);
                put_num(first);
            }
            put('\n');
            flush();
            if m == 0 {
                honest_viol = bad;
                honest_live = live;
            } else if m == M_LEADER_SILENT {
                if live == 0 {
                    live_caught = 0;
                }
            } else if bad > 0 {
                caught = wadd(caught, 1);
            }
        }
        m = m + 1;
    }
    put_word(0x7364206f746f7270);
    put_word(0x20736e75722074);
    put_num(runs);
    put_word(0x206c6f697620);
    put_num(honest_viol);
    put_word(0x2074686775616320);
    put_num(caught);
    put_word(0x20666f20);
    put_num(N_MUTANTS);
    put_word(0x2074636570786520);
    put_num(expect);
    put_word(0x206576696c6820);
    put_num(honest_live);
    put_word(0x20746e656c697320);
    put_num(live_caught);
    put('\n');
    flush();
    if honest_viol != 0 || honest_live != 0 {
        return 1;
    }
    if (only_m == 99 || only_m == M_LEADER_SILENT) && live_caught == 0 {
        return 1;
    }
    if only_m == 99 && caught < expect {
        return 1;
    }
    return 0;
}
