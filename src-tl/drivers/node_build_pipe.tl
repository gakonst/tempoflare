// drivers/node_build.tl's proposal and summary hooks with PIPE_PROPOSE=1
// (scripts/node-build/build.sh): each proposal through node/pipe.tl's
// pp_propose (the pipeline on with TL_PIPE=1; TL_PIPE_TS=<block ms> gives
// the block executed ahead the timestamp the next call passes; NB_EXTRA's
// extra data carried: pp_xok), and the RESULT line's pipeline counters:
//   pp=<TL_PIPE> pp_piped= pp_fresh= pp_pre= pp_reexec= pp_drop= pp_idle=
//   pp_local= (node/pipe.tl pp_n_*)
var nbq_w: [u8; 80] = "pp pp_piped pp_fresh pp_pre pp_reexec pp_drop pp_idle pp_local ";

@span(parent, 32, out, 32) fn nb_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 {
    // drivers/node_build.tl's NB_EXTRA blocks: a dealer log's stand-in,
    // which the pipeline carries (node/pipe.tl "Extra data")
    pp_xok = 0;
    if vt_extra_n != 0 {
        pp_xok = 1;
    }
    let r = pp_propose(parent, view, ts_ms, out);
    pp_xok = 0;
    return r;
}

// node/pipe_cand.tl's test kill (the validator's TL_PIPE_DIE), which
// node/pipe.tl's pp_attach calls: the builder has no journal, so no kill.
@total fn ppc_die(p: u64, num: u64) -> u64 {
    return 0;
}

// Word k of nbq_w, then "=" v.
fn nbq_kw(k: u64, v: u64) -> u64 {
    put(' ');
    let i = 0;
    let w = 0;
    while i < 80 && w <= k fuel 80 {
        let c = nbq_w[i];
        if c == ' ' {
            w = w + 1;
        } else if w == k {
            put(c);
        }
        i = i + 1;
    }
    put('=');
    put_num(v);
    return 0;
}

fn nb_prop_summary() -> u64 {
    pp_init();
    nbq_kw(0, pp_on);
    nbq_kw(1, pp_n_piped);
    nbq_kw(2, pp_n_fresh);
    nbq_kw(3, pp_n_pre);
    nbq_kw(4, pp_n_reexec);
    nbq_kw(5, pp_n_drop);
    nbq_kw(6, pp_n_idle);
    nbq_kw(7, pp_n_local);
    return 0;
}
