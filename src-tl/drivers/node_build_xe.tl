// drivers/node_build.tl's proposal and summary hooks in a STATE_FILES=xe
// build with XE_PIPE=1 (scripts/node-build/build.sh): each proposal through xe's
// pipeline (src-tl/xe/xe_pipe.tl xg_propose: selection popped from xe's
// ready source, fed from the mempool by the v0 feed; execution, seal from
// the kept raw bytes, finalization by refs), the chain printed from xe's
// block bytes (nb_blk), and the RESULT line's xe counters:
//   xpipe=1 xpipe_in= (records fed) xpipe_fin= (refs finalized) xpipe_drop=
//   (dropped after failing XSV_TRIES blocks) xpipe_struck= (failed in a
//   block, retried) xpipe_cut= (left for a later block) xpipe_slow= (blocks
//   verified as a peer's) xpipe_dead= (refs of blocks never finalized, queued
//   again) xpipe_big= (left to the mempool: over a raw cell) xpipe_snd=
//   (senders fed)
var nbx_w: [u8; 128] = "xpipe xpipe_in xpipe_fin xpipe_drop xpipe_struck xpipe_cut xpipe_slow xpipe_dead xpipe_big xpipe_snd ";

@span(parent, 32, out, 32) fn nb_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 {
    let r = xg_propose(parent, view, ts_ms, out);
    nb_blk = xpp_buf;
    nb_blk_n = xpp_len;
    return r;
}

// Word k of nbx_w, then "=" v.
fn nbx_kw(k: u64, v: u64) -> u64 {
    put(' ');
    let i = 0;
    let w = 0;
    while i < 128 && w <= k fuel 128 {
        let c = nbx_w[i];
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
    nbx_kw(0, 1);
    nbx_kw(1, xsv_n_in);
    nbx_kw(2, xsv_n_fin);
    nbx_kw(3, xsv_n_drop);
    nbx_kw(4, xpp_n_struck);
    nbx_kw(5, xpp_n_cut);
    nbx_kw(6, xpp_n_slow);
    nbx_kw(7, xpp_n_dead);
    nbx_kw(8, xsv_n_big);
    nbx_kw(9, xsv_n_snd);
    x3_result();                     // TL_XE=3 (src-tl/xe/xe_x3.tl): x3_hot= x3_gen= ...
    xfp_result();                    // footprints (src-tl/xe/xe_fp.tl): xfp_n= xfp_keys= ...
    return 0;
}
