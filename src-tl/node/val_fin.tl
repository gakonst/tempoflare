// node_finalized, the F line and the commit it follows (vg_commit), split
// from node/val_glue.tl so node_mc (src-tl/drivers/node_mc.tl, P4) can link
// them without the rest of the validator. scripts/node-devnet/build-validator.sh
// links this right after val_glue.tl with no separator, so for the
// validator it is val_glue.tl's own text (one scope, the same names).

@deterministic;

// 1 when digest d's slot failed its verification (an import code below 100).
fn vgc_failed(d: u64) -> u64 {
    let s = vt_find(d);
    if s < VT_N && vt_code[s] != 0 && vt_code[s] < 100 {
        return 1;
    }
    return 0;
}

// The F line's head, "F <view> <digest>" and " *" when we finalized it.
// @after(vt_node_finalized), the commit's core, which vg_commit runs on
// every path (so vg_commit counts as it): every path to the line commits
// first, so nothing the commit prints lands inside it, and the rest of the
// line (n=, fail=, pend) reads the commit's tip (#159: vg_commit ran after
// the line; bugrev/fline_commit_159). Named rather than vg_commit, whose
// spans tl0c infers from its callers (a function an attribute names gets
// none inferred).
@after(vt_node_finalized) @span(digest, 32) fn vg_fline(view: View, digest: u64, mine: u64) -> u64 {
    put('F');
    put(' ');
    put_num(view);
    put(' ');
    vd_puthex(digest, 32);
    if mine == 1 {
        put(' ');
        put('*');
    }
    return 0;
}

@budget(stage=finalize, us_tx=1.0, ratchet=4.8, field=F.fin_us, per=F.txs)
@budget(stage=finalize.commit, us_tx=0.5, ratchet=3.0, field=PD.commit_us, per=P.t)
@span(digest, 32, cert, certlen) fn node_finalized(digest: u64, epoch: Epoch, view: View, cert: u64, certlen: u64) -> u64 {
    vt_settle(VtSite.Final);          // voter.tl vt_ds
    vg_dl_run();
    vd_fin = wadd(vd_fin, 1);
    if vd_tr != 0 {
        vd_tr_ev('f', view, 0);
    }
    mp_poll(sk_now_ms());
    let s = sxv_slot(view);
    let mine = 0;
    if s != SX_W * SX_NI && sv_myfin[s] != 0 {
        mine = 1;
        vd_fin_mine = wadd(vd_fin_mine, 1);
    }
    // committed before the line is printed, so nothing the commit prints
    // lands inside it
    let fu = imp_now_us();
    vg_commit(digest, epoch, view, cert, certlen);
    vgc_cert(digest, cert, certlen);
    fu = wsub(imp_now_us(), fu);
    // the metrics page (node/val_harness.tl): the height, and whether this
    // validator led the view
    let led = 0;
    if sxv_n[sx_inst] != 0 && sx_leader(view) == sx_me[sx_inst] {
        led = 1;
    }
    vh_fin(vt_tip_num, led);
    if vd_tr != 0 {
        vd_tr_ev('c', view, 0);
    }
    vg_fline(view, digest, mine);
    if vt_have_tip == 1 && mem_eq(bufaddr(vt_tip), digest, 32) == 1 {
        vg_fin_ok = wadd(vg_fin_ok, 1);
        // committed: its certificate to the devp2p peers (tempo/1), as
        // consensus_getFinalization's bytes (without the certificate tag)
        if cert != 0 && certlen > 1 && VoteKind(mem_ld8(cert, certlen, 0)) == VoteKind.Finalize {
            let fcl = certlen - 1;
            dw_fin(mem_sl(cert, certlen, 1, fcl), fcl);
        }
        vg_pfin_on = 0;
        put(' ');
        put('n');
        put('=');
        put_num(vt_tip_num);
        // the commit's time on this thread: the store's finalization of
        // the blocks it covers, the certificate kept
        vg_kv(bufaddr(vg_k_fin), 8, fu);
    } else if vgc_failed(digest) == 1 {
        vg_fin_bad = wadd(vg_fin_bad, 1);
        put(' ');
        put('f');
        put('a');
        put('i');
        put('l');
        put('=');
        put_num(vt_last_code);
    } else {
        // bytes missing (here or an ancestor): fetch and retry on arrival
        vg_fin_pend = wadd(vg_fin_pend, 1);
        mem_copy(bufaddr(vga_pfin), digest, 32);
        vg_pfin_on = 1;
        vg_pfin_epoch = epoch;
        vg_pfin_view = view;
        vg_want_missing(digest, sx_now[0]);
        put(' ');
        put('p');
        put('e');
        put('n');
        put('d');
    }
    vg_wall();
    put(10);
    flush();
    vg_stats(0);
    // what arrived meanwhile, classified now rather than in our next build
    mp_poll(sk_now_ms());
    pr_preclassify(sk_now_ms(), VG_PRECLASS_MS);
    return 0;
}

var vg_cs: [u64; VT_DEPTH];  // the blocks a commit covers: slots, heights
var vg_ch: [u64; VT_DEPTH];

// vt_node_finalized, keeping the extra data of every block it commits and
// appending each one the block store lacks to it, so the store holds every
// committed height and a restart resumes from it (vg_store_replay). The
// blocks below the finalized one are stored without a certificate (the
// resolver adds one when it gets it, or backfills it); the finalized one
// gets the finalization the voter or the catch-up passed with it (checked:
// a channel-1 certificate, tag then body) through the resolver's own path
// (rv_cert), so the store answers Finalized{h} for it at once and a peer
// catching up never waits on a certificate the store could have kept.
// Certificates the commit had but cwv_known did not (kept without one).
var vg_n_cert_unk: u64;

fn vg_commit(digest: u64, epoch: Epoch, view: View, cert: u64, certlen: u64) -> u64 {
    let n = 0;
    let s = vt_find(digest);
    if s != VT_NONE {
        n = vt_path(s);
        if n == VT_NONE || n == VT_DEPTH + VtSt.Invalid {
            n = 0;
        }
    }
    let i = 0;
    while i < n && i < VT_DEPTH fuel VT_DEPTH {
        let c = vt_chain[i];
        // no return before vt_node_finalized: every path that returns
        // commits, so vg_commit counts as it (vg_fline's @after)
        if c < VT_N {
            vg_cs[i] = c;
            vg_ch[i] = vt_num[c];
        } else {
            px_exit(70);
        }
        i = i + 1;
    }
    let tip0 = vt_tip_num;
    if n == 1 {
        vpx_want(digest, 0);         // a block committed unverified (node/vpx.tl)
    }
    // the blocks it finalizes above the tip go into the block store first,
    // and the store is durable (one fdatasync for the whole chain) before
    // the state that includes them is committed: vg_fin_state is
    // @after(bs_durable), so a power loss never leaves the state ahead of
    // the store the node serves and restarts from (bugrev/bs_commit_unsynced)
    i = 0;
    while i < n && i < VT_DEPTH fuel VT_DEPTH {
        if vt_have_tip == 1 && vg_ch[i] > tip0 {
            let c = vg_cs[i];
            let cl = vt_len[c];
            let z = 0;
            if bs_by_height(vg_ch[i]) == U64_ALL && bs_put(vg_ch[i], vgc_v32(c), mem_sl(bufaddr(vg_va), 32, 0, z), z, vt_rawb(c, cl), cl) == 1 {
                vg_n_stored = wadd(vg_n_stored, 1);
                rv_bf_stored(vg_ch[i]);
            }
        }
        i = i + 1;
    }
    let dr = bs_durable();
    if sk_bad(dr) {
        vd_die(66);
    }
    vg_fin_state(digest, epoch, view, cert, certlen);
    i = 0;
    while i < n && i < VT_DEPTH fuel VT_DEPTH {
        if vt_have_tip == 1 && vg_ch[i] <= vt_tip_num && vg_ch[i] > tip0 {
            let c = vg_cs[i];
            let cl = vt_len[c];
            vg_keep_block(vt_rawb(c, cl), cl, vgc_v32(c));
        }
        i = i + 1;
    }
    return 0;
}

// vg_commit's state commit: only after the block store is durable
// (net/bstore.tl bs_durable), so every block the committed state includes
// is on disk in JOURNAL.blocks first; a commit before it is 132.
@after(bs_durable) @span(digest, 32) fn vg_fin_state(digest: u64, epoch: Epoch, view: View, cert: u64, certlen: u64) -> u64 {
    return vt_node_finalized(digest, epoch, view, cert, certlen);
}

