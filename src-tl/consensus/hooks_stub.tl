// Stub node hooks of drivers/sx_validator.tl (no execution): node_verify
// checks the proposed block from channel 3 (sb_* store: hash, parent and
// TempoConsensusContext), node_certify accepts, node_propose builds nothing
// (a view we lead times out and is nullified), node_finalized prints
// "F <view> <digest>" (" *" when our finalize vote is in it). node_start
// loads nothing (the genesis digest stays zero). A re-proposal of the
// epoch's boundary block (payload = parent, the block at the epoch's last
// height) is valid. node_sync asks for no catch-up (no tip).
// src-tl/node/val_glue.tl replaces this file to run the validator on the
// full state.

fn node_start(gen: u64) -> u64 {
    return 0;
}

// No validator config to read peer addresses from.
fn node_peer_addr(key: u64) -> u64 {
    return U64_ALL;
}

// No tempolang peers named: early seed partials go to nobody.
fn node_es_peers() -> u64 {
    return 0;
}

// No validator config to read the active validators from.
fn node_active(out: u64) -> u64 {
    return 0;
}

var vd_lpk: [u8; 32];

fn node_propose(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    return 0;
}

// Counters and times: a + b; halts (rt_fatal 70) where a + b overflows, as
// the plain + trapped there.
fn hs_add(a: u64, b: u64) -> u64 {
    let x = wadd(a, b);
    if x < a {
        rt_fatal(70);
    }
    return x;
}

@span(parent, 32, digest, 32) fn node_verify(parent: u64, digest: u64) -> u64 {
    // sb_find: an entry < VD_NB, or U64_ALL when the block is unknown (its
    // loop returns only e < VD_NB, else U64_ALL: e >= VD_NB is e == U64_ALL)
    let e = sb_find(digest);
    if e >= VD_NB {
        vd_wantv = hs_add(vd_wantv, hs_rv_want(digest, hs_add(sx_now[0], vd_fetch)));
        return 2;
    }
    // the epoch's boundary block re-proposed in a later view (commonware
    // marshal: no block past an epoch's last height)
    if ep_len != 0 && ns_eq(digest, parent, 32) == 1 && sb_num[e] == ep_last(sx_hook_epoch) {
        vd_ver_ok = hs_add(vd_ver_ok, 1);
        return 1;
    }
    let ok = 1;
    if ns_eq(cw_win(sb_parentp(), VD_SBN, 32 * e, 32), parent, 32) == 0 {
        ok = 0;
    }
    if sb_ctx[e] == 0 {
        ok = 0;
    } else {
        if sb_epoch[e] != sx_hook_epoch || sb_view[e] != sx_hook_view || sb_pview[e] != sx_hook_parent_view {
            ok = 0;
        }
        let lok = sx_participant_pk(sx_hook_leader, vd_lpk);
        let pw = cw_win(sb_propp(), VD_SBN, 32 * e, 32);
        if lok != 1 || ns_eq(vd_lpk, pw, 32) == 0 {
            ok = 0;
        }
    }
    if ok == 1 {
        vd_ver_ok = hs_add(vd_ver_ok, 1);
    } else {
        vd_ver_no = hs_add(vd_ver_no, 1);
    }
    return ok;
}

fn node_certify(digest: u64) -> u64 {
    return 1;
}

fn node_sync(tip: u64, now: u64) -> u64 {
    return 0;
}

fn node_sync_commit(digest: u64, h: u64, epoch: Epoch, view: View, cert: u64, certlen: u64) -> u64 {
    return 0;
}

fn node_sync_later(vep: u64, later: u64, now: u64) -> u64 {
    return 0;
}

fn node_floor(e: u64) -> u64 {
    return 0;
}

fn node_logs(e: u64) -> u64 {
    return 0;
}

fn node_boundary(e: u64, d: u64, x: u64, cap: u64) -> u64 {
    return 0;
}

fn node_block(digest: u64, bytes: u64, len: Len) -> u64 {
    return 0;
}

// No state to snapshot.
// Between network polls (val_glue: serves the JSON-RPC, node/val_rpc.tl,
// and returns 2 or 1 while it is busy, so the next network wait is 0 or
// 1 ms; 0 here: the loop's own 20 ms).
fn node_idle(now: u64) -> u64 {
    return 0;
}

// Between network polls when no consensus message waits (val_glue: the
// intake queue and the JSON-RPC, under a budget); nothing here.
fn node_intake(now: u64) -> u64 {
    return 0;
}

// A transaction a tempolang peer gossiped (channel 6): no pool here.
fn node_tx_in(p: u64, n: u64) -> u64 {
    return 0;
}

@span(path, pn) fn node_stop(path: u64, pn: u64) -> u64 {
    return 0;
}

@span(digest, 32, cert, certlen) fn node_finalized(digest: u64, epoch: Epoch, view: View, cert: u64, certlen: u64) -> u64 {
    vd_fin = hs_add(vd_fin, 1);
    let s = sxv_slot(view);
    let mine = 0;
    // sxv_slot: a slot < SX_W * SX_NI (256, sv_myfin), or SX_W * SX_NI for none
    if s < 256 {
        if sv_myfin[s] != 0 {
            mine = 1;
            vd_fin_mine = hs_add(vd_fin_mine, 1);
        }
    } else if s != 256 {
        rt_fatal(70);
    }
    put('F');
    put(' ');
    put_num(view);
    put(' ');
    vd_puthex(digest, 32);
    if mine == 1 {
        put(' ');
        put('*');
    }
    put(10);
    flush();
    return 0;
}


// net/resolver.tl (legacy): ask the peers for block d by time at.
@total fn hs_rv_want(d: u64, at: u64) -> u64 {
    return rv_want(d, at);
}

// node/import.tl's drain of the parallel workers (PxWorker): the stub
// node forks none, so vd_sync's exits only exit.
@halts("halt primitive: stops the process") fn px_exit(code: u64) -> ! { return rt_fatal(code); }

@deterministic;

// No RPC here: the journal's path names no block ring file (node/rpc.tl
// rs_fset in the full validator).
@total @span(base, n) fn rs_fset(base: u64, n: u64) -> u64 {
    return 0;
}
