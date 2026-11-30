// The validator's JSON-RPC (node lane): the follower's node/rpc*.tl served
// by a validator (drivers/sx_validator.tl over node/val_glue.tl, or a
// voter driver), with node/rpc_pool.tl's transactions handed to the block
// builder's mempool (node/mempool.tl), so a raw transaction sent to a tl
// validator lands in the blocks it proposes.
//
//   vr_listen(port)       "H <port> [<bytes>]" on the node input: keeps every
//                         committed block for the RPC (in a ring of that
//                         many bytes, default node/rpc.tl's RS_CAP, 6 GiB)
//                         and listens on 127.0.0.1:port
//                         (0: the store only). 0 ok, 1 the port is taken.
//   vr_poll()             serves the requests and WebSocket frames that are
//                         ready, without waiting (the validator's loop
//                         between its network polls); 2 or 1 while the
//                         RPC is busy, so the loop's next network wait is
//                         0 or 1 ms instead of 20.
//   vr_anchor(raw, n)     the anchor block (genesis): the RPC's first block.
//   vt_committed(s)       node/voter.tl, for each block node_finalized
//                         commits (slot s, state committed, imp_kept its
//                         receipts): the RPC's head moves to it, and its
//                         pool drops what it included and offers the rest
//                         again (rpool_on_block). So every RPC read is the
//                         finalized tip's state, never a candidate overlay.
//   pl_sink_add(p, n, h)  node/rpc_pool.tl: a transaction that turned
//                         pending (complete nonce chain, fee cap at the base
//                         fee) goes to the mempool unless it is there or was
//                         included already; a queued one never does, so the
//                         builder spends no build on a nonce gap.
//   pl_sink_del(h)        a pooled transaction replaced by a higher-priced
//                         one leaves the mempool, so the builder takes the
//                         replacement, as tempo's pool does.
//   vr_pool_has(h32), vr_pool_raw(h32)   the pool's transaction by hash
//                         (devp2p's NewPooledTransactionHashes and
//                         GetPooledTransactions, node/val_glue.tl)
//   vr_gossip_in(p, n)    a transaction a peer gossiped (channel 6, node/
//                         val_glue.tl node_tx_in): admitted to the pool as
//                         eth_sendRawTransaction admits it; 1 admitted.
//   vr_gossip_in_job(p, n, jp)   the same with the sender a recovery job
//                         found (node/val_glue.tl's intake queue).
//   vr_poll_until(end)    vr_poll for at most until the clock passes end
//                         (us): node/val_glue.tl node_intake.
// With TL_RPCW=<k> in the environment (default the pool's CPUs, lib/
// layout.tl; 0: none) k front worker
// processes (node/rpc_workers.tl rfr_*) own the listener: they read the
// HTTP, parse the JSON and decode, hash and recover the sender of each
// eth_sendRawTransaction call, and post the calls on their rings; vr_poll
// and vr_poll_until admit them (vr_fr_drain: pl_admit with the worker's
// sender, through pl_rec_take) before serving what the workers handed over
// (other methods, WebSocket upgrades).
// Each transaction pl_sink_add hands to the mempool, unless it came from
// a peer, is also gossiped to the validator's tempolang peers
// (node_gossip_tx) and announced to its devp2p peers (dw_announce), so the
// next proposer has it whoever it was sent to.
// The mempool keeps its own rules (arrival order, nonce lanes, strikes,
// time to live) and its other sources (the "M" file); a transaction it
// drops comes back after the next block while the RPC pool holds it.
// Builds without RPC link node/vt_commit_none.tl instead. Names vr_.

@deterministic;

var vr_on: u64;
var vr_n_sink: u64;          // handed to the mempool
var vr_n_reoffer: u64;       // of which offered again after a block (not gossiped again)
var vr_n_del: u64;           // replaced, taken out of the mempool
var vr_n_blk: u64;           // committed blocks given to the RPC
var vr_n_req: u64;           // connections and frames served
var vr_gin: u64;             // 1 while a gossiped transaction is admitted

var vr_k_rpcw: [u8; 16] = "TL_RPCW=";
// Gossip under a backlog: with TL_GOSSIP_DEEP=<n> pending entries or more
// in the pool (default VR_GDEEP; 0: always gossip) a transaction that
// turns pending is not sent to the tempolang peers (channel 6): this
// validator proposes it itself when it leads, and every peer is spared
// the admission of a copy on its validator thread (at 45,000 tx/s into
// four validators three of every four admissions were peers' copies).
// devp2p announcements go out either way.
const VR_GDEEP = 16384;
var vr_k_gdeep: [u8; 16] = "TL_GOSSIP_DEEP=";
var vr_gdeep: u64;
var vr_n_gskip: u64;               // pending transactions not gossiped (backlog)
// Admission control: with TL_RPC_HOLD=<n> pending entries or more (default
// VR_HOLD, about two full blocks; 0: off) the RPC holds: the front workers
// take no new eth_sendRawTransaction request until the pending subpool is
// below 3n/4 again, for up to TL_RPC_HOLD_MS (default VR_HOLD_MS; then the
// request's calls are refused "txpool is full" before decoding:
// node/rpc_workers.tl rfr_hold_wait), and peers' transactions are dropped
// before their hash is taken (node/val_glue.tl vg_iq_put; the validator
// that gossiped one holds it). Past saturation the pool then holds what
// the next blocks take, not what clients offer: a refused transaction left
// its sender a nonce gap, the sender's later ones waited queued behind it
// for nothing, and the work of admitting them came off the chain's.
const VR_HOLD = 32768;
const VR_HOLD_MS = 8000;
// (the hold's variables and its count: node/vr_hold.tl)
// port | 1 << 32: a second listener (node/val_harness.tl J), after H;
// 1 << 33: the front workers, once the node input is read
// (node/val_harness.tl vh_go), so the second listener is in their set.
fn vr_listen(port: u64) -> u64 {
    if (port >> 33) != 0 {
        return vr_fr_go();
    }
    if (port >> 32) != 0 {
        return rh_listen2(port & 65535);
    }
    mp_enable();
    if rh_listen(port) != 0 {
        return 1;
    }
    nd_lfd_add(rh_lfd, ND_LFD_RPC);      // closed in forked workers (node/hex.tl)
    vr_on = 1;
    vr_hold_n = imp_env(bufaddr(vr_k_hold), 12, VR_HOLD);
    rfr_hold_ms = imp_env(bufaddr(vr_k_holdms), 15, VR_HOLD_MS);
    rfr_rq_us = imp_env(bufaddr(vr_k_rqus), 12, 500);
    vr_gdeep = imp_env(bufaddr(vr_k_gdeep), 15, VR_GDEEP);
    // TL_SPLITVAL: the front workers share the fd table of the process
    // that starts them, so the mempool process starts them (node/spv.tl)
    // started by vr_fr_go (vr_listen(1 << 33))
    vr_fr_pend = 1;
    return 0;
}

// Front workers by default (node/rpc_fw.tl): event-loop processes, each
// owning many connections and never waiting on admission; their calls reach
// the validator's thread through their rings (vr_fr_drain, between its
// network polls). As many as the pool's CPUs, 2 to FW_MAX (lib/layout.tl
// ly_count; TL_RPCW overrides). The
// blocking workers before held one request each until it was admitted, so
// a disk store needed 32 of them (cold 1,548 -> 2,011 tx/s against 6 on the
// 10 GiB real-state load, docs/REAL_STATE.md "Intake: 32 front workers",
// 2026-11-23). The store is open by now (st_fetch).
var vr_fr_pend: u64;
fn vr_fr_go() -> u64 {
    pl_init();                       // the RPC pool's buffers before the first admission (static allocation)
    vr_fr_k = ly_use(LY_FRONT, imp_env(bufaddr(vr_k_rpcw), 8, ly_count(LY_FRONT)));
    if vr_fr_pend == 1 && spv_env() != 1 {
        vr_fr_n = rfr_start(vr_fr_k);
    }
    vr_fr_pend = 0;
    return 0;
}

// A pool entry leaves the block builder and the pool together.
@effect(lanegap) fn vrl_pl_drop(i: u64) -> u64 { pl_sink_del(pl_hashp(i)); return pl_remove(i); }

// node/rpc.tl rpc_extra's hook: the validator's own methods
// (node/val_harness.tl vh_method), their pool part here: 1 when m is one,
// its answer's return in rpc_extra_ret.
@grant(lanegap) @span(m, mn) fn pl_sink_more(m: u64, mn: u64) -> u64 {
    let k = vh_method(m, mn);
    if k == VhMethod.None {
        return 0;
    }
    pl_init();
    let n = 0;
    if k == VhMethod.Fund {
        if rpc_np < 1 {
            rpc_extra_ret = flt_no_more();
            return 1;
        }
        let bf = 0;
        if pl_head_env() == 0 && pl_env != 0 {
            bf = load64(pl_env + BE_BASE_FEE);
        }
        vh_ret = 0;
        let tn = vh_fund(bf);
        if tn == 0 {
            rpc_extra_ret = vh_ret;
            return 1;
        }
        mem_copy(pl_buf, bufaddr(vh_e), tn);
        if pl_admit(tn) != 0 {
            rpc_extra_ret = 1;
            return 1;
        }
        mem_copy(bufaddr(vh_hs), pl_tw(14), 32);
        n = 1;
    } else if k != VhMethod.Cver {
        // every pool entry removed, the block builder's copy too
        let i = 0;
        while i < PL_N fuel PL_N {
            if pl_used[i] != 0 {
                vrl_pl_drop(i);
                n = wadd(n, 1);
            }
            i = i + 1;
        }
    }
    rpc_extra_ret = vh_answer(k, n);
    return 1;
}

// The hold (TL_RPC_HOLD) from the pool's pending count: set at vr_hold_n,
// cleared below three quarters of it. Each vr_poll and vr_poll_until.
var vr_hold_msv: Millis;              // the stats line's copies: time held (ms),
var vr_hreq: u64;                  // requests the front workers held,
var vr_hreq_ms: Millis;               // their time held (ms),
var vr_hshed: u64;                 // calls refused after the longest hold
fn vr_hold_tick() -> u64 {
    vr_hold_msv = vr_hold_ms();
    vr_hreq = rfr_hold_sum(8);
    vr_hreq_ms = rfr_hold_sum(24);
    vr_hshed = rfr_hold_sum(16);
    if vr_hold_n == 0 && vrh_rn == 0 {
        return 0;
    }
    let p = wadd(pl_cn[2 * PL_PENDING], pl_cn[2 * PL_PENDING + 1]);
    if vr_hold == 0 && vrh_want(vrh_cnt(p, imp_now_ms()), vrh_n(vr_hold_n), 0) == 1 {
        vr_hold = 1;
        vr_n_hold = wadd(vr_n_hold, 1);
        vr_hold_t = imp_now_us();
        rfr_hold_set(1);
        return 1;
    }
    if vr_hold == 1 && vrh_want(vrh_cnt(p, imp_now_ms()), vrh_n(vr_hold_n), 1) == 0 {
        vr_hold = 0;
        vr_hold_us = wadd(vr_hold_us, wsub(imp_now_us(), vr_hold_t));
        rfr_hold_set(0);
    }
    return vr_hold;
}

// The time held so far (ms), the current hold included.
fn vr_hold_ms() -> Millis {
    if vr_hold == 1 { return wadd(vr_hold_us, wsub(imp_now_us(), vr_hold_t)) / 1000; }
    return vr_hold_us / 1000;
}

// 1 when the pool's pending subpool is at least TL_GOSSIP_DEEP deep.
fn vr_backlog() -> u64 {
    if vr_gdeep == 0 { return 0; }
    if wadd(pl_cn[2 * PL_PENDING], pl_cn[2 * PL_PENDING + 1]) >= vr_gdeep { return 1; }
    return 0;
}
var vr_fr_k: u64;                  // front workers asked for (TL_RPCW)

// The front workers' calls waiting on their rings, admitted in order
// (worker by worker) until the clock passes end (us; at least one; 0: at
// most VR_FR_MAX): how many.
const VR_FR_MAX = 256;
var vr_fr_n: u64;                  // front workers
// vr_fr_e, the entry pl_admit is admitting, and vr_n_fr, the calls admitted
// from the rings: node/rpc_fw.tl (node/adm_fast.tl af_take reads them)
var vr_n_fr_rec: u64;              // of which with the worker's sender
var vr_rpc_us: u64;                // time vr_poll and vr_poll_until spent (us)
var vr_fr_s: u64;                  // vr_fr_e is rfr_ent(vr_fr_s, vr_fr_d)
var vr_fr_d: u64;
fn vr_fr_one(s: u64, d: u64) -> u64 {
    let e = rfr_ent(s, d);
    let n = load64(e);           // (the pool is up: vr_fr_go, the mempool process (node/spv.tl) or xe's intake (node/spv.tl spv_start, after xin_start) start it)
    mem_copy(pl_buf, e + RFR_EBYTES, n);
    rpc_eneg = 0;
    rpc_ecode = 0;
    rpc_edata_on = 0;
    vr_fr_s = s;
    vr_fr_d = d;
    vr_fr_e = e;
    let r = pl_admit(n);
    vr_fr_e = 0;
    store64(e + 72, r);
    if r != 0 {
        store64(e + 80, rpc_eneg);
        store64(e + 88, rpc_ecode);
        let mn = rpc_emsg_n;
        if mn > 4096 { mn = 4096; }
        store64(e + 96, mn);
        mem_copy(e + RFR_EMSG, rpc_emsg, mn);
        store64(e + 104, rpc_edata_on);
        store64(e + 112, rpc_edata_str);
        let dn = 0;
        if rpc_edata_on == 1 {
            dn = rpc_edata_n;
            if dn > 4096 { dn = 4096; }
            mem_copy(e + RFR_EDATA, rpc_edata, dn);
        }
        store64(e + 120, dn);
    }
    vr_n_fr = wadd(vr_n_fr, 1);
    return 0;
}

@run fn vr_fr_drain(end: u64) -> u64 {
    if vr_fr_n == 0 {
        return 0;
    }
    let k = 0;
    let s = 0;
    while s < RWP_MAX fuel RWP_MAX {
        if rwp_pid[s] != 0 {
            let h = rfr_hdr(s);
            let d = load64(h + 64);
            let d0 = d;
            let stop = 0;
            let it = 0;
            while d < load64(h) && stop == 0 && it < RFR_N fuel RFR_N {
                vr_fr_one(s, d);
                d = wadd(d, 1);
                store64(h + 64, d);
                k = wadd(k, 1);
                it = it + 1;
                if end == 0 && k >= VR_FR_MAX {
                    stop = 1;
                }
                if end != 0 && (k & 15) == 0 && imp_now_us() >= end {
                    stop = 1;
                }
            }
            // the worker waiting on its answers (node/rpc_workers.tl rfr_nap)
            if d != d0 {
                rfr_wake(s);
            }
            if stop == 1 {
                return k;
            }
        }
        s = s + 1;
    }
    return k;
}

// How soon the validator's loop should poll again (its network wait,
// drivers/sx_validator.tl): 2 at once (the 16 served may have left more
// ready), 1 within a millisecond (the RPC served something in the last
// VR_HOT_MS), 0 at its own pace. A network wait of 20 ms between polls
// left a client's next request waiting there while the loop slept.
const VR_HOT_MS = 50;
var vr_hot: u64;                   // ms until which the RPC counts as busy
fn vr_poll() -> u64 {
    if vr_on == 0 {
        return 0;
    }
    vr_hold_tick();
    let t0 = imp_now_us();
    let k = wadd(vr_fr_drain(0), rh_serve_ready(16));
    vr_rpc_us = wadd(vr_rpc_us, wsub(imp_now_us(), t0));
    vr_n_req = wadd(vr_n_req, k);
    if k == 0 {
        if vr_hot != 0 && imp_now_ms() < vr_hot {
            return 1;
        }
        return 0;
    }
    vr_hot = wadd(imp_now_ms(), VR_HOT_MS);
    if k >= 16 {
        return 2;
    }
    return 1;
}

// vr_poll for node_intake (node/val_glue.tl): requests served one at a
// time until the clock passes end (us; at least one) or 16 were; 2 when
// it stopped with more possibly ready.
fn vr_poll_until(end: u64) -> u64 {
    if vr_on == 0 {
        return 0;
    }
    vr_hold_tick();
    let t0 = imp_now_us();
    let k = 0;
    let more = 0;
    // what reached the validator first (up to 16: a hand-over never waits
    // behind the rings' admissions), then the front workers' calls
    while k < 16 fuel 16 {
        if rh_serve_ready(1) == 0 {
            break;
        }
        k = k + 1;
        if imp_now_us() >= end {
            more = 1;
            break;
        }
    }
    let fr = vr_fr_drain(end);
    if fr != 0 && imp_now_us() >= end {
        more = 1;
    }
    vr_rpc_us = wadd(vr_rpc_us, wsub(imp_now_us(), t0));
    if fr != 0 && k == 0 {
        k = 1;
    }
    vr_n_req = wadd(vr_n_req, k);
    if k == 0 {
        if vr_hot != 0 && imp_now_ms() < vr_hot {
            return 1;
        }
        return 0;
    }
    vr_hot = wadd(imp_now_ms(), VR_HOT_MS);
    if k >= 16 || more == 1 {
        return 2;
    }
    return 1;
}

@span(raw, n) fn vr_anchor(raw: u64, n: u64) -> u64 {
    if vr_on == 0 {
        return 0;
    }
    if spv_role == 1 {
        return spv_post_block(raw, n, 0);
    }
    return rpc_after_block(raw, n, raw, 0);
}

// node/rpc.tl rpc_after_block: 1 when the pool's mp_hx holds the n
// transaction hashes of block d32 (its seal's: node/pr_hx.tl pr_hx_seal,
// xe/xe_pipe.tl xe_seal_keep, node/pipe.tl pp_hx_arm; or its verification's
// or finalization's, node/mempool.tl mp_txh), so the RPC store copies them
// (rs_hx_at) instead of hashing every transaction again.
@span(d32, 32) fn rs_hx_has(d32: u64, n: u64) -> u64 {
    if mp_hx_ok == 1 && mp_hx_n == n && n <= MP_HXN && mem_eq(bufaddr(mp_hx_d), d32, 32) == 1 {
        return 1;
    }
    return 0;
}

// Transaction k's kept hash (rs_hx_has said 1 for its block) into out32.
@span(out32, 32) fn rs_hx_at(k: u64, out32: u64) -> u64 {
    if k >= mp_hx_n || k >= MP_HXN {
        rt_fatal(99);                   // rs_hx_has checked the count
        return 0;
    }
    mem_copy(out32, mp_hxp(k), 32);
    return 0;
}

// 1 when each committed block's receipts must come from its own
// execution on the committed state (node/voter.tl vt_fin_ovl).
@total fn vt_wants_receipts() -> u64 {
    return vr_on;
}

@effect(final) fn vt_committed(s: u64) -> u64 {
    if vr_on == 0 || s >= VT_N {
        return 0;
    }
    let n = vt_len[s];
    let raw = vt_rawb(s, n);
    if spv_role == 1 {
        return spv_post_block(raw, n, 1);
    }
    vr_n_blk = wadd(vr_n_blk, 1);
    return rpc_after_block(raw, n, raw, 0);
}

@span(p, n, h32, 32) fn pl_sink_add(p: u64, n: u64, h32: u64) -> u64 {
    if vr_on == 0 {
        return 0;
    }
    if spv_role == 2 {
        return spv_sink(p, n, h32);
    }
    // gossiped and announced once, as it first turns pending, whether the
    // mempool takes it or not; not when the pool offers it again after a
    // block (rpool_on_block), nor the very entry a peer sent (pl_sink_peer)
    if pl_sink_new == 1 && pl_sink_peer == 0 {
        if vr_backlog() == 1 {
            vr_n_gskip = wadd(vr_n_gskip, 1);
        } else {
            node_gossip_tx(p, n);
        }
        dw_announce(p, n, h32);
    }
    if mp_find(h32) != MP_NONE || mp_was_included(h32) == 1 {
        return 0;
    }
    if mp_add(p, n) == 1 {
        vr_n_sink = wadd(vr_n_sink, 1);
        if pl_sink_new == 0 {
            vr_n_reoffer = wadd(vr_n_reoffer, 1);
        }
        // the recovery job admission took its sender from serves the
        // builder's classification too (node/propose.tl rcw_state)
        if vr_rec_jp != 0 && mem_eq(rcw_job(vr_rec_jp - 1) + 96, h32, 32) == 1 {
            rcw_jp[mp_slot(wsub(mp_tail, 1))] = vr_rec_jp;
        }
        return 1;
    }
    return 0;
}

@span(p, n) fn vr_gossip_in(p: u64, n: u64) -> u64 {
    if vr_on == 0 {
        return 0;
    }
    vr_gin = 1;
    let r = rpool_gossip_in(p, n);
    vr_gin = 0;
    return r;
}

// A peer's transaction from node/val_glue.tl's intake queue, admitted as
// vr_gossip_in admits it, with the sender of recovery job jp (its position
// + 1, done, holding these bytes' hash; 0: none, recovered here).
@span(p, n) fn vr_gossip_in_job(p: u64, n: u64, jp: u64) -> u64 {
    if vr_on == 0 {
        return 0;
    }
    vr_pf_cur = rcw_post;
    vr_pf_hi = rcw_post;
    if jp != 0 && rcw_n != 0 && jp <= rcw_post {
        vr_pf_cur = jp - 1;
        vr_pf_hi = jp;
    }
    let r = vr_gossip_in(p, n);
    vr_pf_cur = rcw_post;
    vr_pf_hi = rcw_post;
    return r;
}

// The RPC pool's transaction with hash h32 (net/dpeers.tl's lookups):
// vr_pool_has 1 when held; vr_pool_raw its length (vr_rawp its bytes), 0.
var vr_rawp: u64;
@span(h32, 32) fn vr_pool_has(h32: u64) -> u64 {
    if vr_on == 0 || spv_role == 1 {
        return 0;
    }
    return rpool_raw(h32) != 0;
}

@span(h32, 32) fn vr_pool_raw(h32: u64) -> u64 {
    if vr_on == 0 || spv_role == 1 {
        return 0;
    }
    let n = rpool_raw(h32);
    vr_rawp = rpool_rawp;
    return n;
}

// The validator's sender recovery workers (node/propose.tl rcw_*) for
// the RPC pool: rpool_prefetch posts a batch's raw transactions to their
// ring (pl_rec_post) before the batch is answered, and pl_admit takes each
// sender from its job (pl_rec_take: by hash, spinning briefly for its
// worker) instead of recovering it on the validator's thread; 99 when
// there is none, it is not done yet, it is a keychain signature's or a 0x76
// transaction's (whose sender only a front worker's call brings), and
// pl_admit recovers it itself. The job then serves the mempool entry's classification too.
var vr_pf_cur: u64;                // the batch's next job position
var vr_pf_hi: u64;                 // and the end of its jobs
var vr_rec_jp: u64;                // the job pl_rec_take last used + 1
var vr_n_rec: u64;                 // senders taken from jobs
var vr_n_rec_wait: u64;            // of which spun for
var vr_n_rec_miss: u64;            // jobs not done in time: recovered here
const VR_SPIN = 20000;             // reads of a job's done word (some 20 us)
fn pl_rec_on() -> u64 {
    // never from a front worker (node/rpc_workers.tl): the ring is the validator's
    if vr_on == 1 && rcw_n != 0 && rwp_role == 0 {
        return 1;
    }
    return 0;
}

fn pl_rec_batch() -> u64 {
    vr_pf_cur = rcw_post;
    vr_pf_hi = rcw_post;
    vr_rec_jp = 0;
    return 0;
}

// Posts n raw bytes at p (hash h32) as a job: its position + 1, 0 when the
// ring has no free job.
@span(p, n, h32, 32) fn pl_rec_post(p: u64, n: u64, h32: u64) -> u64 {
    if vr_on == 0 || rcw_n == 0 || rcw_ro == 1 || n > RCW_PAY || rwp_role == 1 {
        return 0;
    }
    let pos = rcw_post;
    let p1 = wadd(pos, 1);
    let j = rcw_job(pos);
    if pos >= RCW_N && load64(j + 8) != pos - RCW_N + 1 {
        vt_n_rcw_full = wadd(vt_n_rcw_full, 1);
        return 0;
    }
    store64(j + 8, 0);
    mem_copy(j + RCW_HDR, p, n);
    store64(j + 16, n);
    mem_copy(j + 96, h32, 32);
    store64(j, p1);
    rcw_post = p1;
    vr_pf_hi = p1;
    vt_n_rcw_post = wadd(vt_n_rcw_post, 1);
    return p1;
}

// pl_admit's hash of the n bytes at pl_buf into h32: a front worker's call
// (vr_fr_one) brings the one its worker took of the same bytes.
@span(h32, 32) fn pl_hash_in(n: u64, h32: u64) -> u64 {
    if vr_fr_e != 0 {
        let e = rfr_ent(vr_fr_s, vr_fr_d);
        if load64(e) == n {
            return mem_copy(h32, e + 16, 32);
        }
    }
    return keccak256(pl_buf, n, h32);
}

@span(h32, 32, out20, 20) fn pl_rec_take(h32: u64, out20: u64) -> u64 {
    vr_rec_jp = 0;
    // a front worker's call (vr_fr_one): the sender it recovered
    if vr_fr_e != 0 {
        let e = rfr_ent(vr_fr_s, vr_fr_d);
        if (load64(e + 8) & 1) == 1 && mem_eq(e + 16, h32, 32) == 1 {
            mem_copy(out20, e + 48, 20);
            vr_n_fr_rec = wadd(vr_n_fr_rec, 1);
            return IfRes.Ok;
        }
        return 99;
    }
    if vr_on == 0 || rcw_n == 0 || vr_pf_cur >= vr_pf_hi || vr_pf_hi > rcw_post || pl_t >= POOL || TxType(po[pl_t]) == TxType.Tempo {
        return 99;
    }
    // the batch's next job, as a rule; else a few after it
    let p = vr_pf_cur;
    let found = 0;
    let it = 0;
    while p < vr_pf_hi && it < 64 fuel 64 {
        let jj = rcw_job(p);
        if load64(jj) == wadd(p, 1) && mem_eq(jj + 96, h32, 32) == 1 {
            found = 1;
            break;
        }
        p = wadd(p, 1);
        it = it + 1;
    }
    if found == 0 {
        return 99;
    }
    let p1 = wadd(p, 1);
    vr_pf_cur = p1;
    let j = rcw_job(p);
    // a job its worker has not finished is waited for only briefly (a
    // spin, no sleep: a sleep's wake-up costs more than recovering here),
    // then recovered on this thread while the workers go on ahead
    if load64(j + 8) != p1 {
        let k = 0;
        while load64(j + 8) != p1 && k < VR_SPIN fuel VR_SPIN {
            k = k + 1;
        }
        if load64(j + 8) != p1 {
            vr_n_rec_miss = wadd(vr_n_rec_miss, 1);
            return 99;
        }
        vr_n_rec_wait = wadd(vr_n_rec_wait, 1);
    }
    if load8(j + 56) != 0 {
        return 99;
    }
    mem_copy(out20, j + 32, 20);
    vr_rec_jp = p1;
    vr_n_rec = wadd(vr_n_rec, 1);
    return load64(j + 24);
}

// A peer's transaction from the intake queue with the sender its pool
// recovered (node/val_glue.tl, channel 6 batches of version 2): pl_admit
// takes it (IfRes.Ok) instead of recovering, else 99. It is the pool's alone:
// it never reaches the builder's sender cache, and the recovery job posted
// for the transaction (vr_claim_jp, linked to its mempool entry) gives the
// builder the sender it recovers itself, before the block takes it.
var vr_claim20: u64;
var vr_claim_jp: u64;
var vr_n_claim: u64;
@span(h32, 32, out20, 20) fn pl_claim_take(h32: u64, out20: u64) -> u64 {
    vr_rec_jp = 0;
    if vr_claim20 == 0 {
        return 99;
    }
    mem_copy(out20, vr_claim20, 20);
    if vr_claim_jp != 0 && vr_claim_jp <= rcw_post && mem_eq(rcw_job(vr_claim_jp - 1) + 96, h32, 32) == 1 {
        vr_rec_jp = vr_claim_jp;
    }
    vr_n_claim = wadd(vr_n_claim, 1);
    return IfRes.Ok;
}

// The builder's sender cache (node/mempool.tl sc_*) for pl_admit: the
// sender it holds for hash h32 into out20 (IfRes.Ok), else 99; and a sender
// pl_admit found for decoded tx t (with the keychain fields recover_sender
// left, for a 0x76 one), kept for the mempool entry's classification.
@span(h32, 32, out20, 20) fn pl_sc_take(h32: u64, out20: u64) -> u64 {
    if sc_take20(h32, out20) == 0 {
        return 99;
    }
    return IfRes.Ok;
}

fn pl_sc_note(t: u64, h32: u64, from20: u64) -> u64 {
    let kc = 0;
    if t < POOL && TxType(po[t]) == TxType.Tempo && sg_user != 0 {
        kc = 1;
    }
    return sc_put(h32, from20, kc, sg_prim, sh_buf + 64);
}

// 1 when the mempool dropped or refused a transaction since the last call
// (strikes, time to live, a full ring, one it could not decode): node/
// rpc_pool.tl then offers its pending entries again after the block.
var vr_lost: u64;
fn pl_sink_lost() -> u64 {
    if spv_role == 2 {
        let x = wadd(load64(spv_ctlp() + SPV_C_LOST), spv_n_rdrop);
        if x == vr_lost {
            return 0;
        }
        vr_lost = x;
        return 1;
    }
    let d = wadd(wadd(wadd(mp_n_strike, mp_n_old), wadd(mp_n_full, mp_n_refuse)), wadd(mp_n_bad, 1));
    if d == vr_lost {
        return 0;
    }
    vr_lost = d;
    return 1;
}

@span(h32, 32) fn pl_sink_del(h32: u64) -> u64 {
    if vr_on == 0 {
        return 0;
    }
    if spv_role == 2 {
        if spv_rdy != 0 && spv_rput(spv_rdy, SPV_RDY, SPV_C_RW, SPV_C_RR, 2, h32, 32, h32, 0) == 1 {
            vr_n_del = wadd(vr_n_del, 1);
        }
        return 0;
    }
    let s = mp_find(h32);
    if s != MP_NONE {
        mp_drop(s);
        vr_n_del = wadd(vr_n_del, 1);
    }
    return 0;
}

// ---- TL_SPLITVAL: the mempool process ----------------------------------------------
// With TL_SPLITVAL (default 1) the validator forks one more process at node_start
// (node/spv.tl): the mempool process (spv_role 2) owns the RPC (its
// listener and front workers' rings), peers' gossip (channel 6, devp2p
// transactions), sender recovery, the RPC pool and its ordering; the
// consensus process (spv_role 1) keeps votes, verification, building and
// finalizing and never admits a transaction. They meet on three shared
// rings, each with one writer and one reader:
//   gin    consensus -> mempool: peers' transaction batches, as received
//   ready  mempool -> consensus: what pl_sink_add hands the builder, in
//          the pool's nonce order, decoded and hashed, with the sender the
//          pool recovered (its sender cache entry); and pl_sink_del's
//          hashes. The builder drains it between network polls
//          (spv_pump), gossips and announces the new ones.
//   state  consensus -> mempool: state_full.tl's mirror stream
//          (ovl_mirror2: seals, commits, drops, write sets) and each
//          committed block with its receipts (op 6, vt_committed), which the
//          mempool process replays over its own copy of the state before
//          rpc_after_block, so its reads and its pool's nonces are the
//          finalized tip's.
// Records: length u64 (header and payload, padded to 8), type u64, payload.
var spv_role: u64;            // 0 off, 1 consensus, 2 mempool
var spv_k: [u8; 16] = "TL_SPLITVAL=";
var spv_dflt: u64;            // TL_SPLITVAL's default: 1 in the full validator
                              // (node/val_glue.tl's H line), 0 where no node/spv.tl forks it;
                              // over a disk store (st_fetch) 0, and on only when the store
                              // serves forked readers (st_fork_rd, node/state_disk2.tl)
fn spv_env() -> u64 {
    // st_fetch, st_fork_rd: 0 or 1
    let d = spv_dflt;
    if st_fetch != 0 {
        d = 0;
    }
    let v = imp_env(bufaddr(spv_k), 12, d);
    if st_fetch != 0 && st_fork_rd == 0 {
        return 0;
    }
    return v;
}
var spv_ctl: u64;             // shared words (SPV_C_*)
var spv_rdy: u64;
var spv_gin: u64;
var spv_hdr: [u8; 16];
var spv_rh: [u8; 152];        // a ready record's header
var spv_ob: u64;              // op 6's payload scratch
var spv_n_rput: u64;          // ready records written (mempool)
var spv_n_rdrop: u64;         // and refused, the ring full
var spv_n_blk: u64;           // committed blocks posted (consensus)
var spv_n_blkdrop: u64;
const SPV_RDY = 268435456;
const SPV_GIN = 134217728;
const SPV_M2 = 1073741824;
const SPV_OB = 268435456;
const SPV_C_GW = 0;           // gin written, read
const SPV_C_GR = 8;
const SPV_C_RW = 16;          // ready written, read
const SPV_C_RR = 24;
const SPV_C_MW = 32;          // state written, replayed
const SPV_C_MR = 40;
const SPV_C_LOST = 48;        // the builder's mempool losses (pl_sink_lost)
const SPV_C_STALE = 56;       // 1 once the mempool process's state diverged
const SPV_C_BUSY = 64;        // mempool process: us working, us replaying, loops, ops
const SPV_C_REP = 72;
const SPV_C_LOOP = 80;
const SPV_C_OPS = 88;
const SPV_C_GDROP = 96;       // gin records refused (consensus)
const SPV_C_TIP = 104;        // the mempool process's RPC head
const SPV_C_PID = 112;

@halts("unreviewed") @span(base, cap, src, n) fn spv_cp(base: u64, cap: u64, p: u64, src: u64, n: u64) -> u64 {
    if cap == 0 {
        exit(9);
    }
    let o = p % cap;
    if o >= cap {
        return 0;
    }
    let a = n;
    if a > cap - o {
        a = cap - o;
    }
    mem_copy(mem_sl(base, cap, o, a), src, a);
    if a < n {
        // a record never outgrows its ring (the writer checks)
        if n - a > cap {
            exit(9);
        }
        mem_copy(base, mem_sl(src, n, a, n - a), n - a);
    }
    return 0;
}

// node/spv.tl spv_start: the shared words and rings mapped, 1; 0 when a
// mapping failed (the validator then runs as one process).
fn spv_map() -> u64 {
    spv_ctl = nd_shm(4096);
    spv_rdy = nd_shm(SPV_RDY);
    spv_gin = nd_shm(SPV_GIN);
    spv_ob = nd_shm(SPV_OB);
    if spv_ctl == 0 || spv_rdy == 0 || spv_gin == 0 || spv_ob == 0 {
        return 0;
    }
    return 1;
}

// The shared words (SPV_C_*): spv_ctl is 0 or the 4096-byte mapping
// spv_map made (drivers/engine_admit.tl: its own), never unmapped; read
// only once the split runs.
@halts("unreviewed") @span(return, 4096) fn spv_ctlp() -> u64 {
    if spv_ctl == 0 {
        exit(72);
    }
    return spv_ctl;
}

@halts("unreviewed") @span(base, cap, dst, n) fn spv_cg(base: u64, cap: u64, p: u64, dst: u64, n: u64) -> u64 {
    if cap == 0 {
        exit(9);
    }
    let o = p % cap;
    if o >= cap {
        return 0;
    }
    let a = n;
    if a > cap - o {
        a = cap - o;
    }
    mem_copy(dst, mem_sl(base, cap, o, a), a);
    if a < n {
        // a record never outgrows its ring (the writer checks)
        if n - a > cap {
            exit(9);
        }
        mem_copy(mem_sl(dst, n, a, n - a), base, n - a);
    }
    return 0;
}

// One record (type typ, payload a then b) on the ring at base: 1 written,
// 0 no room.
@span(base, cap, a, an, b, bn) @pre(cw <= 4088 && cr <= 4088) fn spv_rput(base: u64, cap: u64, cw: u64, cr: u64, typ: u64, a: u64, an: u64, b: u64, bn: u64) -> u64 {
    let c = spv_ctlp();
    let w = load64(c + cw);
    let r = load64(c + cr);
    // the reader is never ahead of the writer, and the ring holds at most cap
    let held = wsub(w, r);
    if an > cap || bn > cap || held > cap {
        return 0;
    }
    let len = 16 + ((an + bn + 7) & 18446744073709551608);
    if len > cap - held {
        return 0;
    }
    store64(bufaddr(spv_hdr), len);
    store64(bufaddr(spv_hdr) + 8, typ);
    spv_cp(base, cap, w, bufaddr(spv_hdr), 16);
    if an > 0 {
        spv_cp(base, cap, wadd(w, 16), a, an);
    }
    if bn > 0 {
        spv_cp(base, cap, wadd(wadd(w, 16), an), b, bn);
    }
    store64(c + cw, wadd(w, len));
    return 1;
}

// The next record of the ring at base copied to dst (at most dcap bytes of
// payload): its type, 0 none; spv_rn its payload's length (padded).
var spv_rn: u64;
@span(base, cap, dst, dcap) @pre(cw <= 4088 && cr <= 4088) fn spv_rget(base: u64, cap: u64, cw: u64, cr: u64, dst: u64, dcap: u64) -> u64 {
    let c = spv_ctlp();
    let w = load64(c + cw);
    let r = load64(c + cr);
    if w == r {
        return 0;
    }
    spv_cg(base, cap, r, bufaddr(spv_hdr), 16);
    let len = load64(bufaddr(spv_hdr));
    let typ = load64(bufaddr(spv_hdr) + 8);
    if len < 16 || wsub(w, r) < len {
        syscall6(60, 9, 0, 0, 0, 0, 0);
        return 0;
    }
    let rn = len - 16;
    if rn > dcap {
        syscall6(60, 9, 0, 0, 0, 0, 0);
        return 0;
    }
    spv_rn = rn;
    if rn > 0 {
        spv_cg(base, cap, wadd(r, 16), dst, rn);
    }
    store64(c + cr, wadd(r, len));
    return typ;
}

// pl_sink_add in the mempool process: the transaction on the ready ring
// (type 1: flags u64 (1 gossip and announce it, 2 the sender cache entry
// follows, 4 the pool's sender, 8 announce it only), hash 32, sender 20 (+4), sender cache
// entry 80, its length u64, then its bytes).
@span(p, n, h32, 32) @run fn spv_sink(p: u64, n: u64, h32: u64) -> u64 {
    let rh = bufaddr(spv_rh);
    let f = 0;
    if pl_sink_new == 1 && pl_sink_peer == 0 {
        // announced either way; gossiped to the tempolang peers only while
        // the pending subpool is under TL_GOSSIP_DEEP (8: announce only)
        if vr_backlog() == 1 {
            vr_n_gskip = wadd(vr_n_gskip, 1);
            f = 8;
        } else {
            f = 1;
        }
    }
    mem_copy(rh + 8, h32, 32);
    store64(rh + 40, 0);
    store64(rh + 48, 0);
    store64(rh + 56, 0);
    if pl_sink_from != 0 {
        mem_copy(rh + 40, pl_sink_from, 20);
        f = f | 4;
    }
    let e = sc_get(h32);
    if e != 0 {
        mem_copy(rh + 64, e, 80);
        f = f | 2;
    }
    store64(rh, f);
    store64(rh + 144, n);
    if spv_rdy == 0 || spv_rput(spv_rdy, SPV_RDY, SPV_C_RW, SPV_C_RR, 1, rh, 152, p, n) == 0 {
        // counted (pl_sink_lost): the pool offers it again after the block
        spv_n_rdrop = wadd(spv_n_rdrop, 1);
        pl_sink_miss = 1;
        return 0;
    }
    spv_n_rput = wadd(spv_n_rput, 1);
    vr_n_sink = wadd(vr_n_sink, 1);
    if pl_sink_new == 0 {
        vr_n_reoffer = wadd(vr_n_reoffer, 1);
    }
    return 1;
}

// vt_committed in the consensus process: block s with its receipts to the
// mempool process (state op 6: raw length, kept number, kept count, logs
// length, how far execution got, flags (1 receipts kept), then the block,
// the senders, the kept receipts and their logs).
@span(raw, n) fn spv_post_block(raw: u64, n: u64, rx: u64) -> u64 {
    if n > SPV_OB - 56 {
        spv_n_blkdrop = wadd(spv_n_blkdrop, 1);
        return 0;
    }
    let kn = 0;
    let used = 0;
    let f = 0;
    if rx == 1 && imp_kept_over == 0 && imp_exec_reached >= 2 {
        kn = imp_kept_n;
        used = imp_kept_used;
        f = 1;
    }
    let pad = (n + 7) & 18446744073709551608;
    let tot = 48 + pad;
    // the receipts are left out when they do not fit
    if kn <= SPV_OB / 64 && used <= SPV_OB && kn * 64 + used <= SPV_OB - tot {
        tot = tot + kn * 64 + used;
    } else {
        kn = 0;
        used = 0;
        f = 0;
    }
    if spv_ob == 0 {
        return 0;
    }
    let q = mem_sl(spv_ob, SPV_OB, 0, SPV_OB);
    store64(q, n);
    let kum: u64 = imp_kept_num;
    store64(q + 8, kum);
    store64(q + 16, kn);
    store64(q + 24, used);
    store64(q + 32, imp_exec_reached);
    store64(q + 40, f);
    mem_copy(q + 48, raw, n);
    let o = 48 + pad;
    if kn > 0 {
        mem_copy(mem_sl(q, SPV_OB, o, kn * 32), imp_senders, kn * 32);
        mem_copy(mem_sl(q, SPV_OB, o + kn * 32, kn * 32), imp_kept, kn * 32);
    }
    if used > 0 {
        mem_copy(mem_sl(q, SPV_OB, o + kn * 64, used), imp_kept_logs, used);
    }
    if tot <= SPV_OB && ovl_mirror2_op(6, q, q, 0, q, tot) == 1 {
        spv_n_blk = wadd(spv_n_blk, 1);
    } else {
        spv_n_blkdrop = wadd(spv_n_blkdrop, 1);
    }
    return 0;
}

// State op 6 in the mempool process: the block given to the RPC with its
// receipts, as vt_committed gives it.
@span(q, SPV_OB) @run fn spv_take_block(q: u64) -> u64 {
    let n = load64(q);
    let kn = load64(q + 16);
    let used = load64(q + 24);
    if n > SPV_OB - 56 {
        syscall6(60, 9, 0, 0, 0, 0, 0);
        return 0;
    }
    let pad = (n + 7) & 18446744073709551608;
    if (load64(q + 40) & 1) == 1 {
        // spv_post_block never writes more than fits
        if kn > SPV_OB / 64 || used > SPV_OB || kn * 64 + used > SPV_OB - 48 - pad {
            syscall6(60, 9, 0, 0, 0, 0, 0);
            return 0;
        }
        let o = 48 + pad;
        if kn > 0 {
            mem_copy(imp_senders, mem_sl(q, SPV_OB, o, kn * 32), kn * 32);
            mem_copy(imp_kept, mem_sl(q, SPV_OB, o + kn * 32, kn * 32), kn * 32);
        }
        if used > 0 {
            mem_copy(imp_kept_logs, mem_sl(q, SPV_OB, o + kn * 64, used), used);
        }
        imp_kept_num = load64(q + 8);
        imp_kept_n = kn;
        imp_kept_used = used;
        imp_kept_over = 0;
        imp_exec_reached = load64(q + 32);
    } else {
        imp_kept_n = 0;
        imp_kept_num = 0;
        imp_kept_over = 1;
        imp_exec_reached = 0;
    }
    vr_n_blk = wadd(vr_n_blk, 1);
    return rpc_after_block(mem_sl(q, SPV_OB, 48, n), n, q, 0);
}


unitless spv_rput.bn "the byte length of payload b, kept u64: callers pass 0 and the inliner binds a constant argument only to a parameter spelled u64, so a unit here changes the code";
