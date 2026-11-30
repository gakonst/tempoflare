// The validator split in two (TL_SPLITVAL, default 1): node_start forks the
// mempool process (spv_role 2), which owns transaction admission: the RPC
// (its listener and front workers), peers' gossip and devp2p transactions,
// sender recovery and the RPC pool. The consensus process (spv_role 1,
// the validator's own) votes, verifies, builds and finalizes, and between
// network polls only drains the mempool process's ready transactions into
// the builder's mempool (spv_pump) instead of admitting anything. The rings
// and their records: node/val_rpc.tl (TL_SPLITVAL). The mempool process
// keeps its own copy of the state on the finalized tip by replaying the
// consensus process's mirror stream (node/state_full.tl ovl_mirror2) as a
// TL_PAR worker does, and gives each committed block to its RPC as
// vt_committed would. Off (or when a ring cannot be mapped) the validator
// is one process, as before. Names spv_.

@deterministic;

var spv_ppid: u64;
var spv_pid: u64;
var spv_m2: u64;
var spv_sb: u64;              // a record's payload (mempool process)
var spv_eh: u64;              // a state record's header
var spv_stale: u64;
var spv_ts: [u8; 16];
var spv_pump_us: u64;         // consensus process: us spv_pump spent
var spv_n_take: u64;          // ready records taken
var spv_n_add: u64;           // of which the mempool took
var spv_n_gin: u64;           // gin records posted
var spv_n_gdrop: u64;         // and refused, the ring full
var spv_said: u64;
var spv_c_stale: u64;         // the mempool process's words, as spv_pump last read them
var spv_c_busy: u64;
var spv_c_rep: u64;
const SPV_SB = 268435456;
const SPV_EH = 88;            // node/state_full.tl SF_MLE
const SPV_PUMP_US = 1500;     // a pump's time slice
// Before each proposal (node/val_glue.tl node_propose, through spv_drain)
// the ready ring is drained into the builder's mempool for up to this long,
// not one slice: between back-to-back proposals (no cadence wait) the loop
// ran node_intake once, so a block was built from one slice's ~4,500
// records while the ring held 25-30k (a 10-12 MB backlog), and each such
// block paid a block's fixed costs for a fifth of its arrivals.
const SPV_DRAIN_US = 40000;
var spv_n_drain: u64;         // records spv_drain took
var spv_drain_us: u64;        // and its time (us)
var spv_l_drain: u64;         // the last drain's records (the P line's dr=)


// World seam (tl0c/det.tl): the sleep, and the consensus process's check
// that its mempool process runs (spv_alive's wait4).
world spv_os { clock: spv_nanosleep; spawn: spv_wait_nohang; }
// Raw syscalls without memory arguments, and the calls into files that are
// not checked yet, each a one-line audited forwarder.
@halts("unreviewed") fn spv_nanosleep() -> u64 { return syscall6(35, bufaddr(spv_ts), 0, 0, 0, 0, 0); }
@halts("halt primitive: stops the process") fn spv_exit_group(code: u64) -> ! { return syscall6(231, code, 0, 0, 0, 0, 0); }

// The state ring, the record payload buffer and the state record header
// as spans (the shared words: node/val_rpc.tl spv_ctlp).
@halts("unreviewed") @span(return, SPV_M2) fn spv_m2p() -> u64 { if spv_m2 == 0 { exit(72); } return spv_m2; }
@halts("unreviewed") @span(return, SPV_SB) fn spv_sbp() -> u64 {
    if spv_sb == 0 {
        exit(72);
    }
    return spv_sb;
}
@halts("unreviewed") @span(return, SPV_EH) fn spv_ehp() -> u64 {
    if spv_eh == 0 {
        exit(72);
    }
    return spv_eh;
}

fn spv_nap(us: u64) -> u64 {
    store64(bufaddr(spv_ts), 0);
    store64(bufaddr(spv_ts) + 8, us * 1000);
    spv_nanosleep();
    return 0;
}

// node_start, before the recovery workers start: 1 when the mempool
// process runs.
fn spv_start() -> u64 {
    // xe's intake (STATE_FILES=xe, TL_XE_SRC=1) owns the
    // mempool role whatever TL_SPLITVAL says: no mempool process (nothing
    // mirrors the state), the front workers forked from this process,
    // which admits (src-tl/xe/xe_in.tl xin_start)
    if FW_XE == 1 {
        if xin_want() == 1 {
            let r = xin_start();
            // the RPC pool's buffers before the front workers' first call
            // reaches vr_fr_one (node/val_rpc.tl): this path skips vr_fr_go
            // (src-tl/xe/xe_in.tl xin_listen); here, after xin_start's forks,
            // so the pool's pages stay this process's own
            pl_init();
            return r;
        }
    }
    // over a disk store: with TL_SPLITVAL=1, when the store serves forked
    // readers (st_fork_rd 1, node/state_disk2.tl)
    if vr_on == 0 || spv_role != 0 || st_fetch > st_fork_rd || imp_env(bufaddr(spv_k), 12, wmul(spv_dflt, wsub(1, st_fetch))) != 1 {
        return 0;
    }
    let mapped = spv_map();
    spv_m2 = nd_shm(SPV_M2);
    if mapped == 0 || spv_m2 == 0 {
        vr_fr_n = rfr_start(vr_fr_k);
        return 0;
    }
    spv_sb = nd_mmap(SPV_SB);
    nd_pool_note(spv_sb, SPV_SB, ND_P_SPV_SB);
    // The state ring takes every finalized block's records (node/
    // state_disk3_rd.tl d3m_put, from vt_committed's spv_post_block) and
    // wraps only after its SPV_M2 bytes, so each page of its first lap was a
    // fault on the consensus thread's finalization, through a whole
    // benchmark (~4,800 a validator in 25 s of tests/node/tlnet/
    // verify_net.sh's load, the most of any site). Its pages are faulted in
    // here, once (node/hex.tl nd_prefault), before the mempool process
    // forks; the ring holds them after its first lap anyway. The kernel
    // copies no page tables of a shared mapping at fork, so spv_child
    // pre-faults its own view of the ring as well.
    nd_prefault(spv_m2, SPV_M2, 1);
    spv_eh = nd_alloc(SPV_EH);
    ovl_mirror_init();
    flush();
    na_eflush();
    spv_ppid = nd_getpid();
    let pid = nd_fork();
    if pid == 0 {
        spv_child(imp_pdeath_lfd(spv_ppid));
    }
    if pid > 18446744073709547520 {
        vr_fr_n = rfr_start(vr_fr_k);
        return 0;
    }
    spv_pid = pid;
    let c = spv_ctlp();
    ovl_mirror2(spv_m2, SPV_M2, c + SPV_C_MW, c + SPV_C_MR);
    spv_role = 1;
    // the mempool process serves the RPC, older blocks' proofs included
    // (node/rpc_proof_full.tl): this process files no history for them
    if_nohist = 1;
    return 1;
}

// --- the consensus process ---------------------------------------------------------

// A peer's transactions (a channel 6 batch, typ 1, or one devp2p
// transaction, typ 2) to the mempool process.
var spv_gn: [u8; 8];
@span(p, n) fn spv_gin_put(typ: u64, p: u64, n: u64) -> u64 {
    store64(bufaddr(spv_gn), n);
    if spv_gin == 0 || spv_rput(spv_gin, SPV_GIN, SPV_C_GW, SPV_C_GR, typ, bufaddr(spv_gn), 8, p, n) == 0 {
        spv_n_gdrop = wadd(spv_n_gdrop, 1);
        return 0;
    }
    spv_n_gin = wadd(spv_n_gin, 1);
    return 1;
}

// One ready record (spv_sb, type typ): a transaction for the builder, or
// one pl_sink_del took out.
@run fn spv_take(typ: u64) -> u64 {
    let q = spv_sbp();
    if typ == 2 {
        let s = mp_find(q);
        if s != MP_NONE {
            mp_drop(s);
            vr_n_del = wadd(vr_n_del, 1);
        }
        return 0;
    }
    // spv_rget halts on a payload longer than SPV_SB
    let rn = spv_rn;
    if typ != 1 || rn < 152 || rn > SPV_SB {
        return 0;
    }
    let f = load64(q);
    let h = q + 8;
    let raw = q + 152;
    let n = load64(q + 144);
    let lim = rn - 152;
    if n > lim {
        return 0;
    }
    if (f & 2) == 2 {
        let e = q + 64;
        sc_put(e, e + 32, load8(e + 52), load8(e + 53), e + 56);
    }
    if (f & 9) != 0 {
        if (f & 4) == 4 {
            pl_sink_from = q + 40;
        }
        if (f & 1) == 1 {
            node_gossip_tx(raw, n);
        }
        dw_announce(raw, n, h);
        pl_sink_from = 0;
    }
    if mp_find(h) != MP_NONE || mp_was_included(h) == 1 {
        return 0;
    }
    mp_hh_pre = h;
    let r = mp_add(raw, n);
    mp_hh_pre = 0;
    if r == 1 {
        spv_n_add = wadd(spv_n_add, 1);
        vr_n_sink = wadd(vr_n_sink, 1);
    }
    return r;
}

// node_intake in the consensus process: the ready ring into the builder's
// mempool for at most SPV_PUMP_US; 2 or 1 while it is busy (as
// vr_poll_until's), 0 when it was empty.
@run fn spv_pump(now: u64) -> u64 {
    spv_alive(now);
    return spv_pump_for(SPV_PUMP_US);
}

// The mempool process gone (a halt, a signal): the node stops, exit 79,
// with its wait status on stderr. It owned the RPC and admission, while
// this process still holds the listener (opened before the fork), so
// clients' connections were accepted by the kernel and never answered:
// eth_blockNumber timed out for minutes while blocks kept finalizing,
// empty, and nothing said why. Checked at most every SPV_ALIVE_MS (wait4,
// WNOHANG; the status is the raw wait status: a signal in its low 7 bits,
// an exit code in bits 8..15).
const SPV_ALIVE_MS = 100;
var spv_alive_t: u64;         // ms of the last check
var spv_wst: [u8; 8];
var spv_m_gone: [u8; 48] = "node: splitval mempool process exited, status ";
var spv_m_stop: [u8; 48] = ": its RPC and admission are gone, node stops";
@total fn spv_wait_nohang() -> u64 { return syscall6(61, spv_pid, bufaddr(spv_wst), 1, 0, 0, 0); }
fn spv_alive(now: u64) -> u64 {
    if spv_pid == 0 || wsub(now, spv_alive_t) < SPV_ALIVE_MS {
        return 0;
    }
    spv_alive_t = now;
    store64(bufaddr(spv_wst), 0);
    let r = spv_wait_nohang();
    // ECHILD: reaped already (its status lost)
    if r != spv_pid && r != wsub(0, 10) {
        return 0;
    }
    flush();
    na_eputs(bufaddr(spv_m_gone), 48);
    na_enum(load64(bufaddr(spv_wst)) & 4294967295);
    na_eputs(bufaddr(spv_m_stop), 48);
    na_eput(10);
    na_eflush();
    spv_exit_group(79);
    return 1;
}

// Before a proposal: the ready ring drained for at most SPV_DRAIN_US (the
// records taken).
fn spv_drain() -> u64 {
    spv_l_drain = 0;
    if spv_role != 1 {
        return 0;
    }
    let t0 = imp_now_us();
    let k0 = spv_n_take;
    spv_pump_for(SPV_DRAIN_US);
    spv_l_drain = wsub(spv_n_take, k0);
    spv_n_drain = wadd(spv_n_drain, spv_l_drain);
    spv_drain_us = wadd(spv_drain_us, wsub(imp_now_us(), t0));
    return spv_l_drain;
}

// The ready ring into the builder's mempool for at most slice us.
fn spv_pump_for(slice: u64) -> u64 {
    let t0 = imp_now_us();
    let k = 0;
    let more = 0;
    while 1 fuel 18446744073709551615 {
        let typ = 0;
        if spv_rdy != 0 {
            typ = spv_rget(spv_rdy, SPV_RDY, SPV_C_RW, SPV_C_RR, spv_sbp(), SPV_SB);
        }
        if typ == 0 {
            break;
        }
        spv_take(typ);
        k = wadd(k, 1);
        if (k & 31) == 0 && imp_now_us() >= wadd(t0, slice) {
            more = 1;
            break;
        }
    }
    spv_n_take = wadd(spv_n_take, k);
    let c = spv_ctlp();
    spv_c_stale = load64(c + SPV_C_STALE);
    spv_c_busy = load64(c + SPV_C_BUSY);
    spv_c_rep = load64(c + SPV_C_REP);
    store64(c + SPV_C_LOST, wadd(wadd(wadd(wadd(mp_n_strike, mp_n_old), mp_n_full), mp_n_refuse), mp_n_bad));
    if spv_said == 0 && (load64(c + SPV_C_STALE) == 1 || ovl_mirror2_bad() == 1) {
        spv_said = 1;
        na_eputs(bufaddr(spv_m_stale), 48);
        na_enum(load64(c + SPV_C_STALE));
        na_eput(47);
        na_enum(ovl_mirror2_bad());
        na_eput(10);
        na_eflush();
    }
    spv_pump_us = wadd(spv_pump_us, wsub(imp_now_us(), t0));
    if more == 1 {
        return 2;
    }
    if k > 0 {
        return 1;
    }
    return 0;
}

var spv_m_stale: [u8; 48] = "node: splitval mempool process stale ";
var spv_m_st: [u8; 96] = " spv blk/drop take/add gin/drop st/bad/stale pump_ms mp_busy_ms/rep_ms ";
var spv_m_dr: [u8; 16] = " drain/ms ";

// The consensus process's part of the stats line.
@total fn spv_stats() -> u64 {
    if spv_role != 1 {
        return 0;
    }
    na_eputs(bufaddr(spv_m_st), 96);
    na_enum(spv_n_blk);
    na_eput(47);
    na_enum(spv_n_blkdrop);
    na_eput(32);
    na_enum(spv_n_take);
    na_eput(47);
    na_enum(spv_n_add);
    na_eput(32);
    na_enum(spv_n_gin);
    na_eput(47);
    na_enum(spv_n_gdrop);
    na_eput(32);
    na_enum(ovl_mirror2_n());
    na_eput(47);
    na_enum(ovl_mirror2_bad());
    na_eput(47);
    na_enum(spv_c_stale);
    na_eput(32);
    na_enum(spv_pump_us / 1000);
    na_eput(32);
    na_enum(spv_c_busy / 1000);
    na_eput(47);
    na_enum(spv_c_rep / 1000);
    na_eputs(bufaddr(spv_m_dr), 16);
    na_enum(spv_n_drain);
    na_eput(47);
    na_enum(spv_drain_us / 1000);
    return 0;
}


// --- the mempool process -----------------------------------------------------------

// A state record (a committed block's write set 5, the block itself 6)
// over this process's state.
fn spv_apply(op: u64, pn: u64) -> u64 {
    if op == 6 {
        spv_take_block(spv_sbp());
        return 0;
    }
    if spv_stale == 1 {
        return 0;
    }
    let bad = 0;
    let e = spv_ehp();
    if op == 5 {
        af_gen = wadd(af_gen, 1);    // node/adm_fast.tl's per-head facts are stale
        if vpl_state_begin_block(load64(e + 80), 0) != IfRes.Ok {
            bad = 1;
        } else if ovl_ws_apply(mem_sl(spv_sbp(), SPV_SB, 0, pn), pn) != IfRes.Ok {
            bad = 1;
        }
        state_par_settle();
    }
    if bad == 1 {
        spv_stale = 1;
        store64(spv_ctlp() + SPV_C_STALE, 1);
    }
    return 0;
}

@run(report) fn spv_replay() -> u64 {
    let k = 0;
    while k < 64 fuel 64 {
        let c = spv_ctlp();
        let w = load64(c + SPV_C_MW);
        let r = load64(c + SPV_C_MR);
        if w == r {
            break;
        }
        let eh = spv_ehp();
        spv_cg(spv_m2p(), SPV_M2, r, eh, SPV_EH);
        let len = load64(eh);
        let op = load64(eh + 8);
        // A record shorter than its header, past the payload buffer or the
        // ring's written bytes, or cursors gone back (they only grow, so
        // w < r means corrupt shared memory): exit 9, as the old checked
        // w - r trapped. pn and w - r are read only past len >= SPV_EH and
        // w >= r.
        let pn = wsub(len, SPV_EH);
        if len < SPV_EH || w < r || pn > SPV_SB || wsub(w, r) < len {
            syscall6(60, 9, 0, 0, 0, 0, 0);
            return k;
        }
        if pn > 0 {
            spv_cg(spv_m2p(), SPV_M2, wadd(r, SPV_EH), spv_sbp(), pn);
        }
        store64(c + SPV_C_MR, wadd(r, len));
        spv_apply(op, pn);
        store64(c + SPV_C_OPS, wadd(load64(c + SPV_C_OPS), 1));
        k = k + 1;
    }
    return k;
}

// Peers' transactions the consensus process received, into the intake
// queue (node/val_glue.tl node_tx_in, vg_iq_put).
fn spv_gin_drain() -> u64 {
    let k = 0;
    while k < 256 fuel 256 {
        let typ = 0;
        if spv_gin != 0 {
            typ = spv_rget(spv_gin, SPV_GIN, SPV_C_GW, SPV_C_GR, spv_sbp(), SPV_SB);
        }
        if typ == 0 {
            break;
        }
        // the payload is padded: its own length is its first word
        // (spv_rget halts on a payload longer than SPV_SB)
        let sb = spv_sbp();
        let n = load64(sb);
        let rn = spv_rn;
        if rn >= 8 && rn <= SPV_SB {
            let lim = rn - 8;
            if n <= lim {
                if typ == 1 {
                    node_tx_in(sb + 8, n);
                } else {
                    vg_iq_put(sb + 8, n, 0);
                }
            }
        }
        k = k + 1;
    }
    return k;
}

var spv_m_mp: [u8; 32] = "node: mpool busy/rep/ops ";
var spv_m_blk: [u8; 16] = " blk ";
var spv_m_rdy: [u8; 24] = " ready put/drop ";

fn spv_child_line(busy: u64, rep: u64) -> u64 {
    na_eputs(bufaddr(spv_m_mp), 32);
    na_enum(busy / 1000);
    na_eput(47);
    na_enum(rep / 1000);
    na_eput(47);
    na_enum(load64(spv_ctlp() + SPV_C_OPS));
    na_eputs(bufaddr(spv_m_blk), 16);
    na_enum(vr_n_blk);
    na_eputs(bufaddr(spv_m_rdy), 24);
    na_enum(spv_n_rput);
    na_eput(47);
    na_enum(spv_n_rdrop);
    if (vg_n_gout | vg_n_gin) != 0 {
        na_eputs(bufaddr(vg_m_gos), 32);
        na_enum(vg_n_gout);
        na_eput(47);
        na_enum(vg_n_gin);
        na_eput(47);
        na_enum(vg_n_gnew);
    }
    vg_in_stats();
    vg_pool_stats();
    na_eput(10);
    na_eflush();
    return 0;
}

// armed: its death signal, made after the fork (#518)
fn spv_child(armed: PdArmed) -> u64 {
    spv_role = 2;
    nd_prefault(spv_m2, SPV_M2, 0);     // the ring it replays, mapped in this process (spv_start)
    st_fork_rd = wmul(st_fork_rd, 3);   // a reader of the disk store (node/state_disk2_rd.tl)
    store64(spv_ctlp() + SPV_C_PID, nd_getpid());
    ovl_mirror(0, 0, 0, 0, 0);
    imp_px_vpx = 0;
    imp_px_pool = 0;
    if_txquiet = 1;
    // the RPC's front workers and the sender recovery workers, this
    // process's own, forked without the state they never read
    // (node/val_harness.tl vh_fork_idle)
    vh_fork_idle(1);
    vr_fr_n = rfr_start(vr_fr_k);
    rcw_start(vg_recw);
    vh_fork_idle(0);
    pl_init();                       // the RPC pool's buffers before the first admission (static allocation)
    vg_inrun = 1;
    let busy = 0;
    let rep = 0;
    let idle = 0;
    let next = wadd(imp_now_ms(), 1000);
    while 1 fuel 18446744073709551615 {
        let t0 = imp_now_us();
        let req0 = wadd(wadd(vr_n_req, vg_n_iq_adm), vr_n_fr);
        let did = spv_replay();
        let t1 = imp_now_us();
        if did > 0 {
            rep = wadd(rep, wsub(t1, t0));
        }
        did = did + spv_gin_drain();
        node_intake(imp_now_ms());
        rpc_admit_flush();
        if did > 0 || wadd(wadd(vr_n_req, vg_n_iq_adm), vr_n_fr) != req0 {
            busy = wadd(busy, wsub(imp_now_us(), t0));
            idle = 0;
        } else {
            idle = wadd(idle, 1);
            if idle < 32 {
                nd_yield();
            } else {
                spv_nap(100);
            }
        }
        let now = imp_now_ms();
        if now >= next {
            next = wadd(now, 1000);
            let c = spv_ctlp();
            store64(c + SPV_C_BUSY, busy);
            store64(c + SPV_C_REP, rep);
            store64(c + SPV_C_LOOP, wadd(load64(c + SPV_C_LOOP), 1));
            spv_child_line(busy, rep);
            if nd_getppid() != spv_ppid {
                spv_exit_group(0);
            }
        }
    }
    return 0;
}

