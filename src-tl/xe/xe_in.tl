// xe_in.tl: xe intake on the node, prefix xin_ (docs/engine/xe_intake.md
// section 7). In a STATE_FILES=xe validator run with TL_XE_SRC=1
// (whatever TL_SPLITVAL says; 0, the default for now, keeps today's intake
// and xe's pipeline on xe_src.tl's v0 feed), the front workers (node/rpc_fw.tl, its FW_XE
// hooks, on only in xe builds) stage each eth_sendRawTransaction request
// through xe_fe (src-tl/xe/xe_fe.tl: HTTP, JSON, hex, one RLP walk, the
// hot shape), complete a batch once per loop (xe_fe_batch: hashes,
// recovery, replay hash, seen slot) and publish each hot record with its
// raw bytes on the worker's F->A ring and arena (src-tl/xe/xe_ring.tl:
// xq_new and xq_anew, made by xin_init before the workers fork).
//
// No mempool process: xe's intake owns the mempool role, and the node's
// state is held once, by the consensus process (today's mempool process
// mirrors it, ovl_mirror, a second copy as large as the first). The
// workers fork from the consensus process (xin_start, node/spv.tl
// spv_start's FW_XE hook), which runs admission in its intake step
// (node/val_glue.tl node_intake's hook, and before each selection):
// xin_drain drains every worker's ring, admits each contiguous run with
// xe_adm_batch (src-tl/xe/xe_adm.tl, in place on the ring's records,
// raw_ref the arena offset; record and raw bytes copied into admission's
// pool slab, xe_mem's region XM_R_RECS), which writes each record's
// verdict into its flags, releases the run and its arena bytes, wakes the
// worker, and publishes the admitted refs on the ready ring. The leader
// takes them through xe_src_* (src-tl/xe/xe_src_adm.tl), reading records
// and raw bytes in the slab, and sends finalized and dropped refs back on
// the fin ring, which admission frees (xe_adm_fin). The ready and fin
// rings are the seam a separate admission process would take (both ends
// are one role today). Nothing of today's intake runs for these: no
// pl_admit, no spv ready ring, no mp_add, no recovery workers, no
// classification.
//
// The worker answers a request once the ring's tail passed its record, in
// order per connection with its other requests (node/rpc_fw.tl
// fw_answer_conn): admitted, the answer xe_fe writes ({"jsonrpc","id",
// "result"}, rpc_one's bytes); already pending (XadRej.Dup) or the pool
// full (XadRej.Full), rpc_one's error ("already known" -32000, "txpool is
// full" -32003, as node/rpc_pool.tl pl_admit refuses them); any other
// refusal, the request goes on today's path from there (fw_rpc staging,
// pl_admit), so its answer is pl_admit's byte for byte, whatever it says.
// A request xe_fe does not take, or not of the hot shape, goes today's
// path at once. While admission's pool is nearly full (the count it
// publishes on the shared page) a hot request is answered "txpool is full"
// at once, with no hold. Records stay in their ring entries until
// answered: the worker reserves an entry only once its previous record was
// answered.
//
// Roles (xq_set_role): the consensus process XIN_RA (admission and the
// leader), front worker s XIN_RF + s.
//
// Admission runs in a process of its own by default (TL_XE_ADM_PROC=0 keeps
// it in the consensus process, the old path): it moves admission into a
// process of its own (role XIN_RAP), forked once from the consensus process
// right after the front workers (so it holds their eventfds and ring header
// to wake them) and, like them, without the node's state
// (node/val_harness.tl vh_fork_idle): a worker's answer then waits for
// admission alone, not for the leader's next step between its proposals.
// It owns the worker rings' consumer ends, the ready ring's producer end
// and the fin ring's consumer end, and pool slots 0 .. xin_alo (the pool's
// slots, xe_adm_cap(), less XIN_GEN)
// (and footprint slots below XIN_FPA); the consensus process keeps the top
// XIN_GEN slots for the general records it pools from its mempool (xe_adm.tl
// xe_adm_part: two admissions over one slab, never the same slot) and frees
// those itself. Admission's state reads come from what the leader publishes
// (src-tl/xe/xe_seam_node.tl's caches: balances by account index, token
// policies; its head's facts on the
// control page): a record whose sender's balance is not published yet waits
// in its ring (later records of that worker behind it) and the leader fills
// it at its next step, asked on a request ring; the leader refreshes each
// finalized ref's sender before it gives the ref back, marking it finalized
// (XIN_FINC) so admission puts its seen value in its own seen table as it
// frees it (xin_fins). A transaction today's
// path decided before (refused here for a reason pl_admit may not share) goes
// there again (XadRej.Fwd), so its answer stays pl_admit's. The head's facts the hot shape takes
// (chain id, gas constants) go from admission to the workers on a shared
// page (xin_ctl, a version word odd while written), with admission's
// pooled count at offset 40.

@deterministic;

const XIN_N = 4096;            // ring entries per worker (XR records)
const XIN_NM = 4095;
const XIN_AB = 16777216;       // arena bytes per worker
const XIN_AM = 16777215;
const XIN_FEE_FLOOR = 600000000; // the pool's minimum fee cap (node/rpc_pool.tl PL_FEE_FLOOR)
const XIN_RA = 2;              // the consensus process's role (admission, the leader)
const XIN_RF = 16;             // front worker s's role: XIN_RF + s
const XIN_RAWS = 2048;         // a staged raw transaction's room (XFE_MAXRAW)
const XIN_RAWB = 524288;       // XFE_B * XIN_RAWS
const XIN_IDB = 262144;        // XIN_N * XFE_IDMAX
const XIN_ANS = 4096;          // an answer's room
const XIN_QN = XAD_PMAX;       // the ready and fin rings' u32 refs at most (xin_qn: the pool's slots, a power of two)
const XIN_RAP = 3;             // admission's own process's role (TL_XE_ADM_PROC=1)
const XIN_GEN = 16384;         // with it: the pool slots the consensus process keeps for general records (the top ones)
const XIN_FPA = 8192;          // and the footprint slots admission's process takes (the rest are the consensus process's)
const XIN_RQN = 16384;         // the request ring's entries (xe_seam_node.tl XSN_RQE bytes each)
const XIN_C_HEAD = 512;        // control page: the leader's head facts: seq @512, timestamp @520, gas limit @528, number @536, per-tx gas cap @544, base fee @552
const XIN_C_A = 2560;          // admission's process's counters (its own lines): 16 words
const XIN_C_AR = 2688;         // and its refusals by code: 16 words
const XIN_C_NAP = 4088;        // a word nobody writes: admission's process sleeps on it (a timed wait)
const XIN_ASPIN = 64;          // passes that found nothing before it sleeps
const XIN_ANAP = 50000;        // its sleep (ns): the longest a published record waits for it when busy lately
const XIN_AIDLE = 2048;        // passes in a row with nothing after which it sleeps XIN_ANAPL instead
const XIN_ANAPL = 1000000;     // (an idle node's admission wakes 1,000 times a second, not 20,000)
const XIN_FWN = 65536;         // admission's process: transactions it sent today's path (direct-mapped)
const XIN_FWM = 65535;
const XIN_FINC = 2147483648;   // a fin ring word's bit 31: its ref was finalized (included), else dropped (refs < 2^19, XAD_PMAX)
const XIN_C_AS = 2816;         // control page: admission's process's seen cells put, overwritten early (2 words)
const XIN_C_SX = 2832;         // and the records it sent today's path for a seen value it could not know
const XIN_WN = 4096;           // admission's process: records parked waiting for a balance (a copy each, with its raw bytes)
const XIN_WNM = 4095;
const XIN_WRB = 1048576;       // XIN_WN * XR_SZ
const XIN_WXB = 2097152;       // XIN_WN * XAD_RAWC
const XIN_WBM = 16383;         // its sender buckets (XIN_WBM + 1)
const XIN_WGAP = 100000;       // ns between its walks over the parked records

var xin_on: u64;               // 1: the rings exist (xin_init ran)
var xin_k: u64;                // workers with rings
var xin_q: [u64; 16];          // worker s's ring and arena ids
var xin_a: [u64; 16];
var xin_rq: u64;               // the ready ring (A->L) and the fin ring (L->A): u32 refs
var xin_fq: u64;
// The pool's size (xe_seam_node.tl xe_adm_size, chosen in xin_init before
// any fork, so every role holds the same values).
var xin_cap: u64;              // the pool's slots
var xin_qn: u64;               // the ready and fin rings' entries: the power of two at least xin_cap
var xin_alo: u64;              // xin_cap - XIN_GEN: refs below are admission's process's (with xin_aon)
var xin_full: u64;             // xin_cap - XIN_N: xin_full_at()
var xin_ctl: u64;              // 4096 shared bytes: version, chain, gtx, gzero, gfloor, pooled
var xin_role: u64;             // this process: 0 none, 1 admission and the leader (only the leader when xin_aon), 2 a worker, 3 admission's own process
var xin_aon: u64;              // 1: admission in a process of its own (the default; TL_XE_ADM_PROC=0 clears it)
var xin_apid: u64;             // its pid (the consensus process's)
var xin_rqq: u64;              // the request ring (admission -> the leader)
var xin_k_ap: [u8; 16] = "TL_XE_ADM_PROC=";
var xin_k_cpu: [u8; 16] = "TL_XE_ADM_CPU=";
var xin_k_sb: [u8; 16] = "TL_XE_SEEN_SB=";   // a test's: the seen cache's buckets (xe_seam_node.tl xsn_ap_map)
var xin_ahd: [u64; 4];         // admission's process: the head facts it took (seq, timestamp, gas limit, number)
var xin_aidle: u64;            // passes in a row that found nothing
var xin_n_wait: u64;           // passes a ring waited for a balance (the parked table full), records sent today's path again (XadRej.Fwd), passes, sleeps
var xin_n_fwd: u64;
var xin_n_pass: u64;
var xin_n_nap: u64;
var xin_acpu: u64;             // the CPU it pinned itself to + 1 (0: none)
var xin_fwk: [u64; 65536];     // its forwarded transactions: replay key | 1, valid_before
var xin_fwv: [u64; 65536];
var xin_lfin: u64;             // the leader: its own general refs freed (with 3)
var xin_lstep_n: u64;          // its steps
var xin_lhd: u64;              // the head number it last published
var xin_rfk: [u64; 4096];      // its refreshes this step: account idx + 1, step
var xin_rfs: [u64; 4096];
var xin_tmp4: [u8; 8];
var xin_tmp16: [u8; 16];
var xin_fma: [u8; 24];         // the fee manager's address (0xfeec, 18 zero bytes)
var xin_abusy: u64;            // ns admission spent in passes that had records or fins (the stats line's abusy_us)
var xin_said: u64;             // the stats line's next time (ms)
// a worker's own
var xin_s: u64;                // its slot
var xin_next: u64;             // the ring position the next staged record takes
var xin_free: u64;             // positions below are answered (their entries reusable)
var xin_ab: [u8; 4096];        // per position: answered (or gone today's path)
var xin_idn: [u64; 4096];      // per position: the request id's length
var xin_hc: [u64; 4096];       // staged requests in staging order: connection, position
var xin_hp: [u64; 4096];
var xin_hh: u64;
@capacity(XIN_N, full) var xin_hn: u64;
var xin_bc: [u64; 4096];       // decided requests held behind a parked record (their own, or their connection's first): connection, position
var xin_bp: [u64; 4096];
@capacity(XIN_N, drop) var xin_nheld: u64;
var xin_bk: [u8; 4096];        // per position: 1 while it is held there
var xin_cv: u64;               // the facts' version this worker took
var xin_raw0: u64;             // XIN_RAWB: staged raw bytes (nd_mmap)
var xin_id0: u64;              // XIN_IDB: ids per position
var xin_ans0: u64;             // XIN_ANS: an answer
var xin_n_st: u64;             // counters: staged, published, admitted answers, refusals, to today's path
var xin_n_pub: u64;
var xin_n_ok: u64;
var xin_n_ref: u64;
var xin_n_old: u64;
var xin_n_full: u64;
// admission's own (the mempool process)
var xin_n_in: u64;             // records drained, admitted, refs published to the leader, freed by it
var xin_n_adm: u64;
var xin_n_rdy: u64;
var xin_n_fin: u64;
var xin_n_mp: u64;             // general records from the mempool, over XAD_RAWC bytes, footprints kept
var xin_n_big: u64;
var xin_n_fp: u64;
var xin_mq: u64;               // the mempool ring position fed up to (xin_mfeed)
var xin_fb: [u8; 1024];        // a pass's pooled refs (u32 each), for xe_adm_fps
var xin_wr: [u8; 1048576];     // admission's process: parked records (XR_SZ each), their raw bytes (XAD_RAWC each)
var xin_wx: [u8; 2097152];
var xin_wsv: [u64; 4096];      // per slot: its worker + 1 (0: free), its ring position
var xin_wpv: [u64; 4096];
var xin_wo: [u64; 4096];       // the parked slots in arrival order
@capacity(XIN_WN, full) var xin_wn: u64;
var xin_wfs: [u64; 4096];      // the free slots (a stack, filled at the first park)
@capacity(XIN_WN, drop) var xin_wfn: u64;
var xin_wini: u64;
var xin_wb: [u64; 16384];      // parked records per sender bucket
var xin_wbs: [u64; 16384];     // per bucket: the walk that found a record of it still waiting
var xin_ww: u64;               // walks, the last one's time (ns)
var xin_wt: u64;
var xin_n_park: u64;           // records parked
var xin_mrec: [u8; 256];       // the record xin_mfeed builds (XR_SZ)
var xin_now0: u64;
var xin_k_src: [u8; 16] = "TL_XE_SRC=";
var xin_k_acc: [u8; 16] = "TL_XE_ACCTS=";
var xin_f0: u64;               // this process's page faults when its role started (xo_faults)
var xin_fs: u64;               // admission's faults at the last stats line
var xin_fx: u64;               // faults inside xe's own calls (a worker's flushes; admission's drains)
var xin_fxs: u64;              // admission's xin_fx at the last stats line
const XIN_C_FLT = 1024;        // control page: worker s's page faults since its role started @1024 + 64 s, inside its flushes @+8

// Admission's and the leader's tables (xe_adm.tl, xe_src_adm.tl: ~37 MiB
// of private globals; the pending and debit tables are touched at random,
// so all of them end up resident anyway): every page written once now (each
// element rewritten with its own value (xor a run-time 0), one per 4 KiB, then the last), so
// their first touches happen here and not in admission's loop. xin_z is
// 0 at run time, a value the compiler cannot fold, so the stores stay.
var xin_z: u64;
var xin_popd: u64;             // 1 once xin_pop_tables ran (the first drain)
@insns(237179)
fn xin_pop_tables() -> u64 {
    // the pending and debit tables: the homes in use and a probe run past
    // the last (xe_adm.tl xad_hm: the pool's size picks them)
    let e = 2 * ((xad_hmp & XAD_PTM) + 1 + XAD_PCAP);
    let i = 0;
    while i < e && i < XAD_PTW fuel 8192 {
        xad_pt[i] = xad_pt[i] ^ xin_z;
        i = i + 512;
    }
    e = 4 * ((xad_hmd & XAD_DTM) + 1 + XAD_PCAP);
    i = 0;
    while i < e && i < XAD_DTW fuel 16384 {
        xad_dt[i] = xad_dt[i] ^ xin_z;
        i = i + 512;
    }
    // per pool slot: the pool's slots; the rings: their mask's
    e = xe_adm_cap();
    i = 0;
    while i < e && i < XAD_PMAX fuel 1024 {
        xad_fs[i] = xad_fs[i] ^ xin_z;
        xad_live[i] = xad_live[i] ^ xin_z;
        xad_nlo[i] = xad_nlo[i] ^ xin_z;
        xad_nhi[i] = xad_nhi[i] ^ xin_z;
        xad_fpr[i] = xad_fpr[i] ^ xin_z;
        i = i + 512;
    }
    e = (xe_adm_qmk() & XAD_PMK) + 1;
    i = 0;
    while i < e && i < XAD_PMAX fuel 1024 {
        xad_rdq[i] = xad_rdq[i] ^ xin_z;
        xad_lq[i] = xad_lq[i] ^ xin_z;

        i = i + 512;
    }
    i = 0;
    while i < 16384 fuel 16384 {
        xad_fps[i] = xad_fps[i] ^ xin_z;
        i = i + 512;
    }
    xad_fps[16383] = xad_fps[16383] ^ xin_z;
    return 0;
}

// The leader's own tables (xe_src_adm.tl xsa_*), written once as xin_pop_tables does.
fn xin_pop_leader() -> u64 {
    let e = xe_adm_cap();
    let i = 0;
    while i < e && i < XAD_PMAX fuel 1024 {
        xsa_pr[i] = xsa_pr[i] ^ xin_z;
        i = i + 512;
    }
    e = (xe_adm_qmk() & XAD_PMK) + 1;
    i = 0;
    while i < e && i < XAD_PMAX fuel 1024 {
        xsa_q[i] = xsa_q[i] ^ xin_z;
        i = i + 512;
    }
    e = xe_adm_cap();
    i = 0;
    while i < e && i < XAD_PMAX fuel 128 {
        xsa_st[i] = xsa_st[i] ^ (xin_z & 255);
        xsa_try[i] = xsa_try[i] ^ (xin_z & 255);
        i = i + 4096;
    }
    return 0;
}

// Admission's account cap: TL_XE_ACCTS rounded up to a power of two, at
// least 1,024 and at most half of XAI_CAPMAX; unset: 131,072. The account
// index (xe_aix.tl) gets twice as many cells.
fn xin_acap() -> u64 {
    let want = imp_env(bufaddr(xin_k_acc), 12, 0);
    if want == 0 {
        return 131072;
    }
    let a = 1024;
    let k = 0;
    while k < 16 fuel 16 {
        if a < want && a < XAI_CAPMAX / 2 {
            a = a * 2;
        }
        k = k + 1;
    }
    return a;
}
var xin_m_known: [u8; 16] = "already known";
var xin_m_full: [u8; 16] = "txpool is full";
var xin_m_incl: [u8; 48] = "expiring nonce transaction already included";

// ---- setup ---------------------------------------------------------------

// The pool size xe_adm_size chose and why, logged once (node only: the
// offline builder links xe_seam_node.tl without the node's log).
fn xin_pool_say() -> u64 {
    let n = xsn_pn;
    let why = xsn_pwhy;
    let rate = xsn_prv;
    na_eputs(bufaddr(xsn_m_pool), 20);
    na_enum(n);
    na_eputs(bufaddr(xsn_m_by), 4);
    if why == XsnPw.Rate {
        na_eputs(bufaddr(xsn_m_w1), 4);
    } else if why == XsnPw.Mem {
        na_eputs(bufaddr(xsn_m_w2), 6);
    } else if why == XsnPw.Env {
        na_eputs(bufaddr(xsn_m_w3), 10);
    } else {
        na_eputs(bufaddr(xsn_m_w0), 5);
    }
    na_eputs(bufaddr(xsn_m_rate), 6);
    na_enum(rate);
    na_eputs(bufaddr(xsn_m_mem), 12);
    na_enum(xsn_pmem);
    na_eputs(bufaddr(xsn_m_mb), 9);
    na_enum(n * XAD_SLOTB / 1048576);
    na_eput(10);
    na_eflush();
    return 0;
}

// The consensus process, before the front workers fork (xin_start),
// with k front workers to come: xe's allocator (the account index, admission's pool, the workers' xe_fe
// staging) and one ring and arena per worker. 1 when on.
fn xin_init(k: u64) -> u64 {
    if xin_on != 0 || k == 0 {
        return 0;
    }
    let n = k;
    if n > 16 {
        n = 16;
    }
    // xe's key table too (xe_st.tl): this process owns it (xs_open; the
    // workers forked later hold no owner handle), the leader interning the
    // general tier's footprints (xe_fp.tl)
    let acap = xin_acap();
    xin_aon = 0;
    if imp_env(bufaddr(xin_k_ap), 15, 1) != 0 {
        xin_aon = 1;
    }
    let ar = XIN_RA;
    if xin_aon == 1 {
        ar = XIN_RAP;
    }
    xe_adm_size();
    xin_pool_say();
    if xai_plan(2 * acap) != 0 || xe_adm_plan() != 0 || xe_fe_plan(n) != 0 || xs_plan(XFP_KCAP, XFP_WCAP) != 0 || xm_open(XO_POP) != 0 || xai_init(acap, wadd(imp_now_us(), 7)) != 0 {
        return 0;
    }
    // the pool's size (xe_adm_plan chose it): the split, the rings, the
    // workers' threshold
    let pn = xe_adm_size();
    if pn < XIN_GEN + XIN_N || pn > XAD_PMAX {
        return 0;
    }
    xin_cap = pn;
    xin_alo = pn - XIN_GEN;
    xin_full = pn - XIN_N;
    xin_qn = xad_p2m(pn) + 1;
    xs_open(XFP_KCAP, XFP_WCAP);
    xin_ctl = nd_mmap_shared(4096);
    // nobody sleeps on these two (each side polls them in its loop): no
    // fence in their publish or release, so the leader's calls stay
    // allocation-free (xo_fence's first use maps its page)
    xin_rq = xq_new(xin_qn, 4, ar, XIN_RA, XQ_O_NOFENCE);
    xin_fq = xq_new(xin_qn, 4, XIN_RA, ar, XQ_O_NOFENCE);
    if xin_rq == XQ_NONE || xin_fq == XQ_NONE {
        return 0;
    }
    if xin_aon == 1 {
        // admission's own process: its asks, and the caches the leader
        // publishes for it (xe_seam_node.tl), mapped before every fork
        xin_rqq = xq_new(XIN_RQN, XSN_RQE, XIN_RAP, XIN_RA, XQ_O_NOFENCE);
        if xin_rqq == XQ_NONE {
            return 0;
        }
        if xsn_ap_map(acap, xin_rqq, imp_env(bufaddr(xin_k_sb), 14, 0)) != 0 {
            return 0;
        }
        // the fee manager indexed now, while this process still writes the
        // account index: after the fork only admission's process inserts,
        // and the leader's x3 finds it (xe_idx.tl xi_init)
        let fm = bufaddr(xin_fma);
        store8(fm, 0xfe);
        store8(fm + 1, 0xec);
        xai_insert(fm);
    }
    let s = 0;
    while s < n && s < 16 fuel 16 {
        let q = xq_new(XIN_N, XR_SZ, XIN_RF + s, ar, 0);
        let a = xq_anew(XIN_AB, XIN_RF + s, ar, 0);
        if q == XQ_NONE || a == XQ_NONE {
            return 0;
        }
        xin_q[s] = q;
        xin_a[s] = a;
        s = s + 1;
    }
    xin_k = n;
    xin_on = 1;
    return 1;
}

// node/spv.tl spv_start (and xin_listen): 1 when xe's
// intake takes this validator's transactions: TL_XE_SRC=1 and the RPC on,
// no mempool process yet (TL_XE_SRC=0, the default for now: today's intake,
// and xe's pipeline on xe_src.tl's v0 feed).
fn xin_want() -> u64 {
    if vr_on == 1 && spv_role == 0 && imp_env(bufaddr(xin_k_src), 10, 0) == 1 {
        return 1;
    }
    return 0;
}

// node/val_glue.tl's hook where the front workers would start (node/
// val_rpc.tl vr_listen's 1 << 33): with xe's intake, only their count, for
// xin_start to fork them after xe's rings; else vr_listen's as without it.
fn xin_listen() -> u64 {
    if xin_want() == 1 {
        // the leader (this process) and admission's process take a core
        // each on one L3 (lib/layout.tl) before the front workers are
        // counted on the rest
        ly_hot(LY_R_LEADER);
        if imp_env(bufaddr(xin_k_ap), 15, 1) != 0 {
            ly_hot(LY_R_ADM);
        }
        vr_fr_k = ly_use(LY_FRONT, imp_env(bufaddr(vr_k_rpcw), 8, ly_count(LY_FRONT)));
        vr_fr_pend = 0;
        return 0;
    }
    return vr_listen(1 << 33);
}

// node/spv.tl spv_start for xe's intake, whatever TL_SPLITVAL says: no
// mempool process (nothing mirrors the state); xe's rings (xin_init), then
// the front workers forked from this process, then its role (admission
// and the leader, xin_role_a). 0: no mempool process runs.
fn xin_start() -> u64 {
    xin_init(vr_fr_k);
    flush();
    na_eflush();
    if vr_fr_n == 0 {
        // they read no state: forked without it (node/val_harness.tl)
        vh_fork_idle(1);
        vr_fr_n = rfr_start(vr_fr_k);
        if xin_aon == 1 && xin_on == 1 {
            // after the workers: it wakes them (their eventfds and ring
            // header), and it reads no state either
            xin_afork();
            ly_use(LY_ADM, 1);
        }
        vh_fork_idle(0);
    }
    // the leader on its own core from now on (lib/layout.tl; nothing when
    // there are too few cores): every worker forked later narrows itself
    // to the pool's CPUs (ly_child)
    ly_pin(LY_R_LEADER);
    xin_role_a();
    return 0;
}

// TL_XE_ADM_PROC=1: admission's own process forked (it never returns:
// xin_achild); its pid kept.
fn xin_afork() -> u64 {
    let pp = xo_getpid();
    flush();
    na_eflush();
    let pid = xo_fork();
    if pid == 0 {
        xin_achild(pp);
        exit(0);
    }
    if pid > 18446744073709547520 {
        rt_fatal(97);
    }
    xin_apid = pid;
    // the account index's one writer is admission's process now: the
    // leader's x3 only finds (xe_idx.tl xi_get_ax)
    xi_wpid = pid;
    // the workers' publish eventfd (node/rpc_fw.tl fw_map) wakes whoever
    // drains their rings, admission's process now: the consensus process
    // stops polling it (net/peers.tl np_poll), so a publish no longer
    // wakes the leader for nothing
    np_xfd = 0;
    return 0;
}

// Admission's process after its fork: it dies with the consensus process,
// pins itself (TL_XE_ADM_CPU=c: CPU c; else the core lib/layout.tl
// reserved for it beside the leader's; with too few cores for one, role
// A's CPU in xe_topo.tl's table, XE_TOPO or its default, folded onto the
// CPUs this process may use), builds its own generated code (as a front worker does: it forks
// before the node sets its up), takes its role, its pool slots, the
// leader's caches for its seams, and runs.
fn xin_achild(pp: u64) -> ! {
    xo_pdeath(pp);
    let c = imp_env(bufaddr(xin_k_cpu), 14, ly_hot_cpu(LY_R_ADM));
    if c < 1024 {
        if xo_pin(c) == 0 {
            xin_acpu = c + 1;
        }
    } else {
        if xn_env() == 0 {
            xn_spec_default();
        }
        if xn_parse() == 0 && xn_assign() == 0 {
            let r = xn_rid(XnRole.Adm, 0);
            let cpu = xn_cpu_of(r);
            if r != 0 && cpu < 1024 && xo_pin(cpu) == 0 {
                xin_acpu = cpu + 1;
            }
        }
    }
    pc_jit_init();
    n_out = 0;
    xq_set_role(XIN_RAP);
    // page tables over the shared regions it reads and writes (a forked
    // child has none: xe_mem.tl xm_attach)
    // not the pool slab (XM_R_RECS): the consensus process populated it at
    // xm_open, so admission's first touch of a slot is a minor fault, once,
    // and its share of the slab stays the slots it has used (a small pool
    // at a test's load, not the whole startup-sized slab)
    xm_attach((1 << XM_R_FP) | (1 << XM_R_AIX));
    xe_adm_open();
    xe_adm_tfix();
    if xe_adm_part(0, xin_alo, 0, XIN_FPA) != 0 || xsn_ap_on() != 0 {
        rt_fatal(97);
    }
    xin_role = 3;
    xin_f0 = xo_faults();
    xin_fs = xin_f0;
    xin_aloop();
    return 0;
}

// Admission's process: passes until the consensus process is gone
// (PR_SET_PDEATHSIG); after XIN_ASPIN passes that found nothing, each
// further one waits XIN_ANAP first.
@run(report) fn xin_aloop() -> ! {
    let k = 0;
    while k < XQ_FUEL fuel XQ_FUEL {
        let n = xin_astep();
        if n == 0 {
            xin_aidle = wadd(xin_aidle, 1);
            if xin_aidle > XIN_ASPIN {
                // idle a while (XIN_AIDLE passes, ~0.1 s): longer naps
                let ns = XIN_ANAP;
                if xin_aidle > XIN_AIDLE {
                    ns = XIN_ANAPL;
                }
                xin_n_nap = wadd(xin_n_nap, 1);
                xo_wait(mem_sl(xin_ctlp(), 4096, XIN_C_NAP, 8), 0, ns);
            }
        } else {
            xin_aidle = 0;
        }
        k = k + 1;
    }
    exit(0);
    return 0;
}

@insns(23)
@span(return, 4096) fn xin_ctlp() -> u64 {
    if xin_ctl == 0 {
        rt_fatal(97);
    }
    return mem_sl(xin_ctl, 4096, 0, 4096);
}

// The consensus process, once its front workers forked: its role,
// admission's pool.
fn xin_role_a() -> u64 {
    if xin_on != 1 || xin_role != 0 {
        return 0;
    }
    xq_set_role(XIN_RA);
    xe_adm_open();
    xin_role = 1;
    if xin_aon == 1 {
        // the general records only: the top XIN_GEN slots (its role stays
        // 1, the leader's; xin_aon says admission runs elsewhere)
        if xe_adm_part(xin_alo, xin_cap, XIN_FPA, XFP_NS) != 0 {
            rt_fatal(97);
        }
    }
    xin_f0 = xo_faults();
    xin_fs = xin_f0;
    return 0;
}

// The leader's: 1 when admission feeds xe's pipeline (xe_src_adm.tl).
@insns(13)
@total fn xin_src_on() -> u64 {
    if xin_role == 1 {
        return 1;
    }
    return 0;
}

// The leader's: the ready ring's id, the fin ring's.
@insns(10)
@total fn xin_rqid() -> u64 {
    return xin_rq;
}

@insns(10)
@total fn xin_fqid() -> u64 {
    return xin_fq;
}

// The count from which a front worker answers a hot request "txpool is
// full" at once (xin_stage): when the control page's word at +40 is at
// least this. That word is xe_adm_pooled() of the process that admits hot
// records, rewritten after each of its steps, so it counts pool slots that
// process does not have free:
//   TL_XE_ADM_PROC=0 (admission in the consensus process): every pooled ref
//     of the one admission (hot records and the general records of
//     xin_mfeed) out of the pool's xin_cap slots;
//   admission's own process (the default): its pooled hot refs plus the
//     consensus process's XIN_GEN general slots, counted full whether used
//     or not (xe_adm_part leaves them off its free stack), out of xin_cap.
// So the threshold is xin_cap - XIN_N in both modes: a ring's worth of
// slots (XIN_N, a worker's records in flight) short of full; in admission's
// own process that is xin_cap - XIN_GEN - XIN_N of its own refs. 0 before
// xin_init sized the pool.
@insns(8)
@total fn xin_full_at() -> u64 {
    return xin_full;
}

// The pool's slots (0 before xin_init).
@insns(8)
@total fn xin_pool_cap() -> u64 {
    return xin_cap;
}

// Admission's pooled count as it last published it (the control page's
// word at +40: xin_full_at says what it counts).
@insns(29)
fn xin_pooled() -> u64 {
    if xin_on != 1 {
        return 0;
    }
    return load64(xin_ctlp() + 40);
}

// Front worker s after its clone (node/rpc_fw.tl fw_child): its role, its
// xe_fe staging and buffers.
fn xin_role_f(s: u64) -> u64 {
    if xin_on != 1 || xin_role != 0 || s >= xin_k || s >= 16 {
        return 0;
    }
    xq_set_role(XIN_RF + s);
    if xe_fe_init_xm(s) != 0 {
        xe_fe_init();
    }
    // a forked worker has none of the plan's page tables (xe_mem.tl
    // xm_attach): its staging's, then its own buffers, prefaulted, so its
    // loop takes no page fault (counted below, xin_fw_flush)
    xm_attach(1 << XM_R_FE);
    xin_raw0 = xo_map(XIN_RAWB, XO_PRIV | XO_POP);
    xin_id0 = xo_map(XIN_IDB, XO_PRIV | XO_POP);
    xin_ans0 = xo_map(XIN_ANS, XO_PRIV | XO_POP);
    xin_s = s;
    xin_role = 2;
    xin_f0 = xo_faults();
    return 0;
}

@insns(23)
@span(return, XIN_RAWB) fn xin_rawm() -> u64 {
    if xin_raw0 == 0 {
        rt_fatal(97);
    }
    return mem_sl(xin_raw0, XIN_RAWB, 0, XIN_RAWB);
}

@insns(33)
@span(return, XFE_IDMAX) fn xin_idp(pos: u64) -> u64 {
    if xin_id0 == 0 {
        rt_fatal(97);
    }
    return mem_sl(xin_id0, XIN_IDB, (pos & XIN_NM) * XFE_IDMAX, XFE_IDMAX);
}

@insns(23)
@span(return, XIN_ANS) fn xin_ansm() -> u64 {
    if xin_ans0 == 0 {
        rt_fatal(97);
    }
    return mem_sl(xin_ans0, XIN_ANS, 0, XIN_ANS);
}

// ---- the head's facts (admission writes, the workers read) ----

// The head's base intrinsic gas, gp(GP_TX), as a GasReady: 0 until the gas
// table is set (exec/gas.tl gas_set_fork; every schedule sets it). Only
// this function makes one (115), and the facts' base-gas store
// (xin_facts_gas) takes one only once its 0 is ruled out (116): a worker
// stages with the published facts, and a record staged with a zero base
// gas carries only the expiring nonce's part of its intrinsic gas, which
// TL_XE=3's kernel trusts and charges (the block's gas sum then differs
// from an import's: ImpErr.GasSum).
sealed GasReady = xin_gas_ready;
fn xin_gas_ready() -> GasReady {
    return gp(GP_TX);
}

// The base gas into admission's control slot c (its third word, between
// the sequence word's odd and even stores): a GasReady, so the facts never
// carry a base gas from before the gas table was set.
unitless xin_facts_gas "a store into the facts slot: its result is a status (0), not gas";
@span(c, 4096) fn xin_facts_gas(c: u64, gtx: GasReady) -> u64 {
    store64(c + 16, gtx);
    return 0;
}

// Admission: the chain id and gas constants of its head env.
@insns(104)
@refines(rfxi_ref_facts, rfxi_abs_intake) fn xin_pub_facts() -> u64 {
    if imp_env == 0 {
        return 0;
    }
    let c = xin_ctlp();
    let chain = load64(imp_env_m() + BE_CHAIN_ID);
    let gtx = xin_gas_ready();
    let gz = gp(GP_TX_DATA_ZERO);
    let gf = gp(GP_TX_FLOOR_PER_TOKEN);
    // nothing until the head's gas table is set as well as its chain id: a
    // worker stages with these, and a record staged with a zero base gas
    // carries only the expiring nonce's part of its intrinsic gas, which
    // TL_XE=3's kernel trusts and charges (the block's gas sum then differs
    // from an import's: ImpErr.GasSum). Until then every request takes today's
    // path (xe_fe without the chain id takes none).
    if chain == 0 || gtx == 0 || gz == 0 || (load64(c + 8) == chain && load64(c + 16) == gtx && load64(c + 24) == gz && load64(c + 32) == gf) {
        return 0;
    }
    let v = load64(c);
    store64(c, wadd(v, 1) | 1);
    store64(c + 8, chain);
    xin_facts_gas(c, gtx);
    store64(c + 24, gz);
    store64(c + 32, gf);
    store64(c, wadd(v | 1, 1));
    return 0;
}

// A worker: the facts into xe_fe when they changed.
@insns(68)
@refines(rfxi_ref_facts, rfxi_abs_intake) fn xin_take_facts() -> u64 {
    let c = xin_ctlp();
    let v = load64(c);
    if v == xin_cv || (v & 1) == 1 {
        return 0;
    }
    let chain = load64(c + 8);
    let gtx = load64(c + 16);
    let gz = load64(c + 24);
    let gf = load64(c + 32);
    if load64(c) != v {
        return 0;
    }
    xe_fe_cfg(chain, gtx, gz, gf, HD_EXP_GAS);
    xin_cv = v;
    return 0;
}

// ---- a front worker -----------------------------------------------------------

// Connection c's request at b[pos..he + clen) (its head ends at he, its
// body clen bytes), an eth_send... call: staged through xe_fe when it is
// one record of the hot shape (queued on c as an xe request: 1), else 0
// (today's path takes it); 3 when the ring has no room (wait).
@must fn xin_fw_try(c: u64, b: u64, pos: u64, he: u64, clen: u64) -> u64 {
    if xin_role != 2 || xin_s >= 16 {
        return 0;
    }
    xin_take_facts();
    if wsub(xin_next, xin_free) >= XIN_N || xin_hn == XIN_N {
        return 3;
    }
    if he < pos || he > FW_IB || clen > FW_IB - he || fw_keep(b, pos, he) == 0 {
        return 0;                    // (a request that closes its connection: today's path)
    }
    let hl = he - pos;
    let n = hl + clen;
    if xe_fe_count() >= XFE_B {
        xin_fw_flush();
    }
    let i = xe_fe_count();
    if i >= XFE_B {
        return 0;
    }
    let st = xe_fe_stage(mem_sl(fw_ibuf(c), FW_IB, pos, n), n, mem_sl(xin_rawm(), XIN_RAWB, i * XIN_RAWS, XIN_RAWS), XIN_RAWS);
    if st != XfeStat.Ok {
        return 0;
    }
    let x = xe_fe_rec(i);
    if xe_fe_used() != n || (xr_flags(x) & XR_F_HOT) == 0 {
        xe_fe_drop_last();
        return 0;
    }
    let qn = fw_cg(c, FC_QN);
    if qn >= FW_PQ {
        xe_fe_drop_last();
        return 0;
    }
    let p = xin_next;
    let idn = xe_fe_idn(i);
    if idn > XFE_IDMAX {
        xe_fe_drop_last();
        return 0;
    }
    if load64(xin_ctlp() + 40) >= xin_full_at() {
        // admission's pool nearly full: "txpool is full" at once, no hold
        hd_copy(mem_sl(xin_idp(p), XFE_IDMAX, 0, idn), mem_sl(xe_fe_idp(i), XFE_IDMAX, 0, idn), idn);
        xe_fe_drop_last();
        xin_n_full = wadd(xin_n_full, 1);
        xin_rj_err(mem_sl(xin_idp(p), XFE_IDMAX, 0, idn), idn, XadRej.Full);
        if fw_immediate(c, 1) != 0 {
            return 1;
        }
        fw_cs(c, FC_POS, he + clen);
        return 1;
    }
    hd_copy(mem_sl(xin_idp(p), XFE_IDMAX, 0, idn), mem_sl(xe_fe_idp(i), XFE_IDMAX, 0, idn), idn);
    xin_idn[p & XIN_NM] = idn;
    xin_ab[p & XIN_NM] = 0;
    fw_qs(c, qn, 0, 1 | 2 | 8);
    fw_qs(c, qn, 1, he | (clen << 32));
    fw_qs(c, qn, 2, p);
    fw_qs(c, qn, 3, 0);
    fw_cs(c, FC_QN, qn + 1);
    let hi = wadd(xin_hh, xin_hn) & XIN_NM;
    xin_hc[hi] = c;
    xin_hp[hi] = p;
    xin_hn = xin_hn + 1;
    xin_next = wadd(p, 1);
    xin_n_st = wadd(xin_n_st, 1);
    fw_cs(c, FC_POS, he + clen);
    return 1;
}

// The staged batch completed (xe_fe_batch) and published on the ring: each
// record copied into its entry, its raw bytes into the arena (raw_ref the
// arena offset, pos the bytes' end, for the release).
@refines(rfxi_refview, rfxi_abs_intake) fn xin_fw_flush() -> u64 {
    let n = xe_fe_count();
    if xin_role != 2 || n == 0 || xin_s >= 16 {
        return 0;
    }
    let f0 = xo_faults();
    xe_fe_batch();
    let p = xq_prod(xin_q[xin_s], 1);
    let pa = xq_prod(xin_a[xin_s], 2);
    let f = xq_reserve(p, n);
    if f == 0 {
        xin_fx = wadd(xin_fx, wsub(xo_faults(), f0));
        return 0;                    // no room: published next loop (xin_fw_try keeps the ring's room)
    }
    let m = xq_free_n(f);
    let i = 0;
    while i < m && i < n && i < XFE_B fuel XFE_B {
        let d = xq_slot(p, f, i, XR_SZ);
        xe_fe_copy(i, d);
        let len = xr_raw_len(d);      // at most XIN_RAWS (XFE_MAXRAW), xe_fe's cap
        let off = XQ_NONE;
        if len > 0 && len <= XIN_RAWS {
            off = xq_aput(pa, len);
        }
        if off != XQ_NONE && len <= XIN_RAWS {
            xq_acopy(pa, off, mem_sl(xin_rawm(), XIN_RAWB, i * XIN_RAWS, len), len);
            store64(d + XR_RAW, off & XIN_AM);
            store64(d + XR_POS, wadd(off, len));
        } else {
            store64(d + XR_RAW, XIN_AB);    // past the arena: admission refuses it (today's path)
            store64(d + XR_POS, 0);
        }
        i = i + 1;
    }
    xq_pub(p, f, m);
    xin_n_pub = wadd(xin_n_pub, m);
    xe_fe_reset();
    // this worker's page faults since its role started, for admission's
    // stats line (one writer per line of the control page)
    let f1 = xo_faults();
    xin_fx = wadd(xin_fx, wsub(f1, f0));
    store64(mem_sl(xin_ctlp(), 4096, XIN_C_FLT + 64 * (xin_s & 15), 8), wsub(f1, xin_f0));
    store64(mem_sl(xin_ctlp(), 4096, XIN_C_FLT + 64 * (xin_s & 15) + 8, 8), xin_fx);
    return m;
}

// The ring entry of position p, its record.
@insns(67)
@span(return, XR_SZ) fn xin_ent(p: u64) -> u64 {
    return xq_ent(xin_q[xin_s & 15], p, XR_SZ);
}

// 1 when position p's record was decided (the ring's tail passed it).
@insns(42)
fn xin_decided(p: u64) -> u64 {
    if wsub(wsub(load64(xq_word(xin_q[xin_s & 15], XQ_TAIL)), p), 1) < XIN_N {
        return 1;
    }
    return 0;
}

// node/rpc_fw.tl fw_answer_conn: 1 when connection c's first pending
// request can be answered now (not an xe request, or a decided one whose
// answer xin_fw_answer writes), 0 when it waits; a refusal other than
// already known or a full pool sends the request on today's path here
// (staged into the worker's ring as fw_parse stages it), and it waits for
// that answer.
fn xin_fw_ready(c: u64) -> u64 {
    let w0 = fw_qg(c, 0, 0);
    if (w0 & 8) == 0 {
        return 1;
    }
    let p = fw_qg(c, 0, 2);
    if xin_decided(p) == 0 || xin_parked(p) == 1 {
        return 0;
    }
    let x = xin_ent(p);
    let fl = xr_flags(x);
    let code = (fl >> 8) & 255;
    if (fl & XR_F_ADMIT) != 0 || code == XadRej.Dup || code == XadRej.Full || code == XadRej.Incl {
        return 1;
    }
    // today's path from here
    let w1 = fw_qg(c, 0, 1);
    let bo = w1 & 4294967295;
    let bn = w1 >> 32;
    let room = wsub(wadd(fw_cons, RFR_N), fw_cur);
    if bo > FW_IB || bn > FW_IB - bo || fw_dwait == 1 || room == 0 || room > RFR_N || fw_hn >= RFR_N {
        return 0;
    }
    let base = fw_cur;
    let ns = fw_rpc(1, base, room, mem_sl(fw_ibuf(c), FW_IB, bo, bn), bn);
    rfr_shed = 0;
    if rfr_main == 1 || rfr_again == 1 || ns > room {
        fw_flush();
        return 0;
    }
    xin_ab[p & XIN_NM] = 1;
    xin_n_old = wadd(xin_n_old, 1);
    if ns == 0 {
        // answered at once (rj holds it): kept as a stashed answer
        return xin_stash(c);
    }
    let fl2 = 1 | 2;
    if rfr_ci == ns {
        fl2 = fl2 | 4;
    }
    fw_qs(c, 0, 0, fl2 | (ns << 8));
    fw_qs(c, 0, 2, base);
    fw_cur = wadd(base, ns);
    if fw_hn < RFR_N {
        let hi = wadd(fw_hh, fw_hn) & 4095;
        fw_hc[hi] = c;
        fw_he[hi] = fw_cur;
        fw_hn = fw_hn + 1;
    }
    return 0;
}

// rj's answer kept as connection c's first request's stashed answer (as
// node/rpc_fw.tl fw_immediate stashes one): 1, or 0 when it closed c.
fn xin_stash(c: u64) -> u64 {
    let bn = rj_n;
    if fw_sblive == 0 {
        fw_sbn = 0;
    }
    let o = fw_sbn;
    let h = fw_head(1, bn);
    if bn > RJ_CAP || h == 0 || h > 256 || o > FW_SB {
        fw_close(c);
        return 0;
    }
    let room = FW_SB - o;
    if bn > room || h > room - bn {
        fw_close(c);
        return 0;
    }
    let sb = fw_sbuf();
    mem_copy(mem_sl(sb, FW_SB, o, h), bufaddr(fw_hd), h);
    mem_copy(mem_sl(sb, FW_SB, o + h, bn), mem_sl(rj_mem(), RJ_CAP, 0, bn), bn);
    fw_sbn = o + h + bn;
    fw_sblive = wadd(fw_sblive, 1);
    fw_qs(c, 0, 0, 2);
    fw_qs(c, 0, 3, o | ((h + bn) << 32));
    return 1;
}

// node/rpc_fw.tl fw_answer_head: connection c's first pending request, an
// xe request xin_fw_ready found decided, answered.
fn xin_fw_answer(c: u64) -> u64 {
    let p = fw_qg(c, 0, 2);
    let x = xin_ent(p);
    let fl = xr_flags(x);
    let idn = xin_idn[p & XIN_NM];
    xin_ab[p & XIN_NM] = 1;
    if idn > XFE_IDMAX {
        fw_close(c);
        return 1;
    }
    let id = mem_sl(xin_idp(p), XFE_IDMAX, 0, idn);
    if (fl & XR_F_ADMIT) != 0 {
        xin_n_ok = wadd(xin_n_ok, 1);
        let a = xin_ansm();
        let n = xe_fe_ans(mem_sl(x, XR_SZ, XR_HASH, 32), id, idn, a, XIN_ANS);
        if n == 0 || n > XIN_ANS {
            fw_close(c);
            return 1;
        }
        return fw_put(c, mem_sl(a, XIN_ANS, 0, n), n);
    }
    xin_n_ref = wadd(xin_n_ref, 1);
    xin_rj_err(id, idn, (fl >> 8) & 255);
    return fw_put_rj(c, 1);
}

// rpc_one's error answer for request id[0..idn) into rj: "txpool is full"
// (-32003) for XadRej.Full, else "already known" (-32000).
@span(id, idn) fn xin_rj_err(id: u64, idn: u64, code: u64) -> u64 {
    rj_init();
    rj_obj();
    rj_key(rk_jsonrpc); rj_strz(rk_v20);
    rj_key(rk_id); rj_json(id, idn);
    rj_key(rk_error);
    rj_obj();
    rj_key(rk_code);
    rj_pre();
    rj_b('-');
    rj_afterkey = 1;
    if code == XadRej.Full {
        rj_num(32003);
        rj_key(rk_message); rj_str(bufaddr(xin_m_full), 14);
    } else if code == XadRej.Incl {
        rj_num(32000);
        rj_key(rk_message); rj_str(bufaddr(xin_m_incl), 43);
    } else {
        rj_num(32000);
        rj_key(rk_message); rj_str(bufaddr(xin_m_known), 13);
    }
    rj_end_obj();
    rj_end_obj();
    return 0;
}

// 1 when position p's record (the ring's tail passed it) is parked in
// admission's process: its verdict comes later, written into its entry.
fn xin_parked(p: u64) -> u64 {
    if ((xr_flags(xin_ent(p)) >> 8) & 255) == XadRej.Wait {
        return 1;
    }
    return 0;
}

// 1 when connection c's request at position p, decided but not answered,
// waits on a parked record: its own, or its connection's first request's.
fn xin_held(c: u64, p: u64) -> u64 {
    if xin_parked(p) == 1 {
        return 1;
    }
    if fw_cg(c, FC_QN) != 0 && (fw_qg(c, 0, 0) & 8) != 0 {
        let q = fw_qg(c, 0, 2);
        if xin_decided(q) == 1 && xin_parked(q) == 1 {
            return 1;
        }
    }
    return 0;
}

// After node/rpc_fw.tl fw_loop's answers: every connection whose xe
// request the ring's tail passed, answered in order (fw_answer_conn), and
// the answered positions freed for reuse. A request held behind a parked
// record is set aside (xin_bc, xin_bp) and answered once that record's
// verdict came, so the requests behind it on other connections are
// answered meanwhile and the oldest unanswered one (xin_fw_due) is never
// a parked one.
fn xin_fw_answers(d: u64) -> u64 {
    if xin_role != 2 {
        return 0;
    }
    let k = 0;
    while xin_hn > 0 && k < XIN_N fuel XIN_N {
        let hi = xin_hh & XIN_NM;
        let p = xin_hp[hi];
        let c = xin_hc[hi];
        if xin_decided(p) == 0 {
            break;
        }
        fw_answer_conn(c, d);
        if xin_ab[p & XIN_NM] == 0 && fw_cg(c, FC_FD) != 0 {
            if xin_nheld >= XIN_N || xin_held(c, p) == 0 {
                break;
            }
            xin_bc[xin_nheld & XIN_NM] = c;
            xin_bp[xin_nheld & XIN_NM] = p;
            xin_bk[p & XIN_NM] = 1;
            xin_nheld = xin_nheld + 1;
        }
        xin_hh = wadd(xin_hh, 1);
        if xin_hn > 0 {
            xin_hn = xin_hn - 1;
        }
        k = k + 1;
    }
    xin_fw_held(d);
    k = 0;
    while xin_free != xin_next && k < XIN_N fuel XIN_N {
        let i = xin_free & XIN_NM;
        if xin_ab[i] == 0 || xin_bk[i] == 1 || xin_decided(xin_free) == 0 || xin_parked(xin_free) == 1 {
            break;
        }
        xin_ab[i] = 0;
        xin_free = wadd(xin_free, 1);
        k = k + 1;
    }
    return 0;
}

// The held requests whose parked record has its verdict now answered, in
// staging order (each connection's in request order), then the answered
// ones (or a closed connection's: xin_fw_closed) dropped from the list.
fn xin_fw_held(d: u64) -> u64 {
    let i = 0;
    while i < xin_nheld && i < XIN_N fuel XIN_N {
        let p = xin_bp[i];
        if xin_ab[p & XIN_NM] == 0 && xin_parked(p) == 0 {
            fw_answer_conn(xin_bc[i], d);
        }
        i = i + 1;
    }
    let w = 0;
    i = 0;
    while i < xin_nheld && i < XIN_N fuel XIN_N {
        let p = xin_bp[i];
        if xin_ab[p & XIN_NM] == 0 && w < XIN_N {
            xin_bc[w] = xin_bc[i];
            xin_bp[w] = p;
            w = w + 1;
        } else {
            xin_bk[p & XIN_NM] = 0;
        }
        i = i + 1;
    }
    xin_nheld = w;
    return 0;
}

// node/rpc_fw.tl fw_close: connection c's xe requests will never be
// answered; their entries are free once decided.
@insns(2210)
fn xin_fw_closed(c: u64) -> u64 {
    if xin_role != 2 {
        return 0;
    }
    let qn = fw_cg(c, FC_QN);
    let j = 0;
    while j < qn && j < FW_PQ fuel FW_PQ {
        if (fw_qg(c, j, 0) & 8) != 0 {
            xin_ab[fw_qg(c, j, 2) & XIN_NM] = 1;
        }
        j = j + 1;
    }
    return 0;
}

// 1 when this worker's oldest unanswered record was decided (fw_loop
// then does not sleep).
@insns(55)
fn xin_fw_due() -> u64 {
    if xin_role == 2 && xin_hn > 0 && xin_decided(xin_hp[xin_hh & XIN_NM]) == 1 {
        return 1;
    }
    return 0;
}

// 1 while this worker has records not answered (fw_loop's short wait).
@insns(19)
@total fn xin_busy() -> u64 {
    if xin_role == 2 && (xin_next != xin_free || xe_fe_count() != 0) {
        return 1;
    }
    return 0;
}

// ---- admission (the consensus process) ---------------------------------------

// node/val_glue.tl node_intake's hook: the leader's freed refs back in the
// pool, every worker's published records admitted (xe_adm_one each, in
// place) and released, the admitted refs published to the leader and
// moved onto its queue (xe_src_adm.tl xsa_pump): how many records.
fn xin_drain() -> u64 {
    if xin_role == 1 && xin_aon == 1 {
        return xin_lstep();
    }
    if xin_role != 1 {
        return 0;
    }
    if xin_popd == 0 {
        // once, at the first drain: the validator forks its recovery and
        // block-sender workers after spv_start (node/val_glue.tl), and each
        // fork leaves this process's private pages copy-on-write, so pages
        // written before them fault again at their next write here
        xin_popd = 1;
        xin_pop_tables();
        xin_pop_leader();   // the leader's tables: not admission's process's
        if xo_stack(XO_STKF) != 0 {
            return 0;
        }
        xin_f0 = xo_faults();
        xin_fs = xin_f0;
    }
    let f0 = xo_faults();
    xin_pub_facts();
    let tb0 = xo_now();
    let nf = xin_fins();
    let gl = 0;
    if imp_env != 0 {
        gl = load64(imp_env_m() + BE_GAS_LIMIT);
    }
    if gl == 0 {
        gl = 18446744073709551615;
    }
    // the head's timestamp (s), as pl_admit's window and expiry checks, and
    // its base fee, pl_admit's line between pending and queued (pl_resub):
    // a transaction below it goes today's path, which queues it
    let ts = 0;
    let bf = 0;
    if imp_env != 0 {
        ts = load64(imp_env_m() + BE_TIMESTAMP);
        bf = load64(imp_env_m() + BE_BASE_FEE);
    }
    // a hot record under the head's base fee or the pool's fee cap floor
    // takes pl_admit's path, which queues the first and refuses the second
    // to the client
    if bf < XIN_FEE_FLOOR {
        bf = XIN_FEE_FLOOR;
    }
    xe_adm_head(ts, bf, xin_gcap(gl, gp(GP_TX_GAS_CAP)));
    let total = 0;
    let s = 0;
    while s < xin_k && s < 16 fuel 16 {
        total = wadd(total, xin_drain1(s));
        s = s + 1;
    }
    let tb1 = xo_now();
    let nh = wadd(total, nf);
    // the mempool's new entries, 255 a batch, up to 16 batches a step
    let m = 0;
    while m < 16 fuel 16 {
        let k = xin_mfeed();
        total = wadd(total, k);
        if k < 255 {
            break;
        }
        m = m + 1;
    }
    let tb2 = xo_now();
    xin_ready();
    if nh != 0 {
        xin_abusy = wadd(xin_abusy, wadd(wsub(tb1, tb0), wsub(xo_now(), tb2)));
    }
    xsa_pump();
    store64(xin_ctlp() + 40, xe_adm_pooled());
    xin_fx = wadd(xin_fx, wsub(xo_faults(), f0));
    let now = imp_now_ms();
    if now >= xin_said {
        xin_said = wadd(now, 1000);
        xin_stats();
    }
    return total;
}

// The fin ring's refs (finalized or dropped by the leader) freed. In
// admission's own process a finalized one (XIN_FINC) first puts its
// transaction's seen value (replay key -> valid_before) in the seen table
// its seen checks read (xe_seam_node.tl xe_adm_seen): until the ref is
// freed its pending cell refuses a repeat, from then on the seen value
// does, with nothing between (this process alone writes both).
fn xin_fins() -> u64 {
    let c = xq_cons(xin_fq, 5);
    let f = xq_peek(c, XIN_QN);
    if f == 0 {
        return 0;
    }
    let n = xq_full_n(f);
    let t = bufaddr(xin_tmp4);
    let j = 0;
    while j < n && j < XIN_QN fuel XIN_QN {
        let w = xe_ld32(xq_at(c, f, j, 4));
        let r = w & XAD_PMK;
        xe_st32(mem_sl(t, 8, 0, 4), r);
        let k = xe_adm_fin(mem_sl(t, 8, 0, 4), 1);
        xin_n_fin = wadd(xin_n_fin, k);
        // (a freed slot's record stays as it was until this process pools
        // another transaction in it)
        if k == 1 && (w & XIN_FINC) != 0 && xin_role == 3 {
            let x = xe_adm_rec(r);
            if (xr_flags(x) & XR_F_SENDER) != 0 {
                xsn_kv_put(XSN_T_SEEN, x + XR_SEEN, load64(x + XR_VB), xad_now);
            }
        }
        j = j + 1;
    }
    xq_rel(c, f, n);
    return n;
}

// Admission's ready queue onto the ready ring (in arrival order).
fn xin_ready() -> u64 {
    let have = wadd(wsub(xad_rt, xad_rh), wsub(xad_lt, xad_lh));
    if have == 0 {
        return 0;
    }
    let p = xq_prod(xin_rq, 6);
    let f = xq_reserve(p, have);
    if f == 0 {
        return 0;
    }
    let n = xq_free_n(f);
    let j = 0;
    while j < XIN_QN && j < n fuel XIN_QN {
        if xe_adm_pop(xq_slot(p, f, j, 4), 1) != 1 {
            break;
        }
        j = j + 1;
    }
    xq_pub(p, f, j);
    xin_n_rdy = wadd(xin_n_rdy, j);
    return j;
}

// Worker s's ring: up to 255 records admitted in place (xe_adm_one, as
// xe_adm_batch does each) and released, and their arena bytes.
@refines(rfxi_ref_admit, rfxi_abs_intake) fn xin_drain1(s: u64) -> u64 {
    if s >= 16 {
        return 0;
    }
    let c = xq_cons(xin_q[s], 3);
    let f = xq_peek(c, 255);
    if f == 0 {
        return 0;
    }
    let n = xq_full_n(f);
    let raw = xq_ar(xin_a[s], 0, XIN_AB);
    // the run's state keys read ahead in one batch (xe_seam_node.tl
    // xe_adm_pf; a no-op on the in-memory state)
    // (not in admission's own process: it holds no state, and its seams
    // read the leader's caches)
    if xin_role != 3 && xn_pf_on() != 0 {
        let p = 0;
        while p < n && p < 255 fuel 255 {
            xe_adm_pf(xq_at(c, f, p, XR_SZ));
            p = p + 1;
        }
        xn_pf_flush();
    }
    let j = 0;
    let end = 0;
    let k = 0;
    let wt = 0;
    let pos0 = xq_stat(xin_q[s], 7);   // the run's first ring position (the tail)
    while j < n && j < 255 fuel 255 {
        let r = xq_at(c, f, j, XR_SZ);
        let ref = XAD_NONE;
        let pk = 0;
        if xin_role == 3 && (xin_fwd_has(r) == 1 || xsn_kv_get(XSN_T_MP, r + XR_HASH) > xad_now) {
            // today's path decided it before (it forwarded it, or the
            // leader's mempool holds it): there again
            xad_refuse(r, XadRej.Fwd);
            xin_n_fwd = wadd(xin_n_fwd, 1);
        } else if xin_role != 3 && mp_find(r + XR_HASH) != MP_NONE {
            // already pending as a general record (today's path took it,
            // xin_mfeed pools it: no pending cell of admission's), as
            // pl_admit's "already known" (admission's own process cannot
            // read the mempool: its forward table stands in, xin_fwd_has)
            xad_refuse(r, XadRej.Dup);
        } else if xin_wn > 0 && xin_wb[xin_wbk(r)] != 0 && xin_rawok(r) == 1 {
            // a record of its sender (or of one in its bucket) is parked:
            // parked behind it, so a sender's records are decided in
            // arrival order
            if xin_park(s, wadd(pos0, j), r, raw) == 0 {
                xin_n_wait = wadd(xin_n_wait, 1);
                wt = 1;
                break;
            }
            pk = 1;
        } else {
            xsn_unk = 0;
            ref = xe_adm_one(r, raw, XIN_AB);
            if ref == XAD_NONE && xsn_unk == 1 {
                // its sender's balance not published yet (asked for):
                // parked, and the records behind it go on (xin_wretry
                // decides it once the leader filled the cell); with the
                // parked table full it waits in its ring (and the records
                // behind it), the later ones' senders asked too
                xe_adm_unref(XadRej.Acct);
                if xin_park(s, wadd(pos0, j), r, raw) == 0 {
                    xin_n_wait = wadd(xin_n_wait, 1);
                    wt = 1;
                    break;
                }
                pk = 1;
            }
        }
        if ref == XAD_NONE && pk == 0 {
            xin_dup(r);
            xin_fwd_note(r);
        }
        if ref != XAD_NONE {
            xin_n_adm = wadd(xin_n_adm, 1);
            if k < 255 {
                xe_st32(mem_sl(bufaddr(xin_fb), 1024, k * 4, 4), ref);
                k = k + 1;
            }
        }
        if load64(r + XR_POS) != 0 {
            end = load64(r + XR_POS);
        }
        j = j + 1;
    }
    if wt == 1 {
        // the waiting run's other senders asked for now, so one leader
        // step fills them all
        let i = j + 1;
        while i < n && i < 255 fuel 255 {
            let r2 = xq_at(c, f, i, XR_SZ);
            if (xr_flags(r2) & (XR_F_HOT | XR_F_SENDER)) == (XR_F_HOT | XR_F_SENDER) {
                let si = xai_find(r2 + XR_SENDER);
                if si >= XAD_NOIX {
                    si = XR_NOIDX;          // none yet: asked by address (xe_seam_node.tl xsn_bal_get)
                }
                xe_adm_bal(r2 + XR_SENDER, si, bufaddr(xin_tmp16));
            }
            i = i + 1;
        }
        xsn_unk = 0;
    }
    xin_n_in = wadd(xin_n_in, j);
    xq_rel(c, f, j);
    xin_fps(k);
    if end != 0 {
        xq_arel(xq_cons(xin_a[s], 4), end);
    }
    // the worker shares this process's file table (node/rpc_workers.tl's
    // clone; admission's own process forked after it, holding the same
    // eventfd): its eventfd written once a run, when it sleeps with records out
    if j > 0 {
        rfr_wake(s);
    }
    return j;
}


// ---- admission's parked records (its own process) ------------------------------

// Parked slot e's record copy.
@span(return, XR_SZ) fn xin_wrec(e: u64) -> u64 {
    return mem_sl(bufaddr(xin_wr), XIN_WRB, XR_SZ * (e & XIN_WNM), XR_SZ);
}

// Record r's sender bucket.
@total @span(r, XR_SZ) fn xin_wbk(r: u64) -> u64 {
    return (wmul(load64(r + XR_SENDER), 0x9E3779B97F4A7C15) >> 50) & XIN_WBM;
}

// 1 when record r has the hot shape and its recovered sender, and its raw
// bytes lie in its worker's arena within XAD_RAWC (else xe_adm_one refuses
// its shape, and it is never parked).
@total @span(r, XR_SZ) fn xin_rawok(r: u64) -> u64 {
    if (xr_flags(r) & (XR_F_HOT | XR_F_SENDER)) != (XR_F_HOT | XR_F_SENDER) {
        return 0;
    }
    let len = xr_raw_len(r);
    let off = load64(r + XR_RAW);
    if len > XAD_RAWC || off > XIN_AB || len > XIN_AB - off {
        return 0;
    }
    return 1;
}

// Admission's process: record r, at position pos of worker s's ring
// (its raw bytes in raw, the worker's arena), parked until the leader
// publishes its sender's balance: copied with its raw bytes, so its ring
// entry and arena bytes are released with the run, and its entry marked
// XadRej.Wait, which its worker takes as not decided yet. 1, or 0 when the
// parked table is full (nothing done).
@must @span(r, XR_SZ, raw, XIN_AB) fn xin_park(s: u64, pos: u64, r: u64, raw: u64) -> u64 {
    if xin_role != 3 || s >= 16 || xin_rawok(r) == 0 {
        return 0;
    }
    if xin_wini == 0 {
        xin_wini = 1;
        let i = 0;
        while i < XIN_WN fuel XIN_WN {
            xin_wfs[i & XIN_WNM] = XIN_WNM - (i & XIN_WNM);
            i = i + 1;
        }
        xin_wfn = XIN_WN;
    }
    if xin_wn >= XIN_WN || xin_wfn == 0 || xin_wfn > XIN_WN {
        return 0;
    }
    let len = xr_raw_len(r);
    let off = load64(r + XR_RAW);
    if len > XAD_RAWC || off > XIN_AB || len > XIN_AB - off {
        return 0;
    }
    xin_wfn = xin_wfn - 1;
    let e = xin_wfs[xin_wfn & XIN_WNM] & XIN_WNM;
    let x = xin_wrec(e);
    mem_copy(x, r, XR_SZ);
    mem_copy(mem_sl(bufaddr(xin_wx), XIN_WXB, XAD_RAWC * e, len), mem_sl(raw, XIN_AB, off, len), len);
    store64(x + XR_RAW, XAD_RAWC * e);
    xin_wsv[e] = s + 1;
    xin_wpv[e] = pos;
    let b = xin_wbk(x);
    xin_wb[b] = wadd(xin_wb[b], 1);
    xin_wo[xin_wn & XIN_WNM] = e;
    xin_wn = xin_wn + 1;
    xin_n_park = wadd(xin_n_park, 1);
    // its entry: not decided yet (the code bits, as xad_refuse writes them,
    // without counting a refusal)
    let fl = (xr_flags(r) & XAD_FLKEEP) | (XadRej.Wait << 8);
    store64(r + XR_COLF, (load64(r + XR_COLF) & 4294967295) | (fl << 32));
    return 1;
}

// Admission's process, at most once per XIN_WGAP ns while records are
// parked: each parked record whose sender's cell the leader filled since
// decided (xe_adm_one, in arrival order: a record stays behind an earlier
// one of its bucket still waiting), its verdict (the whole flags word)
// written into its ring entry, and its worker woken. How many decided.
fn xin_wretry() -> u64 {
    if xin_wn == 0 {
        return 0;
    }
    let now = xo_now();
    if wsub(now, xin_wt) < XIN_WGAP {
        return 0;
    }
    xin_wt = now;
    xin_ww = wadd(xin_ww, 1);
    let raw = mem_sl(bufaddr(xin_wx), XIN_WXB, 0, XIN_WXB);
    let wake = 0;
    let done = 0;
    let k = 0;
    let w = 0;
    let i = 0;
    while i < xin_wn && i < XIN_WN fuel XIN_WN {
        let e = xin_wo[i] & XIN_WNM;
        let x = xin_wrec(e);
        let b = xin_wbk(x);
        let left = 1;
        if xin_wbs[b] != xin_ww {
            // its cell known now? (an unknown one is asked again, at most
            // every XSN_RQMS; a sender with no index yet by address, as
            // xe_adm_one finds it: indexed only once admitted)
            let si = xai_find(x + XR_SENDER);
            if si >= XAD_NOIX {
                si = XR_NOIDX;
            }
            xsn_unk = 0;
            xe_adm_bal(x + XR_SENDER, si, bufaddr(xin_tmp16));
            if xsn_unk == 0 {
                let ref = xe_adm_one(x, raw, XIN_WXB);
                if ref == XAD_NONE && xsn_unk == 1 {
                    xe_adm_unref(XadRej.Acct);
                } else {
                    left = 0;
                    if ref == XAD_NONE {
                        xin_dup(x);
                        xin_fwd_note(x);
                    } else {
                        xin_n_adm = wadd(xin_n_adm, 1);
                        if k == 255 {
                            xin_fps(k);
                            k = 0;
                        }
                        xe_st32(mem_sl(bufaddr(xin_fb), 1024, (k & 255) * 4, 4), ref);
                        k = (k & 255) + 1;
                    }
                    let s = wsub(xin_wsv[e], 1) & 15;
                    let q = xq_ent(xin_q[s], xin_wpv[e], XR_SZ);
                    store64(q + XR_COLF, load64(x + XR_COLF));
                    wake = wake | (1 << s);
                    xin_wsv[e] = 0;
                    xin_wb[b] = wsub(xin_wb[b], 1);
                    if xin_wfn < XIN_WN {
                        xin_wfs[xin_wfn & XIN_WNM] = e;
                        xin_wfn = xin_wfn + 1;
                    }
                    done = wadd(done, 1);
                }
            }
            xsn_unk = 0;
        }
        if left == 1 && w < XIN_WN {
            xin_wbs[b] = xin_ww;
            xin_wo[w] = e;
            w = w + 1;
        }
        i = i + 1;
    }
    xin_wn = w;
    xin_fps(k);
    if wake != 0 {
        // the verdicts before the workers' asleep words are read (as
        // xq_rel fences between its tail store and that read)
        xo_fence();
        let s = 0;
        while s < xin_k && s < 16 fuel 16 {
            if ((wake >> s) & 1) == 1 {
                rfr_wake(s);
            }
            s = s + 1;
        }
    }
    return done;
}

// A record admission refused as already pending (XadRej.Dup) answers as
// pl_admit would: its pl_validate (the expiring nonce's window, expiry and
// replay against the committed state) runs before its "already known". So
// one whose valid_before passed or lies past the window, or that the head
// already shows included (seen), goes on today's path instead (its error
// is pl_admit's: "expiring nonce transaction already included", ...).
// A transaction the head shows included (seen), in its window, is answered
// at once with pl_admit's replay error (XadRej.Incl: "expiring nonce
// transaction already included"), as pl_fail_expiring words it. In
// admission's own process a seen value its cache cannot know (the key's
// cell may have been overwritten: xe_seam_node.tl xsn_sunk) is today's
// path's to decide (XadRej.Seen kept), and a pending one stays "already
// known".
@span(r, XR_SZ) fn xin_dup(r: u64) -> u64 {
    let code = (xr_flags(r) >> 8) & 255;
    let now = xad_now;
    let vb = load64(r + XR_VB);
    if code == XadRej.Seen {
        if xsn_sunk == 1 {
            xsn_n_sx = wadd(xsn_n_sx, 1);
            return 0;
        }
        xad_refuse(r, XadRej.Incl);   // in its window: xe_adm_one checked that first
        return 0;
    }
    if code != XadRej.Dup {
        return 0;
    }
    xad_vb = vb;
    if vb <= now || vb - now > XAD_EXPIRY {
        xad_refuse(r, XadRej.Seen);   // today's path: pl_admit's expiry errors
    } else if xe_adm_seen(r + XR_SEEN) > now && xsn_sunk == 0 {
        xad_refuse(r, XadRej.Incl);
    }
    return 0;
}

// The footprints (xe_adm.tl xe_adm_fps) of the k refs a pass just pooled,
// at xin_fb: the general-tier ones get theirs (hot ones keep none).
fn xin_fps(k: u64) -> u64 {
    if k == 0 || k > 255 {
        return 0;
    }
    xin_n_fp = wadd(xin_n_fp, xe_adm_fps(bufaddr(xin_fb), k, xm_at(XM_R_FP, XFP_REGB)));
    return 0;
}

// The general tier: what reached the consensus process's mempool another
// way (today's RPC path for shapes xe_fe does not take and for refusals it
// gives to pl_admit, peers' gossip, the node input's M file), each new
// entry pooled as a general record (xe_adm_put: pl_admit checked it), from
// a cursor over the mempool's ring positions, as xe_src.tl's v0 feed reads
// them: its hash (mp_add's), its sender when the node has it already
// (xsv_v0_sender), its gas limit (one RLP walk), its bytes. Up to 255 a
// pass; a transaction over XAD_RAWC bytes is left to the mempool (counted:
// not proposed), and a full pool leaves the rest for a later pass. The
// entry stays in the mempool, which the finalization of the block that
// includes it empties by the hashes the seal kept (xe_pipe.tl
// xe_seal_keep); a dropped one is taken out of it (xe_src_adm.tl
// xsa_unpool). The entries pooled.
fn xin_mfeed() -> u64 {
    let q = xin_mq;
    if q < mp_head {
        q = mp_head;
    }
    let k = 0;
    let c = 0;
    while c < 4096 && k < 255 && q < mp_tail fuel 4096 {
        c = c + 1;
        let s = mp_slot(q);
        if mp_st[s] != MpState.Free && xin_aon == 1 {
            // admission's own process cannot read the mempool: its hash in
            // the leader's table instead (xe_seam_node.tl XSN_T_MP)
            xsn_kv_put(XSN_T_MP, mp_hash_of(s), wadd(xin_lts(), XSN_MPT), xin_lts());
        }
        if mp_st[s] != MpState.Free {
            let n = mp_len[s & (MP_N - 1)];
            if n == 0 || n > XAD_RAWC {
                xin_n_big = wadd(xin_n_big, 1);
            } else {
                let x = bufaddr(xin_mrec);
                let i = 0;
                while i < 32 fuel 32 {
                    store64(x + i * 8, 0);
                    i = i + 1;
                }
                let raw = mp_raw_of(s, n);
                let h = mp_hash_of(s);
                mem_copy(x + XR_HASH, h, 32);
                xr_set_len(x, n, 0);
                store64(x + XR_GAS, xsv_v0_gas(raw, n));
                store64(x + XR_POS, q);
                let fl = 0;
                if xsv_v0_sender(h, x, s & (MP_N - 1)) == 1 {
                    fl = XR_F_SENDER;
                }
                xr_set_colf(x, XR_NOCOL, XR_NOCOL, fl);
                xr_set_idx(x, XR_NOIDX, XR_NOIDX);
                let ref = xe_adm_put(x, raw, n);
                if ref == XAD_NONE {
                    break;                   // the pool is full: from q next pass
                }
                xsa_note(ref, q);
                xe_st32(mem_sl(bufaddr(xin_fb), 1024, k * 4, 4), ref);
                k = k + 1;
                xin_n_mp = wadd(xin_n_mp, 1);
            }
        }
        q = q + 1;
    }
    xin_mq = q;
    xin_fps(k);
    return k;
}

// Admission's stats line, once a second: records drained / admitted /
// published to the leader / freed by it / pooled.
var xin_m_st: [u8; 32] = "node: xin in/adm/rdy/fin/pool ";
var xin_m_ref: [u8; 16] = " refused";
var xin_m_mp: [u8; 16] = " mp/big/fp ";
var xin_m_flt: [u8; 24] = " flt proc/xe/fw/fwxe ";
@insns(79390)
@total fn xin_stats() -> u64 {
    if xin_role != 1 {
        return 0;
    }
    na_eputs(bufaddr(xin_m_st), 32);
    na_enum(xin_n_in);
    na_eput(47);
    na_enum(xin_n_adm);
    na_eput(47);
    na_enum(xin_n_rdy);
    na_eput(47);
    na_enum(xin_n_fin);
    na_eput(47);
    na_enum(xe_adm_pooled());
    // refusals by code (xe_adm.tl XAD_R_*), the nonzero ones as code:count
    // page faults: this process's (admission, the leader, the rest of the
    // consensus process) since the last line, then the workers' since their
    // start (xe_mem.tl's meter: both 0 in the steady state)
    let f = xo_faults();
    na_eputs(bufaddr(xin_m_flt), 21);
    na_enum(wsub(f, xin_fs));
    na_eput(47);
    na_enum(wsub(xin_fx, xin_fxs));
    na_eput(47);
    xin_fs = f;
    xin_fxs = xin_fx;
    let wf = 0;
    let wx = 0;
    let w = 0;
    while w < xin_k && w < 16 fuel 16 {
        wf = wadd(wf, load64(mem_sl(xin_ctlp(), 4096, XIN_C_FLT + 64 * w, 8)));
        wx = wadd(wx, load64(mem_sl(xin_ctlp(), 4096, XIN_C_FLT + 64 * w + 8, 8)));
        w = w + 1;
    }
    na_enum(wf);
    na_eput(47);
    na_enum(wx);
    na_eputs(bufaddr(xin_m_ref), 16);
    let k = 1;
    while k < 16 fuel 16 {
        if xad_n_ref[k] != 0 {
            na_eput(32);
            na_enum(k);
            na_eput(58);
            na_enum(xad_n_ref[k]);
        }
        k = k + 1;
    }
    na_eputs(bufaddr(xin_m_mp), 16);
    na_enum(xin_n_mp);
    na_eput(47);
    na_enum(xin_n_big);
    na_eput(47);
    na_enum(xin_n_fp);
    na_eput(10);
    na_eflush();
    return 0;
}

// The stats line with admission in its own process (xin_lstep): the same
// fields, admission's counters from its control page lines, then its own.
@total fn xin_lstats() -> u64 {
    if xin_role != 1 {
        return 0;
    }
    let ap = 0;
    if xin_aon == 1 {
        ap = 1;
    }
    na_eputs(bufaddr(xin_m_st), 32);
    na_enum(xin_sv(ap, 0, xin_n_in));
    na_eput(47);
    na_enum(xin_sv(ap, 1, xin_n_adm));
    na_eput(47);
    na_enum(xin_sv(ap, 2, xin_n_rdy));
    na_eput(47);
    na_enum(wadd(xin_sv(ap, 3, xin_n_fin), xin_lfin));
    na_eput(47);
    na_enum(wadd(xin_sv(ap, 4, 0), wsub(xe_adm_pooled(), wmul(ap, xin_alo))));
    // refusals by code (xe_adm.tl XAD_R_*), the nonzero ones as code:count
    // page faults: this process's (admission, the leader, the rest of the
    // consensus process) since the last line, then the workers' since their
    // start (xe_mem.tl's meter: both 0 in the steady state)
    let f = xo_faults();
    na_eputs(bufaddr(xin_m_flt), 21);
    na_enum(wsub(f, xin_fs));
    na_eput(47);
    na_enum(wsub(xin_fx, xin_fxs));
    na_eput(47);
    xin_fs = f;
    xin_fxs = xin_fx;
    let wf = 0;
    let wx = 0;
    let w = 0;
    while w < xin_k && w < 16 fuel 16 {
        wf = wadd(wf, load64(mem_sl(xin_ctlp(), 4096, XIN_C_FLT + 64 * w, 8)));
        wx = wadd(wx, load64(mem_sl(xin_ctlp(), 4096, XIN_C_FLT + 64 * w + 8, 8)));
        w = w + 1;
    }
    na_enum(wf);
    na_eput(47);
    na_enum(wx);
    na_eputs(bufaddr(xin_m_ref), 16);
    let k = 1;
    while k < 16 fuel 16 {
        let v = xad_n_ref[k];
        if ap == 1 {
            v = load64(mem_sl(xin_ctlp(), 4096, XIN_C_AR + 8 * k, 8));
        }
        if v != 0 {
            na_eput(32);
            na_enum(k);
            na_eput(58);
            na_enum(v);
        }
        k = k + 1;
    }
    na_eputs(bufaddr(xin_m_mp), 16);
    na_enum(xin_n_mp);
    na_eput(47);
    na_enum(xin_n_big);
    na_eput(47);
    na_enum(wadd(xin_n_fp, xin_sv(ap, 5, 0)));
    if ap == 1 {
        // admission's process: cpu + 1, passes a ring waited behind a record
        // whose sender's balance is not published (the parked table full),
        // sent today's path again, asks (dropped), the leader's fills on
        // asks, refreshes at finalization, token reads, key table cells
        // put (admission's seen values, the leader's mempool hashes), taken
        // back, overwritten early (both), records sent today's path for a
        // seen value the cache could not know, its passes, sleeps, page
        // faults, records parked for a balance
        na_eputs(bufaddr(xin_m_ap), 69);
        na_enum(xin_sv(1, 12, 0));
        na_eput(47);
        na_enum(xin_sv(1, 6, 0));
        na_eput(47);
        na_enum(xin_sv(1, 7, 0));
        na_eput(47);
        na_enum(xin_sv(1, 8, 0));
        na_eput(47);
        na_enum(xin_sv(1, 9, 0));
        na_eput(47);
        na_enum(xsn_count(2));
        na_eput(47);
        na_enum(xsn_count(3));
        na_eput(47);
        na_enum(xsn_count(4));
        na_eput(47);
        na_enum(wadd(xsn_count(5), load64(mem_sl(xin_ctlp(), 4096, XIN_C_AS, 8))));
        na_eput(47);
        na_enum(xsn_count(6));
        na_eput(47);
        na_enum(wadd(xsn_count(7), load64(mem_sl(xin_ctlp(), 4096, XIN_C_AS + 8, 8))));
        na_eput(47);
        na_enum(load64(mem_sl(xin_ctlp(), 4096, XIN_C_SX, 8)));
        na_eput(47);
        na_enum(xin_sv(1, 10, 0));
        na_eput(47);
        na_enum(xin_sv(1, 11, 0));
        na_eput(47);
        na_enum(xin_sv(1, 13, 0));
        na_eput(47);
        na_enum(xin_sv(1, 15, 0));
    }
    // admission's time in passes that had work (us)
    na_eputs(bufaddr(xin_m_ab), 10);
    na_enum(xin_sv(ap, 14, xin_abusy) / 1000);
    na_eput(10);
    na_eflush();
    return 0;
}

var xin_m_ab: [u8; 16] = " abusy_us ";
var xin_m_ap: [u8; 72] = " ap cpu/wait/fwd/ask/askd/fill/ref/tok/sp/sd/ev/sx/pass/nap/flt/park ";

// The stats line's counter i: admission's process's (its control page
// words) when ap is 1, else v.
@total fn xin_sv(ap: u64, i: u64, v: u64) -> u64 {
    if ap == 1 && i < 16 {
        return load64(mem_sl(xin_ctlp(), 4096, XIN_C_A + 8 * i, 8));
    }
    return v;
}

// Counters for the stats line.
@insns(25)
@total fn xin_count(k: u64) -> u64 {
    if k == 0 { return xin_n_st; }
    if k == 1 { return xin_n_pub; }
    if k == 2 { return xin_n_ok; }
    if k == 3 { return xin_n_ref; }
    if k == 4 { return xin_n_old; }
    if k == 5 { return xin_n_in; }
    if k == 6 { return xin_n_full; }
    return xin_n_adm;
}


// ---- admission's own process (TL_XE_ADM_PROC=1) ------------------------------

// One pass: the leader's head facts (xe_adm_head when they changed), the
// fin ring's refs freed, every worker's ring admitted (xin_drain1: its
// waits and forwards), the admitted refs on the ready ring, the pooled
// count for the workers (with the leader's XIN_GEN slots counted full, so
// the workers' xin_full_at() keeps its meaning), the counters. What it did.
fn xin_astep() -> u64 {
    if xin_role != 3 {
        return 0;
    }
    if xin_popd == 0 {
        xin_popd = 1;
        xin_pop_tables();
        if xo_stack(XO_STKF) != 0 {
            return 0;
        }
        xin_f0 = xo_faults();
        xin_fs = xin_f0;
    }
    xin_n_pass = wadd(xin_n_pass, 1);
    xin_ahead();
    if xin_apend() == 0 {
        if (xin_n_pass & 1023) == 0 {
            xin_apub();
        }
        return 0;
    }
    let tb0 = xo_now();
    let total = xin_fins();
    // the parked records the leader's fills decide, before the newer ones
    total = wadd(total, xin_wretry());
    let s = 0;
    while s < xin_k && s < 16 fuel 16 {
        total = wadd(total, xin_drain1(s));
        s = s + 1;
    }
    total = wadd(total, xin_ready());
    if total != 0 {
        xin_abusy = wadd(xin_abusy, wsub(xo_now(), tb0));
    }
    store64(xin_ctlp() + 40, xe_adm_pooled());   // the leader's XIN_GEN slots count as pooled here
    if total != 0 || (xin_n_pass & 1023) == 0 {
        xin_apub();
    }
    return total;
}

// Admission's process: 1 when a worker's ring or the fin ring holds
// entries it has not released (two shared words a ring, no clock read).
@total fn xin_apend() -> u64 {
    if xin_wn != 0 || wsub(xq_stat(xin_fq, 6), xq_stat(xin_fq, 7)) != 0 {
        return 1;
    }
    let s = 0;
    while s < xin_k && s < 16 fuel 16 {
        let q = xin_q[s];
        if wsub(xq_stat(q, 6), xq_stat(q, 7)) != 0 {
            return 1;
        }
        s = s + 1;
    }
    return 0;
}

// The gas limit admission caps a transaction's at, at a head of block gas
// limit gl and per-transaction gas cap cap (gp(GP_TX_GAS_CAP), 0: none):
// the lower of the two, as af_hchk refuses gl > glh || (gcap != 0 &&
// gl > gcap).
@total fn xin_gcap(gl: u64, cap: u64) -> u64 {
    if cap != 0 && cap < gl {
        return cap;
    }
    return gl;
}

// Admission's process: the head facts the leader published (xin_lhead),
// taken when they changed. 1 when they did.
@refines(rfxi_ref_admit, rfxi_abs_intake) fn xin_ahead() -> u64 {
    let c = xin_ctlp();
    let v = load64(c + XIN_C_HEAD);
    if v == xin_ahd[0] || (v & 1) == 1 {
        return 0;
    }
    let ts = load64(c + XIN_C_HEAD + 8);
    let gl = load64(c + XIN_C_HEAD + 16);
    let num = load64(c + XIN_C_HEAD + 24);
    let cap = load64(c + XIN_C_HEAD + 32);
    let bf = load64(c + XIN_C_HEAD + 40);
    if load64(c + XIN_C_HEAD) != v {
        return 0;
    }
    xin_ahd[0] = v;
    xin_ahd[1] = ts;
    xin_ahd[2] = gl;
    xin_ahd[3] = num;
    xe_adm_head(ts, bf, xin_gcap(gl, cap));
    xsn_hd = num;
    return 1;
}

// Admission's process: its counters onto its lines of the control page
// (the leader's stats line prints them), the page faults every 1,024
// passes.
fn xin_apub() -> u64 {
    let c = xin_ctlp();
    store64(c + XIN_C_A, xin_n_in);
    store64(c + XIN_C_A + 8, xin_n_adm);
    store64(c + XIN_C_A + 16, xin_n_rdy);
    store64(c + XIN_C_A + 24, xin_n_fin);
    store64(c + XIN_C_A + 32, wsub(xe_adm_pooled(), XIN_GEN));
    store64(c + XIN_C_A + 40, xin_n_fp);
    store64(c + XIN_C_A + 48, xin_n_wait);
    store64(c + XIN_C_A + 56, xin_n_fwd);
    store64(c + XIN_C_A + 64, xsn_count(0));
    store64(c + XIN_C_A + 72, xsn_count(1));
    store64(c + XIN_C_A + 80, xin_n_pass);
    store64(c + XIN_C_A + 88, xin_n_nap);
    store64(c + XIN_C_A + 96, xin_acpu);
    store64(c + XIN_C_A + 112, xin_abusy);
    store64(c + XIN_C_AS, xsn_count(5));
    store64(c + XIN_C_AS + 8, xsn_count(7));
    store64(mem_sl(c, 4096, XIN_C_SX, 8), xsn_count(8));
    store64(c + XIN_C_A + 120, xin_n_park);
    if (xin_n_pass & 1023) == 0 {
        store64(c + XIN_C_A + 104, wsub(xo_faults(), xin_f0));
    }
    let k = 0;
    while k < 16 fuel 16 {
        store64(mem_sl(c, 4096, XIN_C_AR + 8 * k, 8), xad_n_ref[k]);
        k = k + 1;
    }
    return 0;
}

// Admission's process: 1 when today's path decided record r's transaction
// before (xin_fwd_note) and its valid_before has not passed.
@span(r, XR_SZ) fn xin_fwd_has(r: u64) -> u64 {
    if (xr_flags(r) & (XR_F_HOT | XR_F_SENDER)) != (XR_F_HOT | XR_F_SENDER) {
        return 0;
    }
    let k = load64(r + XR_REPLAY) | 1;
    let h = (k >> 48) & XIN_FWM;
    if xin_fwk[h] == k && xin_fwv[h] > xad_now {
        return 1;
    }
    return 0;
}

// Admission's process: record r refused for a reason its worker sends to
// today's path (pl_admit may take it into the mempool, as a general record
// the leader pools): its transaction remembered, so a repeat goes there
// again instead of being admitted beside it here.
@span(r, XR_SZ) fn xin_fwd_note(r: u64) -> u64 {
    if xin_role != 3 {
        return 0;
    }
    let fl = xr_flags(r);
    let code = (fl >> 8) & 255;
    if (fl & (XR_F_HOT | XR_F_SENDER)) != (XR_F_HOT | XR_F_SENDER) || code == 0 || code == XadRej.Dup || code == XadRej.Full || code == XadRej.Incl {
        return 0;
    }
    let k = load64(r + XR_REPLAY) | 1;
    let h = (k >> 48) & XIN_FWM;
    xin_fwk[h] = k;
    xin_fwv[h] = load64(r + XR_VB);
    return 0;
}

// ---- the leader with admission in its own process ------------------------------

// node_intake's step (xin_drain) in the consensus process: the facts
// (chain and gas constants for the workers, the head for admission, the
// token policies again at a new head), admission's asks filled, the
// general records pooled from the mempool (its own slots) and queued for
// the leader, admission's ready refs moved onto the leader's queue and the
// finalized ones sent back (xe_src_adm.tl xsa_pump, each A ref's sender's
// balance refreshed first), the stats line. What it did.
@run(report) fn xin_lstep() -> u64 {
    if xin_popd == 0 {
        xin_popd = 1;
        xin_pop_tables();
        xin_pop_leader();   // the leader's tables: not admission's process's
        if xo_stack(XO_STKF) != 0 {
            return 0;
        }
        xin_f0 = xo_faults();
        xin_fs = xin_f0;
    }
    let f0 = xo_faults();
    xin_lstep_n = wadd(xin_lstep_n, 1);
    xin_pub_facts();
    xin_lhead();
    let total = xin_lfill();
    let m = 0;
    while m < 16 fuel 16 {
        let k = xin_mfeed();
        total = wadd(total, k);
        if k < 255 {
            break;
        }
        m = m + 1;
    }
    total = wadd(total, xin_lready());
    total = wadd(total, xsa_pump());
    xin_fx = wadd(xin_fx, wsub(xo_faults(), f0));
    let now = imp_now_ms();
    if now >= xin_said {
        xin_said = wadd(now, 1000);
        xin_lstats();
        xin_lalive();
    }
    return total;
}

// The leader: its head's facts on the control page (timestamp, gas limit,
// number, per-transaction gas cap, base fee: pl_admit's pending line)
// when they changed, and the token policies read again at a new number.
@refines(rfxi_ref_admit, rfxi_abs_intake) fn xin_lhead() -> u64 {
    if imp_env == 0 {
        return 0;
    }
    let gl = load64(imp_env_m() + BE_GAS_LIMIT);
    if gl == 0 {
        gl = 18446744073709551615;
    }
    let ts = load64(imp_env_m() + BE_TIMESTAMP);
    let num = load64(imp_env_m() + BE_NUMBER);
    // the fork's per-transaction gas cap from the head's gas table (0:
    // none), as af_facts takes it for af_hchk: admission's process has no
    // table of its own
    let cap = gp(GP_TX_GAS_CAP);
    let bf = load64(imp_env_m() + BE_BASE_FEE);
    let c = xin_ctlp();
    let v = load64(c + XIN_C_HEAD);
    if v != 0 && load64(c + XIN_C_HEAD + 8) == ts && load64(c + XIN_C_HEAD + 16) == gl && load64(c + XIN_C_HEAD + 24) == num && load64(c + XIN_C_HEAD + 32) == cap && load64(c + XIN_C_HEAD + 40) == bf {
        return 0;
    }
    store64(c + XIN_C_HEAD, wadd(v | 1, 0));
    store64(c + XIN_C_HEAD + 8, ts);
    store64(c + XIN_C_HEAD + 16, gl);
    store64(c + XIN_C_HEAD + 24, num);
    store64(c + XIN_C_HEAD + 32, cap);
    store64(c + XIN_C_HEAD + 40, bf);
    store64(c + XIN_C_HEAD, wadd(v | 1, 1));
    if v == 0 {
        // the two tokens admission's columns fix (pathUSD, AlphaUSD) in the
        // table from the start, so their transfers are hot from the first
        // record rather than after admission asked
        let t = bufaddr(xin_fma);
        store8(t, 0x20);
        store8(t + 1, 0xc0);
        xsn_tok_add(t);
        store8(t + 19, 1);
        xsn_tok_add(t);
        store8(t, 0xfe);
        store8(t + 1, 0xec);
        store8(t + 19, 0);
    }
    if num != xin_lhd {
        xin_lhd = num;
        xsn_tok_refresh();
    }
    return 1;
}

// The leader: admission's asks (balances by account index, token
// policies) filled from the state. How many.
fn xin_lfill() -> u64 {
    let c = xq_cons(xin_rqq, 42);
    let f = xq_peek(c, XIN_RQN);
    if f == 0 {
        return 0;
    }
    let n = xq_full_n(f);
    let j = 0;
    while j < n && j < XIN_RQN fuel XIN_RQN {
        let e = xq_at(c, f, j, XSN_RQE);
        let w = load64(e);
        let a = mem_sl(e, XSN_RQE, 8, 20);
        if (w & 255) == XsnRk.Bal {
            xsn_bal_fill(w >> 8, a, xin_lhd, 0, 0);
        } else if (w & 255) == XsnRk.New {
            xsn_new_fill(a, xin_lhd);
        } else if (w & 255) == XsnRk.Tok {
            xsn_tok_add(a);
        }
        j = j + 1;
    }
    xq_rel(c, f, n);
    return n;
}

// The leader: its own general refs (xin_mfeed's) onto its queue.
fn xin_lready() -> u64 {
    let t = bufaddr(xin_tmp4);
    let k = 0;
    while k < XIN_QN fuel XIN_QN {
        if xe_adm_pop(mem_sl(t, 8, 0, 4), 1) != 1 {
            break;
        }
        xsa_lpush(xe_ld32(t));
        k = k + 1;
    }
    return k;
}

// The leader: 1 when ref r is one of its own general records (pooled and
// freed here), not admission's process's.
@total fn xin_lown(r: u64) -> u64 {
    if xin_role == 1 && xin_aon == 1 && r >= xin_alo {
        return 1;
    }
    return 0;
}

// The leader: its own general ref r freed (finalized or dropped).
fn xin_lfree(r: u64) -> u64 {
    if xe_adm_drop(r & XAD_PMK) == 0 {
        xin_lfin = wadd(xin_lfin, 1);
    }
    return 0;
}

// The leader, before admission's ref r goes back on the fin ring: its
// sender's balance cell read again (once a step a sender), so admission
// never frees the pending debit of a transaction whose block the cell
// does not show yet.
fn xin_lref(r: u64) -> u64 {
    if xin_role != 1 || xin_aon != 1 || r >= xin_alo {
        return 0;
    }
    // the sender's index in admission's account index (shared, its one
    // writer admission's process): the record's own XR_IDX, which
    // admission wrote, when xi's indexes are that index (xe_idx.tl xi_ax:
    // TL_XE=3's x3_prep keeps it, and any index xi gives is the same
    // one); else (xi's own indexes overwrite it) found in the index. A
    // sender admission admitted is in the index's cells (one in its stash
    // has no cell and goes today's path).
    let x = xe_src_rec(r);
    let si = XAI_NONE;
    if xi_ax == 1 {
        si = xr_sender_idx(x);
    } else {
        si = xai_find(x + XR_SENDER);
    }
    if si >= XAD_NOIX {
        return 0;
    }
    let h = si & 4095;
    if xin_rfk[h] == wadd(si, 1) && xin_rfs[h] == xin_lstep_n {
        return 0;
    }
    xin_rfk[h] = wadd(si, 1);
    xin_rfs[h] = xin_lstep_n;
    // its balances key: xi's record of the account holds it (XA_BKEY)
    // once the kernel met it; else xsn_bal_fill hashes it
    xsn_bal_fill(si, x + XR_SENDER, xin_lhd, 1, xi_bkey(si));
    return 1;
}

// The leader: its head's timestamp (s), 0 before it has one.
fn xin_lts() -> u64 {
    if imp_env == 0 {
        return 0;
    }
    return load64(imp_env_m() + BE_TIMESTAMP);
}

// The leader, once a second: admission's process still runs (it is this
// process's child); the node stops when it died, its intake gone.
var xin_m_dead: [u8; 48] = "node: xin admission process died, status ";
fn xin_lalive() -> u64 {
    if xin_apid == 0 {
        return 0;
    }
    if xo_wait4(xin_apid, 1) == xin_apid {
        na_eputs(bufaddr(xin_m_dead), 41);
        na_enum(xo_wstat);
        na_eput(10);
        na_eflush();
        rt_fatal(97);
    }
    return 0;
}
