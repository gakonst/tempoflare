// The selection's per-entry work moved off its serial walk (node/propose.tl
// pr_select, W4). Linked after node/admok.tl in every build that links
// node/propose.tl. Names prl_.
//
// What the walk costs (the in-memory builder bench, scripts/node-build/
// bench.sh TXG=1, perf under pr_select): the lanes and the heap are about
// 1% of the merge; pr_try's two state reads per transaction are the rest,
// the replay hash's seen slot (pr_seen) and the fee payer's balance
// (pr_fee_ok, pr_covers), each with its slot derived first (hd_map's memo, a
// 64 MiB table probed at random, else a keccak). Three cuts here, none of
// which changes what a selection takes:
//
// 1. The heap's key of the loose lane (propose.tl pr_lmin). pr_select puts every lane
//    on the heap at the earliest arrival among its live entries (pr_lmin, a
//    walk of the whole lane). The loose lane holds its entries in arrival
//    order (pr_link_to places an arrival after the last live entry that
//    arrived before it, pr_lcompact relinks in ring order, and a live
//    entry's ring position pr_seq never changes), so its earliest live
//    entry is its first: the key is that entry's pr_seq, with no walk. With
//    a full pool of expiring-nonce transfers (all on the loose lane) the
//    walk read every entry of the pool on every selection. TL_LOOSE_KEY=0
//    walks it as before and halts (exit 98) unless the walk found that
//    entry's arrival (tests/node/build_bench's expiring scenario).
//
// 2. The fee payer's balance slot from the recovery worker (prl_job,
//    prl_take, prl_slot). The slot of balances[payer] is the same in every
//    TIP-20 (HD_T20_BALANCES), so the worker that classifies a 0x76 entry
//    (rcw_cls) derives it from the payer it found, into its job's bytes
//    PRL_J..PRL_J + 32; AdmOk's take (node/admok.tl ak_fill) keeps it with
//    that payer in the entry's record; pr_covers takes it from the record of
//    the entry pr_fee_ok checks when the holder it asks about is that payer,
//    else derives it as before (hd_map). The slot is a function of the
//    payer's 20 bytes alone, so a record is right for any entry it is
//    compared against: the payer it holds is the one it was derived from.
//
// 3. A 0x76 entry whose sender went in its worker's batch (rcw_worker:
//    srq_arm, recovered at the batch's srq_flush) is classified by that
//    worker after the flush (prl_late): rcw_cls needs the sender (the
//    replay hash, the fee payer) and left such a job unclassified, so the
//    validator's thread decoded, encoded and hashed it again in
//    pr_classify, 5-7 us a transaction (an RPC front that recovers the
//    sender first posts its jobs with the sender, j + 58, and was not hit).
//    The job is decoded again by rcw_one with the sender as the job's.

@deterministic;

const PRL_J = 336;                 // a job's bytes 336..368: the fee payer's balance slot (rcw_cls, a 0x76 job)
const PRL_W = 64;                  // a record: the balance slot (32), the payer it is of (20), 1 at 52 when set
const PRL_TAB = 8388608;           // MP_N * PRL_W
var prl_tab: [u8; 8388608];        // a record per pool slot
var prl_b: [u8; 64];               // the worker's scratch
var prl_s: u64;                    // the entry pr_fee_ok checks
var vt_n_prl_bal: u64;             // balance slots taken from a record
var vt_n_prl_late: u64;            // jobs classified after their batch's recovery
var prl_k: [u8; 16] = "TL_LOOSE_KEY=";
var prl_kon: u64;                  // 0 not read, 1 the walk (TL_LOOSE_KEY=0), 2 no walk

// Static instruction budgets (@insns): each function's bound when it got
// one (2026-11-29), a ratchet that only goes down, its target beside it.

// propose.tl pr_lmin's: 1 when lane l's heap key is its first live entry's
// arrival with no walk (the loose lane; see 1 above), else 0. No @insns:
// its first call reads the environment (mp_env_flag), every later one is a
// compare.
fn prl_short(l: u64) -> u64 {
    if l != PR_LOOSE {
        return 0;
    }
    if prl_kon == 0 {
        prl_kon = 1 + mp_env_flag(bufaddr(prl_k), 13);
    }
    return prl_kon == 2;
}

// pr_lmin's walk of lane l from its first live entry p found the earliest
// arrival m: the loose lane's must be p's own (TL_LOOSE_KEY=0, the check).
@insns(37)
@halts("unreviewed") fn prl_walked(l: u64, p: u64, m: u64) -> u64 {
    if l == PR_LOOSE && m != pr_seq(p) {
        rt_fatal(98);
    }
    return m;
}

// Worker (node/propose.tl rcw_cls, a 0x76 job j it classified): the slot of
// its fee payer's (RCW_A_PAY) balance in a TIP-20, as hd_map derives it
// (keccak256(pad32(payer) || pad32(HD_T20_BALANCES))), at PRL_J. Target:
// the keccak alone.
@insns(44736)
@span(j, RCW_SZ) fn prl_job(j: u64) -> u64 {
    let b = bufaddr(prl_b);
    hd_mkey(b, mem_sl(j, RCW_SZ, RCW_A_PAY, 20), 20);
    hd_u64_32(mem_sl(b, 64, 32, 32), HD_T20_BALANCES);
    hd_kc(b, 64, mem_sl(j, RCW_SZ, PRL_J, 32));
    return 0;
}

// The 32 (prl_cp32) or 20 (prl_cp20) bytes at s to d: fixed-size copies
// (hd_copy's loop is bounded only by its n <= 16 MiB).
@total @span(d, 32, s, 32) fn prl_cp32(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}
@total @span(d, 20, s, 20) fn prl_cp20(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 12, load64(s + 12));
    return 0;
}
// 1 when the 20 bytes at a and b are equal (hd_eqs' loop has no bound).
@total @span(a, 20, b, 20) fn prl_eq20(a: u64, b: u64) -> u64 {
    return ((load64(a) ^ load64(b)) | (load64(a + 8) ^ load64(b + 8)) | (load64(a + 12) ^ load64(b + 12))) == 0;
}

// node/admok.tl ak_fill's, for a 0x76 job: entry a's record from the job's
// private copy r (ak_rec), its slot and the payer prl_job derived it from.
// Target 60.
@insns(290)
@span(r, RCW_HDR) fn prl_take(a: u64, r: u64) -> u64 {
    if a >= MP_N {
        return 0;
    }
    let e = mem_sl(bufaddr(prl_tab), PRL_TAB, a * PRL_W, PRL_W);
    prl_cp32(mem_sl(e, PRL_W, 0, 32), mem_sl(r, RCW_HDR, PRL_J, 32));
    prl_cp20(mem_sl(e, PRL_W, 32, 20), mem_sl(r, RCW_HDR, RCW_A_PAY, 20));
    mem_st8(e, PRL_W, 52, 1);
    return 0;
}

// pr_fee_ok's: entry s is the one its pr_covers calls are about.
@insns(14)
@total fn prl_for(s: u64) -> u64 {
    prl_s = s;
    return 0;
}

// pr_covers': out32 = holder20's balance slot in a TIP-20 (hd_map(out32,
// holder20, 20, HD_T20_BALANCES)), from the record of entry prl_s when it
// is set and of holder20, with hd_map's scratch left as hd_map leaves it;
// else through hd_map's memo, as hd_map does for a 20-byte key. Target 100
// (a record's hit).
@insns(45001)
@span(out32, 32, holder20, 20) fn prl_slot(out32: u64, holder20: u64) -> u64 {
    let s = prl_s;
    if s < MP_N {
        let e = mem_sl(bufaddr(prl_tab), PRL_TAB, s * PRL_W, PRL_W);
        if mem_ld8(e, PRL_W, 52) == 1 && prl_eq20(mem_sl(e, PRL_W, 32, 20), holder20) == 1 {
            hd_mkey(hd_bp(), holder20, 20);
            prl_cp32(out32, mem_sl(e, PRL_W, 0, 32));
            vt_n_prl_bal = wadd(vt_n_prl_bal, 1);
            return 0;
        }
    }
    let b = hd_bp();
    hd_mkey(b, holder20, 20);
    return hd_mc_get(out32, b, hd_mcp(), 1, HD_T20_BALANCES, 0, 0, 0);
}

// Worker (node/propose.tl rcw_worker), after its batch's srq_flush wrote
// job j's sender and result: a 0x76 job that recovered, not through a
// keychain (rcw_cls classifies none of those) and left unclassified (its
// fork word 0) is classified now (see 3 above): 1 when rcw_worker is to
// run it again (rcw_one, the sender as the job's), else 0. Target 40.
@insns(50)
@span(j, RCW_SZ) fn prl_late(j: u64) -> u64 {
    if load64(j + 24) != IfRes.Ok || load64(j + RCW_C_HF) != 0 {
        return 0;
    }
    if load8(j + 56) != 0 || load8(j + RCW_HDR) != 0x76 {
        return 0;
    }
    store8(j + 58, 1);               // the sender is the job's now
    rcw_qpos = srq_n;
    vt_n_prl_late = wadd(vt_n_prl_late, 1);
    return 1;
}
