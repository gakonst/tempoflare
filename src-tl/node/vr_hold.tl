// The RPC hold's count (node/val_rpc.tl vr_hold_tick). With TL_RPC_HOLD_READY=n
// (n > 0) the RPC holds on the ready count: the pending subpool less the
// transactions the consensus process holds in its blocks not yet finalized,
// which it publishes with the monotonic ms (imp_now_ms) it counted them at
// (node/val_glue.tl vg_inf_pub: the shared words VRH_C_INFL and VRH_C_INFT
// with TL_SPLITVAL, else vrh_rd directly), and holds
// from n ready entries until below three quarters of n. TL_RPC_HOLD_READY=0
// (the default) holds on the whole pending subpool against TL_RPC_HOLD, as
// before. The published count has one writer; a reader trusts it only when
// it is younger than VRH_STALE_MS by the reader's clock and no larger than
// the pending subpool. Otherwise every pending entry counts as ready, so a
// publisher that lags (a long verify, a stalled consensus loop) makes the
// RPC hold earlier, never admit more. Names vrh_.

@deterministic;

const VRH_STALE_MS = 500;
const VRH_C_INFL = 120;    // spv's shared words (node/val_rpc.tl SPV_C_*): the in-flight count
const VRH_C_INFT = 128;    // and the monotonic ms (imp_now_ms) it was counted at

// The hold's state (node/val_rpc.tl vr_hold_tick, vr_hold_ms).
var vr_k_hold: [u8; 16] = "TL_RPC_HOLD=";
var vr_k_holdms: [u8; 16] = "TL_RPC_HOLD_MS=";
var vr_k_rqus: [u8; 16] = "TL_FW_RQ_US=";
var vr_hold_n: u64;
var vr_hold: u64;                  // 1 while the RPC holds
var vr_n_hold: u64;                // times it started holding
var vr_hold_t: u64;                // when it started (us)
var vr_hold_us: u64;               // time held, before the current hold (us)
var vrh_k: [u8; 24] = "TL_RPC_HOLD_READY=";
var vrh_rn: u64;                   // TL_RPC_HOLD_READY (0: the whole pending subpool against TL_RPC_HOLD)
var vrh_inf: u64;                  // the last in-flight count read (vrh_rd)
var vrh_inf_ms: Millis;               // and when it was counted

// The in-flight count and its time, as published (node/val_glue.tl vg_inf_pub).
@total fn vrh_rd(inf: u64, at_ms: Millis) -> u64 {
    vrh_inf = inf;
    vrh_inf_ms = at_ms;
    return 0;
}

// The count vr_hold_tick compares at now_ms: the ready count with
// TL_RPC_HOLD_READY, else pend; and its threshold (total: TL_RPC_HOLD).
@total fn vrh_cnt(pend: u64, now_ms: Millis) -> u64 {
    if vrh_rn == 0 {
        return pend;
    }
    return vrh_count(pend, vrh_inf, vrh_inf_ms, now_ms);
}

@total fn vrh_n(total: u64) -> u64 {
    if vrh_rn == 0 {
        return total;
    }
    return vrh_rn;
}

// The count the hold compares: pend less inf when inf (counted at at_ms) is
// fresh at now_ms and at most pend, else pend.
@total fn vrh_count(pend: u64, inf: u64, at_ms: Millis, now_ms: Millis) -> u64 {
    if at_ms == 0 || now_ms < at_ms || now_ms - at_ms > VRH_STALE_MS || inf > pend {
        return pend;
    }
    return pend - inf;
}

// 1 to hold, 0 not to, from the count, the threshold n and whether it holds
// now (held 1: it releases below three quarters of n).
@total fn vrh_want(cnt: u64, n: u64, held: u64) -> u64 {
    if held == 0 {
        if cnt >= n {
            return 1;
        }
        return 0;
    }
    if cnt < wsub(n, n / 4) {
        return 0;
    }
    return 1;
}
