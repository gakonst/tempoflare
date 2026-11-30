// refck_xekern: a bounded refinement check of xe's execution kernel
// (src-tl/xe/xe_kern.tl: xe_batch -> xe_tx / xe_seen_fix, xe_close) and its
// sharded parallel pass and merge (src-tl/xe/xe_par.tl: xe_par_block's
// xy_par with the builder's deferral) against the sequential reference
// model src-tl/xe/xe_ref.tl (xr_seq_tx: node/handler.tl hd_aa with
// node/handler_ft.tl's lanes over abstract state; tests/xe_kprop ties it to
// the kernel on random blocks, the node's TL_XE=2 shadow,
// src-tl/xe/xe_shadow.tl, ties the kernel to exec_tx per transaction).
//
// The engine's state is the kernel's arena (one XE_BYTES mapping:
// per-token u128 balance columns, the flags bytes, the 3,000,000-slot ring,
// the 2^23 seen cells and their expiry column, the misc page with the ring
// pointer, collected fees and the drain words of the capped seen probes)
// plus what the generic path keeps for the transactions the kernel leaves
// to it (XeStat.Slow): the TIP-1060 credit counters and 2D nonces (rx_gcred,
// rx_gn2d). The abstraction rx_abs maps that whole state into one of
// xe_ref's state slots:
//   balances[t][a]   the kernel's cell (column rx_col[t], index rx_ix[a]),
//                    high word 0 (a wide cell is outside abs: a mismatch);
//                    the two unused columns of every universe account 0
//   fee manager      its index's cells; collected_fees[coinbase][t] the
//                    misc words (unused columns 0)
//   ring[k]          the 32 bytes of kernel slot base + k mod 3,000,000
//                    decoded to a hash id (any other bytes: a mismatch)
//   ring pointer     k with the kernel's pointer = base + k (k < RX_R)
//   seen[h]          read through the kernel's own lookup (xe_seen_val:
//                    the cell, the ring slot's full hash, the expiry
//                    column), for every hash id of the universe, and the
//                    live cells of the universe's probe runs counted equal
//                    to the live ids (no orphan cell)
//   credits, nonces  the generic side's words
//   deferred work    none pending: XM_SPEND and XM_SHINT 0 at every step
//                    boundary (xe_seen_fix drained it); in the parallel
//                    lane every debit/credit cell of the universe 0
//   inputs           flags, now, base fee, gas limit, fee manager index
//                    and parts as the block environment says
// and every step is checked as abs(engine_step(s, b)) == ref_step(abs(s),
// b) cell by cell, with the observations: the kernel's status against
// hd_aa's outcome (invalid reasons mapped as tests/xe_kprop maps them,
// strictly: the reject order is observed), gas used, the fee, the
// transaction's write set (its nonce entry and balance entries with the
// reference's values), and at a block close xe_close's write set. A
// transaction the kernel answers XeStat.Slow must leave abs unchanged and
// write nothing; the generic path's effects are then the reference's (the
// stand-in, as tests/xe_kprop), and XeStat.Slow on a transaction inside the
// kernel's shape is a mismatch too (check slow_in_shape).
//
// After each root's enumeration (serial lanes) the arena is put back to
// the root image, the image is erased and the whole 327 MB arena must read
// zero: a write anywhere outside the universe during the run is caught
// (check frame), though not attributed to its step.
//
// Lanes (argument 1):
//   1  static: every transaction of the product alphabet (3 prices x 4 gas
//      limits x 5 valid_before x 2 senders x 3 hashes x transfer/memo x 2
//      token pairs x 2 recipients x 2 amounts = 8,640 letters) as one step
//      from each of 3 roots: every order of the reject checks
//   2  interaction: every sequence of steps up to depth BOUND over the
//      23-letter alphabet rx_tier2 (21 transactions: valid, replayed,
//      ring-full, insufficient, credit steps, sponsored and 2D-nonce
//      general ones, two-defect rejects, memo, amount 0; and 2 block
//      closes, now + 1 and now + 300), from each of 3 roots (one with a
//      34-cell seen cluster so probes pass the kernel's 32-cell cap)
//   3  parallel: every block of 1..BOUND transactions over the 13 hot
//      letters rx_tierp from 2 roots, on 5 pool configurations (shards,
//      ownership mode, deferral margin: (1,0,0) (2,0,0) (2,1,600000)
//      (4,0,48) (4,1,0)); a flagged block must leave abs unchanged with
//      every earlier position the sequential run's success, the builder
//      drops the flagged position and runs again; the accepted block must
//      equal the sequential reference of what it kept, then its close
//   4  wide: single steps near 2^128 (kernel only: the reference model's
//      values stay below 2^60): a recipient overflow, a wide sender, the
//      fee manager's balance and collected fees at the top must be XeStat.Slow
//      with nothing written
//   5  random (tested, not bounded): BOUND random sequences of up to 16
//      steps over rx_tier2 from each of the 3 roots, each ending before
//      its seventh nonce mark (the model's ring has 8 slots)
// Argument 2 the bound; argument 3 a canary (serial lanes: 1 the engine
// credits the recipient once more, 2 the engine forgets the new seen
// cell, 3 abs reads the fee manager in the other column, 4 abs ignores
// the ring pointer; lane 3: xe_par.tl's own mutants xy_k_mut 1-3), which
// must be rejected (exit 1). Argument 4 = 1 prints each serial transaction
// (letter, kernel status, the handler's, why XeStat.Slow is right, valid, the
// invalid reason).
//
// The first mismatch prints
//   refck_xekern: MISMATCH lane=L root=R path=P check=C model=X kernel=Y
// (P the letters from the root, dot-separated) and exits 1; a coverage
// gap (a status, slow reason, eviction, pointer wrap, probe drain, close
// or parallel outcome never met) exits 2.

const RX_C = 0;                      // model state slots: the root
const RX_S = 1;                      //   the run
const RX_A = 2;                      //   abs of the engine
const RX_B = 0;                      // the block slot
const RX_R1 = 0;                     // the result slot
const RX_NA = 3;                     // accounts
const RX_NT = 2;                     // tokens
const RX_FM = 3;                     // rx_ix[3]: the fee manager's index
const RX_R = 8;                      // the model's ring (no slot reused within a run)
const RX_NOW0 = 1000;
const RX_OFF = 1799999000;           // kernel time = model time + RX_OFF
const RX_PS = 1000000000;            // kernel price units per model unit
const RX_BGL = 1000000;              // block gas limit
const RX_HA = 8388607;               // seen homes: the table's last cell (runs wrap)
const RX_HB = 4194303;               //   2^22 - 1 (a shard boundary for 2 and 4 shards)
const RX_HC = 2097157;
const RX_SALT2 = 6616814716312879509;
const RX_SALT3 = 11400714819323198485;
const RX_NFILL = 34;                 // filler hashes in root 2's cluster
const RX_FILL0 = 200;
const RX_LMAX = 64;
const RX_LT = 63;                    // the static and wide lanes' letter slot
const RX_LV = 10;                    // snapshot levels
const RX_KSW = 1024;                 // kernel snapshot words a level
const RX_MSW = 704;                  // model snapshot words a level
const RX_NREG = 200;
const RX_RB = 131072;                // the parallel lane's slab, refs and cells
const RX_REFO = 16384;
const RX_RESO = 16640;

// ---- labels --------------------------------------------------------------
var rx_lab: [u8; 1024] = "refck_xekern:| MISMATCH lane=| root=| path=| check=| model=| kernel=|status|gas|fee|ws|state|slow_wrote|slow_state|slow_in_shape|invalid_wrote|close|frame|par_flag_state|par_cell|par_accept|par_dc|par_flag_range|abs_domain| nodes=| ok=| revert=| inv_price=| inv_gas=| inv_time=| inv_fee=| inv_replay=| inv_ring=| slow=| why=| evictions=| wraps=| drains=| closes=| par_runs=| accepted=| flagged=| deferrals=| lane=| bound=| canary=| COVERAGE missing=| frames_ok=| wide_ok=|";

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_w(k: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < 1024 fuel 1024 {
        let ch = rx_lab[i];
        if ch == 0 {
            return 0;
        }
        if ch == '|' {
            if w == k {
                return 0;
            }
            w = wadd(w, 1);
        } else if w == k {
            put(ch);
        }
        i = i + 1;
    }
    return 0;
}

const RW_HEAD = 0;
const RW_MIS = 1;
const RW_ROOT = 2;
const RW_PATH = 3;
const RW_CHECK = 4;
const RW_MODEL = 5;
const RW_KERNEL = 6;
const RC_STATUS = 7;
const RC_GAS = 8;
const RC_FEE = 9;
const RC_WS = 10;
const RC_STATE = 11;
const RC_SLOWW = 12;
const RC_SLOWS = 13;
const RC_SLOWI = 14;
const RC_INVW = 15;
const RC_CLOSE = 16;
const RC_FRAME = 17;
const RC_PFS = 18;
const RC_PCELL = 19;
const RC_PACC = 20;
const RC_PDC = 21;
const RC_PRANGE = 22;
const RC_DOM = 23;
const RW_NODES = 24;
const RW_ST = 25;                    // + status (9)
const RW_WHY = 34;
const RW_EVK = 35;
const RW_LANE = 43;
const RW_COV = 46;
const RW_FRAME = 47;

// ---- driver state ------------------------------------------------------------
var rx_lane: u64;
var rx_dbg: u64;
var rx_canary: u64;
var rx_root_k: u64;
var rx_m: u64;                       // the arena
var rx_base: u64;                    // the kernel slot of model ring slot 0
var rx_fill: u64;                    // 1: the root has the filler cluster
var rx_par: u64;                     // 1: the parallel lane (debit/credit cells checked)
var rx_ix: [u64; 4];
var rx_col: [u64; 2];
var rx_cfg: [u64; 2];                // per model token: XC_* bits
var rx_fl: [u64; 3];                 // per model account: XF_* bits
var rx_gcred: [u64; 2];              // the generic side: credit counters
var rx_gn2d: [u64; 3];               //   and 2D nonces
var rx_bj: u64;                      // the position in the open block
var rx_depth: u64;
var rx_path: [u64; 16];
var rx_c: [u64; 64];                 // counters
var rx_recs: [u8; 256];
var rx_ref0: [u8; 64];
var rx_res: [u8; 64];
var rx_ws: [u8; 49152];
var rx_hb: [u8; 64];
var rx_hb2: [u8; 64];
var rx_dg: [u8; 64];

// counters
const RN_NODES = 0;
const RN_ST = 1;                     // + status (9)
const RN_WHY = 10;                   // + reason (10)
const RN_EVK = 20;
const RN_WRAP = 21;
const RN_DRAIN = 22;
const RN_CLOSE = 23;
const RN_PRUN = 24;
const RN_PACC = 25;
const RN_PFLAG = 26;
const RN_PDEF = 27;
const RN_FRAME = 28;
const RN_WIDE = 29;

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_inc(k: u64) -> u64 {
    if k < 64 {
        rx_c[k] = wadd(rx_c[k], 1);
    }
    return 0;
}

// The decimal at argument i, or d.
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_arg(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let p = sys_argv(i);
    let v = 0;
    let k = 0;
    while k < 18 && k < sys_n fuel 18 {
        let c = load8(p + k);
        if c < '0' || c > '9' {
            return d;
        }
        v = v * 10 + (c - '0');
        k = k + 1;
    }
    return v;
}

// A mismatch: printed, then exit 1 (one counterexample ends the proof).
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_bad(check: u64, model: u64, kernel: u64) -> ! {
    rx_w(RW_HEAD);
    rx_w(RW_MIS);
    put_num(rx_lane);
    rx_w(RW_ROOT);
    put_num(rx_root_k);
    rx_w(RW_PATH);
    let i = 0;
    while i < rx_depth && i < 16 fuel 16 {
        if i > 0 {
            put('.');
        }
        put_num(rx_path[i]);
        i = i + 1;
    }
    rx_w(RW_CHECK);
    rx_w(check);
    rx_w(RW_MODEL);
    put_num(model);
    rx_w(RW_KERNEL);
    put_num(kernel);
    put('\n');
    flush();
    if rx_lane == 3 {
        xy_close();                  // the pool is idle between blocks: stop its workers
    }
    exit(1);
    return 1;
}

// ---- hashes ------------------------------------------------------------------
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_home(id: u64) -> u64 {
    if id == 2 {
        return RX_HB;
    }
    if id == 4 {
        return RX_HC;
    }
    return RX_HA;
}

// Hash id's 32 bytes at p (zero for 0). Ids 1, 3 and the fillers share a
// home and a 42-bit tag (only the ring's full hash tells them apart), 5
// shares the home with another tag.
@trusted("p is a 32-byte buffer of the driver or a ring slot inside its arena") fn rx_hash(p: u64, id: u64) -> u64 {
    if id == 0 {
        store64(p, 0);
        store64(p + 8, 0);
        store64(p + 16, 0);
        store64(p + 24, 0);
        return 0;
    }
    let tx = 0;
    if id == 5 {
        tx = 1;
    }
    store64(p, (rx_home(id) << 22) | (tx << 45) | (id & 4194303));
    store64(p + 8, 4369 ^ id);
    store64(p + 16, RX_SALT2);
    store64(p + 24, id ^ RX_SALT3);
    return 0;
}

// The hash id whose bytes are at p: 0 for zero bytes, XR_MH for bytes no id has.
@trusted("p is a ring slot inside the driver's arena") fn rx_unhash(p: u64) -> u64 {
    if xe_zero32(p) == 1 {
        return 0;
    }
    let id = load64(p + 24) ^ RX_SALT3;
    if id == 0 || id >= XR_MH {
        return XR_MH;
    }
    let hb = bufaddr(rx_hb2);
    rx_hash(hb, id);
    if xe_eq32(hb, p) == 0 {
        return XR_MH;
    }
    return id;
}

// ---- the kernel's cells ------------------------------------------------------
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_cella(col: u64, idx: u64) -> u64 {
    return rx_m + XE_COLB * col + 16 * idx;
}

@trusted("o is a misc word offset below 512 inside the driver's arena") fn rx_mget(o: u64) -> u64 {
    return load64(rx_m + XE_MISC + o);
}

@trusted("o is a misc word offset below 512 inside the driver's arena") fn rx_mset(o: u64, v: u64) -> u64 {
    store64(rx_m + XE_MISC + o, v);
    return 0;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_kslot(k: u64) -> u64 {
    return wadd(rx_base, k) % XE_RN;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_ringa(q: u64) -> u64 {
    return rx_m + XE_RING + 32 * (q % XE_RN);
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_ktime(t: u64) -> u64 {
    if t == 0 {
        return 0;
    }
    return t + RX_OFF;
}

// Model token of kernel column kt, or 2 for none.
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_tok_of(kt: u64) -> u64 {
    if kt == rx_col[0] {
        return 0;
    }
    if kt == rx_col[1] {
        return 1;
    }
    return 2;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_shome(h: u64) -> u64 {
    if h == 1 {
        return RX_HB;
    }
    if h == 2 {
        return RX_HC;
    }
    return RX_HA;
}

// ---- regions: what a step may write (snapshots) ------------------------------
var rx_roff: [u64; 200];
var rx_rlen: [u64; 200];
@capacity(RX_NREG, fatal) var rx_nreg: u64;
var rx_regw: u64;                    // words over all regions

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_addreg(off: u64, len: u64) -> u64 {
    if rx_nreg >= RX_NREG || off + len > XE_BYTES || len % 8 != 0 || len > 1024 {
        rt_fatal(71);
        return 0;
    }
    rx_roff[rx_nreg] = off;
    rx_rlen[rx_nreg] = len;
    rx_nreg = rx_nreg + 1;
    rx_regw = rx_regw + len / 8;
    if rx_regw > RX_KSW {
        rt_fatal(72);
    }
    return 0;
}

// Seen cells [home, home + 64), wrapping.
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_addseen(home: u64) -> u64 {
    if home + 64 <= XE_SCAP {
        return rx_addreg(XE_SEEN + 8 * home, 512);
    }
    let a = XE_SCAP - home;
    rx_addreg(XE_SEEN + 8 * home, 8 * a);
    return rx_addreg(XE_SEEN, 8 * (64 - a));
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_regions() -> u64 {
    rx_nreg = 0;
    rx_regw = 0;
    let a = 0;
    while a < 4 fuel 4 {
        let c = 0;
        while c < XE_NTOK fuel XE_NTOK {
            rx_addreg(XE_COLB * c + 16 * rx_ix[a], 16);
            c = c + 1;
        }
        a = a + 1;
    }
    rx_addreg(XE_MISC, 512);
    let k = 0;
    while k < RX_R fuel RX_R {
        let q = rx_kslot(k);
        rx_addreg(XE_RING + 32 * q, 32);
        rx_addreg(XE_EXP + 8 * q, 8);
        k = k + 1;
    }
    let h = 0;
    while h < 3 fuel 3 {
        rx_addseen(rx_shome(h));
        h = h + 1;
    }
    return 0;
}

// ---- snapshots -------------------------------------------------------------
var rx_ks: [u64; 10240];             // RX_LV * RX_KSW
var rx_ms: [u64; 7040];              // RX_LV * RX_MSW
var rx_sc: [u64; 80];                // RX_LV * 8

@trusted("the regions lie inside the driver's arena (rx_addreg checks each, at most 128 words); l < RX_LV") fn rx_ksave(l: u64) -> u64 {
    let o = l * RX_KSW;
    let r = 0;
    while r < rx_nreg && r < RX_NREG fuel RX_NREG {
        let p = rx_m + rx_roff[r];
        let n = rx_rlen[r] / 8;
        let i = 0;
        while i < n && i < 128 fuel 128 {
            rx_ks[o] = load64(p + 8 * i);
            o = o + 1;
            i = i + 1;
        }
        r = r + 1;
    }
    return 0;
}

@trusted("the regions lie inside the driver's arena (rx_addreg checks each, at most 128 words); l < RX_LV") fn rx_krest(l: u64) -> u64 {
    let o = l * RX_KSW;
    let r = 0;
    while r < rx_nreg && r < RX_NREG fuel RX_NREG {
        let p = rx_m + rx_roff[r];
        let n = rx_rlen[r] / 8;
        let i = 0;
        while i < n && i < 128 fuel 128 {
            store64(p + 8 * i, rx_ks[o]);
            o = o + 1;
            i = i + 1;
        }
        r = r + 1;
    }
    return 0;
}

// Model slot RX_S (hash ids below 256: every id the driver uses) and the
// driver's scalars at level l, or back.
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_msave(l: u64, back: u64) -> u64 {
    let o = l * RX_MSW;
    let i = 0;
    while i < XR_TA fuel XR_TA {
        if back == 1 {
            xr_bal[RX_S * XR_TA + i] = rx_ms[o + i];
        } else {
            rx_ms[o + i] = xr_bal[RX_S * XR_TA + i];
        }
        i = i + 1;
    }
    o = o + XR_TA;
    i = 0;
    while i < 256 fuel 256 {
        if back == 1 {
            xr_seen[RX_S * XR_MH + i] = rx_ms[o + i];
        } else {
            rx_ms[o + i] = xr_seen[RX_S * XR_MH + i];
        }
        i = i + 1;
    }
    o = o + 256;
    i = 0;
    while i < XR_MR fuel XR_MR {
        if back == 1 {
            xr_ring[RX_S * XR_MR + i] = rx_ms[o + i];
            xr_n2d[RX_S * XR_MA + i] = rx_ms[o + 64 + i];
        } else {
            rx_ms[o + i] = xr_ring[RX_S * XR_MR + i];
            rx_ms[o + 64 + i] = xr_n2d[RX_S * XR_MA + i];
        }
        i = i + 1;
    }
    o = o + 128;
    i = 0;
    while i < 4 fuel 4 {
        if back == 1 {
            xr_fm[RX_S * XR_MT + i] = rx_ms[o + i];
            xr_cred[RX_S * XR_MT + i] = rx_ms[o + 4 + i];
        } else {
            rx_ms[o + i] = xr_fm[RX_S * XR_MT + i];
            rx_ms[o + 4 + i] = xr_cred[RX_S * XR_MT + i];
        }
        i = i + 1;
    }
    o = o + 8;
    i = 0;
    while i < XR_CT fuel XR_CT {
        if back == 1 {
            xr_col[RX_S * XR_CT + i] = rx_ms[o + i];
        } else {
            rx_ms[o + i] = xr_col[RX_S * XR_CT + i];
        }
        i = i + 1;
    }
    o = o + XR_CT;
    let s = l * 8;
    if back == 1 {
        xr_ptr[RX_S] = rx_ms[o];
        xr_now = rx_sc[s];
        rx_bj = rx_sc[s + 1];
        xr_rgas[RX_R1] = rx_sc[s + 2];
        rx_gcred[0] = rx_sc[s + 3];
        rx_gcred[1] = rx_sc[s + 4];
        rx_gn2d[0] = rx_sc[s + 5];
        rx_gn2d[1] = rx_sc[s + 6];
        rx_gn2d[2] = rx_sc[s + 7];
    } else {
        rx_ms[o] = xr_ptr[RX_S];
        rx_sc[s] = xr_now;
        rx_sc[s + 1] = rx_bj;
        rx_sc[s + 2] = xr_rgas[RX_R1];
        rx_sc[s + 3] = rx_gcred[0];
        rx_sc[s + 4] = rx_gcred[1];
        rx_sc[s + 5] = rx_gn2d[0];
        rx_sc[s + 6] = rx_gn2d[1];
        rx_sc[s + 7] = rx_gn2d[2];
    }
    return 0;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_save(l: u64) -> u64 {
    rx_ksave(l);
    return rx_msave(l, 0);
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_restore(l: u64) -> u64 {
    rx_krest(l);
    return rx_msave(l, 1);
}

// ---- roots -----------------------------------------------------------------
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_mring(k: u64, id: u64, sv: u64) -> u64 {
    xr_ring_set(RX_C, k, id);
    xr_seen_set(RX_C, id, sv);
    return 0;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_setbal(t0a0: u64, t0a1: u64, t0a2: u64, t1a0: u64, t1a1: u64, t1a2: u64) -> u64 {
    xr_bal_set(RX_C, 0, 0, t0a0);
    xr_bal_set(RX_C, 0, 1, t0a1);
    xr_bal_set(RX_C, 0, 2, t0a2);
    xr_bal_set(RX_C, 1, 0, t1a0);
    xr_bal_set(RX_C, 1, 1, t1a1);
    xr_bal_set(RX_C, 1, 2, t1a2);
    return 0;
}

// Root k into model slot RX_C and the driver's kernel-only facts:
//   0 A: ring slot 0 an expired hash (the first mark evicts it), slot 1 a
//      live one (the second mark finds the ring full until now + 300),
//      slot 6 hash 1 expired (reusable: a hash in two slots), slot 7 hash
//      2 live (a replay); the kernel's base the ring's last slot (the
//      pointer wraps at the first mark); balances near the fee bound
//      (account 1 holds 1,999 where a 100,000-gas transaction needs 2,000)
//      and at 0 (account 2: credits)
//   1 B: one validator token (token 1 without XC_FEE), account 1 with
//      XF_SLOW (code), account 2 with a receive policy; ring slot 0 hash 2
//      live until now + 1
//      (root 2 also has token 1 without XC_PLAIN)
//   2 C: A with 34 filler hashes on hash 1's home and tag ahead of the
//      window's hashes, so every probe of hashes 1, 3 and 5 passes the
//      kernel's 32-cell cap (xe_seen_fix's retry and deferred shift)
//   3 A_full: A with slot 0's hash live (the first mark finds the ring full)
//   4 P: the parallel lane's: slot 0 expired, slot 1 expired (an eviction
//      and a later insert of the same hash), slot 7 hash 2 live
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_root(k: u64) -> u64 {
    rx_root_k = k;
    xr_now = RX_NOW0;
    xr_bf = 10;
    xr_cb = 0;
    xr_bgl = RX_BGL;
    xr_rs = RX_R;
    xr_mexp = 300;
    xr_na = RX_NA;
    xr_nt = RX_NT;
    xr_clear(RX_C);
    rx_cfg[0] = XC_PLAIN | XC_FEE;
    rx_cfg[1] = XC_PLAIN | XC_FEE;
    rx_fl[0] = 0;
    rx_fl[1] = 0;
    rx_fl[2] = 0;
    rx_fill = 0;
    rx_base = XE_RN - 1;
    let now = RX_NOW0;
    if k == 1 {
        rx_setbal(3000, 2001, 1, 1, 0, 7);
        xr_fm_set(RX_C, 0, 3);
        xr_fm_set(RX_C, 1, 9);
        xr_col_add(RX_C, 0, 0, 5);
        rx_mring(0, 2, now + 1);
        rx_cfg[1] = XC_PLAIN;
        rx_fl[1] = XF_SLOW;
        rx_fl[2] = XF_POLICY;
        rx_base = 12345;
    } else if k == 4 {
        rx_setbal(10000, 2400, 0, 10000, 5, 0);
        xr_fm_set(RX_C, 0, 50);
        xr_col_add(RX_C, 0, 0, 7);
        rx_mring(0, 4, now - 10);
        rx_mring(1, 5, now - 1);
        rx_mring(7, 2, now + 100);
        rx_base = XE_RN - 2;
    } else {
        rx_setbal(10000, 1999, 0, 10000, 5, 0);
        xr_fm_set(RX_C, 0, 50);
        xr_col_add(RX_C, 0, 0, 7);
        rx_mring(0, 4, now - 10);
        rx_mring(1, 5, now + 60);
        rx_mring(6, 1, now - 5);
        rx_mring(7, 2, now + 100);
        if k == 2 {
            rx_fill = 1;
            rx_base = 500;
            rx_cfg[1] = XC_FEE;
        }
        if k == 3 {
            rx_mring(0, 4, now + 30);
        }
    }
    xr_n2d_set(RX_C, 0, 3);
    xr_cred_set(RX_C, 0, 2);
    if rx_fill == 1 {
        let i = 0;
        while i < RX_NFILL fuel RX_NFILL {
            xr_seen_set(RX_C, RX_FILL0 + i, now + 100000);
            i = i + 1;
        }
    }
    rx_gcred[0] = xr_cred_get(RX_C, 0);
    rx_gcred[1] = xr_cred_get(RX_C, 1);
    let a = 0;
    while a < RX_NA fuel RX_NA {
        rx_gn2d[a] = xr_n2d_get(RX_C, a);
        a = a + 1;
    }
    return 0;
}

// ---- concretization: a root into the arena -----------------------------------
// Every cell a root image or a run can write, zeroed.
@trusted("every address is a cell of the driver's arena: a balance cell of a universe index, its flags byte, a misc word, a ring slot or expiry below XE_RN, a seen cell below XE_SCAP") fn rx_erase() -> u64 {
    let a = 0;
    while a < 4 fuel 4 {
        let c = 0;
        while c < XE_NTOK fuel XE_NTOK {
            let p = rx_cella(c, rx_ix[a]);
            store64(p, 0);
            store64(p + 8, 0);
            c = c + 1;
        }
        store8(rx_m + XE_FLG + rx_ix[a], 0);
        a = a + 1;
    }
    let i = 0;
    while i < 64 fuel 64 {
        rx_mset(8 * i, 0);
        i = i + 1;
    }
    let k = 0;
    while k < 2000 fuel 2000 {
        let q = rx_kslot(k);
        rx_hash(rx_ringa(q), 0);
        store64(rx_m + XE_EXP + 8 * q, 0);
        k = k + 1;
    }
    let h = 0;
    while h < 3 fuel 3 {
        let home = rx_shome(h);
        let j = 0;
        while j < 64 fuel 64 {
            store64(rx_m + XE_SEEN + 8 * ((home + j) & XE_SMASK), 0);
            j = j + 1;
        }
        h = h + 1;
    }
    return 0;
}

// gamma: model slot RX_C into the arena (seen cells through the kernel's
// own insert, oldest ring slot first, so a hash in two slots has its cell
// naming the newest), then the snapshot regions and the run's start.
@trusted("cells of the driver's arena as rx_erase lists them") fn rx_install() -> u64 {
    rx_erase();
    let a = 0;
    while a < RX_NA fuel RX_NA {
        let t = 0;
        while t < RX_NT fuel RX_NT {
            store64(rx_cella(rx_col[t], rx_ix[a]), xr_bal_get(RX_C, t, a));
            t = t + 1;
        }
        store8(rx_m + XE_FLG + rx_ix[a], rx_fl[a]);
        a = a + 1;
    }
    let t = 0;
    while t < RX_NT fuel RX_NT {
        store64(rx_cella(rx_col[t], rx_ix[RX_FM]), xr_fm_get(RX_C, t));
        rx_mset(XM_CFG + 8 * rx_col[t], rx_cfg[t]);
        rx_mset(XM_COLL + 16 * rx_col[t], xr_col[(RX_C * XR_MC + xr_cb) * XR_MT + t]);
        t = t + 1;
    }
    store8(rx_m + XE_FLG + rx_ix[RX_FM], XF_SLOW);
    rx_mset(XM_PTR, rx_base);
    rx_mset(XM_NOW, rx_ktime(xr_now));
    rx_mset(XM_BASEFEE, xr_bf * RX_PS);
    rx_mset(XM_GASLIM, xr_bgl);
    rx_mset(XM_FM, rx_ix[RX_FM]);
    rx_mset(XM_PARTS, XP_FEE | XP_XFER | XP_NONCE);
    if rx_fill == 1 {
        let i = 0;
        while i < RX_NFILL fuel RX_NFILL {
            let q = rx_kslot(1000 + i);
            rx_hash(rx_ringa(q), RX_FILL0 + i);
            xe_seen_put(rx_m, rx_ringa(q), q, rx_ktime(xr_seen_get(RX_C, RX_FILL0 + i)));
            i = i + 1;
        }
    }
    let k = 0;
    while k < RX_R fuel RX_R {
        rx_hash(rx_ringa(rx_kslot(k)), xr_ring_get(RX_C, k));
        k = k + 1;
    }
    k = 0;
    while k < RX_R fuel RX_R {
        let id = xr_ring_get(RX_C, k);
        if id != 0 && xr_seen_get(RX_C, id) != 0 {
            let q = rx_kslot(k);
            xe_seen_put(rx_m, rx_ringa(q), q, rx_ktime(xr_seen_get(RX_C, id)));
        }
        k = k + 1;
    }
    rx_regions();
    xr_copy(RX_S, RX_C);
    rx_bj = 0;
    xr_setlen(RX_B, 0);
    xr_res_begin(RX_R1, 0);
    return 0;
}

// The whole arena reads zero once the root image is erased: 0, or the
// first nonzero word's offset + 1.
@trusted("the driver's arena is XE_BYTES") fn rx_frame() -> u64 {
    rx_erase();
    let i = 0;
    while i < XE_BYTES / 8 fuel 40894464 {
        if load64(rx_m + 8 * i) != 0 {
            return 8 * i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// ---- the abstraction ---------------------------------------------------------
// rx_abs: the engine's whole state into model slot d. 0, or why the state
// is outside the abstraction's domain (1 a wide cell, 2 a nonzero unused
// column, 3 nonzero unused collected fees, 4 ring bytes of no hash id, 5
// the pointer outside the window, 6 an orphan seen cell, 7 deferred probe
// work pending, 8 an input word changed, 9 a debit/credit cell left), with
// rx_why_dom saying where.
var rx_why_dom: u64;

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_dom(c: u64, v: u64) -> u64 {
    rx_why_dom = v;
    return c;
}

@trusted("cells of the driver's arena as rx_erase lists them; the debit/credit cells of the pool's mapping at universe indexes") fn rx_abs(d: u64) -> u64 {
    xr_clear(d);
    let a = 0;
    while a < 4 fuel 4 {
        let c = 0;
        while c < XE_NTOK fuel XE_NTOK {
            let p = rx_cella(c, rx_ix[a]);
            let t = rx_tok_of(c);
            if t >= RX_NT {
                if (load64(p) | load64(p + 8)) != 0 {
                    return rx_dom(2, a);
                }
            } else {
                if load64(p + 8) != 0 {
                    return rx_dom(1, a);
                }
                let fc = c;
                if rx_canary == 3 && a == RX_FM {
                    fc = rx_col[1 - t];
                }
                let v = load64(rx_cella(fc, rx_ix[a]));
                if a == RX_FM {
                    xr_fm_set(d, t, v);
                } else {
                    xr_bal_set(d, t, a, v);
                }
            }
            c = c + 1;
        }
        let fw = XF_SLOW;
        if a < RX_NA {
            fw = rx_fl[a];
        }
        if load8(rx_m + XE_FLG + rx_ix[a]) != fw {
            return rx_dom(8, 200 + a);
        }
        a = a + 1;
    }
    let c = 0;
    while c < XE_NTOK fuel XE_NTOK {
        let t = rx_tok_of(c);
        let lo = rx_mget(XM_COLL + 16 * c);
        let hi = rx_mget(XM_COLL + 16 * c + 8);
        if t >= RX_NT {
            if (lo | hi) != 0 {
                return rx_dom(3, c);
            }
        } else {
            if hi != 0 {
                return rx_dom(1, 10 + c);
            }
            xr_col_add(d, xr_cb, t, lo);
        }
        c = c + 1;
    }
    xr_cred_set(d, 0, rx_gcred[0]);
    xr_cred_set(d, 1, rx_gcred[1]);
    a = 0;
    while a < RX_NA fuel RX_NA {
        xr_n2d_set(d, a, rx_gn2d[a]);
        a = a + 1;
    }
    let k = 0;
    while k < RX_R fuel RX_R {
        let id = rx_unhash(rx_ringa(rx_kslot(k)));
        if id >= XR_MH {
            return rx_dom(4, k);
        }
        xr_ring_set(d, k, id);
        k = k + 1;
    }
    let kp = rx_mget(XM_PTR);
    let pk = (wadd(kp, XE_RN) - rx_base) % XE_RN;
    if kp >= XE_RN || pk >= RX_R {
        return rx_dom(5, kp);
    }
    if rx_canary == 4 {
        pk = 0;
    }
    xr_ptr_set(d, pk);
    // seen, through the kernel's lookup
    let hb = bufaddr(rx_hb);
    let live = 0;
    let id = 1;
    while id < 256 fuel 256 {
        if id <= 5 || (rx_fill == 1 && id >= RX_FILL0 && id < RX_FILL0 + RX_NFILL) {
            rx_hash(hb, id);
            let v = xe_seen_val(rx_m, hb);
            if v != 0 {
                live = live + 1;
                if v <= RX_OFF {
                    return rx_dom(8, 100 + id);
                }
                xr_seen_set(d, id, v - RX_OFF);
            }
        }
        id = id + 1;
    }
    let cells = 0;
    let h = 0;
    while h < 3 fuel 3 {
        let home = rx_shome(h);
        let j = 0;
        while j < 64 fuel 64 {
            if load64(rx_m + XE_SEEN + 8 * ((home + j) & XE_SMASK)) != 0 {
                cells = cells + 1;
            }
            j = j + 1;
        }
        h = h + 1;
    }
    if cells != live {
        return rx_dom(6, cells);
    }
    if rx_mget(XM_SPEND) != 0 || rx_mget(XM_SHINT) != 0 {
        return rx_dom(7, rx_mget(XM_SPEND));
    }
    if rx_mget(XM_NOW) != rx_ktime(xr_now) || rx_mget(XM_BASEFEE) != xr_bf * RX_PS || rx_mget(XM_GASLIM) != xr_bgl || rx_mget(XM_FM) != rx_ix[RX_FM] || rx_mget(XM_PARTS) != 7 {
        return rx_dom(8, 0);
    }
    if rx_par == 1 {
        let dc = xy_dcp();
        a = 0;
        while a < 4 fuel 4 {
            let t = 0;
            while t < XE_NTOK fuel XE_NTOK {
                let e = dc + XY_DCOL * t + 32 * rx_ix[a];
                if (load64(e) | load64(e + 8) | load64(e + 16) | load64(e + 24)) != 0 {
                    return rx_dom(9, a);
                }
                t = t + 1;
            }
            a = a + 1;
        }
    }
    return 0;
}

// Model slots d and s cell by cell over the universe: 0, or 1 + the first
// differing cell's number (balances 3 t + a, fee manager 10 + t,
// collected 20 + t, credits 30 + t, nonces 40 + a, ring 50 + k, pointer
// 60, seen 100 + id) with rx_dm, rx_dk the two values.
var rx_dm: u64;
var rx_dk: u64;

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_dif(c: u64, s: u64, d: u64) -> u64 {
    rx_dm = s;
    rx_dk = d;
    return 1 + c;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_eq(d: u64, s: u64) -> u64 {
    let t = 0;
    while t < RX_NT fuel RX_NT {
        let a = 0;
        while a < RX_NA fuel RX_NA {
            if xr_bal_get(d, t, a) != xr_bal_get(s, t, a) {
                return rx_dif(t * 3 + a, xr_bal_get(s, t, a), xr_bal_get(d, t, a));
            }
            a = a + 1;
        }
        if xr_fm_get(d, t) != xr_fm_get(s, t) {
            return rx_dif(10 + t, xr_fm_get(s, t), xr_fm_get(d, t));
        }
        let cd = xr_col[(d * XR_MC + xr_cb) * XR_MT + t];
        let cs = xr_col[(s * XR_MC + xr_cb) * XR_MT + t];
        if cd != cs {
            return rx_dif(20 + t, cs, cd);
        }
        if xr_cred_get(d, t) != xr_cred_get(s, t) {
            return rx_dif(30 + t, xr_cred_get(s, t), xr_cred_get(d, t));
        }
        t = t + 1;
    }
    let a = 0;
    while a < RX_NA fuel RX_NA {
        if xr_n2d_get(d, a) != xr_n2d_get(s, a) {
            return rx_dif(40 + a, xr_n2d_get(s, a), xr_n2d_get(d, a));
        }
        a = a + 1;
    }
    let k = 0;
    while k < RX_R fuel RX_R {
        if xr_ring_get(d, k) != xr_ring_get(s, k) {
            return rx_dif(50 + k, xr_ring_get(s, k), xr_ring_get(d, k));
        }
        k = k + 1;
    }
    if xr_ptr_get(d) != xr_ptr_get(s) {
        return rx_dif(60, xr_ptr_get(s), xr_ptr_get(d));
    }
    let id = 1;
    while id < 256 fuel 256 {
        if xr_seen_get(d, id) != xr_seen_get(s, id) {
            return rx_dif(100 + id, xr_seen_get(s, id), xr_seen_get(d, id));
        }
        id = id + 1;
    }
    return 0;
}

// abs(engine) == model slot s, else the mismatch (check c; model= the cell
// number * 10^9 + the reference's value, kernel= abs's value).
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_simcheck(c: u64, s: u64) -> u64 {
    let e = rx_abs(RX_A);
    if e != 0 {
        return rx_bad(RC_DOM, e, rx_why_dom);
    }
    let q = rx_eq(RX_A, s);
    if q != 0 {
        return rx_bad(c, (q - 1) * 1000000000 + rx_dm % 1000000000, rx_dk);
    }
    return 0;
}

// ---- letters -------------------------------------------------------------------
// A letter is a transaction (op 0) or a block close (op 1: now + gl).
var lk_op: [u64; 64];
var lk_kind: [u64; 64];
var lk_snd: [u64; 64];
var lk_rcp: [u64; 64];
var lk_pay: [u64; 64];
var lk_ftk: [u64; 64];
var lk_ttk: [u64; 64];
var lk_amt: [u64; 64];
var lk_gl: [u64; 64];
var lk_maxf: [u64; 64];
var lk_prio: [u64; 64];
var lk_h: [u64; 64];
var lk_vbm: [u64; 64];               // 0: valid_before 0; 1: now + v; 2: now - v
var lk_vbv: [u64; 64];
var lk_memo: [u64; 64];
var lk_nb: [u64; 64];                // XrKind.TwoD: 0 the account's nonce, 1 one past it

// The transfer shape with defaults: valid, gas 100,000, max fee 20,
// priority 1, valid for 100 s.
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_lx(i: u64, snd: u64, rcp: u64, ftk: u64, ttk: u64, amt: u64, h: u64) -> u64 {
    if i >= RX_LMAX {
        rt_fatal(71);
        return 0;
    }
    lk_op[i] = 0;
    lk_kind[i] = XrKind.Hot;
    lk_snd[i] = snd;
    lk_rcp[i] = rcp;
    lk_pay[i] = snd;
    lk_ftk[i] = ftk;
    lk_ttk[i] = ttk;
    lk_amt[i] = amt;
    lk_gl[i] = 100000;
    lk_maxf[i] = 20;
    lk_prio[i] = 1;
    lk_h[i] = h;
    lk_vbm[i] = 1;
    lk_vbv[i] = 100;
    lk_memo[i] = 0;
    lk_nb[i] = 0;
    return i;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_lclose(i: u64, dt: u64) -> u64 {
    rx_lx(i, 0, 1, 0, 0, 0, 1);
    lk_op[i] = 1;
    lk_gl[i] = dt;
    return i;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_lvb(i: u64, m: u64, v: u64) -> u64 {
    if i < RX_LMAX {
        lk_vbm[i] = m;
        lk_vbv[i] = v;
    }
    return 0;
}

var rx_nl: u64;

// The interaction alphabet (lanes 2 and 5).
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_tier2() -> u64 {
    rx_lx(0, 0, 1, 0, 0, 1, 3);               // valid, fee token, fresh hash 3
    rx_lx(1, 0, 1, 0, 1, 1, 1);               // other token, memo, hash 1 (expired in the ring)
    lk_memo[1] = 1;
    rx_lx(2, 1, 0, 0, 0, 1, 3);               // account 1: 1,999 < 2,000 until it is paid; hash 3
    rx_lx(3, 1, 2, 1, 1, 5, 4);               // all of account 1's token 1: a credit step; hash 4
    lk_vbv[3] = 10;
    rx_lx(4, 2, 0, 0, 0, 1, 5);               // account 2 (0 until paid); hash 5 live in slot 1
    rx_lx(5, 0, 1, 0, 1, 1, 2);               // gas 50,000: out of gas in the call; hash 2 live
    lk_gl[5] = 50000;
    rx_lx(6, 0, 1, 0, 1, 20000, 3);           // more than the balance: InsufficientBalance (revert)
    rx_lx(7, 0, 0, 0, 0, 1, 1);               // a self-transfer
    rx_lx(8, 0, 1, 0, 0, 1, 1);               // two defects: above the block's gas, expired
    lk_gl[8] = RX_BGL + 1;
    rx_lvb(8, 1, 0);
    rx_lx(9, 1, 0, 0, 0, 1, 3);               // two defects: valid_before 0, the fee short
    rx_lvb(9, 0, 0);
    rx_lx(10, 0, 1, 0, 0, 1, 3);              // 301 s ahead
    rx_lvb(10, 1, 301);
    rx_lx(11, 0, 1, 0, 0, 1, 3);              // priority above max fee
    lk_prio[11] = 30;
    rx_lx(12, 1, 2, 0, 0, 1, 3);              // sponsored by account 0 (general)
    lk_kind[12] = XrKind.Spon;
    lk_pay[12] = 0;
    rx_lx(13, 0, 2, 0, 0, 1, 1);              // a 2D nonce (general), the account's
    lk_kind[13] = XrKind.TwoD;
    rx_lx(14, 0, 2, 0, 0, 1, 1);              // a 2D nonce one past it
    lk_kind[14] = XrKind.TwoD;
    lk_nb[14] = 1;
    rx_lclose(15, 1);
    rx_lclose(16, 300);
    rx_lx(17, 0, 2, 0, 0, 1, 4);              // memo to account 2 (0 until paid); hash 4
    lk_memo[17] = 1;
    rx_lx(18, 2, 1, 1, 1, 1, 2);              // fee in token 1 (no XC_FEE in root 1); hash 2
    rx_lx(19, 0, 1, 0, 0, 1, 3);              // two defects: below intrinsic, expired
    lk_gl[19] = 30000;
    rx_lvb(19, 2, 1);
    rx_lx(20, 1, 0, 0, 1, 1, 5);              // other token; the fee short until paid; hash 5
    rx_lx(21, 0, 1, 0, 0, 0, 2);              // amount 0, hash 2
    rx_lx(22, 0, 1, 0, 0, 1, 3);              // memo, gas 50,000: short of the lane's margin
    lk_memo[22] = 1;
    lk_gl[22] = 50000;
    rx_nl = 23;
    return 0;
}

// The parallel alphabet (lane 3): hot transfers only.
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_tierp() -> u64 {
    rx_lx(0, 0, 1, 0, 0, 1, 3);
    rx_lx(1, 0, 1, 0, 1, 1, 1);               // memo, other token, hash 1
    lk_memo[1] = 1;
    rx_lx(2, 1, 0, 0, 0, 1, 4);               // hash 4: evicted by the first mark, inserted again
    rx_lx(3, 1, 2, 1, 1, 5, 5);               // account 1's whole token 1: the sender to 0
    rx_lx(4, 2, 0, 0, 0, 1, 1);               // account 2 holds 0: the fee short
    rx_lx(5, 0, 2, 0, 0, 1, 3);               // recipient at 0 (credit), hash 3 again
    rx_lx(6, 0, 1, 0, 1, 20000, 1);           // a revert
    rx_lx(7, 1, 0, 0, 1, 1, 2);               // hash 2 live: a replay
    rx_lx(8, 0, 1, 0, 0, 2000, 5);            // account 0 to 1, large; hash 5
    rx_lx(9, 1, 0, 0, 0, 2000, 1);            // back, large; account 1 near its fee bound
    rx_lx(10, 0, 1, 0, 0, 1, 3);              // expired
    rx_lvb(10, 2, 0);
    rx_lx(11, 0, 1, 1, 1, 1, 4);              // fee in token 1
    rx_lx(12, 1, 0, 0, 0, 1, 1);              // memo, hash 1
    lk_memo[12] = 1;
    rx_nl = 13;
    return 0;
}

// Letter i of the static product (lane 1) into slot RX_LT.
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_lstatic(i: u64) -> u64 {
    let v = i;
    let pr = v % 3;
    v = v / 3;
    let g = v % 4;
    v = v / 4;
    let vb = v % 5;
    v = v / 5;
    let snd = v % 2;
    v = v / 2;
    let hs = v % 3;
    v = v / 3;
    let memo = v % 2;
    v = v / 2;
    let tk = v % 2;
    v = v / 2;
    let rk = v % 3;
    v = v / 3;
    let big = v % 2;
    let h = 3;
    if hs == 1 {
        h = 2;
    } else if hs == 2 {
        h = 1;
    }
    let rcp = 1 - snd;
    if rk == 1 {
        rcp = 2;
    } else if rk == 2 {
        rcp = snd;
    }
    let amt = 1;
    if big == 1 {
        amt = 50000;
    }
    rx_lx(RX_LT, snd, rcp, 0, tk, amt, h);
    lk_memo[RX_LT] = memo;
    if pr == 1 {
        lk_prio[RX_LT] = 30;
    } else if pr == 2 {
        lk_maxf[RX_LT] = 5;
    }
    if g == 1 {
        lk_gl[RX_LT] = RX_BGL + 1;
    } else if g == 2 {
        lk_gl[RX_LT] = 30000;
    } else if g == 3 {
        lk_gl[RX_LT] = 50000;
    }
    if vb == 1 {
        rx_lvb(RX_LT, 0, 0);
    } else if vb == 2 {
        rx_lvb(RX_LT, 1, 0);
    } else if vb == 3 {
        rx_lvb(RX_LT, 1, 301);
    } else if vb == 4 {
        rx_lvb(RX_LT, 1, 300);
    }
    return RX_LT;
}

// Letter li as row j of the model's block (valid_before from now).
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_row(li: u64, j: u64) -> u64 {
    if li >= RX_LMAX {
        rt_fatal(71);
        return 0;
    }
    xr_fset(RX_B, j, XF_KIND, lk_kind[li]);
    xr_fset(RX_B, j, XF_SND, lk_snd[li]);
    xr_fset(RX_B, j, XF_RCP, lk_rcp[li]);
    xr_fset(RX_B, j, XF_PAY, lk_pay[li]);
    xr_fset(RX_B, j, XF_FTK, lk_ftk[li]);
    xr_fset(RX_B, j, XF_TTK, lk_ttk[li]);
    xr_fset(RX_B, j, XF_AMT, lk_amt[li]);
    xr_fset(RX_B, j, XF_GL, lk_gl[li]);
    xr_fset(RX_B, j, XF_MAXF, lk_maxf[li]);
    xr_fset(RX_B, j, XF_PRIO, lk_prio[li]);
    xr_fset(RX_B, j, XF_HASH, lk_h[li]);
    let vb = 0;
    if lk_vbm[li] == 1 {
        vb = xr_now + lk_vbv[li];
    } else if lk_vbm[li] == 2 {
        vb = xr_now - lk_vbv[li];
    }
    xr_fset(RX_B, j, XF_VB, vb);
    xr_fset(RX_B, j, XF_NONCE, xr_n2d_get(RX_S, lk_snd[li]) + lk_nb[li]);
    xr_fset(RX_B, j, XF_ID, li);
    xr_fset(RX_B, j, XF_CASE, 0);
    if xr_len(RX_B) <= j {
        xr_setlen(RX_B, j + 1);
    }
    return 0;
}

// Row j (letter li) as the kernel's record at r.
@trusted("r is a 256-byte record buffer of the driver or of its shared slab") fn rx_rec(r: u64, li: u64, j: u64) -> u64 {
    let w = 0;
    while w < 32 fuel 32 {
        store64(r + 8 * w, 0);
        w = w + 1;
    }
    let kind = XR_K_TRANSFER;
    if lk_memo[li] == 1 {
        kind = XR_K_MEMO;
    }
    let fl = XE_XF_WANT | (kind << XR_K_SHIFT);
    if lk_kind[li] != XrKind.Hot {
        fl = fl & not(XR_F_HOT);
    }
    rx_recset(r, rx_ix[lk_snd[li] % 3], rx_ix[lk_rcp[li] % 3], rx_col[lk_ttk[li] & 1], rx_col[lk_ftk[li] & 1], fl);
    store64(r + XR_AMT, lk_amt[li]);
    store64(r + XR_GAS, lk_gl[li]);
    store64(r + XR_MAXFEE, lk_maxf[li] * RX_PS);
    store64(r + XR_PRIO, lk_prio[li] * RX_PS);
    store64(r + XR_VB, rx_ktime(xr_f(RX_B, j, XF_VB)));
    rx_hash(r + XR_REPLAY, lk_h[li]);
    return 0;
}

// The record's index, column and length words through xe_rec.tl's setters,
// from checked code (their @insns budgets hold at checked call sites).
@span(r, XR_SZ) fn rx_recset(r: u64, si: u64, ri: u64, tc: u64, fc: u64, fl: u64) -> u64 {
    xr_set_idx(r, si, ri);
    xr_set_colf(r, tc, fc, fl);
    xr_set_len(r, 0, XR_INTR);
    return 0;
}

// ---- the reference step --------------------------------------------------------
var rx_mvalid: u64;
var rx_mst: u64;
var rx_mg: u64;
var rx_mf: u64;
var rx_mmark: u64;
var rx_mold: u64;                    // the ring slot's hash before the mark
var rx_mhs: u64;                     // hd_aa's outcome as a kernel status
var rx_mwhy: u64;                    // why the kernel may answer XeStat.Slow (0: it must not)

// hd_aa's outcome of row j as a kernel status (tests/xe_kprop's map).
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_hstat(j: u64) -> u64 {
    if xr_res(RX_R1, j, 0) == 1 {
        if xr_res(RX_R1, j, 1) == 1 {
            return XeStat.Ok;
        }
        return XeStat.Revert;
    }
    let inv = xr_res(RX_R1, j, 4);
    if inv == 1 {
        return XeStat.InvPrice;
    }
    if inv == 2 || inv == 10 {
        return XeStat.InvGas;
    }
    if inv == 4 || inv == 16 {
        return XeStat.InvTime;
    }
    if inv == 31 {
        return XeStat.InvFee;
    }
    if inv == 17 {
        if xr_last_mark == 4 {
            return XeStat.InvReplay;
        }
        if xr_last_mark == 6 {
            return XeStat.InvRing;
        }
        return XeStat.InvTime;
    }
    return XeStat.Slow;
}

// The reference transaction step (REF): letter li at row j on model slot
// RX_S, xr_seq_tx, with transferWithMemo as transfer's run plus its gas
// (30 more for the input, 2,131 more for the TransferWithMemo log on
// success; docs/engine/xe_kernel_shape.md), whose fee the payer pays and
// the fee manager and collected fees gain. Sets the observations rx_m*.
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_ref_tx(li: u64, j: u64) -> u64 {
    rx_mold = xr_ring_get(RX_S, xr_ptr_get(RX_S));
    let p0 = xr_ptr_get(RX_S);
    xr_seq_tx(RX_S, RX_B, j, RX_R1);
    rx_mmark = 0;
    if xr_ptr_get(RX_S) != p0 {
        rx_mmark = 1;
    }
    rx_mvalid = xr_res(RX_R1, j, 0);
    rx_mst = xr_res(RX_R1, j, 1);
    rx_mg = xr_res(RX_R1, j, 2);
    let gl = lk_gl[li];
    let md = 0;
    let memo_out = 0;
    if lk_memo[li] == 1 && rx_mvalid == 1 {
        md = XE_MEMO_IN - 90;
        if rx_mst == 1 {
            md = md + XE_MEMO_LOG;
        }
        let oog = 0;
        if rx_mst == 0 && xr_c_used == xr_sub(gl, XR_INTR) {
            oog = 1;
        }
        if oog == 0 && rx_mg + md <= gl {
            let price = xr_price(RX_B, j);
            let dl = xr_spend(rx_mg + md, price) - xr_spend(rx_mg, price);
            let f = lk_ftk[li];
            let p = lk_pay[li];
            xr_bal_set(RX_S, f, p, xr_sub(xr_bal_get(RX_S, f, p), dl));
            xr_fm_set(RX_S, f, xr_add(xr_fm_get(RX_S, f), dl));
            xr_col_add(RX_S, xr_cb, f, dl);
            rx_mg = rx_mg + md;
        } else {
            if oog == 0 {
                memo_out = 1;
            }
            md = 0;
        }
    }
    rx_mf = 0;
    if rx_mvalid == 1 {
        rx_mf = xr_spend(rx_mg, xr_price(RX_B, j));
    }
    rx_mhs = rx_hstat(j);
    // why XeStat.Slow is right (tests/xe_kprop xk_oos, with the memo's gas)
    let snd = lk_snd[li];
    let rcp = lk_rcp[li];
    let why = 0;
    if lk_kind[li] != XrKind.Hot {
        why = 1;
    } else if snd == rcp {
        why = 2;
    } else if (rx_cfg[lk_ftk[li] & 1] & XC_FEE) == 0 {
        why = 3;
    } else if (rx_fl[snd % 3] & (XF_SLOW | XF_WIDE)) != 0 {
        why = 4;
    } else if (rx_cfg[lk_ttk[li] & 1] & XC_PLAIN) == 0 {
        why = 5;
    } else if rx_fl[rcp % 3] != 0 {
        why = 6;
    } else if rx_mvalid == 1 {
        let rem = xr_sub(gl, XR_INTR);
        if xr_c_cw == 1 {
            why = 7;
        } else if xr_c_st == 0 && xr_c_used == rem {
            why = 8;
        } else if memo_out == 1 || rem < xr_add(xr_add(xr_c_used, md), XE_MARGIN) {
            why = 9;
        }
    }
    rx_mwhy = why;
    return 0;
}

// The generic path's stand-in after XeStat.Slow: the reference's effects of
// the step into the engine (every universe balance, the fee manager,
// collected fees, credits and nonces, and the nonce mark as hd_ftn_mark
// writes it, through the kernel's seen table).
@trusted("cells of the driver's arena as rx_erase lists them") fn rx_sync() -> u64 {
    let t = 0;
    while t < RX_NT fuel RX_NT {
        let a = 0;
        while a < RX_NA fuel RX_NA {
            store64(rx_cella(rx_col[t], rx_ix[a]), xr_bal_get(RX_S, t, a));
            a = a + 1;
        }
        store64(rx_cella(rx_col[t], rx_ix[RX_FM]), xr_fm_get(RX_S, t));
        rx_mset(XM_COLL + 16 * rx_col[t], xr_col[(RX_S * XR_MC + xr_cb) * XR_MT + t]);
        rx_gcred[t] = xr_cred_get(RX_S, t);
        t = t + 1;
    }
    let a = 0;
    while a < RX_NA fuel RX_NA {
        rx_gn2d[a] = xr_n2d_get(RX_S, a);
        a = a + 1;
    }
    if rx_mmark == 0 {
        return 0;
    }
    let q = rx_mget(XM_PTR) % XE_RN;
    let ring = rx_ringa(q);
    if xe_zero32(ring) == 0 {
        let oc = xe_seen_find(rx_m, ring);
        if oc != 0 && oc <= XE_SCAP {
            xe_seen_del(rx_m, oc - 1);
        }
    }
    let j = rx_bj;
    rx_hash(ring, xr_f(RX_B, j, XF_HASH));
    xe_seen_put(rx_m, ring, q, rx_ktime(xr_f(RX_B, j, XF_VB)));
    let np = q + 1;
    if np >= XE_RN {
        np = 0;
    }
    rx_mset(XM_PTR, np);
    return 0;
}

// ---- the serial engine step ------------------------------------------------------
var rx_et: [u64; 4];
var rx_ea: [u64; 4];

// The kernel's write set (wo bytes at rx_ws) for a valid row j of letter
// li that marked kernel slot q: exactly its nonce entry and balance
// entries with the reference's values. 0, or which part differs.
@trusted("rx_ws is the driver's XE_WSB buffer; wo <= 192 is checked first") fn rx_wscheck(li: u64, j: u64, st: u64, wo: u64, q: u64) -> u64 {
    let w = bufaddr(rx_ws);
    let ev = 0;
    if rx_mold != 0 {
        ev = 1;
    }
    if wo > 192 {
        return 9;
    }
    if load64(w) != (XwKind.Nonce | (ev << 8) | (q << 32)) || load64(w + 8) != rx_ktime(xr_f(RX_B, j, XF_VB)) {
        return 1;
    }
    let hb = bufaddr(rx_hb);
    rx_hash(hb, lk_h[li]);
    if xe_eq32(w + 32, hb) == 0 {
        return 2;
    }
    let o = 64;
    if ev == 1 {
        rx_hash(hb, rx_mold);
        if xe_eq32(w + 64, hb) == 0 {
            return 3;
        }
        o = 96;
    }
    let snd = lk_snd[li];
    let rcp = lk_rcp[li];
    let ftk = lk_ftk[li];
    let ttk = lk_ttk[li];
    let n = 0;
    if st == XeStat.Ok {
        if ftk != ttk {
            rx_et[0] = ttk;
            rx_ea[0] = snd;
            n = 1;
        }
        rx_et[n & 3] = ttk;
        rx_ea[n & 3] = rcp;
        n = n + 1;
    }
    rx_et[n & 3] = ftk;
    rx_ea[n & 3] = snd;
    n = n + 1;
    if wo != o + 32 * n {
        return 4;
    }
    let i = 0;
    while i < n && i < 3 fuel 3 {
        let e = w + o + 32 * i;
        let a = rx_ea[i] % 3;
        let t = rx_et[i] & 1;
        if load64(e) != (XwKind.Bal | (rx_col[t] << 8) | (rx_ix[a] << 32)) {
            return 5;
        }
        if load64(e + 8) != xr_bal_get(RX_S, t, a) || load64(e + 16) != 0 || load64(e + 24) != 0 {
            return 6;
        }
        i = i + 1;
    }
    return 0;
}

// One transaction letter through the engine (the kernel's xe_batch on one
// record, then the generic stand-in on XeStat.Slow) and the reference.
@trusted("rx_recs, rx_ref0, rx_res and rx_ws are the driver's buffers; cells of its arena") fn rx_tx(li: u64) -> u64 {
    let j = rx_bj;
    if j >= 32 {
        rt_fatal(71);
        return 0;
    }
    rx_row(li, j);
    let r = bufaddr(rx_recs);
    rx_rec(r, li, j);
    let w = bufaddr(rx_ws);
    let c = bufaddr(rx_res);
    store64(c, 255);
    let q = rx_mget(XM_PTR);
    let sr0 = rx_mget(XM_SRUN);
    let wo = rx_kbatch();
    let ks = load64(c) & 255;
    let kg = load64(c) >> 8;
    let kf = xe_res_fee(rx_m, r, load64(c));
    if rx_mget(XM_SRUN) != sr0 {
        rx_inc(RN_DRAIN);
    }
    if ks < 9 {
        rx_inc(RN_ST + ks);
    }
    if ks == XeStat.Ok && rx_canary == 1 {
        let tb = rx_cella(rx_col[lk_ttk[li] & 1], rx_ix[lk_rcp[li] % 3]);
        store64(tb, load64(tb) + 1);
    }
    if ks == XeStat.Ok && rx_canary == 2 {
        let hc = xe_seen_find(rx_m, r + XR_REPLAY);
        if hc != 0 && hc <= XE_SCAP {
            xe_seen_del(rx_m, hc - 1);
        }
    }
    if ks == XeStat.Slow {
        if wo != 0 {
            return rx_bad(RC_SLOWW, 0, wo);
        }
        rx_simcheck(RC_SLOWS, RX_S);
    }
    rx_ref_tx(li, j);
    if rx_dbg == 1 {
        put_num(li);
        put(' ');
        put_num(ks);
        put(' ');
        put_num(rx_mhs);
        put(' ');
        put_num(rx_mwhy);
        put(' ');
        put_num(rx_mvalid);
        put(' ');
        put_num(xr_res(RX_R1, j, 4));
        put('\n');
    }
    if ks == XeStat.Slow {
        if rx_mwhy == 0 {
            return rx_bad(RC_SLOWI, rx_mhs, ks);
        }
        rx_inc(RN_WHY + rx_mwhy);
        rx_sync();
    } else {
        if ks != rx_mhs {
            return rx_bad(RC_STATUS, rx_mhs, ks);
        }
        if rx_mvalid == 1 {
            if kg != rx_mg {
                return rx_bad(RC_GAS, rx_mg, kg);
            }
            if kf != rx_mf {
                return rx_bad(RC_FEE, rx_mf, kf);
            }
            if rx_mmark == 0 {
                return rx_bad(RC_WS, 100, 0);
            }
            if rx_mold != 0 {
                rx_inc(RN_EVK);
            }
            if q + 1 >= XE_RN {
                rx_inc(RN_WRAP);
            }
            let wk = rx_wscheck(li, j, ks, wo, q);
            if wk != 0 {
                return rx_bad(RC_WS, wk, wo);
            }
        } else if wo != 0 || rx_mmark == 1 {
            return rx_bad(RC_INVW, rx_mmark, wo);
        }
    }
    rx_simcheck(RC_STATE, RX_S);
    rx_bj = j + 1;
    return 0;
}

// The reference block close (REF): the next block's environment, now + dt.
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_ref_close(dt: u64) -> u64 {
    xr_now = xr_now + dt;
    rx_bj = 0;
    xr_setlen(RX_B, 0);
    xr_res_begin(RX_R1, 0);
    return 0;
}

// xe_batch on the one record at rx_recs (result to rx_res, write set to
// rx_ws), from checked code: the kernel's @insns budgets and region needs
// hold at checked call sites.
@trusted("rx_m is the XE_BYTES arena main mapped (its only assignment), before any step") @span(return, XE_BYTES) fn rx_arena() -> u64 {
    return rx_m;
}

@trusted("rx_rb is the RX_RB-byte slab lane 3 mapped (its only assignment), before any block") @span(return, RX_RB) fn rx_slab() -> u64 {
    return rx_rb;
}

fn rx_kbatch() -> u64 {
    let m = rx_arena();
    let r = bufaddr(rx_recs);
    let refs = bufaddr(rx_ref0);
    let c = bufaddr(rx_res);
    let w = bufaddr(rx_ws);
    return xe_batch(m, r, 1, refs, 1, 0, 1, c, w, 0);
}

// xy_par (xe_par_block on kk shards) over the slab at rb, from checked code.
fn rx_kpar(n: u64, kk: u64) -> u64 {
    let rb = rx_slab();
    if n == 0 || n > 16 {
        return 1;
    }
    let dg = bufaddr(rx_dg);
    return xy_par(rb, 16, rb + RX_REFO, n, rb + RX_RESO, 0, dg, kk);
}

// xe_close from checked code (its @insns budget holds at checked call sites).
fn rx_kclose() -> u64 {
    let m = rx_arena();
    let w = bufaddr(rx_ws);
    return xe_close(m, w, 0);
}

// A block close: xe_close's write set against the reference, then the next
// block's environment in both.
@trusted("rx_ws is the driver's XE_WSB buffer") fn rx_close(dt: u64) -> u64 {
    let w = bufaddr(rx_ws);
    let cw = rx_kclose();
    let o = 0;
    let kt = 0;
    while kt < XE_NTOK fuel XE_NTOK {
        let t = rx_tok_of(kt);
        if t < RX_NT && (rx_cfg[t] & XC_FEE) != 0 {
            if load64(w + o) != (XwKind.Bal | (kt << 8) | (rx_ix[RX_FM] << 32)) || load64(w + o + 8) != xr_fm_get(RX_S, t) || load64(w + o + 16) != 0 {
                return rx_bad(RC_CLOSE, xr_fm_get(RX_S, t), load64(w + o + 8));
            }
            let cs = xr_col[(RX_S * XR_MC + xr_cb) * XR_MT + t];
            if load64(w + o + 32) != (XwKind.Coll | (kt << 8)) || load64(w + o + 40) != cs || load64(w + o + 48) != 0 {
                return rx_bad(RC_CLOSE, cs, load64(w + o + 40));
            }
            o = o + 64;
        }
        kt = kt + 1;
    }
    if cw != o + 32 || load64(w + o) != XwKind.Ptr || load64(w + o + 8) != rx_kslot(xr_ptr_get(RX_S)) {
        return rx_bad(RC_CLOSE, rx_kslot(xr_ptr_get(RX_S)), load64(w + o + 8));
    }
    rx_inc(RN_CLOSE);
    rx_ref_close(dt);
    rx_mset(XM_NOW, rx_ktime(xr_now));
    return rx_simcheck(RC_STATE, RX_S);
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_step(li: u64) -> u64 {
    rx_inc(RN_NODES);
    if lk_op[li] == 1 {
        return rx_close(lk_gl[li]);
    }
    return rx_tx(li);
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_framecheck() -> u64 {
    let f = rx_frame();
    if f != 0 {
        rx_depth = 0;
        return rx_bad(RC_FRAME, 0, f - 1);
    }
    rx_inc(RN_FRAME);
    return 0;
}

// ---- lane 1: the static product ------------------------------------------------
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_lane1() -> u64 {
    let rr = 0;
    while rr < 3 fuel 3 {
        let k = 0;
        if rr == 1 {
            k = 1;
        } else if rr == 2 {
            k = 3;
        }
        rx_root(k);
        rx_install();
        rx_save(0);
        let i = 0;
        while i < 8640 fuel 8640 {
            rx_restore(0);
            rx_depth = 1;
            rx_path[0] = i;
            rx_step(rx_lstatic(i));
            i = i + 1;
        }
        rx_restore(0);
        rx_framecheck();
        rr = rr + 1;
    }
    return 0;
}

// ---- lane 2: every sequence up to depth D ----------------------------------------
var rx_cur: [u64; 16];

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_dfs(dmax: u64) -> u64 {
    rx_save(0);
    let d = 0;
    rx_cur[0] = 0;
    let it = 0;
    while it < 1000000000 fuel 1000000000 {
        it = it + 1;
        if rx_cur[d & 15] >= rx_nl {
            if d == 0 {
                return 0;
            }
            d = d - 1;
            rx_cur[d & 15] = rx_cur[d & 15] + 1;
        } else {
            rx_restore(d);
            rx_depth = d + 1;
            rx_path[d & 15] = rx_cur[d & 15];
            rx_step(rx_cur[d & 15]);
            if d + 1 < dmax {
                rx_save(d + 1);
                d = d + 1;
                rx_cur[d & 15] = 0;
            } else {
                rx_cur[d & 15] = rx_cur[d & 15] + 1;
            }
        }
    }
    return 0;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_lane2(dmax: u64) -> u64 {
    rx_tier2();
    let rr = 0;
    while rr < 3 fuel 3 {
        rx_root(rr);
        rx_install();
        rx_dfs(dmax);
        rx_restore(0);
        rx_framecheck();
        rr = rr + 1;
    }
    return 0;
}

// ---- lane 5: random sequences (tested) ------------------------------------------
var rx_rng: u64;

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_next() -> u64 {
    rx_rng = wadd(rx_rng, 0x9e3779b97f4a7c15);
    let z = rx_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_lane5(n: u64) -> u64 {
    rx_tier2();
    rx_rng = 0x7265666b;
    let rr = 0;
    while rr < 3 fuel 3 {
        rx_root(rr);
        rx_install();
        rx_save(0);
        let s = 0;
        while s < n fuel 100000000 {
            rx_restore(0);
            let k = 0;
            while k < 16 && xr_ptr_get(RX_S) + 1 < RX_R fuel 16 {
                // (a sequence ends before the model's ring would reuse a slot)
                let li = rx_next() % rx_nl;
                if rx_bj >= 24 {
                    li = 15;
                }
                rx_depth = k + 1;
                rx_path[k] = li;
                rx_step(li);
                k = k + 1;
            }
            s = s + 1;
        }
        rx_restore(0);
        rx_framecheck();
        rr = rr + 1;
    }
    return 0;
}

// ---- lane 4: near 2^128 (kernel only) --------------------------------------------
// One transaction from root 0 with a cell override: XeStat.Slow and nothing
// written (every region's bytes as before).
@trusted("cells of the driver's arena as rx_erase lists them; rx_ks level 1 holds the regions") fn rx_wide1(c: u64) -> u64 {
    rx_restore(0);
    let li = rx_lx(RX_LT, 0, 1, 0, 1, 1, 3);
    if c == 0 {
        // the recipient one below 2^128 in the transfer token: Panic(0x11)
        let p = rx_cella(rx_col[1], rx_ix[1]);
        store64(p, 18446744073709551615);
        store64(p + 8, 18446744073709551615);
    } else if c == 1 {
        // a wide sender
        store8(rx_m + XE_FLG + rx_ix[0], XF_WIDE);
    } else if c == 2 {
        // the fee manager's balance at the top
        let p = rx_cella(rx_col[0], rx_ix[RX_FM]);
        store64(p, 18446744073709551615);
        store64(p + 8, 18446744073709551615);
    } else {
        // collected fees at the top
        rx_mset(XM_COLL + 16 * rx_col[0], 18446744073709551615);
        rx_mset(XM_COLL + 16 * rx_col[0] + 8, 18446744073709551615);
    }
    rx_ksave(1);
    let fl = load8(rx_m + XE_FLG + rx_ix[0]);
    rx_row(li, 0);
    let r = bufaddr(rx_recs);
    rx_rec(r, li, 0);
    let cc = bufaddr(rx_res);
    store64(cc, 255);
    let wo = rx_kbatch();
    let ks = load64(cc) & 255;
    rx_depth = 1;
    rx_path[0] = c;
    if ks != XeStat.Slow || wo != 0 {
        return rx_bad(RC_SLOWW, XeStat.Slow, ks);
    }
    let o = RX_KSW;
    let rg = 0;
    while rg < rx_nreg && rg < RX_NREG fuel RX_NREG {
        let p = rx_m + rx_roff[rg];
        let n = rx_rlen[rg] / 8;
        let i = 0;
        while i < n && i < 128 fuel 128 {
            let off = rx_roff[rg] + 8 * i;
            let ctr = 0;
            if off >= XE_MISC + XM_STAT && off < XE_MISC + XM_SRUN + 8 {
                ctr = 1;                 // the status counters and XM_SRUN: statistics, not state
            }
            if ctr == 0 && load64(p + 8 * i) != rx_ks[o] {
                return rx_bad(RC_SLOWS, rx_ks[o], load64(p + 8 * i));
            }
            o = o + 1;
            i = i + 1;
        }
        rg = rg + 1;
    }
    if load8(rx_m + XE_FLG + rx_ix[0]) != fl {
        return rx_bad(RC_SLOWS, fl, 0);
    }
    store8(rx_m + XE_FLG + rx_ix[0], 0);
    rx_inc(RN_WIDE);
    return 0;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_lane4() -> u64 {
    rx_root(0);
    rx_install();
    rx_save(0);
    let c = 0;
    while c < 4 fuel 4 {
        rx_wide1(c);
        c = c + 1;
    }
    rx_restore(0);
    rx_framecheck();
    return 0;
}

// ---- lane 3: the parallel kernel -------------------------------------------------
var rx_kept: [u64; 16];              // the block's letters the builder kept
var rx_blk: [u64; 16];
var rx_rb: u64;                      // the shared slab, refs and cells

// The reference over the kept letters from the root (REF for a block:
// rx_ref_tx in order), each row's record into the shared slab.
@trusted("rx_rb is the driver's RX_RB-byte shared mapping; n <= 16 records") fn rx_precs(n: u64) -> u64 {
    xr_copy(RX_S, RX_C);
    xr_now = RX_NOW0;
    xr_setlen(RX_B, 0);
    let j = 0;
    while j < n && j < 16 fuel 16 {
        let li = rx_kept[j];
        rx_row(li, j);
        rx_rec(rx_rb + XR_SZ * j, li, j);
        store64(rx_rb + RX_REFO + 4 * j, j);
        j = j + 1;
    }
    return 0;
}

// The reference block step (REF for a parallel block): rx_ref_tx over the
// kept letters in block order on model slot RX_S (from the root, as
// rx_precs left it), each position's observations kept.
var rx_pmhs: [u64; 16];
var rx_pmwhy: [u64; 16];
var rx_pmg: [u64; 16];
var rx_pmf: [u64; 16];
var rx_pmold: [u64; 16];

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_ref_block(n: u64) -> u64 {
    xr_res_begin(RX_R1, n);
    rx_bj = 0;
    let j = 0;
    while j < n && j < 16 fuel 16 {
        rx_ref_tx(rx_kept[j], j);
        rx_pmhs[j] = rx_mhs;
        rx_pmwhy[j] = rx_mwhy;
        rx_pmg[j] = rx_mg;
        rx_pmf[j] = rx_mf;
        rx_pmold[j] = rx_mold;
        rx_bj = j + 1;
        j = j + 1;
    }
    return 0;
}

@trusted("cell j of the shared slab's result cells, j < 16") fn rx_pcell(j: u64) -> u64 {
    return load64(rx_rb + RX_RESO + XE_RES * (j & 15));
}

// The block rx_blk[0..n) on one configuration (kk shards, ownership mode,
// deferral margin): the builder's loop to an accepted block, each run
// checked.
@trusted("the shared slab at rx_rb (records, refs, result cells) and the driver's dg buffer") fn rx_prun(n: u64, kk: u64, mode: u64, marg: u64) -> u64 {
    xy_k_mode = mode;
    xy_k_marg = marg;
    xy_k_nacct = 16;
    let nk = n;
    let j = 0;
    while j < n && j < 16 fuel 16 {
        rx_kept[j] = rx_blk[j];
        j = j + 1;
    }
    let it = 0;
    while it <= n && it < 17 fuel 17 {
        it = it + 1;
        rx_restore(0);
        rx_precs(nk);
        xy_use(rx_m);
        let dg = bufaddr(rx_dg);
        rx_inc(RN_PRUN);
        let f = 0;
        if nk != 0 {
            f = rx_kpar(nk, kk);
        }
        xr_res_begin(RX_R1, nk);
        rx_bj = 0;
        if f == 0 {
            rx_inc(RN_PACC);
            rx_ref_block(nk);
            j = 0;
            while j < nk && j < 16 fuel 16 {
                let w0 = rx_pcell(j);
                if rx_pmhs[j] != XeStat.Ok || rx_pmwhy[j] != 0 {
                    return rx_bad(RC_PACC, rx_pmhs[j] * 100 + rx_pmwhy[j], w0 & 255);
                }
                if (w0 & 255) != XeStat.Ok || (w0 >> 8) != rx_pmg[j] {
                    return rx_bad(RC_PCELL, rx_pmg[j], w0 >> 8);
                }
                let kf = xe_res_fee(rx_m, rx_rb + XR_SZ * j, w0);
                if kf != rx_pmf[j] {
                    return rx_bad(RC_FEE, rx_pmf[j], kf);
                }
                rx_inc(RN_ST + XeStat.Ok);
                if rx_pmold[j] != 0 {
                    rx_inc(RN_EVK);
                }
                if rx_kslot(j) == XE_RN - 1 {
                    rx_inc(RN_WRAP);
                }
                rx_bj = j + 1;
                j = j + 1;
            }
            rx_simcheck(RC_STATE, RX_S);
            return rx_close(1);
        }
        rx_inc(RN_PFLAG);
        if f > nk {
            return rx_bad(RC_PRANGE, nk, f);
        }
        // flagged: the state untouched, every earlier position the
        // sequential run's success with its gas
        rx_simcheck(RC_PFS, RX_C);
        j = 0;
        while j + 1 < f && j < 16 fuel 16 {
            let li = rx_kept[j];
            rx_ref_tx(li, j);
            let w0 = rx_pcell(j);
            if rx_mhs != XeStat.Ok || (w0 & 255) != XeStat.Ok || (w0 >> 8) != rx_mg {
                return rx_bad(RC_PCELL, rx_mhs * 100000000 + rx_mg, w0);
            }
            rx_bj = j + 1;
            j = j + 1;
        }
        // the builder defers position f - 1
        rx_inc(RN_PDEF);
        let k = f - 1;
        while k + 1 < nk && k < 15 fuel 16 {
            rx_kept[k] = rx_kept[k + 1];
            k = k + 1;
        }
        nk = nk - 1;
    }
    return rx_bad(RC_PRANGE, n, 99);
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_pconf(n: u64) -> u64 {
    rx_prun(n, 1, 0, 0);
    rx_prun(n, 2, 0, 0);
    rx_prun(n, 2, 1, 600000);
    rx_prun(n, 4, 0, 48);
    rx_prun(n, 4, 1, 0);
    return 0;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_lane3(nmax: u64) -> u64 {
    rx_tierp();
    rx_par = 1;
    let rr = 0;
    while rr < 2 fuel 2 {
        let k = 4;
        if rr == 1 {
            k = 1;
        }
        rx_root(k);
        rx_install();
        rx_save(0);
        let n = 1;
        while n <= nmax && n <= 8 fuel 8 {
            let i = 0;
            while i < n && i < 8 fuel 8 {
                rx_cur[i] = 0;
                i = i + 1;
            }
            let more = 1;
            while more == 1 fuel 1000000000 {
                i = 0;
                while i < n && i < 8 fuel 8 {
                    rx_blk[i] = rx_cur[i];
                    rx_path[i] = rx_cur[i];
                    i = i + 1;
                }
                rx_depth = n;
                rx_pconf(n);
                // the next block (an odometer)
                let p = 0;
                more = 0;
                while p < n && p < 8 fuel 8 {
                    rx_cur[p] = rx_cur[p] + 1;
                    if rx_cur[p] < rx_nl {
                        more = 1;
                        p = n;
                    } else {
                        rx_cur[p] = 0;
                        p = p + 1;
                    }
                }
            }
            n = n + 1;
        }
        rx_restore(0);
        rx_erase();
        rr = rr + 1;
    }
    return 0;
}

// ---- main ------------------------------------------------------------------------
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_kv(k: u64, v: u64) -> u64 {
    rx_w(k);
    put_num(v);
    return 0;
}

@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_summary(bound: u64) -> u64 {
    rx_w(RW_HEAD);
    rx_kv(RW_LANE, rx_lane);
    rx_kv(RW_LANE + 1, bound);
    rx_kv(RW_LANE + 2, rx_canary);
    rx_kv(RW_NODES, rx_c[RN_NODES]);
    let s = 0;
    while s < 9 fuel 9 {
        rx_kv(RW_ST + s, rx_c[RN_ST + s]);
        s = s + 1;
    }
    rx_w(RW_WHY);
    let y = 1;
    while y < 10 fuel 10 {
        if y > 1 {
            put(',');
        }
        put_num(rx_c[RN_WHY + y]);
        y = y + 1;
    }
    let e = 0;
    while e < 8 fuel 8 {
        rx_kv(RW_EVK + e, rx_c[RN_EVK + e]);
        e = e + 1;
    }
    rx_kv(RW_FRAME, rx_c[RN_FRAME]);
    rx_kv(RW_FRAME + 1, rx_c[RN_WIDE]);
    put('\n');
    flush();
    return 0;
}

// The cases each lane must meet: 0, or the first missing one.
@trusted("test driver: bounded model checker arithmetic and table indexes over its own small universe") fn rx_coverage() -> u64 {
    if rx_lane == 1 || rx_lane == 2 {
        let s = 0;
        while s < 9 fuel 9 {
            if rx_c[RN_ST + s] == 0 {
                return 1 + s;
            }
            s = s + 1;
        }
        if rx_c[RN_EVK] == 0 || rx_c[RN_WRAP] == 0 || rx_c[RN_FRAME] != 3 {
            return 20;
        }
    }
    if rx_lane == 2 {
        let y = 1;
        while y < 10 fuel 10 {
            if rx_c[RN_WHY + y] == 0 {
                return 10 + y;
            }
            y = y + 1;
        }
        if rx_c[RN_DRAIN] == 0 || rx_c[RN_CLOSE] == 0 {
            return 21;
        }
    }
    if rx_lane == 3 {
        if rx_c[RN_PACC] == 0 || rx_c[RN_PFLAG] == 0 || rx_c[RN_PDEF] == 0 || rx_c[RN_ST + XeStat.Ok] == 0 || rx_c[RN_EVK] == 0 || rx_c[RN_WRAP] == 0 {
            return 30;
        }
    }
    if rx_lane == 4 && rx_c[RN_WIDE] != 4 {
        return 40;
    }
    return 0;
}

@trusted("the driver's mappings: the arena (private for the serial lanes, shared before the pool's fork for lane 3) and the slab") fn main() -> u64 {
    rx_lane = rx_arg(1, 2);
    let bound = rx_arg(2, 3);
    rx_canary = rx_arg(3, 0);
    rx_dbg = rx_arg(4, 0);
    rx_ix[0] = 1;
    rx_ix[1] = 6;
    rx_ix[2] = 11;
    rx_ix[3] = 14;
    rx_col[0] = 2;
    rx_col[1] = 0;
    if bound > 8 && rx_lane != 5 {
        bound = 8;
    }
    if rx_lane == 3 {
        rx_m = xo_map(XE_BYTES, 0);
        rx_rb = xo_map(RX_RB, 0);
        xy_k_mut = rx_canary;
        if xy_open(rx_m, 4, 20000) != 0 {
            return 3;
        }
        rx_lane3(bound);
        xy_close();
    } else {
        rx_m = xo_map(XE_BYTES, XO_PRIV);
        if rx_lane == 1 {
            rx_lane1();
        } else if rx_lane == 2 {
            rx_lane2(bound);
        } else if rx_lane == 4 {
            rx_lane4();
        } else {
            rx_lane5(bound);
        }
    }
    rx_summary(bound);
    let cv = rx_coverage();
    if cv != 0 && rx_canary == 0 && rx_lane != 5 {
        rx_w(RW_HEAD);
        rx_w(RW_COV);
        put_num(cv);
        put('\n');
        flush();
        return 2;
    }
    return 0;
}
