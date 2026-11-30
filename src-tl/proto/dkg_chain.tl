// DKG over the chain: tempo's DKG (crates/consensus/src/dkg/manager) with
// dealer logs carried in blocks, a byzantine proposer, two epochs and
// crash/restart, as an I/O automaton for src-tl/proto/mc.tl. Derived from
// src-tl/proto/dkg.tl (no real crypto: a share is a polynomial version tag).
//
// n = 4 players, each also a dealer; f = 1 byzantine (dc_byz: dealer, player
// and the proposer of every block); t = 3; an epoch is L = 2 blocks, block L
// is the boundary block.
//
// Dealing (abstracted from dkg.tl, which checks loss and equivocation in
// detail): an honest dealer deals every honest player a share of version v
// and puts its log in the mempool in one step (deal d o), with one of three
// ack masks: all acks, one honest ack lost (that share revealed), or an
// unusable 2-ack log. The byzantine dealer sends valid shares to a subset m of
// honest players and logs exactly their acks plus its own (bpost m), revealing
// the rest.
// Chain: the byzantine proposer proposes a block with any subset of the
// mempool logs not yet on chain (propose s: censorship and selective
// inclusion), and may propose again at the same height a conflicting block
// that replaces the first (a fork); fin finalizes the current proposal at the
// next height. A log is on chain once, at the height of the block finalizing it.
// At the finalized boundary block the epoch's outcome is fixed (dc_ref): the
// first t usable logs (>= t acks) in dealer order among the finalized logs.
// close p: honest player p derives the outcome from the finalized prefix.
// advance: once every honest player closed, epoch 1 starts as a reshare: an
// honest dealer deals only holding a valid share of the epoch-0 outcome and
// knowing that outcome (pk); a failed epoch 0 makes epoch 1 a full DKG.
// Crash/restart (restart p, one restart per run): p's actor state is lost
// except its journal: received shares and acks (persisted in tempo), its
// share of the previous outcome. Its dealer log cache is rebuilt from
// finalized headers (here: close reads the finalized prefix), its own dealing
// is not repeated (polynomial derived from the seed transcript; "own dealer
// log already finalized; not dealing again"), its derived outcome is lost and
// re-derived, and in epoch 1 it re-reads the epoch-0 outcome from the
// finalized boundary block (fetch p).
//
// Invariants (proto_check):
//   1 agreement: every honest player that derived the epoch's outcome holds
//     the outcome of the finalized prefix through the boundary block
//   2 secrecy (as dkg.tl): a selected honest dealer's adversary-known shares < t
//   3 completeness (as dkg.tl): every finished honest player holds a valid
//     share for each selected dealer or it is revealed on chain
//   4 no honest equivocation: an honest dealer deals one polynomial per epoch,
//     across restarts
//   5 cross-epoch agreement: a restarted player re-reads the epoch-0 outcome
//     the chain fixed
//
// dc_mutant (0 = the protocol):
//   1 players take the outcome from the proposed (unfinalized) boundary block
//   2 restart forgets the node's own dealing and re-deals a fresh polynomial
//   3 restart replays dealer logs from non-finalized (proposed) headers too
//   4 epoch boundary off by one: the outcome is read at block L - 1

const KW = 3;
const DC_N = 4;
const DC_L = 2;
const DC_ACTIONS = 58;

var dc_mutant: u64;
@range(3) var dc_byz: u64;
var dc_t: u64;

var dc_rcv: [u64; 16];
var dc_cur: [u64; 4];
var dc_dealt: [u64; 4];
@capacity(DC_L, drop) var dc_h: u64;
var dc_cand: u64;
var dc_present: u64;
var dc_epoch: u64;
var dc_rleft: u64;

var dc_sub: [u64; 4];
var dc_ver: [u64; 4];
var dc_amask: [u64; 4];
var dc_onh: [u64; 4];
var dc_ref: u64;
var dc_prev: u64;
var dc_prevm: u64;

var dc_fdone: [u64; 4];
var dc_fok: [u64; 4];
var dc_fres: [u64; 4];
var dc_pk: [u64; 4];
var dc_pshare: [u64; 4];
var dc_pbad: [u64; 4];
var dc_stain: [u64; 4];

// Vacuity counters over end states (epoch 1, boundary final, all closed).
var dc_cov_end: u64;
var dc_cov_end_ok: u64;
var dc_cov_prev_ok: u64;
var dc_cov_prev_fail: u64;
var dc_cov_restarted: u64;

// x + 1 for a counter (halts at the maximum, as the old overflow trap did).
fn dc_inc(x: u64) -> u64 {
    if x == 0xffffffffffffffff {
        rt_fatal(70);
        return x;
    }
    return x + 1;
}

fn dc_pop(x: u64) -> u64 {
    return (x & 1) + ((x >> 1) & 1) + ((x >> 2) & 1) + ((x >> 3) & 1)
        + ((x >> 4) & 1) + ((x >> 5) & 1) + ((x >> 6) & 1) + ((x >> 7) & 1);
}

fn dc_honest_mask() -> u64 {
    return 15 & (15 ^ (1 << dc_byz));
}

fn dc_setup(mutant: u64, byz: u64) -> u64 {
    dc_mutant = mutant;
    if byz > 3 {
        rt_fatal(70);
        return 0;
    }
    dc_byz = byz;
    dc_t = 3;
    dc_cov_end = 0;
    dc_cov_end_ok = 0;
    dc_cov_prev_ok = 0;
    dc_cov_prev_fail = 0;
    dc_cov_restarted = 0;
    return 0;
}

fn dc_reset_epoch() -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        dc_rcv[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < DC_N fuel 4 {
        dc_cur[i] = 0;
        dc_dealt[i] = 0;
        dc_sub[i] = 0;
        dc_ver[i] = 0;
        dc_amask[i] = 0;
        dc_onh[i] = 0;
        dc_fdone[i] = 0;
        dc_fok[i] = 0;
        dc_fres[i] = 0;
        dc_stain[i] = 0;
        i = i + 1;
    }
    dc_h = 0;
    dc_cand = 0;
    dc_present = 0;
    dc_ref = 0;
    return 0;
}

fn proto_reset() -> u64 {
    dc_reset_epoch();
    let i = 0;
    while i < DC_N fuel 4 {
        dc_pk[i] = 0;
        dc_pshare[i] = 0;
        dc_pbad[i] = 0;
        i = i + 1;
    }
    dc_epoch = 0;
    dc_rleft = 1;
    dc_prev = 0;
    dc_prevm = 0;
    return 0;
}

fn proto_pack(addr: u64) -> u64 {
    let w = 0;
    let i = 0;
    while i < 16 fuel 16 {
        w = w | (dc_rcv[i] << (i * 2));
        i = i + 1;
    }
    i = 0;
    while i < DC_N fuel 4 {
        w = w | (dc_cur[i] << (32 + i * 2)) | (dc_dealt[i] << (40 + i * 2));
        i = i + 1;
    }
    w = w | (dc_h << 48) | (dc_cand << 50) | (dc_present << 54) | (dc_epoch << 55) | (dc_rleft << 56);
    mem_st64(addr, KW, 0, w);
    w = 0;
    i = 0;
    while i < DC_N fuel 4 {
        let f = dc_sub[i] | (dc_ver[i] << 1) | (dc_amask[i] << 3) | (dc_onh[i] << 7);
        w = w | (f << (i * 9));
        i = i + 1;
    }
    w = w | (dc_ref << 36) | (dc_prev << 41) | (dc_prevm << 46);
    mem_st64(addr, KW, 1, w);
    w = 0;
    i = 0;
    while i < DC_N fuel 4 {
        let g = dc_fdone[i] | (dc_fok[i] << 1) | (dc_fres[i] << 2) | (dc_pk[i] << 7) | (dc_pshare[i] << 8) | (dc_pbad[i] << 9) | (dc_stain[i] << 10);
        w = w | (g << (i * 14));
        i = i + 1;
    }
    mem_st64(addr, KW, 2, w);
    return 0;
}

fn proto_unpack(addr: u64) -> u64 {
    let w = mem_ld64(addr, KW, 0);
    let i = 0;
    while i < 16 fuel 16 {
        dc_rcv[i] = (w >> (i * 2)) & 3;
        i = i + 1;
    }
    i = 0;
    while i < DC_N fuel 4 {
        dc_cur[i] = (w >> (32 + i * 2)) & 3;
        dc_dealt[i] = (w >> (40 + i * 2)) & 3;
        i = i + 1;
    }
    let h = (w >> 48) & 3;
    dc_h = DC_L;
    if h < DC_L {
        dc_h = h;
    }
    dc_cand = (w >> 50) & 15;
    dc_present = (w >> 54) & 1;
    dc_epoch = (w >> 55) & 1;
    dc_rleft = (w >> 56) & 3;
    w = mem_ld64(addr, KW, 1);
    i = 0;
    while i < DC_N fuel 4 {
        let f = (w >> (i * 9)) & 511;
        dc_sub[i] = f & 1;
        dc_ver[i] = (f >> 1) & 3;
        dc_amask[i] = (f >> 3) & 15;
        dc_onh[i] = (f >> 7) & 3;
        i = i + 1;
    }
    dc_ref = (w >> 36) & 31;
    dc_prev = (w >> 41) & 31;
    dc_prevm = (w >> 46) & 31;
    w = mem_ld64(addr, KW, 2);
    i = 0;
    while i < DC_N fuel 4 {
        let g = (w >> (i * 14)) & 16383;
        dc_fdone[i] = g & 1;
        dc_fok[i] = (g >> 1) & 1;
        dc_fres[i] = (g >> 2) & 31;
        dc_pk[i] = (g >> 7) & 1;
        dc_pshare[i] = (g >> 8) & 1;
        dc_pbad[i] = (g >> 9) & 1;
        dc_stain[i] = (g >> 10) & 15;
        i = i + 1;
    }
    return 0;
}

fn proto_n_actions() -> u64 {
    return DC_ACTIONS;
}

// Ack mask of honest dealer d's option o: all; the first honest player other
// than d lost (its share revealed); an unusable 2-ack log.
fn dc_opt_mask(d: u64, o: u64) -> u64 {
    if o == 0 {
        return 15;
    }
    let q = 0;
    let found = 0;
    let p = 0;
    while p < DC_N fuel 4 {
        if found == 0 && p != dc_byz && p != d {
            q = p;
            found = 1;
        }
        p = p + 1;
    }
    if o == 1 {
        return 15 ^ (1 << (q & 3));
    }
    return (1 << dc_byz) | (1 << (q & 3));
}

@pre(d < 4) fn dc_mask_ok(d: u64, v: u64, mask: u64) -> u64 {
    let p = 0;
    while p < DC_N fuel 4 {
        if (mask >> p) & 1 == 1 && p != dc_byz {
            if dc_rcv[d * 4 + p] != v {
                return 0;
            }
        }
        p = p + 1;
    }
    return 1;
}

fn dc_subm() -> u64 {
    let m = 0;
    let d = 0;
    while d < DC_N fuel 4 {
        if dc_sub[d] == 1 {
            m = m | (1 << d);
        }
        d = d + 1;
    }
    return m;
}

// Dealers whose log is finalized at a height in 1 .. hmax.
fn dc_onm(hmax: u64) -> u64 {
    let m = 0;
    let d = 0;
    while d < DC_N fuel 4 {
        if dc_onh[d] != 0 && dc_onh[d] <= hmax {
            m = m | (1 << d);
        }
        d = d + 1;
    }
    return m;
}

// May honest dealer d deal this epoch?
@pre(d < 4) fn dc_may_deal(d: u64) -> u64 {
    if dc_epoch == 0 {
        return 1;
    }
    if dc_prev & 16 == 0 {
        return 1;
    }
    if dc_pshare[d] == 1 && dc_pk[d] == 1 {
        return 1;
    }
    return 0;
}

fn proto_enabled(a: u64) -> u64 {
    if a < 12 {
        let d = a / 3;
        if d == dc_byz || dc_h >= DC_L || dc_cur[d] != 0 {
            return 0;
        }
        return dc_may_deal(d);
    } else if a < 28 {
        let m = a - 12;
        if (m >> dc_byz) & 1 == 1 || dc_h >= DC_L || dc_cur[dc_byz] != 0 {
            return 0;
        }
        return 1;
    } else if a < 44 {
        let s = a - 28;
        if dc_h >= DC_L {
            return 0;
        }
        let avail = dc_subm() & (15 ^ dc_onm(DC_L));
        if s & avail != s {
            return 0;
        }
        if dc_present == 1 && dc_cand == s {
            return 0;
        }
        return 1;
    } else if a == 44 {
        return dc_present;
    } else if a < 49 {
        let p = a - 45;
        if p == dc_byz || dc_fdone[p] == 1 {
            return 0;
        }
        if dc_h == DC_L {
            return 1;
        }
        if dc_mutant == 4 && dc_h == DC_L - 1 {
            return 1;
        }
        if dc_mutant == 1 && dc_h == DC_L - 1 && dc_present == 1 {
            return 1;
        }
        return 0;
    } else if a < 53 {
        let p = a - 49;
        if p == dc_byz || dc_rleft == 0 {
            return 0;
        }
        return 1;
    } else if a < 57 {
        let p = a - 53;
        if p == dc_byz || dc_epoch == 0 || dc_pk[p] == 1 {
            return 0;
        }
        return 1;
    }
    if dc_epoch != 0 || dc_h != DC_L {
        return 0;
    }
    let p = 0;
    while p < DC_N fuel 4 {
        if p != dc_byz && dc_fdone[p] == 0 {
            return 0;
        }
        p = p + 1;
    }
    return 1;
}

// The outcome over the logs of dealers in s: 16 | selection when t usable
// logs are found, in dealer order, else 0 (failed).
fn dc_outcome(s: u64) -> u64 {
    let sel = 0;
    let n = 0;
    let d = 0;
    while d < DC_N fuel 4 {
        if n < dc_t && (s >> d) & 1 == 1 && dc_sub[d] == 1 && dc_pop(dc_amask[d]) >= dc_t {
            sel = sel | (1 << d);
            n = n + 1;
        }
        d = d + 1;
    }
    if n == dc_t {
        return 16 | sel;
    }
    return 0;
}

@pre(p < 4) fn dc_shares_ok(p: u64, sel: u64) -> u64 {
    let d = 0;
    while d < DC_N fuel 4 {
        if (sel >> d) & 1 == 1 {
            if dc_sub[d] == 0 {
                return 0;
            }
            if (dc_amask[d] >> p) & 1 == 1 {
                if dc_rcv[d * 4 + p] != dc_ver[d] {
                    return 0;
                }
            }
        }
        d = d + 1;
    }
    return 1;
}

@pre(p < 4) fn dc_close(p: u64) -> u64 {
    let s = dc_onm(DC_L) | dc_stain[p];
    if dc_mutant == 1 && dc_present == 1 {
        s = s | dc_cand;
    }
    let r = dc_outcome(s);
    dc_fdone[p] = 1;
    dc_fres[p] = r;
    dc_fok[p] = 0;
    if r != 0 {
        dc_fok[p] = dc_shares_ok(p, r & 15);
    }
    return 0;
}

fn dc_advance() -> u64 {
    dc_prev = dc_ref;
    dc_prevm = dc_ref;
    if dc_mutant == 4 {
        dc_prevm = dc_outcome(dc_onm(DC_L - 1));
    }
    let p = 0;
    while p < DC_N fuel 4 {
        dc_pshare[p] = 0;
        if p != dc_byz && dc_ref != 0 && dc_fok[p] == 1 {
            dc_pshare[p] = 1;
        }
        dc_pk[p] = 0;
        if p != dc_byz {
            dc_pk[p] = 1;
        }
        p = p + 1;
    }
    dc_reset_epoch();
    dc_epoch = 1;
    return 0;
}

fn proto_apply(a: u64) -> u64 {
    if a < 12 {
        let d = a / 3;
        let v = 1;
        let bit = 1;
        if dc_dealt[d] & 1 == 1 {
            v = 2;
            bit = 2;
        }
        let p = 0;
        while p < DC_N fuel 4 {
            if p != dc_byz {
                dc_rcv[d * 4 + p] = v;
            }
            p = p + 1;
        }
        dc_cur[d] = v;
        dc_dealt[d] = dc_dealt[d] | bit;
        if dc_sub[d] == 0 {
            dc_sub[d] = 1;
            dc_ver[d] = v;
            dc_amask[d] = dc_opt_mask(d, a % 3);
        }
        return 0;
    } else if a < 28 {
        let m = a - 12;
        let p = 0;
        while p < DC_N fuel 4 {
            if (m >> p) & 1 == 1 {
                dc_rcv[dc_byz * 4 + p] = 1;
            }
            p = p + 1;
        }
        dc_cur[dc_byz] = 1;
        dc_sub[dc_byz] = 1;
        dc_ver[dc_byz] = 1;
        dc_amask[dc_byz] = m | (1 << dc_byz);
        return 0;
    } else if a < 44 {
        dc_cand = a - 28;
        dc_present = 1;
        return 0;
    } else if a == 44 {
        // fin is enabled only below the boundary (dc_present needs dc_h < DC_L).
        let h = dc_h;
        if h >= DC_L {
            rt_fatal(70);
            return 0;
        }
        if h < DC_L {
            let d = 0;
            while d < DC_N fuel 4 {
                if (dc_cand >> d) & 1 == 1 && dc_sub[d] == 1 && dc_onh[d] == 0 {
                    dc_onh[d] = h + 1;
                }
                d = d + 1;
            }
            dc_h = h + 1;
            dc_present = 0;
            dc_cand = 0;
            if dc_h == DC_L {
                dc_ref = dc_outcome(dc_onm(DC_L));
            }
        }
        return 0;
    } else if a < 49 {
        dc_close(a - 45);
        return 0;
    } else if a < 53 {
        let p = a - 49;
        let left = dc_rleft;
        if left == 0 {
            rt_fatal(70);
            return 0;
        }
        dc_rleft = left - 1;
        dc_fdone[p] = 0;
        dc_fres[p] = 0;
        dc_fok[p] = 0;
        if dc_epoch == 1 {
            dc_pk[p] = 0;
        }
        dc_stain[p] = 0;
        if dc_mutant == 3 && dc_present == 1 {
            dc_stain[p] = dc_cand;
        }
        if dc_mutant == 2 && dc_cur[p] != 0 {
            dc_cur[p] = 0;
            if dc_onh[p] == 0 {
                dc_sub[p] = 0;
                dc_ver[p] = 0;
                dc_amask[p] = 0;
            }
        }
        return 0;
    } else if a < 57 {
        let p = a - 53;
        dc_pk[p] = 1;
        if dc_prevm != dc_prev {
            dc_pbad[p] = 1;
        }
        return 0;
    }
    dc_advance();
    return 0;
}

fn proto_check() -> u64 {
    let h = dc_honest_mask();
    let p = 0;
    while p < DC_N fuel 4 {
        if (h >> p) & 1 == 1 {
            if dc_pop(dc_dealt[p]) > 1 {
                return 4;
            }
            if dc_pbad[p] == 1 {
                return 5;
            }
        }
        p = p + 1;
    }
    if dc_h != DC_L {
        return 0;
    }
    let all = 1;
    p = 0;
    while p < DC_N fuel 4 {
        if (h >> p) & 1 == 1 {
            if dc_fdone[p] == 1 {
                if dc_fres[p] != dc_ref {
                    return 1;
                }
                if dc_ref != 0 && dc_fok[p] == 0 {
                    return 3;
                }
            } else {
                all = 0;
            }
        }
        p = p + 1;
    }
    if dc_ref != 0 {
        let d = 0;
        while d < DC_N fuel 4 {
            if (h >> d) & 1 == 1 && (dc_ref >> d) & 1 == 1 {
                let known = ((15 ^ dc_amask[d]) & h) | (1 << dc_byz);
                if dc_pop(known) >= dc_t {
                    return 2;
                }
            }
            d = d + 1;
        }
    }
    if dc_epoch == 1 && all == 1 {
        dc_cov_end = dc_inc(dc_cov_end);
        if dc_ref != 0 {
            dc_cov_end_ok = dc_inc(dc_cov_end_ok);
        }
        if dc_prev != 0 {
            dc_cov_prev_ok = dc_inc(dc_cov_prev_ok);
        } else {
            dc_cov_prev_fail = dc_inc(dc_cov_prev_fail);
        }
        if dc_rleft == 0 {
            dc_cov_restarted = dc_inc(dc_cov_restarted);
        }
    }
    return 0;
}

fn proto_put_action(a: u64) -> u64 {
    if a < 12 {
        put_word(0x206c616564);
        put_num(a / 3);
        put(' ');
        put_num(dc_opt_mask(a / 3, a % 3));
        return 0;
    } else if a < 28 {
        put_word(0x2074736f7062);
        put_num(a - 12);
        return 0;
    } else if a < 44 {
        put_word(0x2065736f706f7270);
        put_num(a - 28);
        return 0;
    } else if a == 44 {
        put_word(0x6e6966);
        return 0;
    } else if a < 49 {
        put_word(0x2065736f6c63);
        put_num(a - 45);
        return 0;
    } else if a < 53 {
        put_word(0x2074726174736572);
        put_num(a - 49);
        return 0;
    } else if a < 57 {
        put_word(0x206863746566);
        put_num(a - 53);
        return 0;
    }
    put_word(0x65636e61766461);
    return 0;
}

@deterministic;
