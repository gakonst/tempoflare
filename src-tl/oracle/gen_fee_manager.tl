// The fee_manager generator of the live driver (oracle/live.tl): a port of
// the former Rust recorder's fees::gen_op (oracle/src/fees.rs) and its
// session loop (proto_programs.rs record_program). Build after live.tl;
// gen_fee_manager_init, _start and _step are live.tl's generator interface.
//
// Session (docs/ARCHITECTURE.md, Oracle, fee_manager): after NEW and UNIVERSE,
// gen_fee_manager_start loads the ghost cells (fee_escrow, token_supply) with
// one CELLS and sets the compared list (every other own cell over the
// universe) with a second; then the opening (gf_open, steps 0..GF_OPEN1 - 1,
// and gf_open2, at the pools' reserve edges, up to GF_OPEN - 1), then per
// step either
//   - outside a transaction, one step in sixteen (eight in the first
//     GF_EARLY steps): ENV blacklist (an actor, or the fee manager one time
//     in five; restrict one time in three, in two early) or ENV pause
//     (pathUSD, A or B; pause one time in three), CELLS;
//   - or an op drawn as fees::gen_op drew it: EXTERNS2 (the op's words, so
//     the price externs are the reference's for these arguments), OP (the
//     arguments, then the block's beneficiary as context), CELLS; a
//     collect_fee_pre_tx that succeeds opens a transaction (payer, token,
//     beneficiary, max), which a later collect_fee_post_tx settles with
//     actual + refund = max (one draw in three while it is open); when the
//     transaction ends (post_tx, or a failed pre_tx) ENV endtx, CELLS.
//
// The universe (UNIVERSE's reply for fee_manager): actors 0..3, zero, the
// receive-policy guard, pathUSD, A, B, E, FEE_MANAGER as addresses, and the
// 16 pool ids (x-major over the four tokens) as the bytes32 keys. Payer
// probes (the fee manager as mint / rebalance_swap sender or pre_tx payer,
// 1 in 24; as post_tx's payer, 1 in 8) are answered by the shim with the
// caller contract's reason (FeeManagerPays, FeeAccounting), which tl must
// match. The generator reads the state it needs from the tl side right after
// a CELLS reply, so it sees the reference's values, and keeps the blacklist
// and pause edits it sent.
//
// Draws aimed at checks a plain draw rarely reaches (more often in the first
// GF_EARLY steps, which the gate replays):
//   - pre_tx: the block's beneficiary is zero, the guard or a token address
//     one time in six (fees collected for a recipient distribute_fees
//     refuses), the user token is the validator token one time in five
//     (fees collected as paid), max is 1..3 one time in ten, and a drain
//     (max = ceil(V * 10000 / 9970), price_out the whole validator reserve,
//     paid by an actor holding it) settles with actual = max: the pool's
//     validator reserve goes to 0;
//   - distribute_fees: one draw in two a (validator, token) owed fees,
//     preferring the edges (1 owed, everything the fee manager holds in the
//     token, a validator that is not an actor);
//   - mint: a first deposit into an empty pool of the USD tokens (amounts
//     at 2 * MIN_LIQUIDITY + 1, or on (pathUSD -> B) a sender or fee manager
//     B's blacklist refuses), and amounts 1..4 (one LP token);
//   - burn: inside a transaction, a pool holding a reservation, burnt down
//     to exactly the reservation; a pool whose validator reserve is 0; for
//     both, the zero address as recipient one time in two, which refuses the
//     transfer after the pool checks and leaves the pool as it was.

const GF_R0 = 65548;
const GF_R1 = 65549;
const GF_R2 = 65550;
const GF_X = 65551;
const GF_T = 65552;
const GF_U = 65553;
const GF_ONE = 65554;
const GF_M = 65555;
const GF_V = 65556;
const GF_W = 65557;
const GF_MSG_LEN = 324;
const GF_WN = 5;
const GF_EARLY = 420;
const GF_OPEN1 = 16;
const GF_OPEN = 54;
const GF_N_OPS = 8;
const GF_MAXH = 64;

var gf_msgs: [u8; GF_MSG_LEN] = "set_validator_tokenset_user_tokendistribute_feesmintburnrebalance_swapcollect_fee_pre_txcollect_fee_post_txbalancevalidator_tokensreserve_validatorreserve_userlp_balancelp_supplyfee_escrowtoken_supplyblacklistpauseendtxgen_fee_manager: the program lacks gen_fee_manager: bad universe\ncollected_feesreservationfm_balancewhale";
var gf_op: [u64; GF_N_OPS];
var gf_ready: u64;
var gf_st_bal: u64;
var gf_st_vt: u64;
var gf_st_rv: u64;
var gf_st_ru: u64;
var gf_st_lpb: u64;
var gf_st_lps: u64;
var gf_st_esc: u64;
var gf_st_sup: u64;
var gf_tx: u64;
// The open transaction (payer, token, beneficiary, max) and the block's
// beneficiary word.
var gf_txb: [u8; 128];
var gf_benb: [u8; 32];
var gf_hold: [u64; GF_MAXH];
var gf_envs: u64;
var gf_endtx: u64;
var gf_st_cf: u64;
var gf_st_res: u64;
var gf_st_fmb: u64;
// The generator's own edits: actors blacklisted (A and B share the
// blacklist), the fee manager blacklisted, tokens paused; the step; an open
// transaction that drains its pool.
var gf_bl: [u64; GF_MAXH];
var gf_blfm: u64;
var gf_pz: [u64; 4];
var gf_step: u64;
var gf_drain: u64;
var gf_edge: [u64; GF_MAXH];
var gf_seed: u64;

// Word k of the open transaction.
@total @span(return, 32) fn gf_txw(k: u64) -> u64 {
    if k >= 4 {
        lv_die(2);
    }
    return bufaddr(gf_txb) + k * 32;
}

@total @span(return, 32) fn gf_ben() -> u64 {
    return bufaddr(gf_benb);
}

// Token i (pathUSD, A, B, E: addresses lv_na + 2 ..) and the fee manager
// (lv_na + 6), as gen_fee_manager_start checked the universe.
@total @span(return, 32) fn gf_tok(i: u64) -> u64 {
    if i >= 4 {
        lv_die(2);
    }
    return lv_addrw(lv_na + 2 + i);
}

@total @span(return, 32) fn gf_fm() -> u64 {
    return lv_addrw(lv_na + 6);
}

// gf_edge[k] and gf_hold[k] for a drawn k (halts past the table).
@total fn gf_edge_at(k: u64) -> u64 {
    if k >= GF_MAXH {
        lv_die(2);
    }
    return gf_edge[k];
}

@total fn gf_hold_at(k: u64) -> u64 {
    if k >= GF_MAXH {
        lv_die(2);
    }
    return gf_hold[k];
}

fn gf_src_is(s: u64, e: u64, o: u64, n: u64) -> u64 {
    if lv_sub(e, s) != n {
        return 0;
    }
    let i = 0;
    while i < n fuel 64 {
        let a = lv_add(s, i);
        let b = lv_add(o, i);
        if a >= MAX_SRC || b >= GF_MSG_LEN {
            lv_die(2);
        }
        if src[a] != gf_msgs[b] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn gf_lacks(o: u64, n: u64) -> ! {
    let i = 0;
    while i < 35 fuel 64 {
        put(gf_msgs[219 + i]);
        i = i + 1;
    }
    i = 0;
    while i < n fuel 64 {
        let k = lv_add(o, i);
        if k >= GF_MSG_LEN {
            lv_die(2);
        }
        put(gf_msgs[k]);
        i = i + 1;
    }
    put('\n');
    return lv_die(2);
}

fn gf_find_op(o: u64, n: u64) -> u64 {
    let i = 0;
    while i < n_ops fuel MAX_OPS {
        if i >= MAX_OPS {
            lv_die(2);
        }
        if gf_src_is(op_s[i], op_e[i], o, n) {
            return i;
        }
        i = i + 1;
    }
    gf_lacks(o, n);
    return NIL;
}

fn gf_find_state(o: u64, n: u64) -> u64 {
    let i = 0;
    while i < n_states fuel MAX_STATES {
        if i >= MAX_STATES {
            lv_die(2);
        }
        if gf_src_is(st_s[i], st_e[i], o, n) {
            return i;
        }
        i = i + 1;
    }
    gf_lacks(o, n);
    return NIL;
}

@span(w, 32) fn gf_name(w: u64, o: u64, n: u64) -> u64 {
    if n > 32 || o > GF_MSG_LEN {
        lv_die(2);
    }
    lv_wzero(w);
    let i = 0;
    while i < n fuel 32 {
        let k = o + i;
        if k >= GF_MSG_LEN {
            lv_die(2);
        }
        lv_st8(w, i, gf_msgs[k]);
        i = i + 1;
    }
    return 0;
}

// The CELLS request at rq_w for the ghost states (ghost = 1) or every other
// own state (ghost = 0) over the universe; returns its word count.
fn gf_list(ghost: u64) -> u64 {
    let n = 0;
    let s = 0;
    while s < n_states fuel MAX_STATES {
        let g = s == gf_st_esc || s == gf_st_sup;
        if !st_ext[s] && g == ghost {
            let n0 = 1;
            if st_kind[s] >= 1 {
                n0 = lv_dom_n(st_k0ty[s]);
            }
            let n1 = 1;
            if st_kind[s] == 2 {
                n1 = lv_dom_n(st_k1ty[s]);
            }
            if n0 > LV_MAX_U || n1 > LV_MAX_U {
                lv_die(2);
            }
            let i = 0;
            while i < n0 fuel LV_MAX_U {
                let j = 0;
                while j < n1 fuel LV_MAX_U {
                    let k = lv_mul(n, 3);
                    lv_name_src(lv_rqw(k), st_s[s], st_e[s]);
                    lv_wzero(lv_rqw(lv_add(k, 1)));
                    lv_wzero(lv_rqw(lv_add(k, 2)));
                    if st_kind[s] >= 1 {
                        lv_wcopy(lv_rqw(lv_add(k, 1)), lv_dom(st_k0ty[s], i));
                    }
                    if st_kind[s] == 2 {
                        lv_wcopy(lv_rqw(lv_add(k, 2)), lv_dom(st_k1ty[s], j));
                    }
                    n = lv_add(n, 1);
                    j = j + 1;
                }
                i = i + 1;
            }
        }
        s = s + 1;
    }
    return lv_mul(n, 3);
}

fn gen_fee_manager_init() -> u64 {
    if !gf_ready {
        gf_op[0] = gf_find_op(0, 19);
        gf_op[1] = gf_find_op(19, 14);
        gf_op[2] = gf_find_op(33, 15);
        gf_op[3] = gf_find_op(48, 4);
        gf_op[4] = gf_find_op(52, 4);
        gf_op[5] = gf_find_op(56, 14);
        gf_op[6] = gf_find_op(70, 18);
        gf_op[7] = gf_find_op(88, 19);
        gf_st_bal = gf_find_state(107, 7);
        gf_st_vt = gf_find_state(114, 16);
        gf_st_rv = gf_find_state(130, 17);
        gf_st_ru = gf_find_state(147, 12);
        gf_st_lpb = gf_find_state(159, 10);
        gf_st_lps = gf_find_state(169, 9);
        gf_st_esc = gf_find_state(178, 10);
        gf_st_sup = gf_find_state(188, 12);
        gf_st_cf = gf_find_state(284, 14);
        gf_st_res = gf_find_state(298, 11);
        gf_st_fmb = gf_find_state(309, 10);
        gf_ready = 1;
    }
    return 0;
}

fn gen_fee_manager_start(seed: u64) -> u64 {
    // actors, zero, guard, four tokens, FEE_MANAGER; 16 pools.
    if lv_naddr != lv_na + 7 || lv_nrole != 16 || lv_na > GF_MAXH {
        let i = 0;
        while i < 30 fuel 64 {
            put(gf_msgs[254 + i]);
            i = i + 1;
        }
        lv_die(2);
    }
    gf_seed = seed;
    gf_tx = 0;
    gf_drain = 0;
    gf_blfm = 0;
    let i = 0;
    while i < GF_MAXH fuel GF_MAXH {
        gf_bl[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        gf_pz[i] = 0;
        i = i + 1;
    }
    lv_ask(T_CELLS, gf_list(1));
    lv_ask(T_CELLS, gf_list(0));
    return 0;
}

// ---- draws ----

@pre(a < U_POOL) fn gf_iszero(a: u64) -> u64 {
    return (limb[a * 4] | limb[a * 4 + 1] | limb[a * 4 + 2] | limb[a * 4 + 3]) == 0;
}

// d = d << 1; returns the bit shifted out.
@pre(d < U_POOL) fn gf_shl1(d: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < 4 fuel 4 {
        let x = limb[d * 4 + i];
        limb[d * 4 + i] = ((x & 0x7fffffffffffffff) << 1) | c;
        c = x >> 63;
        i = i + 1;
    }
    return c;
}

// d = a * c mod 2^256 for c < 2^64.
@pre(d < U_POOL && a < U_POOL) fn gf_mul64(d: u64, a: u64, c: u64) -> u64 {
    let carry = 0;
    let i = 0;
    while i < 4 fuel 4 {
        let lo = mul64(limb[a * 4 + i], c);
        let hi = m_hi;
        limb[d * 4 + i] = add64(lo, carry, 0);
        carry = wadd(hi, u_carry);
        i = i + 1;
    }
    return 0;
}

// The divisor of gf_divw, least significant limb first.
var gf_dv: [u64; 4];
var gf_q: [u64; 4];
var gf_r: [u64; 5];

// d = floor(a / gf_dv) by shift and subtract (d may be a); halts on a zero
// divisor.
@pre(d < U_POOL && a < U_POOL) fn gf_divw(d: u64, a: u64) -> u64 {
    if (gf_dv[0] | gf_dv[1] | gf_dv[2] | gf_dv[3]) == 0 {
        rt_fatal(1);
    }
    let i = 0;
    while i < 4 fuel 4 {
        gf_q[i] = 0;
        gf_r[i] = 0;
        i = i + 1;
    }
    gf_r[4] = 0;
    let bit = 256;
    while bit > 0 fuel 256 {
        bit = bit - 1;
        let c = (limb[a * 4 + bit / 64] >> (bit % 64)) & 1;
        let k = 0;
        while k < 5 fuel 5 {
            let x = gf_r[k];
            gf_r[k] = ((x & 0x7fffffffffffffff) << 1) | c;
            c = x >> 63;
            k = k + 1;
        }
        // r >= the divisor: r has a fifth limb, else compare from the top.
        let ge = gf_r[4] != 0;
        if !ge {
            ge = 1;
            let j = 4;
            let done = 0;
            while j > 0 && !done fuel 4 {
                j = j - 1;
                if gf_r[j] != gf_dv[j] {
                    ge = gf_r[j] > gf_dv[j];
                    done = 1;
                }
            }
        }
        if ge {
            let bw = 0;
            k = 0;
            while k < 4 fuel 4 {
                gf_r[k] = sub64(gf_r[k], gf_dv[k], bw);
                bw = u_carry;
                k = k + 1;
            }
            gf_r[4] = wsub(gf_r[4], bw);
            gf_q[bit / 64] = gf_q[bit / 64] | (1 << (bit % 64));
        }
    }
    u_set(d, gf_q[0], gf_q[1], gf_q[2], gf_q[3]);
    return 0;
}

// d = floor(a / k) for 0 < k < 2^32.
@pre(d < U_POOL && a < U_POOL) fn gf_div64(d: u64, a: u64, k: u64) -> u64 {
    if k == 0 || k > M32 {
        rt_fatal(1);
    }
    gf_dv[0] = k;
    gf_dv[1] = 0;
    gf_dv[2] = 0;
    gf_dv[3] = 0;
    return gf_divw(d, a);
}

// d = floor(a / b) for b != 0.
@pre(d < U_POOL && a < U_POOL && b < U_POOL) fn gf_div256(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        gf_dv[i] = limb[b * 4 + i];
        i = i + 1;
    }
    return gf_divw(d, a);
}

// d = a * b mod 2^256.
var gf_m8: [u64; 8];
@pre(d < U_POOL && a < U_POOL && b < U_POOL) fn gf_mul256(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        gf_m8[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        let carry = 0;
        let j = 0;
        while j < 4 fuel 4 {
            let lo = mul64(limb[a * 4 + i], limb[b * 4 + j]);
            let hi = m_hi;
            let s1 = add64(gf_m8[i + j], lo, 0);
            let c1 = u_carry;
            gf_m8[i + j] = add64(s1, carry, 0);
            carry = wadd(wadd(hi, c1), u_carry);
            j = j + 1;
        }
        gf_m8[i + 4] = carry;
        i = i + 1;
    }
    u_set(d, gf_m8[0], gf_m8[1], gf_m8[2], gf_m8[3]);
    return 0;
}

// d = a mod m (m != 0; d is neither a nor m).
@pre(d < U_POOL && a < U_POOL && m < U_POOL) fn gf_mod(d: u64, a: u64, m: u64) -> u64 {
    u_zero(d);
    let i = 256;
    while i > 0 fuel 256 {
        i = i - 1;
        let c = gf_shl1(d);
        limb[d * 4] = limb[d * 4] | ((limb[a * 4 + i / 64] >> (i % 64)) & 1);
        if c || u_cmp(d, m) != 0 {
            u_sub(d, d, m);
        }
    }
    return 0;
}

// Slot d = the tl side's balance[tok][who] (words).
@span(tok, 32, who, 32) fn gf_bal(d: u64, tok: u64, who: u64) -> u64 {
    return lv_get(d, gf_st_bal, tok, who);
}

// An amount (fees::pick_amount) with nrel related values in GF_R0..
@pre(d < U_POOL) fn gf_pick(d: u64, nrel: u64) -> u64 {
    u_set(GF_ONE, 1, 0, 0, 0);
    if lv_below(2) == 0 && !gf_iszero(GF_R0) {
        // 1 + (a * b) % min(rel0, 2^128 - 1): fits the first bound.
        u_set(GF_M, U64_MAX, U64_MAX, 0, 0);
        if u_cmp(GF_R0, GF_M) == 0 {
            u_copy(GF_M, GF_R0);
        }
        u_set(GF_T, lv_next(), 0, 0, 0);
        gf_mul64(GF_T, GF_T, lv_next());
        gf_mod(d, GF_T, GF_M);
        u_add(d, d, GF_ONE);
        return 0;
    }
    let k = lv_below(14);
    if k == 0 {
        u_zero(d);
    } else if k == 1 {
        u_set(d, 1 + lv_below(3000) % 3000, 0, 0, 0);
    } else if k <= 7 {
        let r = GF_R0 + lv_below(nrel) % 3;
        let j = lv_below(5);
        if j == 0 {
            lv_sat_sub(d, r, GF_ONE);
        } else if j == 1 {
            lv_sat_add(d, r, GF_ONE);
        } else if j == 2 {
            gf_div64(d, r, 1 + lv_below(9) % 9);
        } else {
            u_copy(d, r);
        }
    } else if k <= 9 {
        u_set(d, lv_below(4294967296), 0, 0, 0);
    } else if k == 10 {
        u_set(d, U64_MAX, U64_MAX, 0, 0);
    } else if k == 11 {
        u_set(d, 0, 0, 1, 0);
    } else if k == 12 {
        u_set(d, U64_MAX - lv_below(2), U64_MAX, U64_MAX, U64_MAX);
    } else {
        u_set(d, lv_next(), 0, 0, 0);
        let s = lv_below(160) % 160;
        let i = 0;
        while i < s fuel 160 {
            gf_shl1(d);
            i = i + 1;
        }
    }
    return 0;
}

// An actor's index, and its word.
fn gf_actor_i() -> u64 {
    return lv_below(lv_na);
}

@span(return, 32) fn gf_actor() -> u64 {
    return lv_addrw(gf_actor_i());
}

// Any address of the universe but the fee manager one time in eight.
@span(return, 32) fn gf_holder() -> u64 {
    if lv_below(8) == 0 {
        return lv_addrw(lv_below(lv_sub(lv_naddr, 1)));
    }
    return gf_actor();
}

// A recipient: the fee manager about one time in eight.
@span(return, 32) fn gf_recip() -> u64 {
    if lv_below(8) == 0 {
        return gf_fm();
    }
    return gf_holder();
}

@span(return, 32) fn gf_token() -> u64 {
    if lv_below(16) == 0 {
        return gf_actor();
    }
    return gf_tok(lv_below(4));
}

@span(return, 32) fn gf_usd() -> u64 {
    if lv_below(10) == 0 {
        return gf_token();
    }
    return gf_tok(lv_below(3));
}

// The index of token word w among the four, or 4.
@span(w, 32) fn gf_tix(w: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        if lv_wsame(gf_tok(i), w) {
            return i;
        }
        i = i + 1;
    }
    return 4;
}

// The pool id of (x, y) for two tokens, else the zero word.
@span(x, 32, y, 32, return, 32) fn gf_pid(x: u64, y: u64) -> u64 {
    let a = gf_tix(x);
    let b = gf_tix(y);
    if a < 4 && b < 4 {
        return lv_rolew(a * 4 + b);
    }
    return lv_zww();
}

// A payer probe: the fee manager as the payer, one draw in 24.
fn gf_probe() -> u64 {
    return lv_below(24) == 0;
}

// The word at w = the validator token the handler resolves for the
// beneficiary word b (pathUSD when unset).
@span(w, 32, b, 32) fn gf_vt(w: u64, b: u64) -> u64 {
    lv_get(GF_V, gf_st_vt, b, lv_zww());
    if gf_iszero(GF_V) {
        lv_wcopy(w, gf_tok(0));
    } else {
        lv_wslot(w, GF_V);
    }
    return 0;
}

// 1 in n, or 1 in early within the first GF_EARLY steps.
fn gf_one_in(early: u64, n: u64) -> u64 {
    if gf_step < GF_EARLY {
        return lv_below(early) == 0;
    }
    return lv_below(n) == 0;
}

// The block's beneficiary: zero, the guard or a token address (a recipient
// distribute_fees refuses, or one that is not an actor) one time in six.
@span(return, 32) fn gf_bnf() -> u64 {
    if lv_below(6) == 0 {
        return lv_addrw(lv_na + lv_below(6) % 6);
    }
    return gf_actor();
}

// The index of an actor the generator blacklisted, or NIL.
fn gf_blacked() -> u64 {
    let n = 0;
    let i = 0;
    while i < lv_na fuel GF_MAXH {
        if gf_bl[i] {
            if n >= GF_MAXH {
                lv_die(2);
            }
            gf_edge[n] = i;
            n = n + 1;
        }
        i = i + 1;
    }
    if n == 0 {
        return NIL;
    }
    return gf_edge_at(lv_below(n));
}

// An actor the generator has not blacklisted (any actor when all are): its
// index, and its word.
@span(return, 32) fn gf_clean() -> u64 {
    return lv_addrw(gf_clean_i());
}

fn gf_clean_i() -> u64 {
    let n = 0;
    let i = 0;
    while i < lv_na fuel GF_MAXH {
        if !gf_bl[i] {
            if n >= GF_MAXH {
                lv_die(2);
            }
            gf_edge[n] = i;
            n = n + 1;
        }
        i = i + 1;
    }
    if n == 0 {
        return gf_actor_i();
    }
    return gf_edge_at(lv_below(n));
}

// The index of a clean actor holding at least GF_X of token word t, or NIL.
@span(t, 32) fn gf_rich(t: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < lv_na fuel GF_MAXH {
        gf_bal(GF_T, t, lv_addrw(i));
        if u_cmp(GF_T, GF_X) != 0 && !gf_bl[i] {
            if n >= GF_MAXH {
                lv_die(2);
            }
            gf_edge[n] = i;
            n = n + 1;
        }
        i = i + 1;
    }
    if n == 0 {
        return NIL;
    }
    return gf_edge_at(lv_below(n));
}

// distribute_fees on a (validator, token) owed fees, the edges one time in
// two: 1 owed, all the fee manager holds in the token, a validator that is
// not an actor. 0 when nothing is owed.
fn gf_owed() -> u64 {
    u_set(GF_ONE, 1, 0, 0, 0);
    let n = 0;
    let ne = 0;
    let i = 0;
    while i < lv_naddr fuel LV_MAX_U {
        let j = 0;
        while j < 4 fuel 4 {
            lv_get(GF_T, gf_st_cf, lv_addrw(i), gf_tok(j));
            if !gf_iszero(GF_T) && n < GF_MAXH {
                if n >= GF_MAXH {
                    lv_die(2);
                }
                gf_hold[n] = i * 4 + j;
                n = n + 1;
                lv_get(GF_U, gf_st_fmb, gf_tok(j), lv_zww());
                if i >= lv_na || u_cmp(GF_T, GF_ONE) == 1 || u_cmp(GF_T, GF_U) == 1 {
                    if ne >= GF_MAXH {
                        lv_die(2);
                    }
                    gf_edge[ne] = i * 4 + j;
                    ne = ne + 1;
                }
            }
            j = j + 1;
        }
        i = i + 1;
    }
    if n == 0 {
        return 0;
    }
    let c = 0;
    if ne > 0 && lv_below(2) == 0 {
        c = gf_edge_at(lv_below(ne));
    } else {
        c = gf_hold_at(lv_below(n));
    }
    lv_wcopy(lv_arg(0), lv_addrw(c / 4));
    lv_wcopy(lv_arg(1), gf_tok(c % 4));
    return 1;
}

// A first deposit into an empty pool of the USD tokens (mint's
// MIN_LIQUIDITY checks): amounts at 2 * MIN_LIQUIDITY + 1, mostly failing so
// the pool stays empty; or, one time in two when someone is blacklisted, on
// (pathUSD -> B) a sender or fee manager B's blacklist refuses, which only
// the first deposit's own policy check sees. Fills mint's arguments; 0 when
// no pool is empty.
fn gf_first() -> u64 {
    let n = 0;
    let pb = 0;
    let i = 0;
    while i < 9 fuel 9 {
        let x = i / 3;
        let y = i % 3;
        if x != y {
            lv_get(GF_T, gf_st_rv, gf_tok(x), gf_tok(y));
            lv_get(GF_U, gf_st_ru, gf_tok(x), gf_tok(y));
            if gf_iszero(GF_T) && gf_iszero(GF_U) {
                if n >= GF_MAXH {
                    lv_die(2);
                }
                gf_hold[n] = i;
                n = n + 1;
                if i == 2 {
                    pb = 1;
                }
            }
        }
        i = i + 1;
    }
    if n == 0 {
        return 0;
    }
    let pick = gf_hold_at(lv_below(n));
    let bad = gf_blacked();
    let si = 0;
    let probe = 0;
    if pb && !gf_pz[2] {
        if bad != NIL || gf_blfm {
            probe = lv_below(2) == 0;
        }
    }
    if probe {
        pick = 2;
        if bad != NIL {
            si = bad;
        } else {
            si = gf_clean_i();
        }
        u_set(GF_X, 2002 + lv_below(1000000) % 1000000, 0, 0, 0);
        lv_wcopy(lv_arg(5), gf_clean());
    } else {
        si = gf_clean_i();
        let k = lv_below(8);
        if k <= 3 {
            u_set(GF_X, 2001, 0, 0, 0);
        } else if k <= 5 {
            u_set(GF_X, 1 + lv_below(2000) % 2000, 0, 0, 0);
        } else if k == 6 {
            u_set(GF_X, 2002, 0, 0, 0);
        } else {
            u_set(GF_X, 2003 + lv_below(1073741824) % 1073741824, 0, 0, 0);
        }
        if lv_below(2) == 0 {
            lv_wcopy(lv_arg(5), lv_addrw(si));
        } else {
            lv_wcopy(lv_arg(5), gf_clean());
        }
    }
    lv_wcopy(lv_arg(0), lv_addrw(si));
    lv_wcopy(lv_arg(1), gf_tok(pick / 3));
    lv_wcopy(lv_arg(2), gf_tok(pick % 3));
    lv_wcopy(lv_arg(3), gf_pid(lv_arg(1), lv_arg(2)));
    lv_wslot(lv_arg(4), GF_X);
    return 1;
}

// A USD pair into args 1 and 2: with a reservation the pool still covers
// (mode 1), or with a validator reserve of 0 and a user reserve (mode 2).
// 0 when there is none.
fn gf_pool_where(mode: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < 9 fuel 9 {
        let x = gf_tok(i / 3);
        let y = gf_tok(i % 3);
        if i / 3 != i % 3 {
            lv_get(GF_T, gf_st_rv, x, y);
            if mode == 1 {
                lv_get(GF_U, gf_st_res, x, y);
                if !gf_iszero(GF_U) && u_cmp(GF_U, GF_T) != 2 {
                    if n >= GF_MAXH {
                        lv_die(2);
                    }
                    gf_hold[n] = i;
                    n = n + 1;
                }
            } else {
                lv_get(GF_U, gf_st_ru, x, y);
                if gf_iszero(GF_T) && !gf_iszero(GF_U) {
                    if n >= GF_MAXH {
                        lv_die(2);
                    }
                    gf_hold[n] = i;
                    n = n + 1;
                }
            }
        }
        i = i + 1;
    }
    if n == 0 {
        return 0;
    }
    let c = gf_hold_at(lv_below(n));
    lv_wcopy(lv_arg(1), gf_tok(c / 3));
    lv_wcopy(lv_arg(2), gf_tok(c % 3));
    return 1;
}

// GF_X = the liquidity whose burn leaves exactly the reservation of pool
// (x, y) in its validator reserve, when one does: ceil((V - r) * S / V), or
// 1 when V == r.
@span(x, 32, y, 32) fn gf_down_to(x: u64, y: u64) -> u64 {
    lv_get(GF_T, gf_st_rv, x, y);
    lv_get(GF_U, gf_st_res, x, y);
    lv_get(GF_M, gf_st_lps, gf_pid(x, y), lv_zww());
    if gf_iszero(GF_T) || u_cmp(GF_U, GF_T) == 2 {
        return 0;
    }
    u_sub(GF_W, GF_T, GF_U);
    if gf_iszero(GF_W) {
        u_set(GF_X, 1, 0, 0, 0);
        return 0;
    }
    gf_mul256(GF_W, GF_W, GF_M);
    u_add(GF_W, GF_W, GF_T);
    u_set(GF_ONE, 1, 0, 0, 0);
    u_sub(GF_W, GF_W, GF_ONE);
    gf_div256(GF_X, GF_W, GF_T);
    return 0;
}

// The opening's fee transaction: pre_tx (payer, token, beneficiary; max 1
// when small) at step k, post_tx (actual = max less a refund, all of max
// when small) at k + 1.
@span(payer, 32, tok, 32, ben, 32) fn gf_open_pre(payer: u64, tok: u64, ben: u64, small: u64) -> u64 {
    lv_wcopy(lv_arg(0), payer);
    lv_wcopy(lv_arg(1), tok);
    lv_wcopy(gf_ben(), ben);
    gf_vt(lv_arg(2), gf_ben());
    if small {
        u_set(GF_X, 1, 0, 0, 0);
    } else {
        u_set(GF_X, 1000000 + lv_below(1000000) % 1000000, 0, 0, 0);
    }
    lv_wslot(lv_arg(3), GF_X);
    lv_wsmall(lv_arg(4), 0);
    gf_drain = 0;
    return gf_op[6];
}

fn gf_open_post(small: u64) -> u64 {
    slot_from(GF_M, gf_txw(3));
    u_zero(GF_U);
    if !small {
        u_set(GF_U, lv_below(1000), 0, 0, 0);
    }
    u_sub(GF_X, GF_M, GF_U);
    lv_wcopy(lv_arg(0), gf_txw(0));
    lv_wcopy(lv_arg(1), gf_txw(1));
    gf_vt(lv_arg(2), gf_txw(2));
    lv_wcopy(lv_arg(3), gf_txw(2));
    lv_wslot(lv_arg(4), GF_X);
    lv_wslot(lv_arg(5), GF_U);
    lv_wcopy(gf_ben(), gf_txw(2));
    return gf_op[7];
}

// The opening's first part, steps 0..GF_OPEN1 - 1 (the pause of B at 6 and 8 and the
// blacklist of actor 1 at 13 and 15 are gen_fee_manager_step's), so the
// gate's first ops reach distribute_fees' and the first deposit's rare
// checks: actor 2 takes token B as validator token and is paid all the fee
// manager holds in B (no pool holds B yet), then a fee of 1, distributed
// first while B is paused; the guard is paid a fee in pathUSD
// (AddressReserved); actor 1, blacklisted, makes the first deposit of
// (pathUSD -> B) (PolicyForbids at the first deposit's own check). Returns
// the op.
fn gf_open(step: u64) -> u64 {
    let b = gf_tok(2);
    let v = lv_addrw(2);
    lv_wzero(gf_ben());
    if step == 0 {
        lv_wcopy(lv_arg(0), v);
        lv_wcopy(lv_arg(1), b);
        lv_wcopy(lv_arg(2), lv_addrw(0));
        return gf_op[0];
    }
    if step == 1 || step == 4 {
        return gf_open_pre(lv_addrw(0), b, v, step == 4);
    }
    if step == 10 {
        return gf_open_pre(lv_addrw(0), gf_tok(0), lv_addrw(lv_na + 1), 0);
    }
    if (step == 2 || step == 5 || step == 11) && gf_tx {
        return gf_open_post(step == 5);
    }
    if step == 14 {
        lv_wcopy(lv_arg(0), lv_addrw(1));
        lv_wcopy(lv_arg(1), gf_tok(0));
        lv_wcopy(lv_arg(2), b);
        lv_wcopy(lv_arg(3), gf_pid(gf_tok(0), b));
        lv_wsmall(lv_arg(4), 5000);
        lv_wcopy(lv_arg(5), lv_addrw(0));
        return gf_op[3];
    }
    if step >= 10 {
        lv_wcopy(lv_arg(0), lv_addrw(lv_na + 1));
        lv_wcopy(lv_arg(1), gf_tok(0));
        return gf_op[2];
    }
    lv_wcopy(lv_arg(0), v);
    lv_wcopy(lv_arg(1), b);
    return gf_op[2];
}

// GF_X = the max_amount whose fee swap takes pool (x, y)'s validator reserve
// down to t: ceil((V - t) * 10000 / 9970), so price_out is exactly V - t
// (1 when V <= t).
@span(x, 32, y, 32) fn gf_drain_to(x: u64, y: u64, t: u64) -> u64 {
    lv_get(GF_T, gf_st_rv, x, y);
    u_set(GF_U, t, 0, 0, 0);
    if u_cmp(GF_T, GF_U) != 2 {
        u_set(GF_X, 1, 0, 0, 0);
        return 0;
    }
    u_sub(GF_T, GF_T, GF_U);
    gf_mul64(GF_X, GF_T, 10000);
    u_set(GF_U, 9969, 0, 0, 0);
    u_add(GF_X, GF_X, GF_U);
    gf_div64(GF_X, GF_X, 9970);
    return 0;
}

// pre_tx (payer, token; the beneficiary's validator token; max GF_X).
@span(payer, 32, tok, 32, ben, 32) fn gf_pre(payer: u64, tok: u64, ben: u64) -> u64 {
    lv_wcopy(lv_arg(0), payer);
    lv_wcopy(lv_arg(1), tok);
    lv_wcopy(gf_ben(), ben);
    gf_vt(lv_arg(2), gf_ben());
    lv_wslot(lv_arg(3), GF_X);
    lv_wsmall(lv_arg(4), 0);
    gf_drain = 0;
    return gf_op[6];
}

// post_tx of the open transaction with refund r and actual the rest of max;
// distribute_fees(actor 0, pathUSD) when the pre_tx failed.
fn gf_post(r: u64) -> u64 {
    if !gf_tx {
        lv_wcopy(lv_arg(0), lv_addrw(0));
        lv_wcopy(lv_arg(1), gf_tok(0));
        return gf_op[2];
    }
    slot_from(GF_M, gf_txw(3));
    u_set(GF_U, r, 0, 0, 0);
    lv_sat_sub(GF_X, GF_M, GF_U);
    u_sub(GF_U, GF_M, GF_X);
    lv_wcopy(lv_arg(0), gf_txw(0));
    lv_wcopy(lv_arg(1), gf_txw(1));
    gf_vt(lv_arg(2), gf_txw(2));
    lv_wcopy(lv_arg(3), gf_txw(2));
    lv_wslot(lv_arg(4), GF_X);
    lv_wslot(lv_arg(5), GF_U);
    lv_wcopy(gf_ben(), gf_txw(2));
    return gf_op[7];
}

// Fills the arguments of mint, burn (amount GF_X; op 3 or 4) or
// rebalance_swap (amount_out GF_X; op 5) on the pair (u, v); returns the op.
@span(s, 32, u, 32, v, 32, to, 32) fn gf_amm(op: u64, s: u64, u: u64, v: u64, to: u64) -> u64 {
    lv_wcopy(lv_arg(0), s);
    lv_wcopy(lv_arg(1), u);
    lv_wcopy(lv_arg(2), v);
    if op == 5 {
        lv_wslot(lv_arg(3), GF_X);
        lv_wcopy(lv_arg(4), to);
    } else {
        lv_wcopy(lv_arg(3), gf_pid(u, v));
        lv_wslot(lv_arg(4), GF_X);
        lv_wcopy(lv_arg(5), to);
    }
    return gf_op[op];
}

// The opening's second part, steps GF_OPEN1..GF_OPEN - 1 (s counts from 0),
// at the edges of the pools' reserves (P pathUSD, A, B; B's quote token is
// A, so B -> pathUSD routes through A): the validator reserves of (B -> A)
// and (A -> P) are drained to 1; a fee of 2 on a direct pool holding exactly
// 1 (pre_tx's V > 0 check); two-hop fees whose legs take exactly a hop's
// whole validator reserve (pre_tx's hop checks and post_tx's, with a
// rebalance of 2 that adds exactly 2); a rebalance and then a burn that each
// pay out all the fee manager holds in B; (P -> B) deposited, drained, its
// fees distributed and burnt from with nothing held in B; rebalances of
// MAX_REBALANCE_OUT and of rebalance_in = max_u128, and to the guard; a
// post_tx in a token that is not a TIP-20 (no escrow, nothing to settle); a
// burn past a pending reservation; first deposits of 2002 (one LP token) and
// 2001.
fn gf_open2(s: u64) -> u64 {
    let p = gf_tok(0);
    let a = gf_tok(1);
    let b = gf_tok(2);
    let a0 = lv_addrw(0);
    let a1 = lv_addrw(1);
    let a2 = lv_addrw(2);
    if lv_na == 0 {
        rt_fatal(1);
    }
    let a3 = lv_addrw(3 % lv_na);
    lv_wzero(gf_ben());
    if s == 1 || s == 3 || s == 7 || s == 11 || s == 17 || s == 19 || s == 28 {
        return gf_post(0);
    }
    if s == 5 {
        return gf_post(1);
    }
    if s == 0 {
        gf_drain_to(b, a, 1);
        return gf_pre(a0, b, a3);
    }
    if s == 2 {
        gf_drain_to(a, p, 1);
        return gf_pre(a0, a, a0);
    }
    if s == 16 {
        gf_drain_to(p, b, 1);
        return gf_pre(a0, p, a2);
    }
    if s == 26 {
        gf_drain_to(p, a, 10);
        return gf_pre(a0, p, a3);
    }
    // Small fees: 2 on (B -> A) holding 1, two-hop through it holding 1,
    // 1 with (B -> A) empty, 3 through (B -> A) and (A -> P) holding 2 and 1,
    // 1 with (A -> P) empty, 2 on (P -> B) holding 1.
    if s == 4 || s == 6 || s == 8 || s == 10 || s == 13 || s == 18 {
        u_set(GF_X, 2, 0, 0, 0);
        if s == 8 || s == 13 {
            u_set(GF_X, 1, 0, 0, 0);
        }
        if s == 10 {
            u_set(GF_X, 3, 0, 0, 0);
        }
        if s == 4 {
            return gf_pre(a0, b, a3);
        }
        if s == 18 {
            return gf_pre(a0, p, a2);
        }
        return gf_pre(a0, b, a0);
    }
    if s == 9 {
        u_set(GF_X, 2, 0, 0, 0);
        return gf_amm(5, a0, b, a, a0);
    }
    if s == 12 {
        lv_get(GF_X, gf_st_ru, b, a);
        return gf_amm(5, a0, b, a, a0);
    }
    if s == 14 {
        u_set(GF_X, 1000, 0, 0, 0);
        return gf_amm(4, a1, b, a, a1);
    }
    if s == 15 {
        u_set(GF_X, 10000, 0, 0, 0);
        return gf_amm(3, a0, p, b, a0);
    }
    if s == 20 {
        lv_wcopy(lv_arg(0), a2);
        lv_wcopy(lv_arg(1), b);
        return gf_op[2];
    }
    if s == 21 {
        u_set(GF_X, 1000, 0, 0, 0);
        return gf_amm(4, a0, p, b, a0);
    }
    if s == 22 || s == 31 {
        // MAX_REBALANCE_OUT, and one past it.
        lv_max(GF_T);
        u_set(GF_U, 9985, 0, 0, 0);
        gf_div256(GF_X, GF_T, GF_U);
        if s == 31 {
            u_set(GF_U, 1, 0, 0, 0);
            u_add(GF_X, GF_X, GF_U);
        }
        return gf_amm(5, a0, p, a, a0);
    }
    if s == 23 {
        // ceil((max_u128 - 1) * 10000 / 9985): rebalance_in is max_u128.
        u_set(GF_T, U64_MAX - 1, U64_MAX, 0, 0);
        gf_mul64(GF_X, GF_T, 10000);
        u_set(GF_U, 9984, 0, 0, 0);
        u_add(GF_X, GF_X, GF_U);
        gf_div64(GF_X, GF_X, 9985);
        return gf_amm(5, a0, p, a, a0);
    }
    if s == 24 {
        u_set(GF_X, 1000, 0, 0, 0);
        return gf_amm(5, a0, a, p, lv_addrw(lv_na + 1));
    }
    if s == 25 {
        lv_wcopy(lv_arg(0), a0);
        lv_wcopy(lv_arg(1), a1);
        lv_wcopy(gf_ben(), a0);
        gf_vt(lv_arg(2), gf_ben());
        lv_wcopy(lv_arg(3), a0);
        lv_wzero(lv_arg(4));
        lv_wzero(lv_arg(5));
        return gf_op[7];
    }
    if s == 27 {
        lv_get(GF_T, gf_st_lpb, gf_pid(p, a), a1);
        gf_div64(GF_X, GF_T, 2);
        return gf_amm(4, a1, p, a, a1);
    }
    if s == 29 {
        u_set(GF_X, 2002, 0, 0, 0);
        return gf_amm(3, a0, a, b, a0);
    }
    if s == 30 {
        u_set(GF_X, 2001, 0, 0, 0);
        return gf_amm(3, a0, b, p, a0);
    }
    // (32 and 34 pause and unpause pathUSD.) First deposits into (B -> P):
    // while pathUSD is paused, then of one more than the sender holds, then
    // of all it holds.
    if s == 33 {
        u_set(GF_X, 5000, 0, 0, 0);
        return gf_amm(3, a2, b, p, a2);
    }
    if s == 35 || s == 36 {
        gf_bal(GF_X, p, a2);
        if s == 35 {
            u_set(GF_U, 1, 0, 0, 0);
            u_add(GF_X, GF_X, GF_U);
        }
        return gf_amm(3, a2, b, p, a2);
    }
    if s == 37 {
        // A burn paying the guard (AddressReserved after the pool checks).
        u_set(GF_X, 1000, 0, 0, 0);
        return gf_amm(4, a1, b, a, lv_addrw(lv_na + 1));
    }
    return gf_post(0);
}

// Draw an op (fees::gen_op): its arguments into lv_args, the beneficiary
// context word into gf_ben; returns the op.
fn gf_gen() -> u64 {
    lv_wzero(gf_ben());
    if gf_tx {
        if lv_below(3) == 0 {
            slot_from(GF_M, gf_txw(3));
            u_set(GF_ONE, 1, 0, 0, 0);
            let k = lv_below(4);
            if gf_drain {
                k = 1;
            }
            if k == 0 {
                u_zero(GF_X);
            } else if k == 1 {
                u_copy(GF_X, GF_M);
            } else if gf_iszero(GF_M) {
                u_zero(GF_X);
            } else {
                u_add(GF_T, GF_M, GF_ONE);
                u_set(GF_U, lv_next(), 0, 0, 0);
                gf_mod(GF_X, GF_U, GF_T);
            }
            u_sub(GF_U, GF_M, GF_X);
            gf_vt(lv_arg(2), gf_txw(2));
            let fmp = lv_below(8) == 0;
            if fmp && !gf_drain {
                lv_wcopy(lv_arg(0), gf_fm());
            } else {
                lv_wcopy(lv_arg(0), gf_txw(0));
            }
            lv_wcopy(lv_arg(1), gf_txw(1));
            lv_wcopy(lv_arg(3), gf_txw(2));
            lv_wslot(lv_arg(4), GF_X);
            lv_wslot(lv_arg(5), GF_U);
            lv_wcopy(gf_ben(), gf_txw(2));
            return gf_op[7];
        }
    } else if lv_below(3) == 0 {
        if gf_probe() {
            lv_wcopy(lv_arg(0), gf_fm());
        } else {
            lv_wcopy(lv_arg(0), gf_holder());
        }
        lv_wcopy(lv_arg(1), gf_usd());
        lv_wcopy(gf_ben(), gf_bnf());
        gf_vt(lv_arg(2), gf_ben());
        if lv_below(5) == 0 {
            lv_wcopy(lv_arg(1), lv_arg(2));
        }
        lv_get(GF_W, gf_st_rv, lv_arg(1), lv_arg(2));
        gf_bal(GF_R0, lv_arg(1), lv_arg(0));
        gf_mul64(GF_R1, GF_W, 10000);
        gf_div64(GF_R1, GF_R1, 9970);
        u_set(GF_R2, 1000000, 0, 0, 0);
        gf_drain = 0;
        let drain = gf_one_in(6, 12);
        if drain && !gf_iszero(GF_W) && !lv_wsame(lv_arg(1), lv_arg(2)) {
            // ceil(V * 10000 / 9970): price_out is exactly V.
            gf_mul64(GF_X, GF_W, 10000);
            u_set(GF_T, 9969, 0, 0, 0);
            u_add(GF_X, GF_X, GF_T);
            gf_div64(GF_X, GF_X, 9970);
            let i = gf_rich(lv_arg(1));
            if i != NIL {
                lv_wcopy(lv_arg(0), lv_addrw(i));
            }
            gf_drain = 1;
        } else if lv_below(10) == 0 {
            u_set(GF_X, 1 + lv_below(3) % 3, 0, 0, 0);
        } else {
            gf_pick(GF_X, 3);
            if lv_below(4) != 0 {
                gf_bal(GF_T, lv_arg(1), lv_arg(0));
                if u_cmp(GF_X, GF_T) == 2 {
                    u_copy(GF_X, GF_T);
                }
            }
        }
        lv_wslot(lv_arg(3), GF_X);
        let sk = lv_below(8) == 0;
        lv_wsmall(lv_arg(4), sk && !gf_drain);
        return gf_op[6];
    }
    let k = lv_below(20);
    if k <= 1 {
        let s = gf_actor_i();
        let b = s;
        if lv_below(4) == 0 {
            b = s;
        } else {
            b = gf_actor_i();
        }
        if lv_below(6) == 0 {
            lv_wcopy(lv_arg(1), gf_holder());
        } else {
            lv_wcopy(lv_arg(1), gf_token());
        }
        lv_wcopy(lv_arg(0), lv_addrw(s));
        lv_wcopy(lv_arg(2), lv_addrw(b));
        return gf_op[0];
    }
    if k <= 3 {
        lv_wcopy(lv_arg(0), gf_actor());
        lv_wcopy(lv_arg(1), gf_token());
        return gf_op[1];
    }
    if k <= 6 {
        if lv_below(2) == 0 {
            if gf_owed() {
                return gf_op[2];
            }
        }
        lv_wcopy(lv_arg(0), gf_recip());
        lv_wcopy(lv_arg(1), gf_token());
        return gf_op[2];
    }
    if k <= 11 {
        if gf_one_in(2, 6) {
            if gf_first() {
                return gf_op[3];
            }
        }
        if gf_probe() {
            lv_wcopy(lv_arg(0), gf_fm());
        } else {
            lv_wcopy(lv_arg(0), gf_actor());
        }
        gf_pair();
        lv_wcopy(lv_arg(3), gf_pid(lv_arg(1), lv_arg(2)));
        gf_bal(GF_R0, lv_arg(2), lv_arg(0));
        u_set(GF_R1, 2002, 0, 0, 0);
        lv_get(GF_R2, gf_st_rv, lv_arg(1), lv_arg(2));
        gf_pick(GF_X, 3);
        if lv_below(10) == 0 {
            u_set(GF_X, 1 + lv_below(4) % 4, 0, 0, 0);
        }
        lv_wslot(lv_arg(4), GF_X);
        if lv_below(2) == 0 {
            lv_wcopy(lv_arg(5), lv_arg(0));
        } else {
            lv_wcopy(lv_arg(5), gf_recip());
        }
        return gf_op[3];
    }
    if k <= 15 {
        gf_pair();
        // In a transaction, one draw in two, a pool holding a reservation
        // (burnt down to it); else at times a pool with V == 0.
        let mode = 0;
        if gf_tx && lv_below(2) == 0 {
            if gf_pool_where(1) {
                mode = 1;
            }
        }
        if mode == 0 && gf_one_in(3, 8) {
            if gf_pool_where(2) {
                mode = 2;
            }
        }
        let p = gf_pid(lv_arg(1), lv_arg(2));
        lv_wcopy(lv_arg(3), p);
        // A sender holding LP in the pool, when there is one.
        let nh = 0;
        let i = 0;
        while i < lv_na fuel GF_MAXH {
            lv_get(GF_X, gf_st_lpb, p, lv_addrw(i));
            if !gf_iszero(GF_X) {
                if nh >= GF_MAXH {
                    lv_die(2);
                }
                gf_hold[nh] = i;
                nh = nh + 1;
            }
            i = i + 1;
        }
        let any = lv_below(4) == 0;
        if nh > 0 && (mode != 0 || !any) {
            lv_wcopy(lv_arg(0), lv_addrw(gf_hold_at(lv_below(nh))));
        } else {
            lv_wcopy(lv_arg(0), gf_actor());
        }
        lv_get(GF_R0, gf_st_lpb, p, lv_arg(0));
        lv_get(GF_R1, gf_st_lps, p, lv_zww());
        gf_pick(GF_X, 2);
        if mode == 1 {
            gf_down_to(lv_arg(1), lv_arg(2));
        }
        lv_wslot(lv_arg(4), GF_X);
        let z = lv_below(2) == 0;
        if mode != 0 && z {
            lv_wcopy(lv_arg(5), lv_addrw(lv_na));
        } else {
            lv_wcopy(lv_arg(5), gf_recip());
        }
        return gf_op[4];
    }
    if gf_probe() {
        lv_wcopy(lv_arg(0), gf_fm());
    } else {
        lv_wcopy(lv_arg(0), gf_actor());
    }
    gf_pair();
    lv_get(GF_R0, gf_st_ru, lv_arg(1), lv_arg(2));
    gf_bal(GF_X, lv_arg(2), lv_arg(0));
    gf_mul64(GF_R1, GF_X, 10000);
    gf_div64(GF_R1, GF_R1, 9985);
    gf_pick(GF_X, 2);
    lv_wslot(lv_arg(3), GF_X);
    lv_wcopy(lv_arg(4), gf_recip());
    return gf_op[5];
}

// (user token, validator token) into args 1 and 2: the same token one time
// in twelve.
fn gf_pair() -> u64 {
    lv_wcopy(lv_arg(1), gf_usd());
    if lv_below(12) == 0 {
        lv_wcopy(lv_arg(2), lv_arg(1));
    } else {
        lv_wcopy(lv_arg(2), gf_usd());
    }
    return 0;
}

@span(a, 32) fn gf_env4(o: u64, n: u64, a: u64, b: u64) -> u64 {
    gf_name(lv_rqw(0), o, n);
    lv_wcopy(lv_rqw(1), a);
    lv_wsmall(lv_rqw(2), b);
    lv_wzero(lv_rqw(3));
    lv_ask(T_ENV, 4);
    return 0;
}

// ENV whale: token t's supply filled to u128::MAX, every actor's balance of
// it swept to actor a first; then CELLS of the ghosts (token_supply moved)
// and of the compared list again.
@span(t, 32, a, 32) fn gf_whale_env(t: u64, a: u64) -> u64 {
    gf_name(lv_rqw(0), 319, 5);
    lv_wcopy(lv_rqw(1), t);
    lv_wcopy(lv_rqw(2), a);
    lv_wsmall(lv_rqw(3), 1);
    lv_ask(T_ENV, 4);
    lv_envs = lv_add(lv_envs, 1);
    gf_envs = lv_add(gf_envs, 1);
    lv_ask(T_CELLS, gf_list(1));
    lv_ask(T_CELLS, gf_list(0));
    return NIL;
}

// Seeds 2 and 3 open with GF_WN steps at the u128 bounds (then run as any
// seed does, GF_WN steps late). B is no pool's validator token at genesis,
// so the fee manager holds none of it, and after ENV whale actor 2 holds
// exactly max_u128 of B. Seed 2: actor 2 makes the first deposit of
// max_u128 into (A -> B) (mint's amount and reserve bounds at equality),
// burns 1000 LP and deposits all it got back (reserve + amount = max_u128
// on a pool with reserves). Seed 3: actor 3, A's whale, deposits all its A
// into (B -> A), then actor 2 pays a fee of max_u128 in B to actor 3 (whose
// validator token is A) and spends all of it (post_tx's u128 bounds at
// equality, with B's user reserve 0). Returns the op, or NIL after an ENV.
fn gf_whale(j: u64) -> u64 {
    let a = gf_tok(1);
    let b = gf_tok(2);
    let a2 = lv_addrw(2);
    let a3 = lv_addrw(3);
    lv_wzero(gf_ben());
    if gf_seed == 2 {
        if j == 0 {
            return gf_whale_env(b, a2);
        }
        if j == 1 {
            u_set(GF_X, U64_MAX, U64_MAX, 0, 0);
            return gf_amm(3, a2, a, b, a2);
        }
        if j == 2 {
            u_set(GF_X, 1000, 0, 0, 0);
            return gf_amm(4, a2, a, b, a2);
        }
        if j == 3 {
            gf_bal(GF_X, b, a2);
            return gf_amm(3, a2, a, b, a2);
        }
        lv_wcopy(lv_arg(0), a2);
        lv_wcopy(lv_arg(1), b);
        return gf_op[2];
    }
    if j == 0 {
        return gf_whale_env(a, a3);
    }
    if j == 1 {
        gf_bal(GF_X, a, a3);
        return gf_amm(3, a3, b, a, a3);
    }
    if j == 2 {
        return gf_whale_env(b, a2);
    }
    if j == 3 {
        gf_bal(GF_X, b, a2);
        return gf_pre(a2, b, a3);
    }
    return gf_post(0);
}

fn gen_fee_manager_step(step0: u64) -> u64 {
    let step = step0;
    if gf_seed == 2 || gf_seed == 3 {
        if step0 < GF_WN {
            let wop = gf_whale(step0);
            if wop == NIL {
                return 0;
            }
            return gf_run(wop);
        }
        step = step0 - GF_WN;
    }
    gf_step = step;
    if step == 6 || step == 8 {
        // The opening's pause of B, and its lifting.
        gf_env4(209, 5, gf_tok(2), step == 6);
        gf_pz[2] = step == 6;
        lv_envs = lv_add(lv_envs, 1);
        gf_envs = lv_add(gf_envs, 1);
        lv_ask(T_CELLS, 0);
        return 0;
    }
    if step == GF_OPEN1 + 32 || step == GF_OPEN1 + 34 {
        // The opening's pause of pathUSD, and its lifting.
        gf_env4(209, 5, gf_tok(0), step == GF_OPEN1 + 32);
        gf_pz[0] = step == GF_OPEN1 + 32;
        lv_envs = lv_add(lv_envs, 1);
        gf_envs = lv_add(gf_envs, 1);
        lv_ask(T_CELLS, 0);
        return 0;
    }
    if step == 13 || step == 15 {
        // The opening's blacklist of actor 1, and its lifting.
        gf_env4(200, 9, lv_addrw(1), step == 13);
        gf_bl[1] = step == 13;
        lv_envs = lv_add(lv_envs, 1);
        gf_envs = lv_add(gf_envs, 1);
        lv_ask(T_CELLS, 0);
        return 0;
    }
    if step >= GF_OPEN && !gf_tx && gf_one_in(8, 16) {
        if lv_below(2) == 0 {
            let ai = NIL;
            if lv_below(5) != 0 {
                ai = lv_below(lv_na);
            }
            let set = gf_one_in(2, 3);
            if ai == NIL {
                gf_env4(200, 9, gf_fm(), set);
                gf_blfm = set;
            } else {
                gf_env4(200, 9, lv_addrw(ai), set);
                if ai >= GF_MAXH {
                    lv_die(2);
                }
                gf_bl[ai] = set;
            }
        } else {
            let ti = lv_below(3) % 3;
            let set = lv_below(3) == 0;
            gf_env4(209, 5, gf_tok(ti), set);
            gf_pz[ti] = set;
        }
        lv_envs = lv_add(lv_envs, 1);
        gf_envs = lv_add(gf_envs, 1);
        lv_ask(T_CELLS, 0);
        return 0;
    }
    let op = NIL;
    if step < GF_OPEN1 {
        op = gf_open(step);
    } else if step < GF_OPEN {
        op = gf_open2(step - GF_OPEN1);
    } else {
        op = gf_gen();
    }
    return gf_run(op);
}

// EXTERNS2, OP and CELLS of op with the arguments at lv_args; a pre_tx that
// succeeds opens the transaction, a post_tx or a failed pre_tx ends it
// (ENV endtx, CELLS).
fn gf_run(op: u64) -> u64 {
    lv_ask(T_EXTERNS2, lv_op_words(op));
    let n = lv_op_words(op);
    lv_wcopy(lv_rqw(n), gf_ben());
    let r = lv_ask(T_OP, lv_add(n, 1));
    if r == 0 {
        lv_ops_ok = lv_add(lv_ops_ok, 1);
    }
    lv_ask(T_CELLS, 0);
    let end = 0;
    if op == gf_op[6] {
        if r == 0 {
            gf_tx = 1;
            lv_wcopy(gf_txw(0), lv_arg(0));
            lv_wcopy(gf_txw(1), lv_arg(1));
            lv_wcopy(gf_txw(2), gf_ben());
            lv_wcopy(gf_txw(3), lv_arg(3));
        } else {
            end = 1;
        }
    }
    if op == gf_op[7] {
        end = 1;
    }
    if end {
        gf_env4(214, 5, lv_zww(), 0);
        gf_tx = 0;
        gf_drain = 0;
        gf_endtx = lv_add(gf_endtx, 1);
        lv_ask(T_CELLS, 0);
    }
    return 0;
}
@halts("a test or tool: bad input or a failed check stops it");
