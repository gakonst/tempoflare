// stablecoin_dex's generator for the live driver (oracle/live.tl's
// interface). examples/precompiles/stablecoin_dex.tl (v1) against
// StablecoinDEX (oracle/src/precompiles/stablecoin_dex.rs).
// After NEW and UNIVERSE: CELLS (genesis), TIME (T0 + seed % 4096); then per
// step
//   - once order_seq reached GD_CAP: ENV genesis (order keys stay inside the
//     universe's ids), CELLS;
//   - ENV pause (BASE or pathUSD paused one step in 120, unpaused one in 8
//     while paused) and ENV blacklist (one step in 40: an actor, or the DEX
//     one time in ten, restricted or cleared on BASE's or pathUSD's policy),
//     each followed by CELLS;
//   - an op drawn by weight (create_pair 2, set_book_index 1, place_ask 8,
//     place_bid 8, place_flip_ask 3, place_flip_bid 3, cancel 5,
//     cancel_stale_order 3, withdraw_base 3, withdraw_quote 3,
//     swap_exact_in_bid 8, swap_exact_out_ask 8): amounts around
//     MIN_ORDER_AMOUNT and the wallets, ticks from the universe's tick ids
//     (mostly aligned and in bounds), cancels mostly of live orders by their
//     makers, withdrawals up to the internal balance, swaps sized against
//     the head order (a WITNESS with amount 0 names it first): a partial
//     fill, the whole order, past it (MultiOrderWalk) or 0. Then [WITNESS:
//     the price and head arguments], EXTERNS2 with the op's words (the
//     wallet verdicts depend on the amounts), OP, CELLS.
// UNIVERSE (stablecoin_dex.rs): addresses actor0..3, the DEX, pathUSD,
// tokens 0x20c0..01 (BASE), ..02, ..03 (EUR), zero; bytes32 book words 0..4;
// u64 ids: order keys 0..GD_CAP + 1, then ticks (offset by 32768), then
// 2^64 - 1. Seed 2 runs a second opening after the first (gd_whale): the
// wallet pulls at the u128 cap, through ENV whale.

const GD_NOPS = 12;
const GD_CAP = 38;
const GD_OPEN = 27;
const GD_MIN = 100000000;
const GD_MSG_LEN = 294;
const GD_WN = 30;
const GD_A = 65548;
const GD_B = 65549;

var gd_msgs: [u8; GD_MSG_LEN] = "create_pairset_book_indexplace_askplace_bidplace_flip_askplace_flip_bidcancelcancel_stale_orderwithdraw_basewithdraw_quoteswap_exact_in_bidswap_exact_out_askbase_balquote_balask_rembid_remorder_makerorder_seqbook_keys_lengenesispauseblacklistbase_bal_totalquote_bal_totalask_totalbid_totalwhale";
var gd_op: [u64; GD_NOPS];
var gd_wt: [u64; GD_NOPS];
var gd_st_bb: u64;
var gd_st_qb: u64;
var gd_st_ask: u64;
var gd_st_bid: u64;
var gd_st_mk: u64;
var gd_st_seq: u64;
var gd_st_bk: u64;
var gd_tick: [u64; LV_MAX_U];
var gd_ntick: u64;
var gd_vtick: [u64; LV_MAX_U];
var gd_nvtick: u64;
var gd_live: [u64; LV_MAX_U];
var gd_maker: [u64; LV_MAX_U];
var gd_nlive: u64;
var gd_pz: [u64; 2];
var gd_bl: [u64; 16];
var gd_seed: u64;
var gd_st_bbt: u64;
var gd_st_qbt: u64;
var gd_st_at: u64;
var gd_st_bt: u64;

// The name word gd_msgs[o..o + n] at w; halts past the table (callers pass constants).
@span(w, 32) fn gd_name(w: u64, o: u64, n: u64) -> u64 {
    if o > GD_MSG_LEN {
        lv_die(2);
        return 0;
    }
    lv_wzero(w);
    let i = 0;
    while i < n && i < 32 fuel 32 {
        let k = o + i;
        if k >= GD_MSG_LEN {
            lv_die(2);
            return 0;
        }
        store8(w + i, gd_msgs[k]);
        i = i + 1;
    }
    return 0;
}

fn gen_stablecoin_dex_init() -> u64 {
    gd_name(lv_rqw(0), 0, 11);
    gd_op[0] = lv_need_op_w(lv_rqw(0));
    gd_wt[0] = 2;
    gd_name(lv_rqw(0), 11, 14);
    gd_op[1] = lv_need_op_w(lv_rqw(0));
    gd_wt[1] = 1;
    gd_name(lv_rqw(0), 25, 9);
    gd_op[2] = lv_need_op_w(lv_rqw(0));
    gd_wt[2] = 8;
    gd_name(lv_rqw(0), 34, 9);
    gd_op[3] = lv_need_op_w(lv_rqw(0));
    gd_wt[3] = 8;
    gd_name(lv_rqw(0), 43, 14);
    gd_op[4] = lv_need_op_w(lv_rqw(0));
    gd_wt[4] = 3;
    gd_name(lv_rqw(0), 57, 14);
    gd_op[5] = lv_need_op_w(lv_rqw(0));
    gd_wt[5] = 3;
    gd_name(lv_rqw(0), 71, 6);
    gd_op[6] = lv_need_op_w(lv_rqw(0));
    gd_wt[6] = 5;
    gd_name(lv_rqw(0), 77, 18);
    gd_op[7] = lv_need_op_w(lv_rqw(0));
    gd_wt[7] = 3;
    gd_name(lv_rqw(0), 95, 13);
    gd_op[8] = lv_need_op_w(lv_rqw(0));
    gd_wt[8] = 3;
    gd_name(lv_rqw(0), 108, 14);
    gd_op[9] = lv_need_op_w(lv_rqw(0));
    gd_wt[9] = 3;
    gd_name(lv_rqw(0), 122, 17);
    gd_op[10] = lv_need_op_w(lv_rqw(0));
    gd_wt[10] = 8;
    gd_name(lv_rqw(0), 139, 18);
    gd_op[11] = lv_need_op_w(lv_rqw(0));
    gd_wt[11] = 8;
    gd_name(lv_rqw(0), 157, 8);
    gd_st_bb = lv_need_state_w(lv_rqw(0));
    gd_name(lv_rqw(0), 165, 9);
    gd_st_qb = lv_need_state_w(lv_rqw(0));
    gd_name(lv_rqw(0), 174, 7);
    gd_st_ask = lv_need_state_w(lv_rqw(0));
    gd_name(lv_rqw(0), 181, 7);
    gd_st_bid = lv_need_state_w(lv_rqw(0));
    gd_name(lv_rqw(0), 188, 11);
    gd_st_mk = lv_need_state_w(lv_rqw(0));
    gd_name(lv_rqw(0), 199, 9);
    gd_st_seq = lv_need_state_w(lv_rqw(0));
    gd_name(lv_rqw(0), 208, 13);
    gd_st_bk = lv_need_state_w(lv_rqw(0));
    gd_name(lv_rqw(0), 242, 14);
    gd_st_bbt = lv_need_state_w(lv_rqw(0));
    gd_name(lv_rqw(0), 256, 15);
    gd_st_qbt = lv_need_state_w(lv_rqw(0));
    gd_name(lv_rqw(0), 271, 9);
    gd_st_at = lv_need_state_w(lv_rqw(0));
    gd_name(lv_rqw(0), 280, 9);
    gd_st_bt = lv_need_state_w(lv_rqw(0));
    return 0;
}

@total fn gd_reset() -> u64 {
    gd_pz[0] = 0;
    gd_pz[1] = 0;
    let i = 0;
    while i < 16 fuel 16 {
        gd_bl[i] = 0;
        i = i + 1;
    }
    return 0;
}

fn gen_stablecoin_dex_start(seed: u64) -> u64 {
    // Ticks: the u64 ids in [30000, 65535]; valid ones aligned in bounds.
    let nt = 0;
    let nv = 0;
    let i = 0;
    while i < lv_npol && i < LV_MAX_U fuel LV_MAX_U {
        let w = lv_polw(i);
        let t = load64(w);
        if load64(w + 8) == 0 && load64(w + 16) == 0 && load64(w + 24) == 0 && t >= 30000 && t <= 65535 && nt < LV_MAX_U {
            gd_tick[nt] = i;
            nt = nt + 1;
            if t >= 30768 && t <= 34768 && (t - 30768) % 10 == 0 && nv < LV_MAX_U {
                gd_vtick[nv] = i;
                nv = nv + 1;
            }
        }
        i = i + 1;
    }
    gd_ntick = nt;
    gd_nvtick = nv;
    gd_reset();
    gd_seed = seed;
    lv_ask(T_CELLS, lv_list());
    lv_ts = LV_T0 + seed % 4096;
    lv_time();
    return 0;
}

fn gd_addr(i: u64) -> u64 {
    return lv_addrw(i);
}

fn gd_id(i: u64) -> u64 {
    return lv_polw(i);
}

// The low limb of the tl side's cell (s, k0, k1) (U64_MAX above 2^64).
fn gd_cell(s: u64, k0: u64, k1: u64) -> u64 {
    lv_get(LV_X, s, k0, k1);
    if limb[LV_X * 4 + 1] != 0 || limb[LV_X * 4 + 2] != 0 || limb[LV_X * 4 + 3] != 0 {
        return U64_MAX;
    }
    return limb[LV_X * 4];
}

fn gd_low(w: u64) -> u64 {
    if load64(w + 8) != 0 || load64(w + 16) != 0 || load64(w + 24) != 0 {
        return U64_MAX;
    }
    return load64(w);
}

// The first universe address that is order i's maker; NIL when none is.
fn gd_maker_of(i: u64) -> u64 {
    let m = 0;
    while m < lv_naddr && m < LV_MAX_U fuel LV_MAX_U {
        if gd_cell(gd_st_mk, gd_id(i), gd_addr(m)) != 0 {
            return m;
        }
        m = m + 1;
    }
    return NIL;
}

// Live orders (ask_rem or bid_rem > 0) and their makers.
fn gd_scan() -> u64 {
    let n = 0;
    let i = 0;
    while i < GD_CAP + 2 && i < LV_MAX_U fuel LV_MAX_U {
        if gd_cell(gd_st_ask, gd_id(i), lv_zww()) != 0 || gd_cell(gd_st_bid, gd_id(i), lv_zww()) != 0 {
            let m = gd_maker_of(i);
            if m != NIL && n < LV_MAX_U {
                gd_live[n] = i;
                gd_maker[n] = m;
                n = n + 1;
            }
        }
        i = i + 1;
    }
    gd_nlive = n;
    return 0;
}

fn gd_amount(w: u64) -> u64 {
    let r = lv_below(10);
    if r == 0 {
        return lv_wsmall(w, lv_sub(GD_MIN - 1, lv_below(1000)));
    }
    if r == 1 {
        return lv_wsmall(w, GD_MIN);
    }
    if r == 2 {
        return lv_wsmall(w, lv_add(5000000000, lv_below(5000000000)));
    }
    return lv_wsmall(w, lv_add(GD_MIN, lv_below(400000000)));
}

// A tick id: mostly a valid one.
fn gd_tick_id() -> u64 {
    if gd_nvtick > 0 && lv_below(8) != 0 {
        let v = lv_below(gd_nvtick);
        if v >= LV_MAX_U {
            lv_die(2);
            return 0;
        }
        return gd_vtick[v];
    }
    let t = lv_below(gd_ntick);
    if t >= LV_MAX_U {
        lv_die(2);
        return 0;
    }
    return gd_tick[t];
}

// A flip tick for tick id t: mostly valid and on the right side (ask: <=,
// bid: >=).
fn gd_flip(w: u64, t: u64, bid: u64) -> u64 {
    let f = gd_tick_id();
    let tv = load64(gd_id(t));
    let fv = load64(gd_id(f));
    if lv_below(4) != 0 && ((bid && fv < tv) || (!bid && fv > tv)) {
        f = t;
        if lv_below(2) == 0 {
            // A valid tick on the right side, when one exists.
            let i = 0;
            while i < gd_nvtick && i < LV_MAX_U fuel LV_MAX_U {
                let v = load64(gd_id(gd_vtick[i]));
                if (bid && v > tv) || (!bid && v < tv) {
                    f = gd_vtick[i];
                    break;
                }
                i = i + 1;
            }
        }
    }
    return lv_wcopy(w, gd_id(f));
}

fn gd_clear_args() -> u64 {
    let j = 0;
    while j < 8 fuel 8 {
        lv_wzero(lv_arg(j));
        j = j + 1;
    }
    return 0;
}

fn gd_env(a: u64, b: u64, c: u64) -> u64 {
    lv_wcopy(lv_rqw(1), a);
    lv_wcopy(lv_rqw(2), b);
    lv_wcopy(lv_rqw(3), c);
    lv_env4();
    return lv_cells();
}

// A withdrawal of the internal balance in cell state s.
fn gd_withdraw(w: u64, s: u64, sender: u64) -> u64 {
    let b = gd_cell(s, gd_addr(sender), lv_zww());
    let r = lv_below(6);
    if r == 0 || b == 0 {
        return lv_wsmall(w, lv_add(lv_add(b, 1), lv_below(1000)));
    }
    if r <= 2 {
        return lv_wsmall(w, b);
    }
    if r == 3 {
        return lv_wzero(w);
    }
    return lv_wsmall(w, 1 + lv_below(b));
}

// The universe's id of offset tick v (the first id when none is).
fn gd_tick_v(v: u64) -> u64 {
    let i = 0;
    while i < gd_ntick && i < LV_MAX_U fuel LV_MAX_U {
        if load64(gd_id(gd_tick[i])) == v {
            return gd_tick[i];
        }
        i = i + 1;
    }
    return gd_tick[0];
}

// ENV blacklist of actor a on BASE (bt 0) or pathUSD (bt 1), restricted
// when on, then CELLS.
fn gd_open_bl(bt: u64, a: u64, on: u64) -> u64 {
    gd_name(lv_rqw(0), 233, 9);
    lv_wcopy(lv_arg(0), gd_addr(6 - bt));
    lv_wcopy(lv_arg(1), gd_addr(a));
    lv_wsmall(lv_arg(2), on);
    if gd_env(lv_arg(0), lv_arg(1), lv_arg(2)) == 0 {
        gd_bl[bt * 8 + a] = on;
    }
    return 0;
}

// One opening op k by actor s: places of amount (max_u128 when big is 1,
// slot GD_A when 2) at offset
// tick t (flip tick f), swaps of amount against the head order with no
// limit, cancels of order key id; then WITNESS, EXTERNS2, OP, CELLS.
fn gd_open_op(k: u64, s: u64, big: u64, amount: u64, t: u64, f: u64, id: u64) -> u64 {
    let op = gd_op[k];
    gd_clear_args();
    if k == 6 {
        lv_wcopy(lv_arg(0), gd_addr(s));
        lv_wsmall(lv_arg(1), id);
    } else if k == 7 {
        lv_wsmall(lv_arg(0), id);
    } else {
        lv_wcopy(lv_arg(0), gd_addr(s));
        if big == 2 {
            lv_wslot(lv_arg(1), GD_A);
        } else if big {
            store64(lv_arg(1), U64_MAX);
            store64(lv_arg(1) + 8, U64_MAX);
        } else {
            lv_wsmall(lv_arg(1), amount);
        }
        if k >= 10 {
            if big == 2 {
                lv_wslot(lv_arg(3), GD_A);
            } else {
                lv_wsmall(lv_arg(3), amount);
            }
            lv_wzero(lv_arg(1));
            if k == 11 {
                lv_max(LV_X);
                lv_wslot(lv_arg(4), LV_X);
            }
        } else {
            lv_wcopy(lv_arg(2), gd_id(gd_tick_v(t)));
            if k == 4 || k == 5 {
                lv_wcopy(lv_arg(3), gd_id(gd_tick_v(f)));
            }
        }
    }
    if k != 2 && k != 4 {
        lv_witness(op);
    }
    lv_externs2(op, 1);
    lv_op(op, 0);
    lv_cells();
    return 0;
}

// The opening, steps 0..GD_OPEN - 1, so the gate's first ops reach checks a
// draw rarely does: bids of max_u128 base by actor 1 while BASE's policy
// blocks it, at tick 10 (the quote overflows u128: InsufficientBalance ahead
// of the policy) and at tick 0 (the quote is exactly max_u128: PolicyForbids),
// as place_bid and place_flip_bid; a flip bid whose flip tick is misaligned
// but above its tick; a flip bid creating the book; then two bids and two
// asks each partly filled down to 1 base left, cancelled by the maker or,
// once the maker's policy blocks it, as stale (order keys 0..3); last, actor
// 0 sells into and buys from orders of 3.5e9 base more than its wallet
// holds (InsufficientBalance on the swap's own pull).
fn gd_open(step: u64) -> u64 {
    let m = GD_MIN;
    if step == 0 || step == 5 {
        return gd_open_bl(0, 1, step == 0);
    }
    if step >= 1 && step <= 4 {
        let t = 32778;
        if step == 2 || step == 4 {
            t = 32768;
        }
        let k = 3;
        if step >= 3 {
            k = 5;
        }
        return gd_open_op(k, 1, 1, 0, t, t, 0);
    }
    if step == 6 {
        return gd_open_op(5, 0, 0, m, 30778, 32763, 0);
    }
    if step == 7 {
        return gd_open_op(5, 0, 0, m, 32768, 32778, 0);
    }
    if step == 8 || step == 11 {
        return gd_open_op(10, 2, 0, m - 1, 0, 0, 0);
    }
    if step == 9 {
        return gd_open_op(6, 0, 0, 0, 0, 0, 0);
    }
    if step == 10 {
        return gd_open_op(3, 0, 0, m, 32768, 0, 0);
    }
    if step == 12 || step == 14 {
        return gd_open_bl(1, 0, step == 12);
    }
    if step == 13 {
        return gd_open_op(7, 0, 0, 0, 0, 0, 1);
    }
    if step == 15 || step == 18 {
        return gd_open_op(2, 3, 0, m, 32768, 0, 0);
    }
    if step == 16 || step == 19 {
        return gd_open_op(11, 2, 0, m - 1, 0, 0, 0);
    }
    if step == 17 {
        return gd_open_op(6, 3, 0, 0, 0, 0, 2);
    }
    if step == 20 || step == 22 {
        return gd_open_bl(0, 3, step == 20);
    }
    if step == 21 {
        return gd_open_op(7, 0, 0, 0, 0, 0, 3);
    }
    if step == 23 {
        return gd_open_op(3, 3, 0, 3500000000, 32768, 0, 0);
    }
    if step == 25 {
        return gd_open_op(2, 3, 0, 3500000000, 32768, 0, 0);
    }
    if step == 24 {
        return gd_open_op(10, 0, 0, 3000000000, 0, 0, 0);
    }
    return gd_open_op(11, 0, 0, 3000000000, 0, 0, 0);
}

// ENV genesis (bt 2) or ENV whale of BASE (bt 0) or pathUSD (bt 1) to actor
// a, sweeping every actor's wallet to it, then CELLS.
fn gd_open_env(bt: u64, a: u64) -> u64 {
    let tw = lv_arg(7);
    if bt == 2 {
        gd_name(lv_rqw(0), 221, 7);
        lv_wzero(tw);
        gd_env(tw, tw, tw);
        return gd_reset();
    }
    gd_name(lv_rqw(0), 289, 5);
    lv_wcopy(lv_arg(0), gd_addr(6 - bt));
    lv_wcopy(lv_arg(1), gd_addr(a));
    lv_wsmall(lv_arg(2), 1);
    return gd_env(lv_arg(0), lv_arg(1), lv_arg(2));
}

// Slot GD_A = max_u128 less the DEX's holdings of BASE (bt 0: base_bal_total
// + ask_total) or pathUSD (bt 1: quote_bal_total + bid_total), plus actor
// a's internal balance of it: after ENV whale to a, all a holds of the token.
fn gd_room(bt: u64, a: u64) -> u64 {
    let sb = gd_st_bb;
    let st = gd_st_bbt;
    let se = gd_st_at;
    if bt == 1 {
        sb = gd_st_qb;
        st = gd_st_qbt;
        se = gd_st_bt;
    }
    u_set(GD_A, U64_MAX, U64_MAX, 0, 0);
    lv_get(GD_B, st, lv_zww(), lv_zww());
    u_sub(GD_A, GD_A, GD_B);
    lv_get(GD_B, se, lv_zww(), lv_zww());
    u_sub(GD_A, GD_A, GD_B);
    lv_get(GD_B, sb, gd_addr(a), lv_zww());
    u_add(GD_A, GD_A, GD_B);
    return 0;
}

// Seed 2's second opening, steps GD_OPEN..GD_OPEN + GD_WN - 1: the u128
// cap of the wallet pulls. Each part starts from ENV genesis, gives its
// makers internal balances (an order of GD_MIN placed and cancelled), then
// ENV whale fills a token's supply to u128::MAX and sweeps it to one actor,
// whose next op pulls its whole wallet, so the pull is exactly max_u128
// less the DEX's holdings, with its internal balance taken first: a bid by
// pathUSD's whale, BASE's whale selling into it; a flip ask by BASE's whale,
// pathUSD's whale buying part of it; a flip bid and an ask.
fn gd_whale(j: u64) -> u64 {
    let m = GD_MIN;
    if j == 0 || j == 9 || j == 20 || j == 29 {
        return gd_open_env(2, 0);
    }
    // Part A: id 0 bid of 2, id 1 ask of 1, both cancelled; id 2 the whale bid.
    if j == 1 {
        return gd_open_op(3, 2, 0, m, 32768, 0, 0);
    }
    if j == 2 {
        return gd_open_op(6, 2, 0, 0, 0, 0, 0);
    }
    if j == 3 {
        return gd_open_op(2, 1, 0, m, 32768, 0, 0);
    }
    if j == 4 {
        return gd_open_op(6, 1, 0, 0, 0, 0, 1);
    }
    if j == 5 {
        return gd_open_env(1, 2);
    }
    if j == 6 {
        gd_room(1, 2);
        return gd_open_op(3, 2, 2, 0, 32768, 0, 0);
    }
    if j == 7 {
        return gd_open_env(0, 1);
    }
    if j == 8 {
        gd_room(0, 1);
        return gd_open_op(10, 1, 2, 0, 0, 0, 0);
    }
    // Part B: ids 0..2 cancelled (an ask of 3, bids of 0 and 1); id 3 the
    // whale's flip ask.
    if j == 10 {
        return gd_open_op(2, 3, 0, m, 32768, 0, 0);
    }
    if j == 11 {
        return gd_open_op(6, 3, 0, 0, 0, 0, 0);
    }
    if j == 12 {
        return gd_open_op(3, 0, 0, m, 32768, 0, 0);
    }
    if j == 13 {
        return gd_open_op(6, 0, 0, 0, 0, 0, 1);
    }
    if j == 14 {
        return gd_open_op(3, 1, 0, m, 32768, 0, 0);
    }
    if j == 15 {
        return gd_open_op(6, 1, 0, 0, 0, 0, 2);
    }
    if j == 16 {
        return gd_open_env(0, 3);
    }
    if j == 17 {
        gd_room(0, 3);
        return gd_open_op(4, 3, 2, 0, 32768, 30778, 0);
    }
    if j == 18 {
        return gd_open_env(1, 0);
    }
    if j == 19 {
        gd_room(1, 0);
        return gd_open_op(11, 0, 2, 0, 0, 0, 0);
    }
    // Part C: id 0 bid of 1, id 1 ask of 0, cancelled; id 2 the flip bid,
    // id 3 the ask.
    if j == 21 {
        return gd_open_op(3, 1, 0, m, 32768, 0, 0);
    }
    if j == 22 {
        return gd_open_op(6, 1, 0, 0, 0, 0, 0);
    }
    if j == 23 {
        return gd_open_op(2, 0, 0, m, 32778, 0, 0);
    }
    if j == 24 {
        return gd_open_op(6, 0, 0, 0, 0, 0, 1);
    }
    if j == 25 {
        return gd_open_env(1, 1);
    }
    if j == 26 {
        gd_room(1, 1);
        return gd_open_op(5, 1, 2, 0, 32768, 32778, 0);
    }
    if j == 27 {
        return gd_open_env(0, 0);
    }
    gd_room(0, 0);
    return gd_open_op(2, 0, 2, 0, 32778, 0, 0);
}

fn gen_stablecoin_dex_step(step: u64) -> u64 {
    if step < GD_OPEN {
        return gd_open(step);
    }
    if gd_seed == 2 && step < GD_OPEN + GD_WN {
        return gd_whale(step - GD_OPEN);
    }
    let tw = lv_arg(7);
    if gd_cell(gd_st_seq, lv_zww(), lv_zww()) >= GD_CAP {
        gd_name(lv_rqw(0), 221, 7);
        lv_wzero(tw);
        gd_env(tw, tw, tw);
        gd_reset();
    }
    let pt = lv_below(2);
    if pt > 1 {
        lv_die(2);
        return 0;
    }
    if (gd_pz[pt] && lv_below(8) == 0) || (!gd_pz[pt] && lv_below(120) == 0) {
        gd_name(lv_rqw(0), 228, 5);
        lv_wcopy(lv_arg(0), gd_addr(6 - pt));
        lv_wsmall(lv_arg(1), !gd_pz[pt]);
        lv_wzero(lv_arg(2));
        if gd_env(lv_arg(0), lv_arg(1), lv_arg(2)) == 0 {
            gd_pz[pt] = !gd_pz[pt];
        }
    }
    if lv_below(40) == 0 {
        let a = lv_below(lv_na);
        if lv_below(10) == 0 {
            a = 4;
        }
        let bt = lv_below(2);
        if bt > 1 || a >= 16 {
            lv_die(2);
            return 0;
        }
        let j = bt * 8 + a;
        if j >= 16 {
            lv_die(2);
            return 0;
        }
        gd_name(lv_rqw(0), 233, 9);
        lv_wcopy(lv_arg(0), gd_addr(6 - bt));
        lv_wcopy(lv_arg(1), gd_addr(a));
        lv_wsmall(lv_arg(2), !gd_bl[j]);
        if gd_env(lv_arg(0), lv_arg(1), lv_arg(2)) == 0 {
            gd_bl[j] = !gd_bl[j];
        }
    }
    let total = 0;
    let i = 0;
    while i < GD_NOPS fuel GD_NOPS {
        total = lv_add(total, gd_wt[i]);
        i = i + 1;
    }
    let x = lv_below(total);
    let k = 0;
    while k < GD_NOPS fuel GD_NOPS {
        let wt = gd_wt[k];
        if x < wt {
            break;
        }
        x = x - wt;
        k = k + 1;
    }
    if k >= GD_NOPS {
        lv_die(2);
        return 0;
    }
    let op = gd_op[k];
    let s = lv_below(lv_na);
    let wit = 0;
    gd_clear_args();
    if k == 0 {
        // create_pair(base, book W): never pathUSD (its quote is 0).
        let r = lv_below(8);
        let b = 6;
        if r == 4 || r == 5 {
            b = 7;
        } else if r == 6 {
            b = 8;
        } else if r == 7 {
            b = lv_below(lv_na);
        }
        lv_wcopy(lv_arg(0), gd_addr(b));
        wit = 1;
    } else if k == 1 {
        // set_book_index(index)
        if lv_below(8) == 0 {
            if lv_npol == 0 {
                lv_die(2);
                return 0;
            }
            lv_wcopy(lv_arg(0), gd_id(lv_npol - 1));
        } else {
            let bk = gd_cell(gd_st_bk, lv_zww(), lv_zww());
            if bk > U64_MAX - 2 {
                lv_die(2);
                return 0;
            }
            lv_wsmall(lv_arg(0), lv_below(bk + 2));
        }
    } else if k >= 2 && k <= 5 {
        // place_*(sender, amount, tick[, flip_tick][, quote_amount W])
        lv_wcopy(lv_arg(0), gd_addr(s));
        gd_amount(lv_arg(1));
        let t = gd_tick_id();
        lv_wcopy(lv_arg(2), gd_id(t));
        if k == 4 || k == 5 {
            gd_flip(lv_arg(3), t, k == 5);
        }
        wit = k == 3 || k == 5;
    } else if k == 6 || k == 7 {
        // cancel(sender, id, refund W) / cancel_stale_order(id, maker W, refund W)
        gd_scan();
        let id = lv_below(GD_CAP + 2);
        let m = s;
        if lv_below(10) == 0 {
            if lv_npol == 0 {
                lv_die(2);
                return 0;
            }
            id = lv_npol - 1;
        } else if gd_nlive > 0 && lv_below(4) != 0 {
            let j = lv_below(gd_nlive);
            if j >= LV_MAX_U {
                lv_die(2);
                return 0;
            }
            id = gd_live[j];
            if lv_below(4) != 0 {
                m = gd_maker[j];
            }
        }
        if k == 6 {
            lv_wcopy(lv_arg(0), gd_addr(m));
            lv_wcopy(lv_arg(1), gd_id(id));
        } else {
            lv_wcopy(lv_arg(0), gd_id(id));
        }
        wit = 1;
    } else if k == 8 {
        lv_wcopy(lv_arg(0), gd_addr(s));
        gd_withdraw(lv_arg(1), gd_st_bb, s);
    } else if k == 9 {
        lv_wcopy(lv_arg(0), gd_addr(s));
        gd_withdraw(lv_arg(1), gd_st_qb, s);
    } else {
        // swap_exact_in_bid(sender, maker W, id W, amount_in, min_out, quote_out W)
        // swap_exact_out_ask(sender, maker W, id W, amount_out, max_in, amount_in W)
        lv_wcopy(lv_arg(0), gd_addr(s));
        lv_witness(op);
        let rs = gd_st_bid;
        if k == 11 {
            rs = gd_st_ask;
        }
        let rem = gd_cell(rs, lv_arg(2), lv_zww());
        let r = lv_below(8);
        let a = lv_add(GD_MIN, lv_below(100000000));
        if rem > 0 && rem < U64_MAX {
            if r == 0 {
                a = rem;
            } else if r == 1 {
                a = lv_add(rem + 1, lv_below(1000));
            } else if r == 2 {
                a = 0;
            } else if rem > 1 {
                a = 1 + lv_below(rem - 1);
            }
        }
        lv_wsmall(lv_arg(3), a);
        lv_witness(op);
        let p = gd_low(lv_arg(5));
        let r2 = lv_below(6);
        if k == 10 {
            // min_out
            if r2 == 0 && p < U64_MAX {
                lv_wsmall(lv_arg(4), p + 1);
            } else if r2 == 1 {
                lv_wsmall(lv_arg(4), p);
            }
        } else {
            // max_in
            if r2 == 0 && p > 0 && p < U64_MAX {
                lv_wsmall(lv_arg(4), p - 1);
            } else if r2 == 1 {
                lv_wsmall(lv_arg(4), p);
            } else {
                store64(lv_arg(4), U64_MAX);
                store64(lv_arg(4) + 8, U64_MAX);
            }
        }
        // The final WITNESS carries the bound the OP runs with.
        wit = 1;
    }
    if wit {
        lv_witness(op);
    }
    lv_externs2(op, 1);
    lv_op(op, 0);
    lv_cells();
    return 0;
}
