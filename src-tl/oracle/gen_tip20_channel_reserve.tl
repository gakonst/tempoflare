// tip20_channel_reserve's generator for the live driver (oracle/live.tl's
// interface). examples/precompiles/tip20_channel_reserve.tl against
// TIP20ChannelReserve (oracle/src/precompiles/tip20_channel_reserve.rs).
// After NEW and UNIVERSE: CELLS (genesis), TIME (T0 + seed % 4096); then
// the opening (steps 0..GCR_OPEN - 1, the checks a draw rarely reaches): at
// block time 1, channel 0 opens with a deposit of 1, its close request is
// stamped 1, a zero top-up clears it, it is stamped 1 again, a withdraw at
// time 1 is not ready and one at 901 refunds the 1; back at T0, channel 4
// opens and takes a top-up of 2^96 - 1 (DepositOverflow) and one of all its
// payer's balance. At step GCR_CAP_STEP K1 is minted exactly what is left
// under the token's u128 supply cap (the pause lifted first). Then per step
//   - [TIME: the clock moves 0..60 s one step in three, jumps 900..1000 s
//     (the close grace period) one in 25, and one in 600 jumps past 2^32 s,
//     where request_close saturates; a withdraw after a close request moves
//     it to 900 s past the request (899 one time in four) when that is
//     ahead];
//   - rare ENV edits, each followed by CELLS: newtx (1 in 15: transient
//     opened_this_tx clears, so closed ids can reopen), pause (1 in 150
//     while unpaused; unpause 1 in 8 while paused), blacklist / rblock (1 in
//     50 each, adding a quarter of the time: the token's TIP-403 blacklist,
//     the receive policies' sender blacklist; an actor or the reserve),
//     context (1 in 60: an actor's opens find no context hash a quarter of
//     the time, else find it again), credits (1 in 150: an actor's channel storage credits at 0, 1,
//     2 or 2^32), retire (1 in 800: K2, the signer of the v2 channels,
//     becomes a retired root);
//   - an op drawn by weight (mint 3, open 6, settle 5, top_up 3,
//     request_close 3, close 4, withdraw 3; an op on an open channel with
//     none open is mostly an open) on a channel that mostly is in the state
//     the op needs (open, or closed, not opened in this transaction and by
//     the last extern verdicts openable: signer active, context seeded, path
//     authorized), by
//     its payer, payee or operator mostly, with
//     amounts at the edges (zero, all, the whole headroom, one past the escrow, the headroom or
//     the balance, 2^96 - 1 or past it); a settle or close is preceded one time in
//     five by ENV voucher (a voucher signed by another key or malformed) and
//     a close one time in four by a voucher whose cumulative amount is below
//     or above the capture. EXTERNS2 (with the op's words: the voucher
//     verdicts), OP, CELLS.
// UNIVERSE (tip20_channel_reserve.rs): actors 0..3, zero (4), the token
// (5), the reserve (6), the guard (7), K1 (8), K2 (9); the bytes32 words
// are the channel ids, channel i with payer actor i / 4 and its other fields
// by variant i % 4 (gcr_payee, gcr_oper, gcr_signer: the shim's descriptor()).

const GCR_NOPS = 7;
const GCR_MSG_LEN = 262;
const GCR_OPEN = 9;
const GCR_CAP_STEP = 360;

var gcr_msgs: [u8; GCR_MSG_LEN] = "mintopensettletop_uprequest_closeclosewithdrawch_opensettledescrowheadroombalancenewtxpauseblacklistrblockcontextcreditsretirevoucherclose_requested_atopened_this_txsigner_retiredopen_context_unsettransfer_forbiddenreceive_blockedinvalid_payeeheldreserve_balance";
var gcr_op: [u64; GCR_NOPS];
var gcr_wt: [u64; GCR_NOPS];
var gcr_st_open: u64;
var gcr_st_set: u64;
var gcr_st_esc: u64;
var gcr_st_head: u64;
var gcr_st_bal: u64;
var gcr_st_cra: u64;
var gcr_st_otx: u64;
var gcr_st_ret: u64;
var gcr_st_unset: u64;
var gcr_st_tf: u64;
var gcr_st_rb: u64;
var gcr_st_ip: u64;
var gcr_cand: [u64; LV_MAX_U];
var gcr_paused: u64;
var gcr_st_held: u64;
var gcr_st_rbal: u64;
var gcr_ts0: u64;

// gcr_cand[lv_below(n)]: one of its first n entries (n <= LV_MAX_U).
fn gcr_cand_draw(n: u64) -> u64 {
    let x = lv_below(n);
    if x >= LV_MAX_U {
        lv_die(2);
        return 0;
    }
    return gcr_cand[x];
}

@span(w, 32) @pre(n <= 32 && o <= GCR_MSG_LEN) fn gcr_name(w: u64, o: u64, n: u64) -> u64 {
    lv_wzero(w);
    let i = 0;
    while i < n && i < 32 fuel 32 {
        let j = o + i;
        if j >= GCR_MSG_LEN {
            // past the end of gcr_msgs: the old index trapped here
            lv_die(2);
            return 0;
        }
        store8(w + i, gcr_msgs[j]);
        i = i + 1;
    }
    return 0;
}

fn gen_tip20_channel_reserve_init() -> u64 {
    gcr_name(lv_rqw(0), 0, 4);
    gcr_op[0] = lv_need_op_w(lv_rqw(0));
    gcr_wt[0] = 3;
    gcr_name(lv_rqw(0), 4, 4);
    gcr_op[1] = lv_need_op_w(lv_rqw(0));
    gcr_wt[1] = 6;
    gcr_name(lv_rqw(0), 8, 6);
    gcr_op[2] = lv_need_op_w(lv_rqw(0));
    gcr_wt[2] = 5;
    gcr_name(lv_rqw(0), 14, 6);
    gcr_op[3] = lv_need_op_w(lv_rqw(0));
    gcr_wt[3] = 3;
    gcr_name(lv_rqw(0), 20, 13);
    gcr_op[4] = lv_need_op_w(lv_rqw(0));
    gcr_wt[4] = 3;
    gcr_name(lv_rqw(0), 33, 5);
    gcr_op[5] = lv_need_op_w(lv_rqw(0));
    gcr_wt[5] = 4;
    gcr_name(lv_rqw(0), 38, 8);
    gcr_op[6] = lv_need_op_w(lv_rqw(0));
    gcr_wt[6] = 3;
    gcr_name(lv_rqw(0), 46, 7);
    gcr_st_open = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 53, 7);
    gcr_st_set = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 60, 6);
    gcr_st_esc = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 66, 8);
    gcr_st_head = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 74, 7);
    gcr_st_bal = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 133, 18);
    gcr_st_cra = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 151, 14);
    gcr_st_otx = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 165, 14);
    gcr_st_ret = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 179, 18);
    gcr_st_unset = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 197, 18);
    gcr_st_tf = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 215, 15);
    gcr_st_rb = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 230, 13);
    gcr_st_ip = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 243, 4);
    gcr_st_held = lv_need_state_w(lv_rqw(0));
    gcr_name(lv_rqw(0), 247, 15);
    gcr_st_rbal = lv_need_state_w(lv_rqw(0));
    return 0;
}

fn gen_tip20_channel_reserve_start(seed: u64) -> u64 {
    gcr_paused = 0;
    lv_ask(T_CELLS, lv_list());
    lv_ts = LV_T0 + seed % 4096;
    gcr_ts0 = lv_ts;
    lv_time();
    return 0;
}

fn gcr_addr(i: u64) -> u64 {
    return lv_addrw(i);
}

fn gcr_ch(i: u64) -> u64 {
    return lv_b32w(i);
}

// Channel i's descriptor fields, as universe address indexes.
fn gcr_payee(i: u64) -> u64 {
    let p = i / 4;
    let v = i % 4;
    if v == 0 || v == 2 {
        return (p + 1) % 4;
    }
    if v == 1 {
        return (p + 2) % 4;
    }
    if p == 0 {
        return 4;
    }
    if p == 1 {
        return 5;
    }
    if p == 2 {
        return 7;
    }
    return 3;
}

fn gcr_oper(i: u64) -> u64 {
    let p = i / 4;
    let v = i % 4;
    if v == 0 {
        return 4;
    }
    if v == 3 {
        return (p + 1) % 4;
    }
    return (p + 3) % 4;
}

fn gcr_signer(i: u64) -> u64 {
    let v = i % 4;
    if v == 1 {
        return 8;
    }
    if v == 2 {
        return 9;
    }
    return 4;
}

// Whether channel i is open (tl's ch_open, the reference's after CELLS).
fn gcr_is_open(i: u64) -> u64 {
    lv_get(LV_X, gcr_st_open, gcr_ch(i), lv_zww());
    return !u_is_zero(LV_X);
}

// Whether extern state s at (address index a, address index b) is set
// (the tl side holds the last EXTERNS2's verdicts).
fn gcr_ext(s: u64, a: u64, b: u64) -> u64 {
    if b == NIL {
        lv_get(LV_X, s, gcr_addr(a), lv_zww());
    } else {
        lv_get(LV_X, s, gcr_addr(a), gcr_addr(b));
    }
    return !u_is_zero(LV_X);
}

// Whether channel i can be opened: closed, not opened in this transaction,
// and by the last verdicts its payee valid, its signer active, its payer's
// context seeded and the payment path authorized.
fn gcr_openable(i: u64) -> u64 {
    if gcr_is_open(i) {
        return 0;
    }
    lv_get(LV_X, gcr_st_otx, gcr_ch(i), lv_zww());
    if !u_is_zero(LV_X) {
        return 0;
    }
    let p = i / 4;
    let s = gcr_signer(i);
    if s == 4 {
        s = p;
    }
    if gcr_ext(gcr_st_ret, p, s) || gcr_ext(gcr_st_unset, p, NIL) || gcr_ext(gcr_st_ip, gcr_payee(i), gcr_oper(i)) {
        return 0;
    }
    return !gcr_ext(gcr_st_tf, p, gcr_payee(i)) && !gcr_ext(gcr_st_rb, p, gcr_payee(i));
}

// The channels open (want = 1) or openable (want = 0) into gcr_cand; their
// count.
fn gcr_cands(want: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < lv_nb32 && i < LV_MAX_U fuel LV_MAX_U {
        let ok = 0;
        if want {
            ok = gcr_is_open(i);
        } else {
            ok = gcr_openable(i);
        }
        if ok {
            if n < LV_MAX_U {
                gcr_cand[n] = i;
                n = n + 1;
            }
        }
        i = i + 1;
    }
    return n;
}

// A channel: mostly one of the candidates of want, else any.
fn gcr_draw(want: u64) -> u64 {
    let n = gcr_cands(want);
    if n > 0 && lv_below(10) != 0 {
        return gcr_cand_draw(n);
    }
    return lv_below(lv_nb32);
}

// Slot LV_SUP = 2^96 - 1, LV_ONE = 1.
fn gcr_consts() -> u64 {
    u_set(LV_SUP, U64_MAX, 4294967295, 0, 0);
    u_set(LV_ONE, 1, 0, 0, 0);
    return 0;
}

// Slot d = slot a / k, 0 < k < 2^32 (interp.tl's u_div64 for these k):
// long division by 32-bit halves from the top limb (d may be a).
@pre(d < U_POOL && a < U_POOL) fn gcr_div(d: u64, a: u64, k: u64) -> u64 {
    if k == 0 || k > 4294967295 {
        // unreachable: gcr_part divides by 2..21
        lv_die(2);
        return 0;
    }
    let rem = 0;
    let i = 4;
    while i > 0 fuel 4 {
        i = i - 1;
        let x = limb[a * 4 + i];
        let hi = (rem << 32) | (x >> 32);
        let qh = hi / k;
        rem = hi % k;
        let lo = (rem << 32) | (x & 4294967295);
        let ql = lo / k;
        rem = lo % k;
        // qh, ql < 2^32: rem < k < 2^32 before each step
        limb[d * 4 + i] = ((qh & 4294967295) << 32) | (ql & 4294967295);
    }
    return 0;
}

// Slot d = a part of slot a: a / (2 + k), at least 1 when a > 0.
fn gcr_part(d: u64, a: u64) -> u64 {
    gcr_div(d, a, wadd(2, lv_below(20)));
    if u_is_zero(d) && !u_is_zero(a) {
        u_set(d, 1, 0, 0, 0);
    }
    return 0;
}

// ENV kind (gcr_msgs[o..o + n]) with words a (an address index or NIL for
// the small value av), b, c, then CELLS.
fn gcr_env(o: u64, n: u64, a: u64, av: u64, b: u64, c: u64) -> u64 {
    gcr_name(lv_rqw(0), o, n);
    if a == NIL {
        lv_wsmall(lv_rqw(1), av);
    } else {
        lv_wcopy(lv_rqw(1), gcr_addr(a));
    }
    lv_wsmall(lv_rqw(2), b);
    lv_wsmall(lv_rqw(3), c);
    lv_env4();
    lv_cells();
    return 0;
}

// An actor or the reserve.
fn gcr_party() -> u64 {
    if lv_below(5) == 0 {
        return 6;
    }
    return lv_below(lv_na);
}

// settle / close sender: the payee, the operator, the payer or anyone.
fn gcr_claimer(c: u64) -> u64 {
    let r = lv_below(8);
    if r < 4 {
        return gcr_payee(c);
    }
    if r < 6 {
        return gcr_oper(c);
    }
    if r == 6 {
        return c / 4;
    }
    return lv_below(lv_naddr);
}

// top_up / request_close / withdraw sender: mostly the payer.
fn gcr_payer_or_not(c: u64) -> u64 {
    if lv_below(6) != 0 {
        return c / 4;
    }
    return lv_below(lv_na);
}

fn gcr_clear_args() -> u64 {
    let j = 0;
    while j < 8 fuel 8 {
        lv_wzero(lv_arg(j));
        j = j + 1;
    }
    return 0;
}

// EXTERNS2, OP k with lv_args, CELLS.
fn gcr_run(k: u64) -> u64 {
    lv_externs2(gcr_op[k], 1);
    lv_op(gcr_op[k], 0);
    lv_cells();
    return 0;
}

// Op k (top_up 3, request_close 4, withdraw 6) on channel c by its payer;
// a top-up of the amount in slot LV_CAP.
fn gcr_by_payer(k: u64, c: u64) -> u64 {
    gcr_clear_args();
    let p = c / 4;
    lv_wcopy(lv_arg(0), gcr_addr(p));
    lv_wcopy(lv_arg(1), gcr_addr(p));
    if k == 3 {
        lv_wcopy(lv_arg(2), gcr_addr(gcr_payee(c)));
        lv_wcopy(lv_arg(3), gcr_addr(gcr_signer(c)));
        lv_wcopy(lv_arg(4), gcr_ch(c));
        lv_wslot(lv_arg(5), LV_CAP);
    } else {
        lv_wcopy(lv_arg(2), gcr_ch(c));
    }
    return gcr_run(k);
}

// open of channel c (a v0 channel: no operator, no signer) by its payer,
// with the deposit in slot LV_CAP.
fn gcr_open_v0(c: u64) -> u64 {
    gcr_clear_args();
    lv_wcopy(lv_arg(0), gcr_addr(c / 4));
    lv_wcopy(lv_arg(1), gcr_addr(gcr_payee(c)));
    lv_wcopy(lv_arg(2), gcr_addr(gcr_oper(c)));
    lv_wcopy(lv_arg(3), gcr_addr(gcr_signer(c)));
    lv_wcopy(lv_arg(4), gcr_ch(c));
    lv_wslot(lv_arg(5), LV_CAP);
    return gcr_run(1);
}

// The opening's step (see the header).
fn gcr_opening(step: u64) -> u64 {
    if step == 0 {
        lv_ts = 1;
        lv_time();
        u_set(LV_CAP, 1, 0, 0, 0);
        return gcr_open_v0(0);
    }
    if step == 1 || step == 3 {
        return gcr_by_payer(4, 0);
    }
    if step == 2 {
        u_zero(LV_CAP);
        return gcr_by_payer(3, 0);
    }
    if step == 4 {
        return gcr_by_payer(6, 0);
    }
    if step == 5 {
        lv_ts = 901;
        lv_time();
        return gcr_by_payer(6, 0);
    }
    if step == 6 {
        lv_ts = gcr_ts0;
        lv_time();
        u_set(LV_CAP, 1000000, 0, 0, 0);
        return gcr_open_v0(4);
    }
    if step == 7 {
        u_copy(LV_CAP, LV_SUP);
        return gcr_by_payer(3, 4);
    }
    lv_get(LV_CAP, gcr_st_bal, gcr_addr(1), lv_zww());
    return gcr_by_payer(3, 4);
}

// mint(K1, max_u128 - held - reserve_balance): the supply reaches the cap.
fn gcr_mint_cap() -> u64 {
    if gcr_paused {
        gcr_paused = 0;
        gcr_env(86, 5, NIL, 0, 0, 0);
    }
    gcr_clear_args();
    lv_wcopy(lv_arg(0), gcr_addr(8));
    u_set(LV_CAP, U64_MAX, U64_MAX, 0, 0);
    lv_get(LV_X, gcr_st_held, lv_zww(), lv_zww());
    u_sub(LV_CAP, LV_CAP, LV_X);
    lv_get(LV_X, gcr_st_rbal, lv_zww(), lv_zww());
    u_sub(LV_CAP, LV_CAP, LV_X);
    lv_wslot(lv_arg(1), LV_CAP);
    return gcr_run(0);
}

fn gen_tip20_channel_reserve_step(step: u64) -> u64 {
    gcr_consts();
    if step < GCR_OPEN {
        return gcr_opening(step);
    }
    if step == GCR_CAP_STEP {
        return gcr_mint_cap();
    }
    let ts = lv_ts;
    if lv_below(3) == 0 {
        lv_ts = wadd(lv_ts, lv_below(61));
    }
    if lv_below(25) == 0 {
        lv_ts = wadd(lv_ts, wadd(900, lv_below(101)));
    }
    if lv_below(600) == 0 && lv_ts < 4294967296 {
        lv_ts = wadd(4294967296 - 400, lv_below(800));
    }
    if lv_ts != ts {
        lv_time();
    }
    if lv_below(15) == 0 {
        gcr_env(81, 5, NIL, 0, 0, 0);
    }
    if (gcr_paused && lv_below(8) == 0) || (!gcr_paused && lv_below(150) == 0) {
        gcr_paused = !gcr_paused;
        gcr_env(86, 5, NIL, 0, gcr_paused, 0);
    }
    if lv_below(50) == 0 {
        gcr_env(91, 9, gcr_party(), 0, lv_below(4) == 0, 0);
    }
    if lv_below(50) == 0 {
        gcr_env(100, 6, gcr_party(), 0, lv_below(4) == 0, 0);
    }
    if lv_below(60) == 0 {
        gcr_env(106, 7, lv_below(lv_na), 0, lv_below(4) == 0, 0);
    }
    if lv_below(150) == 0 {
        let r = lv_below(4);
        let v = r;
        if r == 3 {
            v = 4294967296;
        }
        gcr_env(113, 7, lv_below(lv_na), 0, v, 0);
    }
    if lv_below(800) == 0 {
        gcr_env(120, 6, 9, 0, 0, 0);
    }
    let total = 0;
    let i = 0;
    while i < GCR_NOPS fuel GCR_NOPS {
        total = wadd(total, gcr_wt[i]);
        i = i + 1;
    }
    let x = lv_below(total);
    let k = 0;
    while k < GCR_NOPS fuel GCR_NOPS {
        if x < gcr_wt[k] {
            break;
        }
        x = wsub(x, gcr_wt[k]);
        k = k + 1;
    }
    if k >= GCR_NOPS {
        // unreachable: the draw is below the weights' total
        lv_die(2);
        return 0;
    }
    // Ops on open channels with none open open one instead, mostly.
    if k >= 2 && gcr_cands(1) == 0 && lv_below(8) != 0 {
        k = 1;
    }
    gcr_clear_args();
    if k == 0 {
        // mint(to, amount): mostly an actor; zero, the token, the guard, K1.
        let r = lv_below(10);
        let to = lv_below(lv_na);
        if r == 0 {
            to = 4;
        } else if r == 1 {
            to = 5;
        } else if r == 2 {
            to = 7;
        } else if r == 3 {
            to = 8;
        }
        lv_wcopy(lv_arg(0), gcr_addr(to));
        let a = lv_below(10);
        if a == 0 {
            u_zero(LV_X);
        } else if a == 1 {
            u_set(LV_X, U64_MAX, U64_MAX, 0, 0);
        } else if a == 2 {
            u_set(LV_X, 0, 4294967296, 0, 0);
        } else if a == 3 {
            u_set(LV_X, lv_next(), wadd(1, lv_below(1000)), 0, 0);
        } else {
            u_set(LV_X, wadd(1, lv_below(1000000000000)), 0, 0, 0);
        }
        lv_wslot(lv_arg(1), LV_X);
        lv_externs2(gcr_op[0], 1);
        lv_op(gcr_op[0], 0);
        lv_cells();
        return 0;
    }
    let c = 0;
    if k == 1 {
        c = gcr_draw(0);
    } else {
        c = gcr_draw(1);
    }
    let payer = c / 4;
    lv_get(LV_R0, gcr_st_set, gcr_ch(c), lv_zww());
    lv_get(LV_R1, gcr_st_esc, gcr_ch(c), lv_zww());
    if k == 1 {
        // open(sender = payer, payee, operator, signer, channel, deposit)
        lv_wcopy(lv_arg(0), gcr_addr(payer));
        lv_wcopy(lv_arg(1), gcr_addr(gcr_payee(c)));
        lv_wcopy(lv_arg(2), gcr_addr(gcr_oper(c)));
        lv_wcopy(lv_arg(3), gcr_addr(gcr_signer(c)));
        lv_wcopy(lv_arg(4), gcr_ch(c));
        lv_get(LV_X, gcr_st_bal, gcr_addr(payer), lv_zww());
        let r = lv_below(12);
        if r == 0 {
            u_zero(LV_CAP);
        } else if r == 1 {
            u_add(LV_CAP, LV_X, LV_ONE);
        } else if r == 2 {
            u_add(LV_CAP, LV_SUP, LV_ONE);
        } else if r == 3 {
            u_copy(LV_CAP, LV_X);
        } else if r == 4 {
            u_copy(LV_CAP, LV_SUP);
        } else {
            gcr_part(LV_CAP, LV_X);
        }
        if u_cmp(LV_CAP, LV_SUP) == 2 && r != 2 {
            u_copy(LV_CAP, LV_SUP);
        }
        lv_wslot(lv_arg(5), LV_CAP);
    } else if k == 2 || k == 5 {
        // settle / close(sender, payer, payee, operator, channel, amount)
        lv_wcopy(lv_arg(0), gcr_addr(gcr_claimer(c)));
        lv_wcopy(lv_arg(1), gcr_addr(payer));
        lv_wcopy(lv_arg(2), gcr_addr(gcr_payee(c)));
        lv_wcopy(lv_arg(3), gcr_addr(gcr_oper(c)));
        lv_wcopy(lv_arg(4), gcr_ch(c));
        let r = lv_below(10);
        if r == 0 {
            u_copy(LV_CAP, LV_R0);
        } else if r == 1 {
            u_add(LV_CAP, LV_R0, LV_R1);
            u_add(LV_CAP, LV_CAP, LV_ONE);
        } else if r == 2 {
            u_add(LV_CAP, LV_SUP, LV_ONE);
        } else if r == 3 {
            u_add(LV_CAP, LV_R0, LV_R1);
        } else if r == 4 && k == 5 && !u_is_zero(LV_R0) {
            u_sub(LV_CAP, LV_R0, LV_ONE);
        } else {
            gcr_part(LV_X, LV_R1);
            u_add(LV_CAP, LV_R0, LV_X);
            if u_is_zero(LV_R1) && k == 2 {
                u_add(LV_CAP, LV_R0, LV_ONE);
            }
        }
        lv_wslot(lv_arg(5), LV_CAP);
        let v = lv_below(10);
        if v < 2 {
            // A voucher signed by another key, or malformed.
            gcr_env(126, 7, NIL, 1 + v, 0, 0);
        } else if k == 5 && v < 5 && u_cmp(LV_CAP, LV_SUP) != 2 {
            // close: a voucher whose cumulative amount is below or above the capture.
            u_copy(LV_X, LV_CAP);
            if v == 2 && !u_is_zero(LV_X) {
                u_sub(LV_X, LV_X, LV_ONE);
            } else if u_cmp(LV_X, LV_SUP) == 0 {
                u_add(LV_X, LV_X, LV_ONE);
            }
            gcr_name(lv_rqw(0), 126, 7);
            lv_wzero(lv_rqw(1));
            lv_wslot(lv_rqw(2), LV_X);
            lv_wsmall(lv_rqw(3), 1);
            lv_env4();
            lv_cells();
        }
    } else if k == 3 {
        // top_up(sender, payer, payee, signer, channel, additional)
        let s = gcr_payer_or_not(c);
        lv_wcopy(lv_arg(0), gcr_addr(s));
        lv_wcopy(lv_arg(1), gcr_addr(payer));
        lv_wcopy(lv_arg(2), gcr_addr(gcr_payee(c)));
        lv_wcopy(lv_arg(3), gcr_addr(gcr_signer(c)));
        lv_wcopy(lv_arg(4), gcr_ch(c));
        lv_get(LV_X, gcr_st_bal, gcr_addr(s), lv_zww());
        lv_get(LV_R0, gcr_st_head, gcr_ch(c), lv_zww());
        let r = lv_below(12);
        if r < 2 {
            u_zero(LV_CAP);
        } else if r == 10 {
            u_copy(LV_CAP, LV_SUP);
        } else if r == 11 {
            // All of the sender's balance.
            u_copy(LV_CAP, LV_X);
        } else if r == 2 {
            u_add(LV_CAP, LV_R0, LV_ONE);
        } else if r == 3 {
            // All of the headroom: the deposit reaches 2^96 - 1.
            u_copy(LV_CAP, LV_R0);
        } else if r == 4 {
            u_add(LV_CAP, LV_SUP, LV_ONE);
        } else if r == 5 {
            u_add(LV_CAP, LV_X, LV_ONE);
        } else {
            gcr_part(LV_CAP, LV_X);
        }
        lv_wslot(lv_arg(5), LV_CAP);
    } else {
        // request_close / withdraw(sender, payer, channel). A withdraw after
        // a close request moves the clock to exactly the grace period's end,
        // one time in four a second before it (never backwards).
        if k == 6 {
            lv_get(LV_X, gcr_st_cra, gcr_ch(c), lv_zww());
            let cra = limb[LV_X * 4];
            if cra > 0 && cra < 4294967295 {
                let at = cra + 900;
                if lv_below(4) == 0 {
                    at = at - 1;
                }
                if lv_ts < at {
                    lv_ts = at;
                    lv_time();
                }
            }
        }
        lv_wcopy(lv_arg(0), gcr_addr(gcr_payer_or_not(c)));
        lv_wcopy(lv_arg(1), gcr_addr(payer));
        lv_wcopy(lv_arg(2), gcr_ch(c));
    }
    lv_externs2(gcr_op[k], 1);
    lv_op(gcr_op[k], 0);
    lv_cells();
    return 0;
}
