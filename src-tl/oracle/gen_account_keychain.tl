// account_keychain's generator for the live driver (oracle/live.tl's
// interface). examples/precompiles/account_keychain.tl against
// AccountKeychain (oracle/src/precompiles/account_keychain.rs).
// After NEW and UNIVERSE: CELLS (genesis), TIME (T0 + seed % 4096), then a
// fixed opening (gk_open) aimed at checks a uniform draw rarely reaches:
// the verdict externs flipped by ENV account (a sender with an invalid
// configuration, a delegate with foreign code, a migrated key), delegate
// grants with a witness over an existing or revoked row, key management
// under another access key, every edge of the spending paths (an amount of
// exactly what is left or the cap, the T7 sentinel, rollovers at exactly
// period_end, refunds at the sentinel, past the cap and past u256, with a
// zero cap, of a non-origin account) and every op at exactly a key's
// expiry; then ENV genesis and per step
//   - one step in 200: ENV account (an address other than zero migrated,
//     given a commitment beside other code, or contract code), CELLS;
//   - one step in 300: ENV genesis (keys can be authorized once per account:
//     revoked rows never come back), CELLS;
//   - one in 40: ENV restrictions (the next authorize carries a duplicate
//     token limit, or a scope beside allow-any), CELLS;
//   - [TIME: the clock moves 0..30 s one step in three and jumps 1..26 h one
//     in 40, so keys expire and periods roll over];
//   - an op drawn by weight (authorize_key 6, authorize_key_with_witness 3,
//     set_transaction_key 2, set_tx_origin 2, apply_limit 5,
//     burn_key_authorization_witness 2, revoke_key 2, update_spending_limit
//     4, set_allowed_calls 3, remove_allowed_calls 2, authorize_transfer 7,
//     authorize_approve 4, refund_spending_limit 3, get_transaction_key 1,
//     is_admin_key 2; a spending op's amount
//     is now and then exactly what its limit has left). The key-management ops
//     are mostly preceded by set_tx_origin(sender) and set_transaction_key(0)
//     ops (the handler's transient writes) so they pass ensure_admin_caller;
//     the spending ops mostly run as the transaction's origin with an
//     authorized access key. Each op: EXTERNS2 (with the op's words: the
//     duplicate-token verdict depends on enforce), [WITNESS: limit_key and
//     next_end], OP, CELLS.
// UNIVERSE (account_keychain.rs): the actors, the zero address, keyA, keyB;
// bytes32 words 0, three witnesses, then the limit key of every (address,
// address) pair, address-major (word 4 + a * naddr + k); u64 ids the limit
// periods.

const GK_NOPS = 15;
const GK_MSG_LEN = 353;

var gk_msgs: [u8; GK_MSG_LEN] = "authorize_keyauthorize_key_with_witnessset_transaction_keyset_tx_originapply_limitburn_key_authorization_witnessrevoke_keyupdate_spending_limitset_allowed_callsremove_allowed_callsauthorize_transferauthorize_approverefund_spending_limitkey_expirykey_revokedtransaction_keytx_originlimit_remaininggenesisrestrictionsaccountget_transaction_keyis_admin_key";
var gk_op: [u64; GK_NOPS];
var gk_wt: [u64; GK_NOPS];
var gk_st_exp: u64;
var gk_st_rev: u64;
var gk_st_tk: u64;
var gk_st_or: u64;
var gk_st_rem: u64;
var gk_cand: [u64; LV_MAX_U];
var gk_tw_b: [u8; 32];

// gk_cand[lv_below(n)]: one of its first n entries (n <= LV_MAX_U).
fn gk_cand_draw(n: u64) -> u64 {
    let x = lv_below(n);
    if x >= LV_MAX_U {
        lv_die(2);
        return 0;
    }
    return gk_cand[x];
}

@span(return, 32) fn gk_tww() -> u64 {
    return bufaddr(gk_tw_b);
}
var gk_tw2_b: [u8; 32];

@span(return, 32) fn gk_tw2w() -> u64 {
    return bufaddr(gk_tw2_b);
}

@span(w, 32) @pre(n <= 32 && o <= GK_MSG_LEN) fn gk_name(w: u64, o: u64, n: u64) -> u64 {
    lv_wzero(w);
    let i = 0;
    while i < n && i < 32 fuel 32 {
        let j = o + i;
        if j >= GK_MSG_LEN {
            // past the end of gk_msgs: the old index trapped here
            lv_die(2);
            return 0;
        }
        store8(w + i, gk_msgs[j]);
        i = i + 1;
    }
    return 0;
}

fn gen_account_keychain_init() -> u64 {
    gk_name(lv_rqw(0), 0, 13);
    gk_op[0] = lv_need_op_w(lv_rqw(0));
    gk_wt[0] = 6;
    gk_name(lv_rqw(0), 13, 26);
    gk_op[1] = lv_need_op_w(lv_rqw(0));
    gk_wt[1] = 3;
    gk_name(lv_rqw(0), 39, 19);
    gk_op[2] = lv_need_op_w(lv_rqw(0));
    gk_wt[2] = 2;
    gk_name(lv_rqw(0), 58, 13);
    gk_op[3] = lv_need_op_w(lv_rqw(0));
    gk_wt[3] = 2;
    gk_name(lv_rqw(0), 71, 11);
    gk_op[4] = lv_need_op_w(lv_rqw(0));
    gk_wt[4] = 5;
    gk_name(lv_rqw(0), 82, 30);
    gk_op[5] = lv_need_op_w(lv_rqw(0));
    gk_wt[5] = 2;
    gk_name(lv_rqw(0), 112, 10);
    gk_op[6] = lv_need_op_w(lv_rqw(0));
    gk_wt[6] = 2;
    gk_name(lv_rqw(0), 122, 21);
    gk_op[7] = lv_need_op_w(lv_rqw(0));
    gk_wt[7] = 4;
    gk_name(lv_rqw(0), 143, 17);
    gk_op[8] = lv_need_op_w(lv_rqw(0));
    gk_wt[8] = 3;
    gk_name(lv_rqw(0), 160, 20);
    gk_op[9] = lv_need_op_w(lv_rqw(0));
    gk_wt[9] = 2;
    gk_name(lv_rqw(0), 180, 18);
    gk_op[10] = lv_need_op_w(lv_rqw(0));
    gk_wt[10] = 7;
    gk_name(lv_rqw(0), 198, 17);
    gk_op[11] = lv_need_op_w(lv_rqw(0));
    gk_wt[11] = 4;
    gk_name(lv_rqw(0), 215, 21);
    gk_op[12] = lv_need_op_w(lv_rqw(0));
    gk_wt[12] = 3;
    gk_name(lv_rqw(0), 322, 19);
    gk_op[13] = lv_need_op_w(lv_rqw(0));
    gk_wt[13] = 1;
    gk_name(lv_rqw(0), 341, 12);
    gk_op[14] = lv_need_op_w(lv_rqw(0));
    gk_wt[14] = 2;
    gk_name(lv_rqw(0), 236, 10);
    gk_st_exp = lv_need_state_w(lv_rqw(0));
    gk_name(lv_rqw(0), 246, 11);
    gk_st_rev = lv_need_state_w(lv_rqw(0));
    gk_name(lv_rqw(0), 257, 15);
    gk_st_tk = lv_need_state_w(lv_rqw(0));
    gk_name(lv_rqw(0), 272, 9);
    gk_st_or = lv_need_state_w(lv_rqw(0));
    gk_name(lv_rqw(0), 281, 15);
    gk_st_rem = lv_need_state_w(lv_rqw(0));
    return 0;
}

fn gen_account_keychain_start(seed: u64) -> u64 {
    lv_ask(T_CELLS, lv_list());
    lv_ts = LV_T0 + seed % 4096;
    lv_time();
    gk_open();
    return 0;
}

fn gk_addr(i: u64) -> u64 {
    return lv_addrw(i);
}

// The universe index of the address word w (lv_naddr when outside).
fn gk_index(w: u64) -> u64 {
    let i = 0;
    while i < lv_naddr && i < LV_MAX_U fuel LV_MAX_U {
        if lv_wsame(gk_addr(i), w) {
            return i;
        }
        i = i + 1;
    }
    return lv_naddr;
}

// The transient cell s (transaction_key or tx_origin) as an address index.
fn gk_tx(s: u64, w: u64) -> u64 {
    lv_get(LV_X, s, lv_zww(), lv_zww());
    lv_wslot(w, LV_X);
    return gk_index(w);
}

// Whether keys[a][k] is a live row (expiry != 0, not revoked).
fn gk_live(a: u64, k: u64) -> u64 {
    lv_get(LV_X, gk_st_exp, gk_addr(a), gk_addr(k));
    if u_is_zero(LV_X) {
        return 0;
    }
    lv_get(LV_X, gk_st_rev, gk_addr(a), gk_addr(k));
    return u_is_zero(LV_X);
}

// A key of account a: mostly one of its live rows, else any but zero mostly.
fn gk_key_of(a: u64) -> u64 {
    let n = 0;
    let k = 0;
    while k < lv_naddr && k < LV_MAX_U fuel LV_MAX_U {
        if k != 4 && gk_live(a, k) {
            if n < LV_MAX_U {
                gk_cand[n] = k;
                n = n + 1;
            }
        }
        k = k + 1;
    }
    if n > 0 && lv_below(4) != 0 {
        return gk_cand_draw(n);
    }
    return gk_fresh_key();
}

// A key id to authorize: keyA/keyB half the time, an actor 3/8, zero 1/8.
fn gk_fresh_key() -> u64 {
    let r = lv_below(8);
    if r < 4 {
        return wadd(wsub(lv_naddr, 2), lv_below(2));
    }
    if r == 7 {
        return 4;
    }
    return lv_below(lv_na);
}

// An amount at w: 0, small, around the limits, or at the u128 / u256 edges.
fn gk_amount(w: u64, small: u64) -> u64 {
    lv_wzero(w);
    let r = lv_below(16);
    if r == 0 {
        return 0;
    }
    if r == 1 {
        store64(w, U64_MAX);
        store64(w + 8, U64_MAX);
        return 0;
    }
    if r == 2 {
        store64(w + 16, 1);
        return 0;
    }
    if r == 3 {
        store64(w, U64_MAX);
        store64(w + 8, U64_MAX);
        store64(w + 16, U64_MAX);
        store64(w + 24, U64_MAX);
        return 0;
    }
    return lv_wsmall(w, wadd(1, lv_below(small)));
}

fn gk_token(w: u64) -> u64 {
    if lv_below(6) == 0 {
        return lv_wcopy(w, gk_addr(lv_below(lv_naddr)));
    }
    return lv_wcopy(w, gk_addr(lv_below(2)));
}

fn gk_lk(w: u64, a: u64, k: u64) -> u64 {
    return lv_wcopy(w, lv_b32w(wadd(wadd(4, wmul(a, lv_naddr)), k)));
}

// One op with lv_args: EXTERNS2 (with its words), [WITNESS], OP, CELLS.
fn gk_run(k: u64, wit: u64) -> u64 {
    lv_externs2(gk_op[k], 1);
    if wit {
        lv_witness(gk_op[k]);
    }
    let t = lv_op(gk_op[k], 0);
    lv_cells();
    return t;
}

fn gk_clear_args() -> u64 {
    let j = 0;
    while j < 8 fuel 8 {
        lv_wzero(lv_arg(j));
        j = j + 1;
    }
    return 0;
}

// set_tx_origin(a) / set_transaction_key(a) as ops.
fn gk_set(k: u64, a: u64) -> u64 {
    gk_clear_args();
    lv_wcopy(lv_arg(0), gk_addr(a));
    return gk_run(k, 0);
}

// ENV kind (name at o, n bytes) with the words a (an address index, or
// none past lv_naddr) and b, then CELLS.
fn gk_env(o: u64, n: u64, a: u64, b: u64) -> u64 {
    gk_name(lv_rqw(0), o, n);
    lv_wzero(lv_rqw(1));
    if a < lv_naddr {
        lv_wcopy(lv_rqw(1), gk_addr(a));
    }
    lv_wsmall(lv_rqw(2), b);
    lv_wzero(lv_rqw(3));
    lv_env4();
    lv_cells();
    return 0;
}

// The handler's transient words: tx_origin o, transaction_key k.
fn gk_tx2(o: u64, k: u64) -> u64 {
    gk_set(3, o);
    gk_set(2, k);
    return 0;
}

// w = v, or max_u256 when v is U64_MAX.
fn gk_word(w: u64, v: u64) -> u64 {
    lv_wsmall(w, v);
    if v == U64_MAX {
        store64(w + 8, U64_MAX);
        store64(w + 16, U64_MAX);
        store64(w + 24, U64_MAX);
    }
    return 0;
}

// authorize_key (wi = 0) or authorize_key_with_witness with witness word
// wi - 1, by s of key with sig, expiry exp and enforce.
fn gk_auth(wi: u64, s: u64, key: u64, sig: u64, exp: u64, enforce: u64) -> u64 {
    gk_clear_args();
    lv_wcopy(lv_arg(0), gk_addr(s));
    lv_wcopy(lv_arg(1), gk_addr(key));
    lv_wsmall(lv_arg(2), sig);
    lv_wsmall(lv_arg(3), exp);
    lv_wsmall(lv_arg(4), enforce);
    let k = 0;
    if wi != 0 {
        k = 1;
        lv_wcopy(lv_arg(5), lv_b32w(wi - 1));
    }
    return gk_run(k, 0);
}

// apply_limit on the limit key of (a, key): token tok, amount, period id p.
fn gk_apply(a: u64, key: u64, tok: u64, amount: u64, p: u64) -> u64 {
    gk_clear_args();
    gk_lk(lv_arg(0), a, key);
    lv_wcopy(lv_arg(1), gk_addr(tok));
    lv_wsmall(lv_arg(2), amount);
    lv_wcopy(lv_arg(3), lv_polw(p));
    return gk_run(4, 0);
}

// revoke_key (6), update_spending_limit (7: token x, new limit v),
// set_allowed_calls / remove_allowed_calls (8, 9: target x) by s of key.
fn gk_admin(k: u64, s: u64, key: u64, x: u64, v: u64) -> u64 {
    gk_clear_args();
    lv_wcopy(lv_arg(0), gk_addr(s));
    lv_wcopy(lv_arg(1), gk_addr(key));
    if k >= 7 {
        lv_wcopy(lv_arg(3), gk_addr(x));
    }
    if k == 7 {
        gk_word(lv_arg(4), v);
    }
    return gk_run(k, k >= 7);
}

// authorize_transfer (10: amount x), authorize_approve (11: old x, new y),
// refund_spending_limit (12: amount x) of account a in token tok.
fn gk_spend(k: u64, a: u64, tok: u64, x: u64, y: u64) -> u64 {
    gk_clear_args();
    lv_wcopy(lv_arg(0), gk_addr(a));
    lv_wcopy(lv_arg(2), gk_addr(tok));
    gk_word(lv_arg(3), x);
    if k == 11 {
        gk_word(lv_arg(4), y);
    }
    return gk_run(k, 1);
}

fn gk_at(ts: u64) -> u64 {
    lv_ts = ts;
    lv_time();
    return 0;
}

// The opening. Universe indices: actors 0..3, zero 4, keyA 5, keyB 6;
// period ids 0, 1, 60 at 0, 1, 2.
fn gk_open() -> u64 {
    let t = lv_ts;
    let far = wadd(t, 100000);
    // ENV account: actor 3 a commitment beside other code (invalid_parent),
    // keyB migrated (retired_root), keyA contract code (no delegate).
    gk_env(315, 7, 3, 2);
    gk_env(315, 7, 6, 1);
    gk_env(315, 7, 5, 3);
    gk_tx2(3, 4);
    gk_auth(0, 3, 5, 0, far, 0);
    gk_auth(2, 3, 5, 0, far, 0);
    gk_tx2(0, 4);
    gk_auth(0, 0, 5, 3, far, 0);
    gk_auth(2, 0, 5, 3, far, 0);
    gk_auth(0, 0, 6, 0, far, 0);
    gk_auth(2, 0, 6, 1, far, 0);
    gk_auth(0, 0, 6, 3, far, 0);
    // A migrated account's own key is no admin key.
    gk_tx2(6, 6);
    gk_auth(0, 6, 5, 0, far, 0);
    gk_env(296, 7, lv_naddr, 0);
    // Delegate grants with a witness: again, then over the revoked row.
    gk_tx2(0, 4);
    gk_auth(2, 0, 5, 3, far, 1);
    gk_auth(3, 0, 5, 3, far, 1);
    gk_admin(6, 0, 5, 0, 0);
    gk_auth(3, 0, 5, 3, far, 1);
    // Actor 1's keys: keyA expiring next second, keyB; then scope edits
    // under the access key keyB (UnauthorizedCaller).
    gk_tx2(1, 4);
    gk_auth(0, 1, 5, 0, wadd(t, 1), 1);
    gk_auth(0, 1, 6, 0, far, 1);
    gk_tx2(1, 6);
    gk_admin(8, 1, 6, 0, 0);
    gk_admin(9, 1, 6, 0, 0);
    // keyB's limits: token 0 periodic (60 s), 1 plain, 2 periodic with a
    // zero cap, 3 plain with a zero cap, 4 and 6 periodic, 5 a 1 s period.
    gk_apply(1, 6, 0, 100, 2);
    gk_apply(1, 6, 1, 100, 0);
    gk_apply(1, 6, 2, 0, 2);
    gk_apply(1, 6, 3, 0, 0);
    gk_apply(1, 6, 4, 100, 2);
    gk_apply(1, 6, 5, 100, 1);
    gk_apply(1, 6, 6, 100, 2);
    gk_apply(1, 5, 0, 100, 0);
    // Within the period: down to the sentinel, at it, refunds at it.
    gk_spend(10, 1, 0, 30, 0);
    gk_spend(10, 1, 0, 70, 0);
    gk_spend(10, 1, 0, 0, 0);
    gk_spend(10, 1, 0, 5, 0);
    gk_spend(12, 1, 0, 150, 0);
    gk_spend(11, 1, 0, 0, 40);
    gk_spend(11, 1, 0, 10, 70);
    gk_spend(11, 1, 0, 0, 1);
    gk_spend(12, 1, 0, 7, 0);
    gk_spend(11, 1, 0, 0, 8);
    gk_spend(11, 1, 1, 0, 100);
    gk_spend(12, 1, 1, 30, 0);
    gk_spend(12, 1, 1, U64_MAX, 0);
    gk_spend(12, 1, 3, 5, 0);
    gk_spend(12, 1, 3, U64_MAX, 0);
    gk_spend(10, 1, 2, 0, 0);
    gk_spend(12, 1, 2, 9, 0);
    gk_spend(10, 1, 5, 100, 0);
    gk_spend(12, 1, 5, 7, 0);
    gk_set(2, 5);
    gk_spend(10, 1, 0, 30, 0);
    // At keyA's expiry exactly.
    gk_at(wadd(t, 1));
    gk_spend(10, 1, 0, 10, 0);
    gk_spend(11, 1, 0, 0, 10);
    gk_spend(12, 1, 0, 10, 0);
    gk_set(2, 4);
    gk_admin(7, 1, 5, 0, 50);
    gk_admin(8, 1, 5, 0, 0);
    gk_admin(9, 1, 5, 0, 0);
    // Rollovers at period_end exactly: spending part, all, past the cap.
    gk_at(wadd(t, 60));
    gk_set(2, 6);
    gk_spend(10, 1, 0, 10, 0);
    gk_spend(11, 1, 6, 0, 30);
    gk_spend(10, 1, 4, 100, 0);
    gk_at(wadd(t, 120));
    gk_spend(11, 1, 0, 0, 101);
    gk_spend(11, 1, 0, 0, 100);
    // A refund of an account that is not the origin.
    gk_set(3, 0);
    gk_spend(12, 1, 0, 5, 0);
    return 0;
}

// The limit actor a's key k has left in the token at tokw, into w.
fn gk_rem(w: u64, a: u64, k: u64, tokw: u64) -> u64 {
    gk_lk(gk_tw2w(), a, k);
    lv_get(LV_X, gk_st_rem, gk_tw2w(), tokw);
    lv_wslot(w, LV_X);
    return 0;
}

fn gen_account_keychain_step(step: u64) -> u64 {
    if lv_below(300) == 0 {
        gk_name(lv_rqw(0), 296, 7);
        lv_wzero(lv_rqw(1));
        lv_wzero(lv_rqw(2));
        lv_wzero(lv_rqw(3));
        lv_env4();
        lv_cells();
    }
    if lv_below(40) == 0 {
        gk_name(lv_rqw(0), 303, 12);
        lv_wsmall(lv_rqw(1), lv_below(2));
        lv_wsmall(lv_rqw(2), lv_below(3) == 0);
        lv_wzero(lv_rqw(3));
        lv_env4();
        lv_cells();
    }
    if lv_below(200) == 0 {
        let ea = lv_below(wsub(lv_naddr, 1));
        if ea >= 4 {
            ea = ea + 1;
        }
        gk_env(315, 7, ea, wadd(1, lv_below(3)));
    }
    let ts = lv_ts;
    if lv_below(3) == 0 {
        lv_ts = wadd(lv_ts, lv_below(31));
    }
    if lv_below(40) == 0 {
        lv_ts = wadd(lv_ts, wadd(3600, lv_below(90000)));
    }
    if lv_ts != ts {
        lv_time();
    }
    let now = lv_ts;
    let total = 0;
    let i = 0;
    while i < GK_NOPS fuel GK_NOPS {
        total = wadd(total, gk_wt[i]);
        i = i + 1;
    }
    let x = lv_below(total);
    let k = 0;
    while k < GK_NOPS fuel GK_NOPS {
        if x < gk_wt[k] {
            break;
        }
        x = wsub(x, gk_wt[k]);
        k = k + 1;
    }
    if k >= GK_NOPS {
        // unreachable: the draw is below the weights' total
        lv_die(2);
        return 0;
    }
    let s = lv_below(lv_na);
    let tw = gk_tww();
    let origin = gk_tx(gk_st_or, tw);
    let tk = gk_tx(gk_st_tk, tw);
    let admin = k <= 1 || (k >= 4 && k <= 9);
    if admin && lv_below(5) != 0 {
        // The handler's transient words for a root-key transaction by s.
        if origin != s {
            gk_set(3, s);
        }
        if lv_below(8) == 0 {
            gk_set(2, s);
        } else if tk != 4 {
            gk_set(2, 4);
        }
    }
    if k >= 10 && lv_below(2) == 0 && origin < lv_na {
        // An access-key transaction of the origin.
        let key = gk_key_of(origin);
        if key != tk {
            gk_set(2, key);
        }
    }
    origin = gk_tx(gk_st_or, tw);
    tk = gk_tx(gk_st_tk, tw);
    gk_clear_args();
    let wit = 0;
    if k == 0 || k == 1 {
        // authorize_key[_with_witness](sender, key_id, sig_type, expiry, enforce[, witness])
        lv_wcopy(lv_arg(0), gk_addr(s));
        lv_wcopy(lv_arg(1), gk_addr(gk_fresh_key()));
        let r = lv_below(10);
        let sig = 0;
        if r == 6 {
            sig = 1;
        } else if r == 7 {
            sig = 2;
        } else if r == 8 {
            sig = 3;
        } else if r == 9 {
            sig = wadd(4, lv_below(300));
        }
        lv_wsmall(lv_arg(2), sig);
        let e = lv_below(10);
        let exp = wadd(now, wadd(1, lv_below(200000)));
        if e == 0 {
            exp = now;
        } else if e == 1 {
            exp = 0;
        } else if e == 2 {
            exp = wsub(now, 1);
        } else if e == 3 {
            exp = U64_MAX;
        } else if e == 4 {
            exp = wadd(now, 1);
        }
        lv_wsmall(lv_arg(3), exp);
        lv_wsmall(lv_arg(4), lv_below(3));
        if k == 1 {
            lv_wcopy(lv_arg(5), lv_b32w(lv_below(4)));
        }
    } else if k == 2 {
        // set_transaction_key(key): zero, the origin, or a key of the origin.
        let r = lv_below(4);
        let key = 4;
        if r == 1 && origin < lv_naddr {
            key = origin;
        } else if r >= 2 {
            key = lv_below(lv_naddr);
            if origin < lv_na {
                key = gk_key_of(origin);
            }
        }
        lv_wcopy(lv_arg(0), gk_addr(key));
    } else if k == 3 {
        // set_tx_origin(origin): mostly an actor.
        let a = lv_below(lv_na);
        if lv_below(8) == 0 {
            a = lv_below(lv_naddr);
        }
        lv_wcopy(lv_arg(0), gk_addr(a));
    } else if k == 4 {
        // apply_limit(limit_key, token, amount, period): mostly a live key's
        // limit key (never the root key 0: no authorize writes its limits).
        let a = s;
        let key = gk_key_of(s);
        if key == 4 {
            key = wsub(lv_naddr, 1);
        }
        gk_lk(lv_arg(0), a, key);
        gk_token(lv_arg(1));
        gk_amount(lv_arg(2), 3000);
        lv_wcopy(lv_arg(3), lv_polw(lv_below(lv_npol)));
    } else if k == 5 {
        // burn_key_authorization_witness(sender, witness)
        lv_wcopy(lv_arg(0), gk_addr(s));
        lv_wcopy(lv_arg(1), lv_b32w(lv_below(4)));
    } else if k == 6 {
        // revoke_key(sender, key)
        lv_wcopy(lv_arg(0), gk_addr(s));
        lv_wcopy(lv_arg(1), gk_addr(gk_key_of(s)));
    } else if k == 7 {
        // update_spending_limit(sender, key, limit_key W, token, new_limit)
        lv_wcopy(lv_arg(0), gk_addr(s));
        lv_wcopy(lv_arg(1), gk_addr(gk_key_of(s)));
        gk_token(lv_arg(3));
        gk_amount(lv_arg(4), 3000);
        wit = 1;
    } else if k == 8 || k == 9 {
        // set_allowed_calls / remove_allowed_calls(sender, key, limit_key W, target)
        lv_wcopy(lv_arg(0), gk_addr(s));
        lv_wcopy(lv_arg(1), gk_addr(gk_key_of(s)));
        lv_wcopy(lv_arg(3), gk_addr(lv_below(lv_naddr)));
        wit = 1;
    } else if k == 13 {
        // get_transaction_key(): the view of the transient key.
    } else if k == 14 {
        // is_admin_key(account, key_id): mostly an actor and its own key,
        // itself (the root) or another address.
        let a = s;
        if lv_below(4) == 0 {
            a = lv_below(lv_naddr);
        }
        lv_wcopy(lv_arg(0), gk_addr(a));
        let r = lv_below(4);
        let key = gk_key_of(s);
        if r == 0 {
            key = a;
        } else if r == 1 {
            key = lv_below(lv_naddr);
        }
        lv_wcopy(lv_arg(1), gk_addr(key));
    } else {
        // The spending path: account mostly the origin.
        let a = origin;
        if a >= lv_naddr || lv_below(4) == 0 {
            a = lv_below(lv_naddr);
        }
        lv_wcopy(lv_arg(0), gk_addr(a));
        gk_token(lv_arg(2));
        if k == 10 {
            // authorize_transfer(account, limit_key W, token, amount, next_end W)
            gk_amount(lv_arg(3), 1500);
        } else if k == 11 {
            // authorize_approve(account, limit_key W, token, old, new, next_end W)
            gk_amount(lv_arg(3), 1500);
            gk_amount(lv_arg(4), 3000);
        } else {
            // refund_spending_limit(account, limit_key W, token, amount)
            gk_amount(lv_arg(3), 1500);
        }
        if k <= 11 && tk < lv_naddr && lv_below(5) == 0 {
            // Exactly what the limit has left (an increase of it from 0).
            if k == 10 {
                gk_rem(lv_arg(3), a, tk, lv_arg(2));
            } else {
                lv_wzero(lv_arg(3));
                gk_rem(lv_arg(4), a, tk, lv_arg(2));
            }
        }
        wit = 1;
    }
    gk_run(k, wit);
    return 0;
}
