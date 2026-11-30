// tip20_factory's generator for the live driver (oracle/live.tl's
// interface). examples/precompiles/tip20_factory.tl against TIP20Factory
// (oracle/src/precompiles/tip20_factory.rs). After NEW and UNIVERSE: CELLS
// (genesis), TIME (T0 + seed % 4096); then per step
//   - one step in 150: ENV genesis (every derived id is created at most once
//     per genesis), CELLS;
//   - one in 8: ENV mode (the quote token's address mode: prefixed mostly,
//     unprefixed or zero a third of the time; the reserved target unprefixed
//     a quarter of the time), when it changes, CELLS;
//   - an op drawn by weight (create_token 5, create_token_with_logo 3,
//     create_token_reserved_address 3; while no token is deployed, half the
//     time a reserved one with quote address(0), ENV mode first): a sender among the actors, a salt,
//     a quote id mostly among the deployed tokens, a currency (USD half the
//     time), a logo URI among the universe's, a reserved target mostly below
//     1024, else 1024 or 2^64 - 1; EXTERNS2, [WITNESS: token_id, the derived id], OP, CELLS.
// UNIVERSE (tip20_factory.rs): the actors; bytes32 words five salts, then
// "USD", "EUR", "", and four logo URIs; u64 ids 0, 1, 2, 3, 1023, 1024,
// 2^64 - 1, then the derived ids.

const GTF_MSG_LEN = 82;

var gtf_msgs: [u8; GTF_MSG_LEN] = "create_tokencreate_token_with_logocreate_token_reserved_addressis_tip20genesismode";
var gtf_op: [u64; 3];
var gtf_wt: [u64; 3];
var gtf_st: u64;
var gtf_q: u64;
var gtf_t: u64;
var gtf_cand: [u64; LV_MAX_U];

// The name word gtf_msgs[o..o + n] at w; halts past the table (callers pass constants).
@span(w, 32) fn gtf_name(w: u64, o: u64, n: u64) -> u64 {
    if o > GTF_MSG_LEN {
        lv_die(2);
        return 0;
    }
    lv_wzero(w);
    let i = 0;
    while i < n && i < 32 fuel 32 {
        let k = o + i;
        if k >= GTF_MSG_LEN {
            lv_die(2);
            return 0;
        }
        store8(w + i, gtf_msgs[k]);
        i = i + 1;
    }
    return 0;
}

fn gen_tip20_factory_init() -> u64 {
    gtf_name(lv_rqw(0), 0, 12);
    gtf_op[0] = lv_need_op_w(lv_rqw(0));
    gtf_wt[0] = 5;
    gtf_name(lv_rqw(0), 12, 22);
    gtf_op[1] = lv_need_op_w(lv_rqw(0));
    gtf_wt[1] = 3;
    gtf_name(lv_rqw(0), 34, 29);
    gtf_op[2] = lv_need_op_w(lv_rqw(0));
    gtf_wt[2] = 3;
    gtf_name(lv_rqw(0), 63, 8);
    gtf_st = lv_need_state_w(lv_rqw(0));
    return 0;
}

fn gen_tip20_factory_start(seed: u64) -> u64 {
    gtf_q = 0;
    gtf_t = 0;
    lv_ask(T_CELLS, lv_list());
    lv_ts = LV_T0 + seed % 4096;
    lv_time();
    return 0;
}

// A quote id at w: mostly a deployed token, else any id.
fn gtf_quote(w: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < lv_npol && i < LV_MAX_U fuel LV_MAX_U {
        lv_get(LV_X, gtf_st, lv_polw(i), lv_zww());
        if !u_is_zero(LV_X) && n < LV_MAX_U {
            gtf_cand[n] = i;
            n = n + 1;
        }
        i = i + 1;
    }
    if n > 0 && lv_below(5) != 0 {
        let c = lv_below(n);
        if c >= LV_MAX_U {
            lv_die(2);
            return 0;
        }
        return lv_wcopy(w, lv_polw(gtf_cand[c]));
    }
    return lv_wcopy(w, lv_polw(lv_below(lv_npol)));
}

// A currency word at w: USD half the time, EUR, "" or a salt.
fn gtf_currency(w: u64) -> u64 {
    let r = lv_below(8);
    let i = 5;
    if r == 4 || r == 5 {
        i = 6;
    } else if r == 6 {
        i = 7;
    } else if r == 7 {
        i = lv_below(5);
    }
    return lv_wcopy(w, lv_b32w(i));
}

// How many of the universe's ids hold a token.
fn gtf_deployed() -> u64 {
    let n = 0;
    let i = 0;
    while i < lv_npol && i < LV_MAX_U fuel LV_MAX_U {
        lv_get(LV_X, gtf_st, lv_polw(i), lv_zww());
        if !u_is_zero(LV_X) {
            n = lv_add(n, 1);
        }
        i = i + 1;
    }
    return n;
}

fn gtf_mode(q: u64, t: u64) -> u64 {
    if q != gtf_q || t != gtf_t {
        gtf_q = q;
        gtf_t = t;
        gtf_name(lv_rqw(0), 78, 4);
        lv_wsmall(lv_rqw(1), q);
        lv_wsmall(lv_rqw(2), t);
        lv_wzero(lv_rqw(3));
        lv_env4();
        lv_cells();
    }
    return 0;
}

fn gen_tip20_factory_step(step: u64) -> u64 {
    if lv_below(150) == 0 {
        gtf_name(lv_rqw(0), 71, 7);
        lv_wzero(lv_rqw(1));
        lv_wzero(lv_rqw(2));
        lv_wzero(lv_rqw(3));
        lv_env4();
        lv_cells();
    }
    if lv_below(8) == 0 {
        let q = 0;
        if lv_below(3) == 0 {
            q = 1 + lv_below(2);
        }
        let t = 0;
        if lv_below(4) == 0 {
            t = 1;
        }
        gtf_mode(q, t);
    }
    let x = lv_below(gtf_wt[0] + gtf_wt[1] + gtf_wt[2]);
    let k = 0;
    if x >= gtf_wt[0] {
        k = 1;
        if x >= gtf_wt[0] + gtf_wt[1] {
            k = 2;
        }
    }
    if gtf_deployed() == 0 && lv_below(2) == 0 {
        // No token yet: bootstrap one at a reserved id with quote address(0).
        k = 2;
        gtf_mode(2, 0);
    }
    let j = 0;
    while j < 8 fuel 8 {
        lv_wzero(lv_arg(j));
        j = j + 1;
    }
    if k < 2 {
        // create_token[_with_logo](sender, salt, token_id W, quote_id, currency[, logo_uri])
        lv_wcopy(lv_arg(0), lv_addrw(lv_below(lv_na)));
        lv_wcopy(lv_arg(1), lv_b32w(lv_below(5)));
        gtf_quote(lv_arg(3));
        gtf_currency(lv_arg(4));
        if k == 1 {
            let ui = lv_add(7, lv_below(5));
            if lv_below(3) == 0 {
                ui = 8;
            }
            lv_wcopy(lv_arg(5), lv_b32w(ui));
        }
        lv_externs2(gtf_op[k], 1);
        lv_witness(gtf_op[k]);
    } else {
        // create_token_reserved_address(token_id, quote_id, currency)
        // Mostly a reserved id (0, 1, 2, 3, 1023), else 1024 (the first
        // unreserved), 2^64 - 1 or any id.
        let t = lv_below(8);
        if t == 7 {
            t = lv_below(lv_npol);
        }
        lv_wcopy(lv_arg(0), lv_polw(t));
        gtf_quote(lv_arg(1));
        gtf_currency(lv_arg(2));
        lv_externs2(gtf_op[k], 1);
    }
    lv_op(gtf_op[k], 0);
    lv_cells();
    return 0;
}
