// The tip403_registry generator of the live driver (oracle/live.tl): a port
// of the former Rust recorder's tip403::Tip403::step
// (oracle/src/precompiles/tip403.rs). Build after live.tl; gen_tip403_registry_init,
// _start and _step are live.tl's generator interface.
//
// Session (docs/ARCHITECTURE.md, Oracle, tip403_registry): after NEW (seed = the
// first genesis episode) and UNIVERSE, gen_tip403_registry_start loads every
// own cell over the universe; then per step either
//   - ENV genesis (a fresh reference genesis, a = its episode; an odd
//     episode creates two policies first) when the policy counter has left
//     the universe's ids, one step in 600, and one step in 40 while the
//     stored counter is at 2^64 - 2 or above; then CELLS;
//   - ENV counter (the stored counter set to 2^64 - 2 or 2^64 - 1, so
//     creates reach UnderOverflow), one step in 150 while 6 <= counter < 24;
//     then CELLS;
//   - or an op drawn by weight (is_authorized_as among them, its role one
//     of the four, and the four views): EXTERNS2, OP, CELLS. Policy ids are an
//     existing one three times in four, else any id of the universe; the
//     sender of an admin-gated op is the policy's admin half the time.
// Each seed opens with a fixed sequence (gt_open, GT_OPEN steps) at checks a
// draw rarely reaches: ENV genesis of an even episode (no policies yet),
// then set_policy_admin and modify_policy_whitelist on policy 2, which does
// not exist yet (PolicyNotFound, ahead of the admin check); a member removed
// from a whitelist and from a blacklist by the admin of the policy holding
// it; a compound policy whose sender policy is the id the counter would
// assign next. Seed 2 then makes the opening's blacklist policy a pre-T2
// record (ENV legacy: its stored type 255) and its admin edits it as a
// blacklist and as a whitelist (InvalidPolicyType).
//
// The universe (UNIVERSE's reply): addresses actor0..3, zero, a virtual
// address, the fee manager, pathUSD, legacy tokens A and B (their policy
// id stored in the token) and a token bound in the registry; policy ids
// 0..23, 2^64 - 2 and 2^64 - 1. The counter and the admins are read from the
// tl side right after a CELLS reply, so they are the reference's.

const GT_X = 65548;
const GT_MSG_LEN = 469;
const GT_N_OPS = 18;
const GT_CAP = 24;
const GT_OPEN = 8;

var gt_msgs: [u8; GT_MSG_LEN] = "create_policycreate_policy_with_accountscreate_compound_policyset_policy_adminmodify_policy_whitelistmodify_policy_blacklistset_receive_policymigrate_transfer_policy_idset_token_transfer_policypolicy_id_counterpolicy_admingenesiscountergen_tip403_registry: the program lacks gen_tip403_registry: bad universe\nlegacyis_authorized_asget_policy_id_counterpolicy_existspolicy_datacompound_policy_datatoken_policy_idtoken_transfer_policy_idcheck_receive_policyreceive_policy";
var gt_op: [u64; GT_N_OPS];
var gt_wt: [u64; GT_N_OPS];
var gt_ready: u64;
var gt_st_counter: u64;
var gt_st_admin: u64;
var gt_episode: u64;
var gt_counter: u64;
var gt_nexist: u64;
var gt_edits: u64;
var gt_open_id: u64;
var gt_seed: u64;

// Whether src[s..e] spells gt_msgs[o..o + n]; halts where an index or
// difference would leave its range (spans come from the parser).
fn gt_src_is(s: u64, e: u64, o: u64, n: u64) -> u64 {
    if e < s {
        lv_die(2);
        return 0;
    }
    if e - s != n {
        return 0;
    }
    if n > 64 || s > MAX_SRC || o > GT_MSG_LEN {
        lv_die(2);
        return 0;
    }
    let i = 0;
    while i < n fuel 64 {
        let a = s + i;
        let b = o + i;
        if a >= MAX_SRC || b >= GT_MSG_LEN {
            lv_die(2);
            return 0;
        }
        if src[a] != gt_msgs[b] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn gt_say(o: u64, n: u64) -> u64 {
    if o > GT_MSG_LEN {
        lv_die(2);
        return 0;
    }
    let i = 0;
    while i < n && i < 64 fuel 64 {
        let b = o + i;
        if b >= GT_MSG_LEN {
            lv_die(2);
            return 0;
        }
        put(gt_msgs[b]);
        i = i + 1;
    }
    return 0;
}

fn gt_lacks(o: u64, n: u64) -> ! {
    gt_say(236, 39);
    gt_say(o, n);
    put('\n');
    return lv_die(2);
}

fn gt_find_op(o: u64, n: u64) -> u64 {
    let i = 0;
    while i < n_ops fuel MAX_OPS {
        if gt_src_is(op_s[i], op_e[i], o, n) {
            return i;
        }
        i = i + 1;
    }
    gt_lacks(o, n);
    return NIL;
}

fn gt_find_state(o: u64, n: u64) -> u64 {
    let i = 0;
    while i < n_states fuel MAX_STATES {
        if gt_src_is(st_s[i], st_e[i], o, n) {
            return i;
        }
        i = i + 1;
    }
    gt_lacks(o, n);
    return NIL;
}

fn gt_name(w: u64, o: u64, n: u64) -> u64 {
    lv_wzero(w);
    let i = 0;
    while i < n fuel 32 {
        store8(w + i, gt_msgs[o + i]);
        i = i + 1;
    }
    return 0;
}

fn gen_tip403_registry_init() -> u64 {
    if !gt_ready {
        gt_op[0] = gt_find_op(0, 13);
        gt_wt[0] = 2;
        gt_op[1] = gt_find_op(13, 27);
        gt_wt[1] = 1;
        gt_op[2] = gt_find_op(40, 22);
        gt_wt[2] = 1;
        gt_op[3] = gt_find_op(62, 16);
        gt_wt[3] = 3;
        gt_op[4] = gt_find_op(78, 23);
        gt_wt[4] = 3;
        gt_op[5] = gt_find_op(101, 23);
        gt_wt[5] = 3;
        gt_op[6] = gt_find_op(124, 18);
        gt_wt[6] = 4;
        gt_op[7] = gt_find_op(142, 26);
        gt_wt[7] = 2;
        gt_op[8] = gt_find_op(168, 25);
        gt_wt[8] = 1;
        gt_op[9] = gt_find_op(315, 16);
        gt_wt[9] = 4;
        gt_op[10] = gt_find_op(331, 21);
        gt_wt[10] = 1;
        gt_op[11] = gt_find_op(352, 13);
        gt_wt[11] = 1;
        gt_op[12] = gt_find_op(365, 11);
        gt_wt[12] = 2;
        gt_op[13] = gt_find_op(376, 20);
        gt_wt[13] = 2;
        gt_op[14] = gt_find_op(396, 15);
        gt_wt[14] = 1;
        gt_op[15] = gt_find_op(411, 24);
        gt_wt[15] = 1;
        gt_op[16] = gt_find_op(435, 20);
        gt_wt[16] = 3;
        gt_op[17] = gt_find_op(455, 14);
        gt_wt[17] = 2;
        gt_st_counter = gt_find_state(193, 17);
        gt_st_admin = gt_find_state(210, 12);
        gt_ready = 1;
    }
    return 0;
}

// seed: NEW's seed, the reference's first genesis episode.
fn gen_tip403_registry_start(seed: u64) -> u64 {
    // 4 actors, zero, virtual, fee manager, pathUSD, 3 tokens; ids 0..23,
    // 2^64 - 2, 2^64 - 1.
    if lv_na != 4 || lv_naddr != 11 || lv_npol != GT_CAP + 2 {
        gt_say(275, 34);
        lv_die(2);
    }
    gt_episode = seed;
    gt_seed = seed;
    lv_ask(T_CELLS, lv_list());
    return 0;
}

@span(return, 32) fn gt_addr(i: u64) -> u64 {
    return lv_addrw(i);
}

@span(return, 32) fn gt_any() -> u64 {
    return gt_addr(lv_below(lv_naddr));
}

@span(return, 32) fn gt_act() -> u64 {
    return gt_addr(lv_below(4));
}

// The index of any address but zero (msg.sender); index 4 is address(0).
fn gt_sender_i() -> u64 {
    let a = lv_below(lv_naddr);
    let k = 0;
    while a == 4 && k < 1000000 fuel 1000000 {
        a = lv_below(lv_naddr);
        k = k + 1;
    }
    if a == 4 {
        lv_die(2);
    }
    return a;
}

@span(return, 32) fn gt_sender() -> u64 {
    return gt_addr(gt_sender_i());
}

// A policy id: an existing one three times in four, else any of the
// universe's; the word's index in lv_polw(0).
fn gt_id() -> u64 {
    if lv_below(4) != 0 {
        return lv_below(gt_nexist);
    }
    return lv_below(lv_npol);
}

@span(return, 32) fn gt_pol(i: u64) -> u64 {
    return lv_polw(i);
}

// The admin of policy word p (the address of the universe policy_admin[p]
// holds), or the zero word (builtin and uncreated ids read address(0)).
@span(return, 32, p, 32) fn gt_admin(p: u64) -> u64 {
    lv_get(GT_X, gt_st_admin, p, lv_zww());
    let x = GT_X * 4;
    let i = 0;
    while i < lv_naddr && i < LV_MAX_U fuel LV_MAX_U {
        let a = gt_addr(i);
        if load64(a) == limb[x] && load64(a + 8) == limb[x + 1] && load64(a + 16) == limb[x + 2] && load64(a + 24) == limb[x + 3] {
            return a;
        }
        i = i + 1;
    }
    return lv_zww();
}

// msg.sender of an admin-gated op on policy word p: its admin half the time
// (when it has one), else any sender one time in four, else an actor.
@span(return, 32, p, 32) fn gt_admin_or_any(p: u64) -> u64 {
    let admin = gt_admin(p);
    if lv_below(2) == 0 && admin != lv_zww() {
        return admin;
    }
    if lv_below(4) == 0 {
        return gt_sender();
    }
    return gt_act();
}

fn gt_ty(w: u64) -> u64 {
    let k = lv_below(7);
    let v = 0;
    if k == 2 || k == 3 {
        v = 1;
    } else if k == 4 {
        v = 2;
    } else if k == 5 {
        v = 3;
    } else if k == 6 {
        v = 255;
    }
    return lv_wsmall(w, v);
}

fn gt_flag(w: u64) -> u64 {
    let k = lv_below(4);
    let v = 1;
    if k == 0 {
        v = 0;
    } else if k == 3 {
        v = 2;
    }
    return lv_wsmall(w, v);
}

fn gt_env(o: u64, n: u64, a: u64) -> u64 {
    gt_name(lv_rqw(0), o, n);
    lv_wsmall(lv_rqw(1), a);
    lv_wzero(lv_rqw(2));
    lv_wzero(lv_rqw(3));
    lv_ask(T_ENV, 4);
    lv_envs = lv_add(lv_envs, 1);
    gt_edits = lv_add(gt_edits, 1);
    lv_ask(T_CELLS, 0);
    return 0;
}

// EXTERNS2, OP k with lv_arg(0), CELLS.
// gt_nx words after the op's arguments in lv_arg(0): its array argument's
// elements after the first (accounts or migration tokens; the
// frame's encoding, oracle/replay.tl do_op), reset by gt_run.
var gt_nx: u64;

fn gt_run(k: u64) -> u64 {
    if k >= GT_N_OPS {
        lv_die(2);
        return 0;
    }
    return gt_run_op(gt_op[k]);
}

fn gt_run_op(op: u64) -> u64 {
    lv_ask(T_EXTERNS2, 0);
    if op >= n_ops {
        lv_die(2);
        return 0;
    }
    lv_name_src(lv_rqw(0), op_s[op], op_e[op]);
    let na = rp_nargs(op);
    if na > 8 || gt_nx > 8 {
        lv_die(9);
        return 0;
    }
    let n = na + gt_nx;
    if n > 8 {
        lv_die(9);
        return 0;
    }
    gt_nx = 0;
    let p = 0;
    while p < n fuel 8 {
        lv_wcopy(lv_rqw(p + 1), lv_arg(p));
        p = p + 1;
    }
    if lv_ask(T_OP, n + 1) == 0 {
        lv_ops_ok = lv_add(lv_ops_ok, 1);
    }
    lv_ask(T_CELLS, 0);
    return 0;
}

// The tl side's effective policy counter, max(stored, 2).
fn gt_next_id() -> u64 {
    lv_get(GT_X, gt_st_counter, lv_zww(), lv_zww());
    let c = limb[GT_X * 4];
    if c < 2 {
        c = 2;
    }
    return c;
}

// Step i of the opening (see the header).
fn gt_open(i: u64) -> u64 {
    if i == 0 {
        // ENV genesis of an even episode: an odd one creates policies 2 and 3.
        gt_episode = wadd(gt_episode, gt_episode & 1);
        return gt_env(222, 7, gt_episode);
    }
    if i == 1 {
        // set_policy_admin(actor0, 2, actor3)
        lv_wcopy(lv_arg(0), gt_addr(0));
        lv_wsmall(lv_arg(1), 2);
        lv_wcopy(lv_arg(2), gt_addr(3));
        return gt_run(3);
    }
    if i == 2 {
        // modify_policy_whitelist(actor0, 2, actor1, 1)
        lv_wcopy(lv_arg(0), gt_addr(0));
        lv_wsmall(lv_arg(1), 2);
        lv_wcopy(lv_arg(2), gt_addr(1));
        lv_wsmall(lv_arg(3), 1);
        return gt_run(4);
    }
    if i == 3 || i == 5 {
        // create_policy_with_accounts(actor0, actor0, WHITELIST / BLACKLIST, actor1 / actor2)
        gt_open_id = gt_next_id();
        lv_wcopy(lv_arg(0), gt_addr(0));
        lv_wcopy(lv_arg(1), gt_addr(0));
        lv_wsmall(lv_arg(2), (i - 3) / 2);
        lv_wcopy(lv_arg(3), gt_addr(1 + (i - 3) / 2));
        return gt_run(1);
    }
    if i == 4 || i == 6 {
        // modify_policy_whitelist / _blacklist(actor0, that id, its member, 0)
        lv_wcopy(lv_arg(0), gt_addr(0));
        lv_wsmall(lv_arg(1), gt_open_id);
        lv_wcopy(lv_arg(2), gt_addr(1 + (i - 4) / 2));
        lv_wsmall(lv_arg(3), 0);
        return gt_run(4 + (i - 4) / 2);
    }
    // create_compound_policy(actor0, the next id, 0, 1)
    lv_wcopy(lv_arg(0), gt_addr(0));
    lv_wsmall(lv_arg(1), gt_next_id());
    lv_wsmall(lv_arg(2), 0);
    lv_wsmall(lv_arg(3), 1);
    return gt_run(2);
}

fn gen_tip403_registry_step(step: u64) -> u64 {
    if step < GT_OPEN {
        return gt_open(step);
    }
    if gt_seed == 2 && step < GT_OPEN + 3 {
        // ENV legacy: the opening's blacklist policy becomes a pre-T2
        // record (type 255), then its admin edits it as a blacklist and as
        // a whitelist (InvalidPolicyType ahead of the type match).
        if step == GT_OPEN {
            return gt_env(309, 6, gt_open_id);
        }
        lv_wcopy(lv_arg(0), gt_addr(0));
        lv_wsmall(lv_arg(1), gt_open_id);
        lv_wcopy(lv_arg(2), gt_addr(3));
        lv_wsmall(lv_arg(3), 1);
        return gt_run(4 + (step == GT_OPEN + 1));
    }
    lv_get(GT_X, gt_st_counter, lv_zww(), lv_zww());
    let stored = limb[GT_X * 4];
    if limb[GT_X * 4 + 1] != 0 || limb[GT_X * 4 + 2] != 0 || limb[GT_X * 4 + 3] != 0 {
        stored = U64_MAX;
    }
    let counter = stored;
    if counter < 2 {
        counter = 2;
    }
    let overflowed = stored >= U64_MAX - 1;
    let fresh = 0;
    if counter >= GT_CAP && counter < U64_MAX - 1 {
        fresh = 1;
    } else if lv_below(600) == 0 {
        fresh = 1;
    } else if overflowed {
        fresh = lv_below(40) == 0;
    }
    if fresh {
        gt_episode = wadd(gt_episode, 1);
        gt_env(222, 7, gt_episode);
        return 0;
    }
    if counter >= 6 && counter < GT_CAP {
        if lv_below(150) == 0 {
            gt_env(229, 7, lv_add(U64_MAX - 1, lv_below(2)));
            return 0;
        }
    }
    // Existing ids: those below the counter (the universe's ids ascend).
    gt_counter = counter;
    let ne = 0;
    while ne < lv_npol && ne < LV_MAX_U && load64(gt_pol(ne)) < counter fuel LV_MAX_U {
        ne = ne + 1;
    }
    gt_nexist = ne;
    let x = lv_below(32);
    let k = 0;
    let i = 0;
    while i < GT_N_OPS fuel GT_N_OPS {
        let wt = gt_wt[i];
        if x < wt {
            k = i;
            break;
        }
        x = x - wt;
        i = i + 1;
    }
    let op = gt_op[k];
    if k == 0 {
        lv_wcopy(lv_arg(0), gt_act());
        lv_wcopy(lv_arg(1), gt_any());
        gt_ty(lv_arg(2));
    } else if k == 1 {
        lv_wcopy(lv_arg(0), gt_act());
        lv_wcopy(lv_arg(1), gt_any());
        gt_ty(lv_arg(2));
        lv_wcopy(lv_arg(3), gt_any());
        // one to four accounts: a revert after the first (a bad type before
        // T2, a virtual one later) follows the writes before it
        gt_nx = lv_below(4);
        let j = 0;
        while j < gt_nx && j < 3 fuel 3 {
            lv_wcopy(lv_arg(4 + j), gt_any());
            j = j + 1;
        }
    } else if k == 2 {
        lv_wcopy(lv_arg(0), gt_act());
        lv_wcopy(lv_arg(1), gt_pol(gt_id()));
        lv_wcopy(lv_arg(2), gt_pol(gt_id()));
        lv_wcopy(lv_arg(3), gt_pol(gt_id()));
    } else if k == 3 {
        let pi = gt_id();
        lv_wcopy(lv_arg(0), gt_admin_or_any(gt_pol(pi)));
        lv_wcopy(lv_arg(1), gt_pol(pi));
        lv_wcopy(lv_arg(2), gt_any());
    } else if k == 4 || k == 5 {
        let pi = gt_id();
        lv_wcopy(lv_arg(0), gt_admin_or_any(gt_pol(pi)));
        lv_wcopy(lv_arg(1), gt_pol(pi));
        lv_wcopy(lv_arg(2), gt_any());
        gt_flag(lv_arg(3));
    } else if k == 6 {
        let si = 0;
        if lv_below(5) == 0 {
            si = gt_sender_i();
        } else {
            si = lv_below(4);
        }
        let r = lv_below(4);
        let rai = 4;
        if r == 1 {
            rai = si;
        } else if r >= 2 {
            rai = lv_below(lv_naddr);
        }
        lv_wcopy(lv_arg(0), gt_addr(si));
        lv_wcopy(lv_arg(1), gt_pol(gt_id()));
        lv_wcopy(lv_arg(2), gt_pol(gt_id()));
        lv_wcopy(lv_arg(3), gt_addr(rai));
    } else if k == 7 {
        let ti = 4;
        if lv_below(4) != 0 {
            ti = lv_add(7, lv_below(4));
        } else {
            ti = lv_below(lv_naddr);
        }
        lv_wcopy(lv_arg(0), gt_act());
        lv_wcopy(lv_arg(1), gt_addr(ti));
    } else if k == 8 {
        lv_wcopy(lv_arg(0), gt_addr(lv_add(8, lv_below(3))));
        lv_wcopy(lv_arg(1), gt_pol(lv_below(gt_nexist)));
    } else if k == 9 {
        // is_authorized_as(policy_id, user, role): role 1..4 (sender,
        // recipient, mint recipient, transfer).
        lv_wcopy(lv_arg(0), gt_pol(gt_id()));
        lv_wcopy(lv_arg(1), gt_any());
        lv_wsmall(lv_arg(2), 1 + lv_below(4));
    } else if k == 14 {
        // token_policy_id(token): a TIP-20 (pathUSD or a token), as every
        // transfer, mint, fee and DEX check asks it.
        lv_wcopy(lv_arg(0), gt_addr(lv_add(7, lv_below(4))));
    } else if k == 15 {
        // token_transfer_policy_id(token): a TIP-20, else any address
        // (InvalidToken).
        let ti = lv_add(7, lv_below(4));
        if lv_below(4) == 0 {
            ti = lv_below(lv_naddr);
        }
        lv_wcopy(lv_arg(0), gt_addr(ti));
    } else if k == 16 {
        // check_receive_policy(token, sender, receiver): a receiver that
        // may have set a receive policy (set_receive_policy's senders).
        lv_wcopy(lv_arg(0), gt_addr(lv_add(7, lv_below(4))));
        lv_wcopy(lv_arg(1), gt_any());
        if lv_below(5) == 0 {
            lv_wcopy(lv_arg(2), gt_sender());
        } else {
            lv_wcopy(lv_arg(2), gt_act());
        }
    } else if k == 17 {
        // receive_policy(account): set_receive_policy's senders, or anyone.
        if lv_below(4) == 0 {
            lv_wcopy(lv_arg(0), gt_act());
        } else {
            lv_wcopy(lv_arg(0), gt_sender());
        }
    } else if k > 10 {
        // policy_exists, policy_data, compound_policy_data(policy_id);
        // get_policy_id_counter takes no argument.
        lv_wcopy(lv_arg(0), gt_pol(gt_id()));
    }
    return gt_run(k);
}
