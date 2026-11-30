// tl-exec root.tl: the post-state root for the state tests, over
// tl-store's state_root.tl (sr_*; built with store/rlp.tl and store/mpt.tl,
// see build.d/30-store.list). Prefix er_.
//   er_root(out32)   the secure state trie root over every live account
// Storage is walked straight over state.tl's slot table (sx_ent, as
// sto_slot does, but in one pass per account instead of one per slot).

@deterministic;

var er_b: [u8; 160];      // address || balance || code hash || slot key || value
var er_ready: u64;

// store/mpt.tl defines st_keccak256 over crypto/keccak.tl.

// Init phase: tl-store's one-time allocations (sr_init runs mpt_init and
// allocates sr_buf; sr_begin exits 78 without it).
fn er_init() -> u64 {
    if er_ready == 0 {
        er_ready = 1;
        er_sr_init();
    }
    return 0;
}

// The state root visits every cached account and entry: block-level.
@grant(cachescan) fn er_root(out32: u64) -> u64 {
    let b = bufaddr(er_b);
    er_sr_begin();
    let c = acct_count();
    let en = sto_count();
    if en > SX_MAXS {
        rt_fatal(99); return 0;
    }
    let i = 0;
    while i < c && i < SX_MAXA fuel SX_MAXA {
        if acct_live(i) {
            w_to_be(b, 0, acct_addr(i));
            w_to_be(b, 32, acct_balance(i));
            keccak256(acct_code(i), acct_code_len(i), wadd(b, 64));
            er_sr_account(wadd(b, 12), acct_nonce(i), wadd(b, 32), wadd(b, 64));
            let e = 0;
            while e < en fuel SX_MAXS {
                let a = sx_ent(e);
                if sx_ef(e, 0) == i && w_is_zero(a + 40) == 0 {
                    w_to_be(b, 96, a + 8);
                    w_to_be(b, 128, a + 40);
                    er_sr_slot(wadd(b, 96), wadd(b, 128));
                }
                e = e + 1;
            }
        }
        i = i + 1;
    }
    er_sr_root(out32);
    return 0;
}

// ---- store/state_root.tl's sr_* (not checked yet), each forwarding as is ----

@total fn er_sr_init() -> u64 {
    return sr_init();
}

@total fn er_sr_begin() -> u64 {
    return sr_begin();
}

@trusted("store/state_root.tl's sr_account: 20- and 32-byte arguments in er_b") fn er_sr_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: CodeHash) -> u64 {
    return sr_account(addr20, nonce, bal32, codehash32);
}

@trusted("store/state_root.tl's sr_slot: 32-byte key and value in er_b") fn er_sr_slot(slot32: u64, val32: u64) -> u64 {
    return sr_slot(slot32, val32);
}

@trusted("store/state_root.tl's sr_root: the root into the caller's 32 bytes") fn er_sr_root(out32: u64) -> u64 {
    return sr_root(out32);
}
