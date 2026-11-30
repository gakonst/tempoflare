// node/rpc_proof.tl's seam (pf_*) over the full state (node/state_full.tl
// on store/state.tl): the account trie (st_atrie) and each account's storage
// trie (its record's ST_A_SNODE) are mpt_mem.tl tries that state_root keeps
// in step with the tables (with r3's roots, TL_FULL_R3=1, sr3_mm_cur brings
// them up to the root: store/state_r3.tl), so a proof is the encoding of every node on the
// key's path, read off the tries as they stand at the head. Every account
// and slot is known: nothing answers unavailable. An older block's proofs
// come from the same tries with the state positioned at that block
// (state_full.tl's history: the records of every block since then written
// back to their values before, state_root, and forward again after).

@deterministic;

var pf_nib: [u8; 64];      // 64 nibbles of the hashed key
var pf_h: [u8; 64];        // scratch
var pf_head_root: [u8; 32]; // the head's root (pf_ready)

// A process that cannot take r3's roots (sr3_here 0: the split validator's
// mempool process, node/spv.tl, forked after r3 started with TL_FULL_R3=1)
// has no proofs and no older blocks: state_root there halts in r3_prod
// (exit 100), which took the mempool process, and with it the whole RPC,
// down on the first eth_getProof or call at an older block while the
// consensus process went on finalizing. Such a request answers unavailable
// (node/rpc.tl rh_goto: "historical state unavailable") instead.
fn pf_ready() -> u64 {
    if sr3_here() == 0 {
        return 1;
    }
    // the head positioned first when it is due (state_full.tl ovl_settle:
    // the tries and tables are read here directly)
    ovl_settle();
    // a no-op after a block's own state_root; after an eth_call's abort it
    // replays the restored records (same values) into the tries
    if state_root(bufaddr(pf_h)) != IfRes.Ok {
        return 1;
    }
    // r3's roots (store/state_r3.tl): the tries brought up to this root
    sr3_mm_cur();
    st_cp32(bufaddr(pf_head_root), bufaddr(pf_h));
    return 0;
}

// Positions the state at block b, whose header names state root root32:
// 0 done (the tries are b's), 1 unavailable (the history does not reach
// it, or the root differs; the state is back at the head).
@span(root32, 32) fn pf_goto(b: u64, root32: StateRoot) -> u64 {
    if sr3_here() == 0 || sfh_goto(b) != 0 {
        return 1;
    }
    if state_root(bufaddr(pf_h)) != IfRes.Ok || mem_eq(bufaddr(pf_h), root32, 32) == 0 {
        pf_home();
        return 1;
    }
    sr3_mm_cur();
    return 0;
}

// Back at the head after pf_goto (a no-op otherwise); the head's root must
// come back, or the state is no longer the chain's.
fn pf_home() -> u64 {
    if sfh_pos == 0 {
        return 0;
    }
    sfh_home();
    if state_root(bufaddr(pf_h)) != IfRes.Ok || mem_eq(bufaddr(pf_h), bufaddr(pf_head_root), 32) == 0 {
        exit(93);
    }
    return 0;
}

// The oldest block pf_goto can reach (the head when none older), or
// 2^64 - 1 before the first block.
fn pf_oldest() -> u64 {
    return sfh_oldest();
}

// The account record of addr20 when it exists, else 0.
@span(addr20, 20) fn pf_rec(addr20: u64) -> u64 {
    let a = st_aget(addr20);
    if a == 0 || load64(mem_sl(st_ar(a), ST_A_SIZE, ST_A_EXISTS, 8)) == 0 {
        return 0;
    }
    return a;
}

// 1 exists (fields into pf_nonce, pf_bal, pf_ch, pf_sroot), 0 absent (all
// zero, as reth answers an absent account).
@unspecced("pf_nonce is the nonce word of an account record: no term names a stored record") @span(addr20, 20) fn pf_account(addr20: u64) -> u64 {
    let a = pf_rec(addr20);
    if a == 0 {
        pf_nonce = 0;
        st_zero32(bufaddr(pf_bal));
        st_zero32(bufaddr(pf_ch));
        st_zero32(bufaddr(pf_sroot));
        return 0;
    }
    let r = st_ar(a);
    pf_nonce = load64(mem_sl(r, ST_A_SIZE, ST_A_NONCE, 8));
    st_cp32(bufaddr(pf_bal), mem_sl(r, ST_A_SIZE, ST_A_BAL, 32));
    st_cp32(bufaddr(pf_ch), mem_sl(r, ST_A_SIZE, ST_A_CH, 32));
    let save = mm_root_node;
    mm_root_node = load64(mem_sl(r, ST_A_SIZE, ST_A_SNODE, 8));
    mm_root(bufaddr(pf_sroot));
    mm_root_node = save;
    return 1;
}

// Writes (rj_hex) every node on the path of keccak(k, kl) in the trie n.
@span(k, kl) fn pf_walk(n: u64, k: u64, kl: u64) -> u64 {
    keccak256(k, kl, bufaddr(pf_h));
    let i = 0;
    while i < 32 fuel 32 {
        pf_nib[2 * i] = pf_h[i] >> 4;
        pf_nib[2 * i + 1] = pf_h[i] & 15;
        i = i + 1;
    }
    let d = 0;
    let it = 0;
    while n != 0 && it < 130 fuel 130 {
        it = it + 1;
        let save = mpt_sp;
        let eb = mm_bound(n);
        let e = mpt_alloc(eb);
        let el = mm_enc(n, e, eb);
        if el > eb || el > 268435456 {
            exit(81);
        }
        rj_hex(e, el);
        mpt_sp = save;
        let t = MmKind(mm_w(n, 0));
        if t == MmKind.Branch {
            if d >= 64 {
                return 0;
            }
            n = mm_w(n, MM_CH + pf_nib[d]);
            d = d + 1;
        } else if t == MmKind.Ext {
            let pl = mm_w(n, MM_PL);
            if d > 64 || pl > 64 - d || mem_eq(mm_at(mm_w(n, MM_PA), pl), mem_sl(bufaddr(pf_nib), 64, d, pl), pl) == 0 {
                return 0;
            }
            d = d + pl;
            n = mm_w(n, MM_XC);
        } else {
            return 0;
        }
    }
    return 0;
}

@span(addr20, 20) fn pf_acct_nodes(addr20: u64) -> u64 {
    return pf_walk(st_atrie, addr20, 20);
}

@span(addr20, 20, key32, 32, out32, 32) fn pf_slot(addr20: u64, key32: u64, out32: u64) -> u64 {
    if state_sload(addr20, key32, out32) != IfRes.Ok {
        return 1;
    }
    return 0;
}

@span(addr20, 20, key32, 32) fn pf_slot_nodes(addr20: u64, key32: u64) -> u64 {
    let a = pf_rec(addr20);
    if a == 0 {
        return 0;
    }
    return pf_walk(load64(mem_sl(st_ar(a), ST_A_SIZE, ST_A_SNODE, 8)), key32, 32);
}
