// Our own block's transaction hashes kept for its finalization (W4, after
// docs/engine/disk3_profile.md): when pr_seal (node/propose.tl) seals the
// block it built, the pool's mp_hx (node/mempool.tl) is given the hashes
// of its transactions, keyed to its digest, as a peer block's verification
// keeps them (voter.tl vt_mempool_hints) and the pipelined propose does
// for its blocks (node/pipe.tl pp_hx_arm). Its finalization (voter.tl
// vt_node_finalized: mp_hx_for, mp_seen_kept) then takes them out of the
// pool by those hashes instead of decoding the block and hashing every
// transaction again.
//
// The block's body is pr_block's: the entries of pr_sel in order, each its
// slot's EIP-2718 bytes (mp_raw, mp_len), so transaction k's hash is slot
// pr_sel[k]'s mp_h, the keccak256 of those bytes mp_add keyed it by. The
// hashes are copied at the seal, while every selected slot still holds
// that entry, so a slot dropped and reused before the block finalizes
// changes nothing kept. Skipped: a deferred seal (imp_b_defer, the
// pipeline's provisional digest, which is never finalized; pp_hx_arm keeps
// its blocks' hashes), a pool that watches no blocks (mp_on 0: node_build's
// selector and sealer fill slots without hashes) and TL_FIN_HX=0.
// TL_FIN_HX=2 is the tests' canary (tests/node/val_rpc): transaction 0's
// hash kept for transaction 1 as well, so a block's second transaction
// stays in the pool after the block finalized.

@deterministic;

var pr_hx_k: [u8; 16] = "TL_FIN_HX=";   // propose.tl reads it (imp_env)
var vt_n_hxkeep: u64;                   // seals whose hashes were kept

// pr_seal's verified path: the block it sealed from pr_sel (pr_nsel
// entries) was just decoded, so its digest (imp_hash) goes to d32, and its
// hashes into mp_hx unless mode (TL_FIN_HX, default 1) is 0.
@span(d32, 32) fn pr_hx_seal(d32: u64, mode: u64) -> u64 {
    mem_copy(d32, bufaddr(imp_hash), 32);
    mh_seal(d32);                         // its entries marked: node/pr_held.tl
    if mode == 0 || imp_b_defer == 1 || mp_on == 0 || mp_h == 0 {
        return 0;
    }
    let n = pr_nsel;
    if n > PR_MAXTX || n > MP_HXN {
        return 0;
    }
    mp_hx_ok = 0;
    let k = 0;
    while k < n && k < PR_MAXTX && k < MP_HXN fuel PR_MAXTX {
        let s = pr_sel[k];
        if s >= MP_N {
            return 0;
        }
        mem_copy(mp_hxp(k), mp_hash_of(s), 32);
        k = k + 1;
    }
    if mode == 2 && n > 1 {
        mem_copy(mp_hxp(1), mp_hxp(0), 32);
    }
    mp_hx_n = n;
    mem_copy(bufaddr(mp_hx_d), d32, 32);
    mp_hx_ok = 1;
    vt_n_hxkeep = wadd(vt_n_hxkeep, 1);
    return 0;
}
