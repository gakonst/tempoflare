// @test_only
// d3xe_canary.tl: node/state_disk3_xe.tl's canaries, in place of
// node/state_disk3_xe_canary_none.tl in tests/node/state_disk/build.sh's
// D3_XE=1 build (tests/node/state_disk3/xe.sh). Never linked into a node:
// the first line marks it test-only (scripts/testonly.sh).
//   TL_D3E_CAN=K  1 the stager stages a slot from the next kid's key; 2
//                 xc_undo leaves r3's streamed mark at its range; 3 a forked
//                 reader trusts an xe-owned entry; 4 xc_undo of a range no
//                 pending block holds (a rejected block) streams none of its
//                 old values; 5 d3_fv_take inserts a reader's answer without
//                 the epoch rule; 6 (tests/d3xe_seam.tl) a committed block's
//                 kid freed in the block before; 7 an r3 restart streams none
//                 of the pending blocks below r3's position
@trusted("test-only canaries: the seam's reads and marks the tests corrupt");

var d3t_k_e: [u8; 16] = "TL_D3E_CAN=";
var d3t_ecan: u64;

fn d3t_e_env() -> u64 {
    d3t_ecan = d3s_env(bufaddr(d3t_k_e), 11, d3_env_read(), 0);
    return 0;
}

fn d3t_e_read(kid: u64, q: u64, acct: u64) -> u64 {
    if d3t_ecan != 3 {
        return 0;
    }
    // a resident entry's value trusted, xe-owned or not (an xe-owned entry
    // is stale)
    if acct == 1 {
        let e3 = v3t_afind(xk_addr(kid));
        if e3 != 0 {
            let b3 = bufaddr(d3e_b);
            v3t_aget(e3, b3);
            rlp_copy_from(q, D3E_FE, 0, b3, 112, 0, 112);
            return 1;
        }
        return 0;
    }
    let s3 = v3t_sfind(xk_addr(kid), xk_slot(kid));
    if s3 != 0 {
        return wadd(v3t_sget(s3, mpt_sl(q, D3E_FE, 0, 32)), 1);
    }
    return 0;
}

fn d3t_e_undo(j: u64, x: u64) -> u64 {
    if d3t_ecan == 4 && x == D3E_NONE {
        return 0;
    }
    return j;
}

fn d3t_e_mark(off: Off) -> u64 {
    if d3t_ecan == 2 {
        // the first version's bug: the undone range's start left as the mark
        // of a block streamed in part
        d3e_r3part = 1;
        d3e_r3lo = off;
        d3e_r3hw = off;
    }
    return 0;
}

fn d3t_e_fv() -> u64 {
    if d3t_ecan == 5 {
        return 1;
    }
    return 0;
}

fn d3t_e_sk(sk: u64, k: u64) -> u64 {
    if d3t_ecan == 1 && (k % 5) == 0 && wadd(sk, 1) < xs_kcap {
        // a key reused before the block was finalized
        return wadd(sk, 1);
    }
    return sk;
}

fn d3t_e_xpath() -> u64 {
    if d3t_ecan == 7 {
        return 1;
    }
    return 0;
}
