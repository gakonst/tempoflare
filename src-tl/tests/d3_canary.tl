// @test_only
// d3_canary.tl: the disk3 canaries, in place of
// node/state_disk3_canary_none.tl in tests/node/state_disk/build.sh's
// disk3 build (tests/node/state_disk3/run.sh). Never linked into a node:
// the first line marks it test-only, and the node builds refuse it
// (scripts/testonly.sh; docs/ARCHITECTURE.md, "Test-only code").
//   TL_D3_R3_CANARY=N  the N-th finalization from staging handed a root off
//                      by a bit (the store's own checks, a merge's or the
//                      next block's parent check, must catch it)
//   TL_D3_R3_PCAN=K    store/v3_r3p.tl's canaries (v3p_canary): 4 no layer
//                      streamed at r3's restart, 5 the first record's leaf
//                      count of a close off by one (a self-check merge must
//                      halt: V2_HALT + 26)
//   TL_V3_PF=9         the side table's rule not applied (entries of older
//                      views taken: store/v3_pf.tl v3p_pfcanary 5)
// and the sizes tests/node/state_disk3/wrap.sh makes small, which a node
// must never take from its environment:
//   TL_D3H_CAP0=N      the pre-T11 nonce ring wraps at N (at most 300,000;
//                      node/state_disk3_hot.tl D3H_CAP0)
//   TL_D3_EVK=K        only every K-th idle over budget evicts (several
//                      blocks' marks between two syncs of the nonce tables)
//   TL_D3S_BKR=N       r3's kept records ring N records long
//                      (node/state_disk3_r3.tl d3s_bkring)
@trusted("test-only canaries: raw byte flips in the records and roots the tests corrupt");

var d3t_k_cn: [u8; 16] = "TL_D3_R3_CANARY=";
var d3t_k_pc: [u8; 16] = "TL_D3_R3_PCAN=";
var d3t_k_c0: [u8; 16] = "TL_D3H_CAP0=";
var d3t_k_ev: [u8; 16] = "TL_D3_EVK=";
var d3t_k_br: [u8; 16] = "TL_D3S_BKR=";
var d3t_cn: u64;
var d3t_sv: [u8; 32];

fn d3t_env(n: u64) -> u64 {
    d3t_cn = d3s_env(bufaddr(d3t_k_cn), 16, n, 0);
    v3p_canary = d3s_env(bufaddr(d3t_k_pc), 14, n, 0);
    // r3's catch-up under the stager (d3t_s_kind, d3t_s_pq, d3t_x_ro)
    d3t_xcan = d3s_env(bufaddr(d3t_k_s), 12, n, 0);
    return 0;
}

fn d3t_sizes() -> u64 {
    d3h_cap0 = d3_env_num(bufaddr(d3t_k_c0), 12, D3H_CAP0, 1);
    d3_evk = d3_env_num(bufaddr(d3t_k_ev), 10, 0, 0);
    d3s_bkcap = wmul(d3_env_num(bufaddr(d3t_k_br), 11, 0, 0), D3S_BKE);
    return 0;
}

fn d3t_pf_side(on: u64) -> u64 {
    if on == 9 {
        v3p_pfcanary = 5;
    }
    return 0;
}

fn d3t_fin(n: u64, fr: u64) -> u64 {
    if d3t_cn != 0 && n == d3t_cn {
        store8(fr + 31, load8(fr + 31) ^ 1);
    }
    return 0;
}

fn d3t_nocatch() -> u64 {
    if v3p_canary == 4 {
        return 1;
    }
    return 0;
}

fn d3t_bk(off: Off, n: Len) -> u64 {
    if v3p_canary == 5 && n > 0 {
        let c = d3s_bkat(wadd(off, 124), 1);
        store8(c, load8(c) ^ 1);
    }
    return 0;
}

fn d3t_stx_bk(at: u64, got: u64) -> u64 {
    if v3p_canary == 5 && got > 0 {
        let c = bufaddr(d3t_sv);
        d3x_get_at(wadd(at, 124), c, 32, 0, 1);
        store8(c, load8(c) ^ 1);
        d3x_put_at(wadd(at, 124), c, 32, 0, 1);
    }
    return 0;
}

// --- the other disk3 canaries ---
//   TL_D3P_CANARY=K  node/state_disk3_pipe.tl: 1 an attach's keep stages with
//                    the open block shown, 2 the 5th deferred root off by a bit
//   TL_D3C_CAN=K     node/state_disk3_kid.tl's build child: 1 no base
//                    preloaded, 2 the base's wipes dropped, 3 the ring moved
//                    under the copy, 4 the child writes the table (92), 5 it
//                    reaches r3's stream (100)
//   TL_D3W_CAN=K     node/state_disk3_par.tl's workers: the same five, 3 a
//                    cut to position 0 published in a hand's word
//   TL_D3X_PCAN=1    node/state_disk3_stx.tl: the ring's pages given back up
//                    to the head
//   TL_D3S_XCAN=K    r3's catch-up under the stager: 1 it streams no record,
//                    2 it starts one entry late, 3 r3's own region read-only
//                    in the workers the stager forks, 4 with
//                    TL_D3X_SETTLE=stream one finalized layer too few
//   TL_D3H_HKCAN=1   node/state_disk3_hot.tl: every hinted hashed key off by
//                    a bit before its check
//   TL_D3H_CHECK=2   check mode, every slot taken as noted (d3h_noted; the
//                    owner's check, node/state_disk3_rds.tl)
//   TL_D3H_FEED=9    the feeder on, every 7th ring index's hashed key off by a
//                    bit
var d3t_k_p: [u8; 16] = "TL_D3P_CANARY=";
var d3t_k_c: [u8; 16] = "TL_D3C_CAN=";
var d3t_k_w: [u8; 16] = "TL_D3W_CAN=";
var d3t_k_x: [u8; 16] = "TL_D3X_PCAN=";
var d3t_k_s: [u8; 16] = "TL_D3S_XCAN=";
var d3t_k_hk: [u8; 16] = "TL_D3H_HKCAN=";
var d3t_pcan: u64;
var d3t_ccan: u64;
var d3t_wcan: u64;
var d3t_xpcan: u64;
var d3t_xcan: u64;
var d3t_hkcan: u64;

fn d3t_p_env() -> u64 {
    d3t_pcan = d3_env_num(bufaddr(d3t_k_p), 14, 0, 0);
    return 0;
}

fn d3t_p_shown() -> u64 {
    if d3t_pcan == 1 {
        return 1;
    }
    return 0;
}

fn d3t_p_root(n: u64, r: u64) -> u64 {
    if d3t_pcan == 2 && n == 5 {
        store8(r + 31, load8(r + 31) ^ 1);
    }
    return 0;
}

fn d3t_c_env() -> u64 {
    d3t_ccan = d3_env_num(bufaddr(d3t_k_c), 11, 0, 0);
    return 0;
}

// 3: a cut to position 0 published with nothing cut, so the child copying
// entries meets a moved ring
fn d3t_c_park() -> u64 {
    if d3t_ccan == 3 && d3x_on == 1 && d3x_c != 0 {
        d3x_cw(D3X_CUTLO, 0);
    }
    return 0;
}

fn d3t_c_claim() -> u64 {
    if d3t_ccan == 4 {
        // a write to the table: the owner's token halts here (92)
        v3t_own(D3Site.Kid);
        exit(D3cExit.Bad);
    }
    if d3t_ccan == 5 && d3s_up == 1 {
        // r3's stream: its producer's token halts here (100)
        r3_prod(D3sProd.Close);
        exit(D3cExit.Bad);
    }
    return 0;
}

fn d3t_c_nobase() -> u64 {
    if d3t_ccan == 1 {
        return 1;
    }
    return 0;
}

fn d3t_c_nowipe() -> u64 {
    if d3t_ccan == 2 {
        return 1;
    }
    return 0;
}

// 7: a write takes any slot handle that names a record (node/state_disk3_rd.tl
// d3r_hrec: no generation, no key compared)
fn d3t_c_hrec() -> u64 {
    if d3t_ccan == 7 {
        return 1;
    }
    return 0;
}

// 6: the fold fills every slot with its value's low bit flipped
fn d3t_c_fold(z: u64) -> u64 {
    if d3t_ccan == 6 {
        pf_w8(z, 32, 31, pf_r8(z, 32, 31) ^ 1);
    }
    return 0;
}

// 3: the check waits until the validator published its cut
fn d3t_c_ring() -> u64 {
    if d3t_ccan != 3 {
        return 0;
    }
    let it = 0;
    while d3x_cutlo() == 18446744073709551615 && it < 1000000 fuel 1000000 {
        v2wd_nap(20);
        it = it + 1;
    }
    return 0;
}

fn d3t_w_env() -> u64 {
    d3t_wcan = d3_env_num(bufaddr(d3t_k_w), 11, 0, 0);
    return 0;
}

fn d3t_w_hand(dp: u64, k: u64) -> u64 {
    if d3t_wcan == 3 && k > 0 {
        pf_w64(dp, D3W_HD, D3W_D_CUTLO, 0);
    }
    return 0;
}

fn d3t_w_claim() -> u64 {
    if d3t_wcan == 4 {
        v3t_own(D3Site.Kid);
        exit(D3W_X_BAD);
    }
    if d3t_wcan == 5 && d3s_up == 1 {
        r3_prod(D3sProd.Close);
        exit(D3W_X_BAD);
    }
    return 0;
}

fn d3t_w_nobase() -> u64 {
    if d3t_wcan == 1 {
        return 1;
    }
    return 0;
}

fn d3t_w_nowipe() -> u64 {
    if d3t_wcan == 2 {
        return 1;
    }
    return 0;
}

fn d3t_x_env() -> u64 {
    d3t_xpcan = d3_env_num(bufaddr(d3t_k_x), 12, 0, 0);
    return 0;
}

fn d3t_x_hi(hi: u64, head: u64) -> u64 {
    if d3t_xpcan == 1 {
        return head;
    }
    return hi;
}

fn d3t_x_ro(ron: u64) -> u64 {
    if d3t_xcan == 3 {
        // r3's own region read-only too, so every worker faults at its first
        // write (the validator must name the signal)
        d3x_ro_add(r3_sh(), R3_SHB);
        return d3x_ron;
    }
    return ron;
}

fn d3t_s_kind(kind: u64) -> u64 {
    if d3t_xcan == 1 {
        return 0;
    }
    return kind;
}

fn d3t_s_noxe() -> u64 {
    if d3t_xcan == 1 {
        return 1;
    }
    return 0;
}

fn d3t_s_pq(pq: u64) -> u64 {
    if d3t_xcan == 2 {
        return wadd(pq, 1);
    }
    return pq;
}

// TL_D3_R3_EVCAN=1: node/state_disk3_r3.tl d3s_evict names the newest close
// instead of the generation's block's, so a trie written after the view is
// freed and read back stale
var d3t_k_evc: [u8; 16] = "TL_D3_R3_EVCAN=";
fn d3t_r3_evcan() -> u64 {
    return d3_env_num(bufaddr(d3t_k_evc), 15, 0, 0);
}

// TL_V2SX_CAN=K: store/v2.tl's shared index canaries (1 a bank's
// directory record off by one, 2 every entry's page off by one with no
// check, 3 the mempool process installs banks under TL_D3R_SXOWN=1)
var d3t_k_sx: [u8; 16] = "TL_V2SX_CAN=";
fn d3t_v2sx_can() -> u64 {
    return d3_env_num(bufaddr(d3t_k_sx), 12, 0, 0);
}

fn d3t_s_layers(n: u64) -> u64 {
    if d3t_xcan == 4 && n > 0 {
        return n - 1;
    }
    return n;
}

fn d3t_h_env() -> u64 {
    d3t_hkcan = d3_env_num(bufaddr(d3t_k_hk), 13, 0, 0);
    return 0;
}

fn d3t_h_noted() -> u64 {
    if d3h_check == 2 {
        return 1;
    }
    return 0;
}

fn d3t_h_hk(hk: u64) -> u64 {
    if d3t_hkcan == 1 {
        store8(hk, load8(hk) ^ 1);
    }
    return 0;
}

fn d3t_h_feed(t: u64, i: u64) -> u64 {
    if d3hf_on == 9 && (i % 7) == 3 {
        pf_w8(t, D3HF_TE, 64, pf_r8(t, D3HF_TE, 64) ^ 1);
    }
    return 0;
}
