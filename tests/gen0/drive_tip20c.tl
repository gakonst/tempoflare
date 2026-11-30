// gen0 footprint test driver (tests/gen0/fp.sh): the module of prefix
// tlg_tip20_core over stub_fp.tl: argument g prints its footprints' flags, f SEED N
// fuzzes it (fz.tl).

// The node's names the TIP-20 core module binds (node/pc_tip20.tl): its
// account, the hosts its metered entries use (P_call runs unmetered:
// hd_sload and hd_sstore), its reverts' output.
var np_lg_ta: u64;
var np_out_len: u64;
var np_ob: [u8; 128];

fn np_lg_ir(k0: u64) -> PcStatus {
    return PcStatus.Ok;
}

fn np_lg_bld(a20: u64, sl: u64, out: u64) -> PcStatus {
    return np_sload(a20, sl, out);
}

fn np_lg_bst(a20: u64, sl: u64, v: u64) -> PcStatus {
    return np_sstore(a20, sl, v);
}

fn np_lg_tsst(a20: u64, sl: u64, v: u64) -> PcStatus {
    return np_sstore(a20, sl, v);
}

fn np_lg_capld(a20: u64, sl: u64, out: u64) -> PcStatus {
    return np_sload(a20, sl, out);
}

@total @span(return, 128) fn np_o() -> u64 {
    return bufaddr(np_ob);
}

fn np_rev(sel: u64) -> PcStatus {
    return PcStatus.Rev;
}

fn np_uns(why: u64) -> PcStatus {
    return PcStatus.Rev;
}

fn fz_call(op: u64, a: u64) -> u64 {
    return tlg_tip20_core_call(op, a);
}

fn fz_fp(op: u64, a: u64, out: u64) -> u64 {
    return tlg_tip20_core_fp(op, bufaddr(t_acct), a, out, 1);
}

fn fz_fpd(op: u64) -> u64 {
    return tlg_tip20_core_fpd(op);
}

fn fz_nops() -> u64 {
    return tlg_tip20_core_N_OPS;
}

// The address 0xbb..bb (20 bytes of b) as an argument word at a.
fn fz_addr(a: u64, b: u64) -> u64 {
    hd_zero(a, 32);
    let i = 0;
    while i < 20 fuel 20 {
        store8(a + i, b);
        i = i + 1;
    }
    return 0;
}

// "k": the slots of transfer_from(0x11.., 0x22.., 0x33.., 5) and of mint,
// in hex, one an entry (the golden holds the reference layout's: cast
// index of balances at 9, allowances at 10, total_supply 8, supply_cap 13).
fn fz_keys() -> u64 {
    let a = bufaddr(fz_a);
    hd_zero(a, 256);
    fz_addr(a, 17);
    fz_addr(a + 32, 34);
    fz_addr(a + 64, 51);
    store64(a + 96, 5);
    let n = tlg_tip20_core_fp(tlg_tip20_core_O_transfer_from, bufaddr(t_acct), a, bufaddr(fz_fa), 1);
    let m = tlg_tip20_core_fp(tlg_tip20_core_O_mint, bufaddr(t_acct), a + 32, bufaddr(fz_fa) + 128 * n, 1);
    let i = 0;
    while i < n + m fuel 48 {
        let j = 0;
        while j < 32 fuel 32 {
            let b = load8(bufaddr(fz_fa) + 128 * i + j);
            let d = b >> 4;
            if d < 10 {
                put('0' + d);
            } else {
                put('a' + d - 10);
            }
            d = b & 15;
            if d < 10 {
                put('0' + d);
            } else {
                put('a' + d - 10);
            }
            j = j + 1;
        }
        put(10);
        i = i + 1;
    }
    flush();
    return 0;
}

@nondeterministic("the test mode comes from argv") fn main() -> u64 {
    w_init();
    store8(bufaddr(t_acct) + 19, 7);
    np_lg_ta = bufaddr(t_acct);
    if argc() >= 2 && load8(sys_argv(1)) == 'k' {
        return fz_keys();
    }
    return fz_drive();
}
@legacy;
