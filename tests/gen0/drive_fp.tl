// gen0 footprint test driver (tests/gen0/fp.sh): fp.tl's module (prefix
// tlfp) over stub_fp.tl: FZ_GOLDEN=1 prints its footprints' flags, else
// fuzz (fz.tl) from seed FZ_SEED, FZ_N trials.

fn fz_call(op: u64, a: u64) -> u64 {
    return tlfp_call(op, a);
}

fn fz_fp(op: u64, a: u64, out: u64) -> u64 {
    return tlfp_fp(op, bufaddr(t_acct), a, out, 1);
}

fn fz_fpd(op: u64) -> u64 {
    return tlfp_fpd(op);
}

fn fz_nops() -> u64 {
    return tlfp_N_OPS;
}

fn main() -> u64 {
    w_init();
    store8(bufaddr(t_acct) + 19, 7);
    return fz_drive();
}
@legacy;
