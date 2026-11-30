// gen0 footprint test driver (tests/gen0/fp.sh): the module of prefix
// tlf2 over stub_fp.tl: argument g prints its footprints' flags, f SEED N
// fuzzes it (fz.tl).

fn fz_call(op: u64, a: u64) -> u64 {
    return tlf2_call(op, a);
}

fn fz_fp(op: u64, a: u64, out: u64) -> u64 {
    return tlf2_fp(op, bufaddr(t_acct), a, out, 1);
}

fn fz_fpd(op: u64) -> u64 {
    return tlf2_fpd(op);
}

fn fz_nops() -> u64 {
    return tlf2_N_OPS;
}

fn main() -> u64 {
    w_init();
    store8(bufaddr(t_acct) + 19, 7);
    return fz_drive();
}
@legacy;
