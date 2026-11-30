// expect: exit 42
// Proven products (tl0c/safety.tl sf_pv_note from sf_binop's P_STAR,
// gen.tl gen_op / t0_loc_mul / t0_shl_mul): a * the checker proves cannot
// overflow compiles without its jc trap; one it cannot keeps it (big,
// whose overflow would trap, is not reached).
@pre(x < 1000) fn scale(x: u64, k: u64) -> u64 {
    if k < 1000 {
        return x * k + x * 8;
    }
    return 0;
}

@trusted("test: a product nothing bounds") fn big(x: u64, y: u64) -> u64 {
    return x * y;
}

fn main() -> u64 {
    let a = scale(argc() & 511, 2);
    if a == 0 {
        return big(18446744073709551614, 3);
    }
    return a + 32;
}
