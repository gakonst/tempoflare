// expect: exit 0
// wadd / wsub / wmul by a number or const below 2^31 compile to the
// immediate forms (gen.tl: add / sub rax, imm32; imul rax, rax, imm32),
// wrapping as the rcx forms do; a load right after a wadd takes its
// immediate as the displacement.
const K = 2147483647;

@trusted("test: raw loads of an arena buffer") fn main() -> u64 {
    let z = argc() - 1;
    if wsub(z, 1) != 18446744073709551615 {
        return 1;
    }
    if wadd(18446744073709551615 + z, 2) != 1 {
        return 2;
    }
    if wmul(z + 3, K) != 6442450941 {
        return 3;
    }
    if wmul(18446744073709551615 + z, 5) != 18446744073709551611 {
        return 4;
    }
    let b = arena_alloc(32);
    store64(b + 16, 77);
    if load64(wadd(b, 16)) != 77 {
        return 5;
    }
    if wadd(z, 2147483648) != 2147483648 {
        return 6;
    }
    return 0;
}
