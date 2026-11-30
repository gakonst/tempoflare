// expect: exit 7
// @modifies_assumed("reason"): a call2 in the function runs generated code
// assumed to store no tl0 global (tests/jit_stores checks the real ones),
// so a caller keeps its facts about globals across a call of it: g == 2
// survives jc, and the @total main's a[g + 5] needs no trap. Here the
// "generated code" is a stub page holding ret (0xc3); setg stores any value
// in g, so g has no range of its own.
var g: u64;
var a: [u64; 8];

@trusted("mmap(2) of a 4096-byte page") fn stub_page() -> u64 {
    let p = syscall6(9, 0, 4096, 7, 34, 18446744073709551615, 0);
    store8(p, 0xc3);
    return p;
}

@trusted("call into the stub page") @modifies_assumed("the stub page holds ret alone") fn jc(f: u64) -> u64 {
    call2(f, 0, 0);
    return 0;
}

@total fn setg(x: u64) -> u64 {
    g = x;
    return 0;
}

@total fn main() -> u64 {
    setg(argc());
    a[7] = 7;
    g = 2;
    jc(stub_page());
    return a[g + 5];
}
