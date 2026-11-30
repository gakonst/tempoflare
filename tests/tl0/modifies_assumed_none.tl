// expect: error 65
// Without @modifies_assumed a call2 may store any global: after jc, g is
// back to its range and the @total read a[g + 5] keeps a trap (65).
var g: u64;
var a: [u64; 8];

@trusted("mmap(2) of a 4096-byte page") fn stub_page() -> u64 {
    let p = syscall6(9, 0, 4096, 7, 34, 18446744073709551615, 0);
    store8(p, 0xc3);
    return p;
}

@trusted("call into the stub page") fn jc(f: u64) -> u64 {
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
