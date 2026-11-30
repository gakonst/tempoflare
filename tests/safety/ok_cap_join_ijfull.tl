// A ring insert's counter join when the if-join stack is full
// (tl0c/safety.tl, sf_if and tl0c/capck.tl, cy_first): 32 nested ifs each
// push the 128 names their bodies assign (a0..a126 and n) onto the join
// stack, which fills its SF_IJ = 4096 entries, so the innermost if (the
// evicting insert "if n >= N { n = N - 1; }") pushes nothing and joins no
// local. Only the @capacity counter join keeps n at most N - 1 after it, so
// buf[n] is proven in range and the program checks clean. Generated: a
// loop of 127 "let aJ = 0;", 32 "if v != 100 + D {", 127 "aJ = v;", the
// insert, 32 closing braces. Runs: exit 1.
const N = 4;
var buf: [u64; N];
@capacity(N, drop) var n: u64;

fn push(v: u64) -> u64 {
    let a0 = 0;
    let a1 = 0;
    let a2 = 0;
    let a3 = 0;
    let a4 = 0;
    let a5 = 0;
    let a6 = 0;
    let a7 = 0;
    let a8 = 0;
    let a9 = 0;
    let a10 = 0;
    let a11 = 0;
    let a12 = 0;
    let a13 = 0;
    let a14 = 0;
    let a15 = 0;
    let a16 = 0;
    let a17 = 0;
    let a18 = 0;
    let a19 = 0;
    let a20 = 0;
    let a21 = 0;
    let a22 = 0;
    let a23 = 0;
    let a24 = 0;
    let a25 = 0;
    let a26 = 0;
    let a27 = 0;
    let a28 = 0;
    let a29 = 0;
    let a30 = 0;
    let a31 = 0;
    let a32 = 0;
    let a33 = 0;
    let a34 = 0;
    let a35 = 0;
    let a36 = 0;
    let a37 = 0;
    let a38 = 0;
    let a39 = 0;
    let a40 = 0;
    let a41 = 0;
    let a42 = 0;
    let a43 = 0;
    let a44 = 0;
    let a45 = 0;
    let a46 = 0;
    let a47 = 0;
    let a48 = 0;
    let a49 = 0;
    let a50 = 0;
    let a51 = 0;
    let a52 = 0;
    let a53 = 0;
    let a54 = 0;
    let a55 = 0;
    let a56 = 0;
    let a57 = 0;
    let a58 = 0;
    let a59 = 0;
    let a60 = 0;
    let a61 = 0;
    let a62 = 0;
    let a63 = 0;
    let a64 = 0;
    let a65 = 0;
    let a66 = 0;
    let a67 = 0;
    let a68 = 0;
    let a69 = 0;
    let a70 = 0;
    let a71 = 0;
    let a72 = 0;
    let a73 = 0;
    let a74 = 0;
    let a75 = 0;
    let a76 = 0;
    let a77 = 0;
    let a78 = 0;
    let a79 = 0;
    let a80 = 0;
    let a81 = 0;
    let a82 = 0;
    let a83 = 0;
    let a84 = 0;
    let a85 = 0;
    let a86 = 0;
    let a87 = 0;
    let a88 = 0;
    let a89 = 0;
    let a90 = 0;
    let a91 = 0;
    let a92 = 0;
    let a93 = 0;
    let a94 = 0;
    let a95 = 0;
    let a96 = 0;
    let a97 = 0;
    let a98 = 0;
    let a99 = 0;
    let a100 = 0;
    let a101 = 0;
    let a102 = 0;
    let a103 = 0;
    let a104 = 0;
    let a105 = 0;
    let a106 = 0;
    let a107 = 0;
    let a108 = 0;
    let a109 = 0;
    let a110 = 0;
    let a111 = 0;
    let a112 = 0;
    let a113 = 0;
    let a114 = 0;
    let a115 = 0;
    let a116 = 0;
    let a117 = 0;
    let a118 = 0;
    let a119 = 0;
    let a120 = 0;
    let a121 = 0;
    let a122 = 0;
    let a123 = 0;
    let a124 = 0;
    let a125 = 0;
    let a126 = 0;
    if v != 100 {
    if v != 101 {
    if v != 102 {
    if v != 103 {
    if v != 104 {
    if v != 105 {
    if v != 106 {
    if v != 107 {
    if v != 108 {
    if v != 109 {
    if v != 110 {
    if v != 111 {
    if v != 112 {
    if v != 113 {
    if v != 114 {
    if v != 115 {
    if v != 116 {
    if v != 117 {
    if v != 118 {
    if v != 119 {
    if v != 120 {
    if v != 121 {
    if v != 122 {
    if v != 123 {
    if v != 124 {
    if v != 125 {
    if v != 126 {
    if v != 127 {
    if v != 128 {
    if v != 129 {
    if v != 130 {
    if v != 131 {
        a0 = v;
        a1 = v;
        a2 = v;
        a3 = v;
        a4 = v;
        a5 = v;
        a6 = v;
        a7 = v;
        a8 = v;
        a9 = v;
        a10 = v;
        a11 = v;
        a12 = v;
        a13 = v;
        a14 = v;
        a15 = v;
        a16 = v;
        a17 = v;
        a18 = v;
        a19 = v;
        a20 = v;
        a21 = v;
        a22 = v;
        a23 = v;
        a24 = v;
        a25 = v;
        a26 = v;
        a27 = v;
        a28 = v;
        a29 = v;
        a30 = v;
        a31 = v;
        a32 = v;
        a33 = v;
        a34 = v;
        a35 = v;
        a36 = v;
        a37 = v;
        a38 = v;
        a39 = v;
        a40 = v;
        a41 = v;
        a42 = v;
        a43 = v;
        a44 = v;
        a45 = v;
        a46 = v;
        a47 = v;
        a48 = v;
        a49 = v;
        a50 = v;
        a51 = v;
        a52 = v;
        a53 = v;
        a54 = v;
        a55 = v;
        a56 = v;
        a57 = v;
        a58 = v;
        a59 = v;
        a60 = v;
        a61 = v;
        a62 = v;
        a63 = v;
        a64 = v;
        a65 = v;
        a66 = v;
        a67 = v;
        a68 = v;
        a69 = v;
        a70 = v;
        a71 = v;
        a72 = v;
        a73 = v;
        a74 = v;
        a75 = v;
        a76 = v;
        a77 = v;
        a78 = v;
        a79 = v;
        a80 = v;
        a81 = v;
        a82 = v;
        a83 = v;
        a84 = v;
        a85 = v;
        a86 = v;
        a87 = v;
        a88 = v;
        a89 = v;
        a90 = v;
        a91 = v;
        a92 = v;
        a93 = v;
        a94 = v;
        a95 = v;
        a96 = v;
        a97 = v;
        a98 = v;
        a99 = v;
        a100 = v;
        a101 = v;
        a102 = v;
        a103 = v;
        a104 = v;
        a105 = v;
        a106 = v;
        a107 = v;
        a108 = v;
        a109 = v;
        a110 = v;
        a111 = v;
        a112 = v;
        a113 = v;
        a114 = v;
        a115 = v;
        a116 = v;
        a117 = v;
        a118 = v;
        a119 = v;
        a120 = v;
        a121 = v;
        a122 = v;
        a123 = v;
        a124 = v;
        a125 = v;
        a126 = v;
        if n >= N {
            n = N - 1;
        }
        buf[n] = v;
        n = n + 1;
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    }
    return 0;
}

fn main() -> u64 {
    push(1);
    push(2);
    return buf[0];
}
