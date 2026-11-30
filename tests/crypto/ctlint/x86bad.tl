// ctx86 must reject each ct_ function here but ct_ok and ct_callee (named
// after what it compiles to); tests/crypto/ctlint/x86bad.expected is its
// exact output. The source would trip ctlint too: this checks the machine
// code view on its own.
const N = 4;
var tab: [u64; 8];

fn ct_if(x: u64) -> u64 {
    let r = 1;
    if x == 0 {
        r = 2;
    }
    return r;
}

fn ct_andand(x: u64, y: u64) -> u64 {
    return x == 1 && y == 2;
}

fn ct_call_plain(x: u64) -> u64 {
    return plain(x);
}

fn ct_while_break(x: u64) -> u64 {
    let i = 0;
    while i < N fuel 4 {
        if x == i {
            break;
        }
        i = i + 1;
    }
    return i;
}

fn ct_callee(x: u64) -> u64 {
    return x ^ 5;
}

fn ct_ok(x: u64) -> u64 {
    let acc = 0;
    let i = 0;
    while i < N fuel 4 {
        acc = acc + (tab[i] & wsub(0, (x >> i) & 1));
        i = i + 1;
    }
    return ct_callee(acc) + (x == 3);
}

// The typed let keeps it out of line (tl0c inlines no body with one), so
// ct_call_plain calls it though it comes later in the source.
fn plain(x: u64) -> u64 {
    let r: u64 = x + 1;
    return r;
}

fn main() -> u64 {
    return ct_if(1) + ct_andand(1, 2) + ct_call_plain(1) + ct_while_break(2) + ct_ok(3) - 7;
}
