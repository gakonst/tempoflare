// @modifies of span parameters: check's list names its span out, so buf
// is read-only, and check passes buf on to zero, which writes it.
// Expected: tl0c: error 131 line 17: @modifies of check does not list span buf, written or passed on in check
var mem: [u8; 16];
@span(p, 8)
fn zero(p: u64) -> u64 {
    store64(p, 0);
    return 0;
}

@span(out, 8, buf, n)
@modifies(out)
fn check(out: u64, buf: u64, n: u64) -> u64 {
    let v = load64(buf);
    store64(out, v);
    if v != 0 {
        return zero(buf);
    }
    return 1;
}

fn main() -> u64 {
    let b = bufaddr(mem);
    return check(b + 8, b, 8);
}
