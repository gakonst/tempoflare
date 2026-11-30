// @modifies of span parameters: fill's list names its span out, so its
// other span buf is read-only, yet it stores through buf.
// Expected: tl0c: error 131 line 13: @modifies of fill does not list span buf, written or passed on in fill
var mem: [u8; 24];
var fills: u64;

@span(out, 8, buf, n)
@modifies(fills, out)
fn fill(out: u64, buf: u64, n: u64) -> u64 {
    let v = load64(buf);
    store64(out, v);
    if n >= 16 {
        store64(buf + 8, v);
    }
    return 0;
}

fn main() -> u64 {
    let b = bufaddr(mem);
    return fill(b + 16, b, 16);
}
