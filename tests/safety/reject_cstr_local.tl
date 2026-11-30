// A plain pointer is no C-string argument.
// Expected: tl0c: error 65 line 14 (the call len(p))
var key: [u8; 8] = "abc";

@total @cstr(s, 64) fn len(s: u64) -> u64 {
    let i = 0;
    while load8(s + i) != 0 fuel 64 {
        i = i + 1;
    }
    return i;
}

@total fn call(p: u64) -> u64 {
    return len(p);
}

fn main() -> u64 {
    return call(0);
}
