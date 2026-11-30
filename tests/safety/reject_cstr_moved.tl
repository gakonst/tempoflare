// A C-string parameter the body assigns is no string any more.
// Expected: tl0c: error 65 line 10 (load8(s + i))
var key: [u8; 8] = "abc";

@total @cstr(s, 64) fn len(s: u64) -> u64 {
    if s == 1 {
        s = 0;
    }
    let i = 0;
    while load8(s + i) != 0 fuel 64 {
        i = i + 1;
    }
    return i;
}

fn main() -> u64 {
    return len(key);
}
