// A C-string global whose address escapes (bufaddr into a local) can be
// written through the copy.
// Expected: tl0c: error 65 line 17 (the call len(key))
var key: [u8; 8] = "abc";

@total @cstr(s, 64) fn len(s: u64) -> u64 {
    let i = 0;
    while load8(s + i) != 0 fuel 64 {
        i = i + 1;
    }
    return i;
}

fn main() -> u64 {
    let p = bufaddr(key);
    store8(p + 3, 65);
    return len(key);
}
