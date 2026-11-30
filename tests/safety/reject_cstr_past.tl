// The cursor is at most the 0's index: the byte after it is not proven.
// Expected: tl0c: error 65 line 9 (load8(s + i + 1))
var key: [u8; 8] = "abc";

@total @cstr(s, 64) fn len(s: u64) -> u64 {
    let i = 0;
    let c = 0;
    while load8(s + i) != 0 fuel 64 {
        c = c ^ load8(s + i + 1);
        i = i + 1;
    }
    return i + c;
}

fn main() -> u64 {
    return len(key);
}
