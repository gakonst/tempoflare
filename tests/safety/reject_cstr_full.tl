// A string that fills its array leaves no 0 inside it.
// Expected: tl0c: error 65 line 14 (the call len(key))
var key: [u8; 4] = "abcd";

@total @cstr(s, 64) fn len(s: u64) -> u64 {
    let i = 0;
    while load8(s + i) != 0 fuel 64 {
        i = i + 1;
    }
    return i;
}

fn main() -> u64 {
    return len(key);
}
