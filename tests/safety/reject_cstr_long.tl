// A string whose 0 is at index K or past it: the loop could run K times.
// Expected: tl0c: error 65 line 14 (the call len(key))
var key: [u8; 16] = "abcdefgh";

@total @cstr(s, 8) fn len(s: u64) -> u64 {
    let i = 0;
    while load8(s + i) != 0 fuel 8 {
        i = i + 1;
    }
    return i;
}

fn main() -> u64 {
    return len(key);
}
