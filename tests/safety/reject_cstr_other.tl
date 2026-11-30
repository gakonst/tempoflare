// One string's cursor says nothing about another string.
// Expected: tl0c: error 65 line 17 (the call cmp(key, sho): t must have 64 bytes)
var key: [u8; 8] = "abcdef";
var sho: [u8; 8] = "a";

@total @cstr(s, 64) fn cmp(s: u64, t: u64) -> u64 {
    let i = 0;
    let c = 0;
    while load8(s + i) != 0 fuel 64 {
        c = c ^ load8(t + i);
        i = i + 1;
    }
    return c;
}

fn main() -> u64 {
    return cmp(key, sho);
}
