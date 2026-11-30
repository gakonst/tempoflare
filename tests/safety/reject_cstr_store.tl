// A C-string byte is read only: a store could take its 0 away.
// Expected: tl0c: error 65 line 8 (store8(s + i, 65))
var key: [u8; 8] = "abc";

@total @cstr(s, 64) fn len(s: u64) -> u64 {
    let i = 0;
    while load8(s + i) != 0 fuel 64 {
        store8(s + i, 65);
        i = i + 1;
    }
    return i;
}

fn main() -> u64 {
    return len(key);
}
