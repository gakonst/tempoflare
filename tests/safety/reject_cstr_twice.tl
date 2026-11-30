// A second step in the body could move the cursor past the 0.
// Expected: tl0c: error 65 line 7 (load8(s + i))
var key: [u8; 8] = "abc";

@total @cstr(s, 64) fn len(s: u64) -> u64 {
    let i = 0;
    while load8(s + i) != 0 fuel 64 {
        i = i + 1;
        if i == 2 {
            i = i + 1;
        }
    }
    return i;
}

fn main() -> u64 {
    return len(key);
}
