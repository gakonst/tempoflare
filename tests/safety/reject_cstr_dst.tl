// mem_copy may read a C-string global (its source), never write it.
// Expected: tl0c: error 65 line 25 (the call len(key))
var key: [u8; 8] = "abc";
var src: [u8; 8] = "zzzzzzzz";

@trusted("raw memmove of n bytes") fn mem_copy(dst: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        store8(dst + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

@total @cstr(s, 64) fn len(s: u64) -> u64 {
    let i = 0;
    while load8(s + i) != 0 fuel 64 {
        i = i + 1;
    }
    return i;
}

fn main() -> u64 {
    mem_copy(bufaddr(key), bufaddr(src), 8);
    return len(key);
}
