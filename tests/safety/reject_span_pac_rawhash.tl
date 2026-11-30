// A code-cache lookup that takes the caller's 32-byte code hash and n-byte
// code as declared spans: ev_pac_get's shape (exec/evm.tl). A caller that
// passes a raw address for the hash (here the integer 64) would have it read
// 32 bytes anywhere.
// Expected: tl0c: error 65 line 18 (the call get(64, code, 16))
var code: [u8; 16];
var key: [u8; 32];

@trusted("reads the 32-byte hash and the n-byte code") @span(h32, 32, c, n) fn get(h32: u64, c: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return load8(h32) + load8(c + n - 1);
}

fn main() -> u64 {
    let a = get(key, code, 16);
    return a + get(64, code, 16);
}
