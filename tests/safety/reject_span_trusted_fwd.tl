// A checked caller of a @trusted forwarder (diff_fee.tl's df_hd_set_user
// shape): the forwarder's body is trusted, but its @span obligations still
// bind every caller. to holds 20 bytes and the forwarder says 32.
// Expected: tl0c: error 65 line 14 (the call fwd(1, to20, buf, 8))
var to20: [u8; 20];
var buf: [u8; 8];

@trusted("raw back end: reads byte 31 of to and the last of n >= 1 bytes at data") fn back(to: u64, data: u64, n: u64) -> u64 { return load8(to + 31) ^ load8(data + n - 1); }

@trusted("the 32-byte to (none when h is 0) and n bytes at data") @span(to, 32, data, n) fn fwd(h: u64, to: u64, data: u64, n: u64) -> u64 { if h == 0 || n == 0 { return 0; } return back(to, data, n); }

fn main() -> u64 {
    let r = 0;
    r = fwd(1, to20, buf, 8);
    return r & 1;
}
