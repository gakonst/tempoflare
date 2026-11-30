// vd_on_notar / vd_on_bf (drivers/sx_validator.tl): the resolver's answer
// m (mn bytes) holds a certificate at rv_off; the driver takes it with
// mem_sl(m, mn, rv_off, len), which halts unless it lies in m. Reading it
// as m + off with an offset the peer chose is rejected.
// Expected: tl0c: error 65 line 13 (the load at m + off)
var msg: [u8; 64];
var off: u64;

@span(m, mn) fn on_notar(m: u64, mn: u64) -> u64 {
    if mn < 1 {
        return 0;
    }
    return load8(m + off);
}

fn main() -> u64 {
    off = 100;
    return on_notar(msg, 64);
}
