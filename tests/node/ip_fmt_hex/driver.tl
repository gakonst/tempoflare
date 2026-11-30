// The runner supplies rt.tl and the exact extracted production helper.
// Emit length + all 16 buffer bytes for each input. The external Python
// oracle checks hex, length, unused destination bytes and both canaries.
var ih_buf: [u8; 16];

fn main() -> u64 {
    let dst = bufaddr(ih_buf) + 3;
    // Explicitly require an unaligned destination, not just an offset.
    if (dst & 7) == 0 { return 1; }
    let arm = 0;
    while arm < 4 fuel 4 {
        let high = 0;
        if arm == 1 { high = 1; }
        if arm == 2 { high = 20015998343868; }
        if arm == 3 { high = 281474976710655; }
        let low = 0;
        while low < 65536 fuel 65536 {
            let i = 0;
            while i < 16 fuel 16 {
                ih_buf[i] = 165;
                i = i + 1;
            }
            let n = ip_fmt_hex(dst, (high << 16) | low);
            if n < 1 || n > 4 { return 2; }
            put(n);
            i = 0;
            while i < 16 fuel 16 {
                put(ih_buf[i]);
                i = i + 1;
            }
            low = low + 1;
        }
        arm = arm + 1;
    }
    flush();
    return 0;
}

// The test's raw pointer setup is not a production proof.
@legacy;
