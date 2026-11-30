// Test driver for src-tl/crypto/blake2f.tl, linked by
// tests/crypto_blake2f.tl with drivers/vecfile.tl. Self-checking: one
// vector per line on stdin, hex fields ("-" empty), its expected result
// last; '#' lines are comments:
//   b INPUT OUTPUT           blake2f_precompile (EIP-152) returns 64 and
//                            OUTPUT, and blake2f on INPUT's fields agrees
//   b INPUT fail             blake2f_precompile rejects INPUT (returns 0)
// INPUT is at most B2FD_IN bytes. Prints MISMATCH lines and "blake2f: ok /
// total vectors"; exit 1 unless all pass.

const B2FD_IN = 512;

var b2fd_m_sum: [u8; 16] = "blake2f";
var b2fd_o: [u8; 64];
var b2fd_h: [u8; 64];

fn b2fd_vec() -> u64 {
    let c = vf_op();
    if c == 'b' {
        // b INPUT OUTPUT|fail: blake2f_precompile, then (valid inputs) the
        // same through blake2f on the unpacked fields with h in place
        let n = vf_blen(1);
        if n > B2FD_IN {
            exit(5);
        }
        let in = vf_get(1, B2FD_IN);
        let o = bufaddr(b2fd_o);
        let w = blake2f_precompile(in, n, o);
        if vf_isfail(2) == 1 {
            return vf_check(w == 0, o, 0);
        }
        let good = w == 64 && vf_eq(o, 64, 2);
        let i = 0;
        while i < 64 fuel 64 {
            b2fd_h[i] = load8(in + 4 + i);
            i = i + 1;
        }
        let rounds = (load8(in) << 24) | (load8(in + 1) << 16) | (load8(in + 2) << 8) | load8(in + 3);
        let h = bufaddr(b2fd_h);
        blake2f(rounds, h, in + 68, in + 196, load8(in + 212));
        return vf_check(good && vf_eq(h, 64, 2), o, 64);
    }
    exit(5);
    return 0;
}

fn blake2f_drv_main() -> u64 {
    read_all();
    let it = 0;
    while it < MAX_SRC && vf_next() == 1 fuel MAX_SRC {
        it = it + 1;
        b2fd_vec();
    }
    return vf_done(bufaddr(b2fd_m_sum), 16);
}
