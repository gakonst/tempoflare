// Test driver for src-tl/crypto/x25519.tl, linked by src-tl/tests/
// crypto_x25519.tl (crypto_x25519.files). Self-checking vector lines on
// stdin (drivers/vecfile.tl):
//   x SCALAR U SHARED     x25519 must give SHARED, and return 1 exactly
//                         when SHARED is all zero
//   b SCALAR PUBLIC       x25519_base
//   i N K                 RFC 7748 5.2 iteration: k = u = 9, N times
//                         (k, u) = (x25519(k, u), k); must end at K
// Prints MISMATCH lines and "x25519: ok / total vectors"; exit 1 unless all
// pass; an unknown case exits 5.

const XD_ITER = 1000000;

var xd_name: [u8; 8] = "x25519";

@span(a, 32)
fn xd_iszero(a: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if load8(a + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn xd_x() -> u64 {
    let o = rt_alloc(32);
    let k = vf_get(1, 32);
    let u = vf_get(2, 32);
    let z = x25519(o, k, u);
    return vf_check(vf_eq(o, 32, 3) && z == xd_iszero(o), o, 32);
}

fn xd_base() -> u64 {
    let o = rt_alloc(32);
    let k = vf_get(1, 32);
    x25519_base(o, k);
    return vf_check(vf_eq(o, 32, 2), o, 32);
}

fn xd_iter() -> u64 {
    let n = vf_num(1);
    let o = rt_alloc(32);
    let k = rt_alloc(32);
    let u = rt_alloc(32);
    let i = 0;
    while i < 32 fuel 32 {
        store8(k + i, 0);
        store8(u + i, 0);
        i = i + 1;
    }
    store8(k, 9);
    store8(u, 9);
    let r = 0;
    while r < n && r < XD_ITER fuel XD_ITER {
        x25519(o, k, u);
        i = 0;
        while i < 32 fuel 32 {
            store8(u + i, load8(k + i));
            store8(k + i, load8(o + i));
            i = i + 1;
        }
        r = r + 1;
    }
    return vf_check(vf_eq(k, 32, 2), k, 32);
}

fn xd_vec() -> u64 {
    let c = vf_op();
    if c == 'x' {
        return xd_x();
    }
    if c == 'b' {
        return xd_base();
    }
    if c == 'i' {
        return xd_iter();
    }
    exit(5);
    return 0;
}

fn x25519_drv_main() -> u64 {
    read_all();
    let it = 0;
    while it < MAX_SRC && vf_next() == 1 fuel MAX_SRC {
        it = it + 1;
        xd_vec();
    }
    return vf_done(bufaddr(xd_name), 8);
}
