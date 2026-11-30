// Keccak check: st_keccak256 (mpt.tl: word-wise sponge over crypto's unrolled
// ct_keccak_f) against published digests, and on random inputs of every
// length 0..600 (block boundaries 135/136/137, 271/272) against crypto's
// keccak256 twice: its byte-wise sponge with the reference round loop
// (ct_keccak_f_ref) and with the unrolled permutation.
//   keccak_test    prints "keccak vectors=<n> compared=<n> bad=<n>"; exit 0 iff bad == 0
// Build: crypto/keccak.tl crypto/keccak_f.tl rlp.tl store/mpt.tl store/lines.tl
//        store/drivers/keccak_test.tl

var kt_rng: u64;

fn kt_next() -> u64 {
    kt_rng = wadd(kt_rng, 0x9E3779B97F4A7C15);
    let z = kt_rng;
    z = wmul(z ^ (z >> 30), 0xBF58476D1CE4E5B9);
    z = wmul(z ^ (z >> 27), 0x94D049BB133111EB);
    return z ^ (z >> 31);
}

fn kt_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1024 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn main() -> u64 {
    let buf = mpt_block(1024, 0);
    let o1 = mpt_block(64, 0);
    let o2 = mpt_block(64, 0);
    let o3 = mpt_block(64, 0);
    let w = mpt_block(64, 0);
    let bad = 0;
    let vec = 0;
    // keccak256("") and keccak256("abc"), as little-endian u64 words
    st_keccak256(buf, 0, o1);
    store64(w, 0x3c23f7860146d2c5); store64(w + 8, 0xc003c7dcb27d7e92);
    store64(w + 16, 0x3b2782ca53b600e5); store64(w + 24, 0x70a4855d04d8fa7b);
    if kt_eq(o1, w, 32) == 0 { bad = bad + 1; }
    vec = vec + 1;
    store8(buf, 'a'); store8(buf + 1, 'b'); store8(buf + 2, 'c');
    st_keccak256(buf, 3, o1);
    store64(w, 0x4fa945ea7a65034e); store64(w + 8, 0x67d6c826a87bd4c7);
    store64(w + 16, 0x36a0643ae3e6d1c0); store64(w + 24, 0x456c2da18ff544ec);
    if kt_eq(o1, w, 32) == 0 { bad = bad + 1; }
    vec = vec + 1;
    kt_rng = 7;
    let cmp = 0;
    let n = 0;
    while n <= 600 fuel 1024 {
        let i = 0;
        while i < n fuel 1024 {
            store8(buf + i, kt_next() & 255);
            i = i + 1;
        }
        k_use_ref = 0;
        st_keccak256(buf, n, o1);
        k_use_ref = 1;
        keccak256(buf, n, o2);
        k_use_ref = 0;
        keccak256(buf, n, o3);
        if kt_eq(o1, o2, 32) == 0 || kt_eq(o1, o3, 32) == 0 {
            bad = wadd(bad, 1);
        }
        cmp = cmp + 1;
        n = n + 1;
    }
    mv_put('k'); mv_put('e'); mv_put('c'); mv_put('c'); mv_put('a'); mv_put('k');
    mv_put(' '); mv_put('v'); mv_put('e'); mv_put('c'); mv_put('t'); mv_put('o'); mv_put('r'); mv_put('s'); mv_put('=');
    mv_num(vec);
    mv_put(' '); mv_put('c'); mv_put('o'); mv_put('m'); mv_put('p'); mv_put('a'); mv_put('r'); mv_put('e'); mv_put('d'); mv_put('=');
    mv_num(cmp);
    mv_put(' '); mv_put('b'); mv_put('a'); mv_put('d'); mv_put('=');
    mv_num(bad);
    mv_put('\n');
    mv_flush();
    if bad == 0 {
        return 0;
    }
    return 1;
}

