// tl0c: error 116 line 55. Selection given a ring record nobody admitted:
// pr_take takes an AdmOk, and the slot is passed without adm_ok first (the
// fixed shape is ok_admok_ring.tl).
sealed AdmOk = adm_ok(i);
const REC_W = 4;
const RING_N = 64;
const RING_WN = 256;
const RING_B = 2048;
const PRIV_N = 8;
var adm_rec: [u64; 32];
var picked: u64;

@trusted("raw syscall: mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE); halts when it fails, so the result maps n bytes shared with the processes forked after it") @span(return, n) fn ring_map(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 16417, 18446744073709551615, 0);
    if p > 18446744073709547520 {
        exit(70);
    }
    return p;
}

@halts("stops the process") @span(base, n * 8) @pre(i < n) fn ring_ld(base: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        exit(70);
    }
    return load64(base + i * 8);
}

@halts("stops the process") @span(ring, RING_B) fn adm_take(ring: u64, k: u64, i: u64) -> u64 {
    if k >= RING_N || i >= PRIV_N {
        exit(70);
    }
    let j = 0;
    while j < REC_W fuel 4 {
        adm_rec[i * REC_W + j] = ring_ld(ring, RING_WN, k * REC_W + j);
        j = j + 1;
    }
    return i;
}

@total fn adm_ok(i: u64) -> u64 {
    if i >= PRIV_N {
        return 0;
    }
    let b = i * REC_W;
    return adm_rec[b] != 0 && adm_rec[b + 2] <= 30000000 && adm_rec[b + 3] >= 1;
}

@total fn pr_take(a: AdmOk) -> u64 {
    picked = a;
    return 1;
}

@total @span(ring, RING_B) fn adm_admit(ring: u64, k: u64, i: u64) -> u64 {
    // the bug: the copy goes to selection unchecked
    return pr_take(adm_take(ring, k, i));
}

fn main() -> u64 {
    let ring = ring_map(RING_B);
    return adm_admit(ring, 0, 0);
}
