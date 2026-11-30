// AdmOk, W4's admission token for selection: a predicate-sealed type minted
// in a checked function (this file is not @legacy and nothing below but the
// mapping is @trusted) from a ready-ring record read through @span
// accessors. The ring is a MAP_SHARED mapping that another process (the
// admission workers) writes while we read it, so the TOCTOU rule: the
// checker cannot tell shared memory from private, so adm_ok must read only
// a private copy: adm_take copies the record out of the ring first, word by
// word through ring_ld, then adm_ok validates the copy and the token names
// the copy, never the ring slot (a ring word re-read after the check may
// already hold another record). Runs: exit 0.
sealed AdmOk = adm_ok(i);
const REC_W = 4;          // words per record: sender, nonce, gas limit, fee cap
const RING_N = 64;        // records in the ring
const RING_WN = 256;      // RING_N * REC_W words
const RING_B = 2048;      // RING_WN * 8 bytes
const PRIV_N = 8;         // private copies
var adm_rec: [u64; 32];   // PRIV_N * REC_W words, this process's own
var picked: u64;

@trusted("raw syscall: mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE); halts when it fails, so the result maps n bytes shared with the processes forked after it") @span(return, n) fn ring_map(n: u64) -> u64 {
    let p = syscall6(9, 0, n, 3, 16417, 18446744073709551615, 0);
    if p > 18446744073709547520 {
        exit(70);
    }
    return p;
}

// Word i of the n-word span at base (one load: the value may change after).
@halts("stops the process") @span(base, n * 8) @pre(i < n) fn ring_ld(base: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        exit(70);
    }
    return load64(base + i * 8);
}

@halts("stops the process") @span(base, n * 8) @pre(i < n) fn ring_st(base: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n {
        exit(70);
    }
    store64(base + i * 8, v);
    return 0;
}

// Copy ring record k into private copy i; returns i.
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

// The predicate: private copy i is admissible (reads only adm_rec).
@total fn adm_ok(i: u64) -> u64 {
    if i >= PRIV_N {
        return 0;
    }
    let b = i * REC_W;
    return adm_rec[b] != 0 && adm_rec[b + 2] <= 30000000 && adm_rec[b + 3] >= 1;
}

// Selection takes only admitted copies: no re-validation here.
@total fn pr_take(a: AdmOk) -> u64 {
    if a >= PRIV_N {
        return 0;
    }
    let g = adm_rec[a * REC_W + 2];
    if picked > 1000000000000 || g > 30000000 {
        return 0;
    }
    picked = picked + g;
    return 1;
}

// The checked mint: copy, then check the copy, then pass it on.
@total @span(ring, RING_B) fn adm_admit(ring: u64, k: u64, i: u64) -> u64 {
    let c = adm_take(ring, k, i);
    if adm_ok(c) == 0 {
        return 0;
    }
    return pr_take(c);
}

fn main() -> u64 {
    let ring = ring_map(RING_B);
    // record 0: sender 7, gas 21000, fee 1 (admissible); record 1: sender 0
    ring_st(ring, RING_WN, 0, 7);
    ring_st(ring, RING_WN, 2, 21000);
    ring_st(ring, RING_WN, 3, 1);
    ring_st(ring, RING_WN, 6, 21000);
    ring_st(ring, RING_WN, 7, 1);
    let n = adm_admit(ring, 0, 0) + adm_admit(ring, 1, 1);
    if n != 1 || picked != 21000 {
        return 1;
    }
    return 0;
}
