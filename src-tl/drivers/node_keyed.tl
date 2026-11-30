// Keyed tables (tl0c/det.tl's @keyed; node/hex.tl nd_sip13, nd_khome;
// node/mempool.tl's mp_incx): SipHash-1-3 against the reference's values,
// then a clustered input: NK_K keys whose home under the old fixed
// hash ((k ^ (k >> 29)) & mask) is one cell. Inserted into a table probed
// with the old hash, the probe displacements grow quadratically; inserted
// into the mempool's real included-keys table (mp_incx_put, keyed by mp_hk
// from nd_random64 at mp_init), they stay flat. Three rounds: the random
// key, then the fixed keys 1 and 99991 (the result must not depend on the
// key). Prints one line per round, "keyed keys/old/keyed/found/bad K O S F
// B" (O and S the sums of displacements: the probe steps the inserts
// took), and exits 1 when a vector differs or the keyed table degrades
// (over 4 steps per key on average) or loses a key.

const B_TXS = 1;                 // node/import.tl's, for mp_seen (not linked here)
const NK_N = 131072;             // MP_INCXN
const NK_K = 20000;
var nk_ref: [u64; NK_N];
var nk_kt: [u8; 32] = "keyed keys/old/keyed/found/bad ";

fn nk_old_home(k: u64) -> u64 {
    return (k ^ (k >> 29)) & (NK_N - 1);
}

// The old table's insert: its displacement (probe steps past the home).
fn nk_ref_put(k: u64) -> u64 {
    let i = nk_old_home(k);
    let d = 0;
    while d < NK_N && nk_ref[i] != 0 fuel NK_N {
        i = (i + 1) & (NK_N - 1);
        d = d + 1;
    }
    if d == NK_N {
        return d;
    }
    nk_ref[i] = k;
    return d;
}

// Key k's displacement in the real mp_incx: steps from its keyed home to
// its cell (NK_N when it is not there).
fn nk_real_disp(k: u64) -> u64 {
    let i = mp_home(k, NK_N) & (NK_N - 1);
    let d = 0;
    while d < NK_N && mp_incx[i] != k fuel NK_N {
        i = (i + 1) & (NK_N - 1);
        d = d + 1;
    }
    return d;
}

fn nk_vec(k0: u64, k1: u64, m: u64, want: u64) -> u64 {
    let h = nd_sip13(k0, k1, m);
    if h != want {
        put_num(h);
        put(' ');
        put_num(want);
        put(10);
        return 1;
    }
    return 0;
}

fn nk_head() -> u64 {
    let i = 0;
    while i < 31 fuel 32 {
        put(nk_kt[i]);
        i = i + 1;
    }
    return 0;
}

// One round: both tables emptied, the clustered keys inserted; 0 when the
// keyed table stayed flat and found every key.
fn nk_round() -> u64 {
    let x = 0;
    while x < NK_N fuel NK_N {
        nk_ref[x] = 0;
        mp_incx[x] = 0;
        x = x + 1;
    }
    // the cluster: (j << 47) | c has the old home c for every j
    let c = 12345;
    let bad = 0;
    let so = 0;
    let j = 1;
    while j <= NK_K fuel NK_K {
        let k = (j << 47) | c;
        if nk_old_home(k) != c {
            bad = wadd(bad, 1);
        }
        so = wadd(so, nk_ref_put(k));
        mp_incx_put(k);
        j = j + 1;
    }
    let sk = 0;
    let found = 0;
    j = 1;
    while j <= NK_K fuel NK_K {
        let k = (j << 47) | c;
        sk = wadd(sk, nk_real_disp(k));
        found = wadd(found, mp_incx_has(k));
        j = j + 1;
    }
    nk_head();
    put_num(NK_K);
    put(' ');
    put_num(so);
    put(' ');
    put_num(sk);
    put(' ');
    put_num(found);
    put(' ');
    put_num(bad);
    put(10);
    if bad != 0 || found != NK_K || sk > 4 * NK_K {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    let bad = 0;
    bad = wadd(bad, nk_vec(0, 0, 0, 13646096770106105413));
    bad = wadd(bad, nk_vec(506097522914230528, 1084818905618843912, 506097522914230528, 3931806377309739662));
    bad = wadd(bad, nk_vec(81985529216486895, 18364758544493064720, 16045690984503098046, 7578529429243262560));
    bad = wadd(bad, nk_vec(18446744073709551615, 18446744073709551615, 18446744073709551615, 6563635439525789890));
    mp_init();
    bad = wadd(bad, nk_round());
    mp_hk = 1;
    bad = wadd(bad, nk_round());
    mp_hk = 99991;
    bad = wadd(bad, nk_round());
    flush();
    if bad != 0 {
        return 1;
    }
    return 0;
}
