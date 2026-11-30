// Regression test of the precompiles' mapping-slot digest cache (node/
// handler.tl hd_map, hd_map2: HD_MC_N direct-mapped entries per half, keyed
// by the whole 64-byte preimage). 3 HD_MC_N keys (three per entry, so entries
// are replaced and found replaced), 20- and 32-byte, each at two slots, are
// mapped in order, again in reverse and again in order; every digest must
// equal keccak256(pad32(key) || pad32(slot)) computed here, hd_map2 with the
// slot as its 32-byte base must give the same digest from the other half,
// and a key one byte away (or the same key at the other slot) never takes
// another's entry. Then preimages one word apart (hm_word_pass) must
// never share a digest. Prints "hd_map checks C hits H misses M bad B"; exits 1
// on a bad digest or with no hit or no miss.
//   tests/node/pc/run.sh builds and runs it.

var hm_m0: [u8; 16] = "hd_map checks ";
var hm_m1: [u8; 8] = " hits ";
var hm_m2: [u8; 16] = " misses ";
var hm_m3: [u8; 8] = " bad ";
var hm_bad: u64;

// The NUL-terminated text in the n bytes at p.
@span(p, n) @pre(n <= 64) fn hm_puts(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        let c = load8(p + i);
        if c == 0 {
            return 0;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}
var hm_n: u64;

@span(out32, 32, key, klen, b, 64) @pre(klen <= 32) fn hm_ref(out32: u64, key: u64, klen: u64, slot: u64, b: u64) -> u64 {
    hd_zero(b, 64);
    hd_copy(b + 32 - klen, key, klen);
    hd_put64be(b + 56, slot);
    keccak256(b, 64, out32);
    return 0;
}

@span(key, klen, t, 256) @pre(klen <= 32) fn hm_one(key: u64, klen: u64, slot: u64, t: u64) -> u64 {
    hm_ref(t, key, klen, slot, t + 64);
    hd_map(t + 32, key, klen, slot);
    if mem_eq(t, t + 32, 32) == 0 {
        hm_bad = wadd(hm_bad, 1);
    }
    hd_zero(t + 128, 32);
    hd_put64be(t + 152, slot);
    hd_map2(t + 32, key, klen, t + 128);
    if mem_eq(t, t + 32, 32) == 0 {
        hm_bad = wadd(hm_bad, 1);
    }
    hm_n = wadd(hm_n, 2);
    return 0;
}

// key i: 32 bytes of keccak256(i), the first klen used
@span(k, 32) fn hm_key(k: u64, i: u64, klen: u64) -> u64 {
    let b = nd_alloc(8);
    store64(b, i);
    keccak256(b, 8, k);
    return klen;
}

@span(t, 256, k, 64) fn hm_pass(t: u64, k: u64, n: u64, rev: u64) -> u64 {
    let j = 0;
    while j < n fuel 1048576 {
        let i = j;
        if rev == 1 {
            i = n - 1 - j;
        }
        let klen = 20 + 12 * (i & 1);
        hm_key(k, i, klen);
        hm_one(k, klen, 9, t);
        hm_one(k, klen, 10, t);
        // one byte away: its own digest, not this key's entry
        store8(k + (i % klen), load8(k + (i % klen)) ^ 1);
        hm_one(k, klen, 9, t);
        j = j + 1;
    }
    return 0;
}

// hd_map2 of key (32 bytes) at base32 against keccak256(key || base32).
@span(key, 32, base32, 32, t, 128) fn hm_two(key: u64, base32: u64, t: u64) -> u64 {
    hd_copy(t + 64, key, 32);
    hd_copy(t + 96, base32, 32);
    keccak256(t + 64, 64, t);
    hd_map2(t + 32, key, 32, base32);
    if mem_eq(t, t + 32, 32) == 0 {
        hm_bad = wadd(hm_bad, 1);
    }
    hm_n = wadd(hm_n, 1);
    return 0;
}

// Preimages one 8-byte word apart (word w: 0..3 the key's, 4..7 the
// base's): 32,768 pairs per word, so about 8 pairs share their entry (a
// 12-bit index), and an entry compared on fewer than all eight words hands
// the second its first's digest.
@span(t, 256, k, 64) @pre(w < 8) fn hm_word_pass(t: u64, k: u64, w: u64) -> u64 {
    let base = t + 192;
    let j = 0;
    while j < 32768 fuel 32768 {
        let b = nd_alloc(8);
        store64(b, wadd(j, w << 32));
        keccak256(b, 8, k);
        keccak256(k, 32, base);
        hm_two(k, base, t);
        let x = wadd(wmul(j, 0x9e3779b97f4a7c15), 1);
        if w < 4 {
            let p = k + 8 * w;
            store64(p, load64(p) ^ x);
        } else {
            let q = t + 192 + 8 * (w - 4);
            store64(q, load64(q) ^ x);
        }
        hm_two(k, base, t);
        j = j + 1;
    }
    return 0;
}

fn main() -> u64 {
    na_init();
    np_init();
    let t = nd_alloc(256);
    let k = nd_alloc(64);
    let n = 3 * HD_MC_N;
    hm_pass(t, k, n, 0);
    hm_pass(t, k, n, 1);
    hm_pass(t, k, n, 0);
    let w = 0;
    while w < 8 fuel 8 {
        hm_word_pass(t, k, w);
        w = w + 1;
    }
    hm_puts(bufaddr(hm_m0), 16);
    put_num(hm_n);
    hm_puts(bufaddr(hm_m1), 8);
    put_num(hd_mc_hit);
    hm_puts(bufaddr(hm_m2), 16);
    put_num(hd_mc_miss);
    hm_puts(bufaddr(hm_m3), 8);
    put_num(hm_bad);
    put(10);
    flush();
    if hm_bad != 0 || hd_mc_hit == 0 || hd_mc_miss == 0 {
        return 1;
    }
    return 0;
}
