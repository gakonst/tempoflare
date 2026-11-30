// Random trie and state generator for the alloy-trie oracle: writes tests in
// the line protocol of drivers/trie.tl with "R -" roots, for
//   trie_gen | tl-trie | trie
// where oracle/'s tl-trie (alloy-trie's HashBuilder) fills in each root and
// trie.tl (mpt.tl, state_root.tl) checks it. Test kinds, round robin:
//   0 plain trie, one key length per test (1..32 bytes, alloy's Nibbles
//     limit), keys grown from
//     earlier keys so they share long prefixes
//   1 plain trie, mixed key lengths kept prefix-free (HashBuilder has no
//     branch values; the Ethereum vectors cover those)
//   2 secure trie (S), any key lengths, prefixes allowed
//   3 state: accounts (A) with storage (K): zero and repeated slots, a later
//     listing of an address replacing the earlier one
// Values are 1..80 bytes, so nodes fall on both sides of the 32-byte
// embedding threshold; puts overwrite and delete (D) present and absent keys.
//   trie_gen [tests] [seed]    needs lines.tl

var tg_rng: u64;

@total fn tg_next() -> u64 {
    tg_rng = wadd(tg_rng, 0x9E3779B97F4A7C15);
    let z = tg_rng;
    z = wmul(z ^ (z >> 30), 0xBF58476D1CE4E5B9);
    z = wmul(z ^ (z >> 27), 0x94D049BB133111EB);
    return z ^ (z >> 31);
}

const TG_MAXK = 160;
const TG_KW = 48;
const TG_NK = 224;
var tg_keys: [u8; 10752];
var tg_klen: [u64; TG_NK];
@range(TG_MAXK) var tg_nk: u64;
var tg_buf: [u8; 256];

// A byte from a small alphabet (so nibbles collide) or any byte.
@total fn tg_byte() -> u64 {
    let p = tg_next() % 6;
    if p == 0 { return 0x00; }
    if p == 1 { return 0x01; }
    if p == 2 { return 0x10; }
    if p == 3 { return 0xab; }
    return tg_next() % 256;
}

// The n bytes at a in hex, "-" when empty.
@total @span(a, n) @pre(n <= 256) fn tg_hex(a: u64, n: u64) -> u64 {
    if n == 0 {
        mv_put('-');
        return 0;
    }
    mv_hexout(a, n);
    return 0;
}

// Random value of 1..80 bytes in tg_buf; returns its length.
@total fn tg_val() -> u64 {
    let k = tg_next() % 5;
    let n = 1;
    if k == 0 {
        n = 1;
    } else if k == 1 {
        n = 1 + tg_next() % 8;
    } else if k == 2 {
        n = 20 + tg_next() % 16;
    } else {
        n = 1 + tg_next() % 80;
    }
    let i = 0;
    while i < n && i < 128 fuel 128 {
        tg_buf[i] = tg_byte();
        i = i + 1;
    }
    return n;
}

// Key a is a prefix of b or b of a (keys ki and kj, of al and bl bytes).
@total @pre(ki < TG_NK && kj < TG_NK && al <= TG_KW && bl <= TG_KW) fn tg_prefix_rel(ki: u64, al: u64, kj: u64, bl: u64) -> u64 {
    let m = al;
    if bl < m {
        m = bl;
    }
    let i = 0;
    while i < m && i < TG_KW fuel 64 {
        if tg_keys[TG_KW * ki + i] != tg_keys[TG_KW * kj + i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// New key of length l (<= 32) at slot tg_nk, grown from an earlier key's
// prefix.
@total @pre(l <= 32) fn tg_newkey(l: u64) -> u64 {
    let nk = tg_nk;
    let ka = TG_KW * nk;
    let keep = 0;
    if nk > 0 && tg_next() % 3 != 0 {
        let src = tg_next() % nk;
        keep = tg_next() % (l + 1);
        if keep > tg_klen[src] {
            keep = tg_klen[src];
        }
        let j = 0;
        while j < keep && j < TG_KW fuel 64 {
            tg_keys[ka + j] = tg_keys[TG_KW * src + j];
            j = j + 1;
        }
    }
    let j = keep;
    while j < l && j < TG_KW fuel 64 {
        tg_keys[ka + j] = tg_byte();
        j = j + 1;
    }
    tg_klen[nk] = l;
    return nk;
}

// Key ki (its length from tg_klen) in hex.
@total @pre(ki < TG_NK) fn tg_key_hex(ki: u64) -> u64 {
    let kl = tg_klen[ki];
    if kl > TG_KW {
        kl = TG_KW;
    }
    tg_hex(bufaddr(tg_keys) + TG_KW * ki, kl);
    return 0;
}

@total fn tg_kv_ops(kind: u64) -> u64 {
    let fixed = 1 + tg_next() % 32;
    let ops = 1 + tg_next() % 120;
    let i = 0;
    while i < ops && i < 1024 fuel 1024 {
        let r = tg_next() % 10;
        let ki = 0;
        let ok = 1;
        let nk = tg_nk;
        if nk == 0 || (r < 6 && nk < TG_MAXK) {
            let l = fixed;
            if kind != 0 {
                l = 1 + tg_next() % 10;
            }
            let ka = tg_newkey(l);
            if kind == 1 {
                let j = 0;
                while j < nk && j < TG_MAXK fuel TG_MAXK {
                    let jl = tg_klen[j];
                    if jl <= TG_KW && tg_prefix_rel(ka, l, j, jl) == 1 {
                        ok = 0;
                    }
                    j = j + 1;
                }
            }
            if ok == 1 {
                ki = nk;
                if nk < TG_MAXK {
                    tg_nk = nk + 1;
                }
            }
        } else {
            ki = tg_next() % nk;
        }
        if ok == 1 {
            if r >= 8 {
                mv_put('D'); mv_put(' ');
                tg_key_hex(ki);
            } else {
                let vl = tg_val();
                mv_put('P'); mv_put(' ');
                tg_key_hex(ki);
                mv_put(' ');
                if vl > 256 {
                    vl = 256;
                }
                tg_hex(bufaddr(tg_buf), vl);
            }
            mv_put('\n');
        }
        i = i + 1;
    }
    return 0;
}

// A big-endian word of 0..n random bytes (n <= 32), often small or zero.
@total @pre(n <= 32) fn tg_word(n: u64) -> u64 {
    let l = tg_next() % (n + 1);
    if tg_next() % 4 == 0 {
        l = 0;
    }
    if l == 0 {
        mv_put('0'); mv_put('x'); mv_put('0');
        return 0;
    }
    let i = 0;
    while i < l && i < 32 fuel 32 {
        tg_buf[i] = tg_next() % 256;
        i = i + 1;
    }
    mv_hexout(bufaddr(tg_buf), l);
    return 0;
}

@total fn tg_state() -> u64 {
    let na = 1 + tg_next() % 60;
    let i = 0;
    while i < na && i < 64 fuel 64 {
        // a repeated address now and then: the later listing wins
        let nk = tg_nk;
        let ki = nk;
        if nk > 0 && (nk == TG_MAXK || tg_next() % 8 == 0) {
            ki = tg_next() % nk;
        } else {
            let j = 0;
            while j < 20 fuel 20 {
                tg_keys[TG_KW * nk + j] = tg_byte();
                j = j + 1;
            }
            if nk < TG_MAXK {
                tg_nk = nk + 1;
            }
        }
        mv_put('A'); mv_put(' ');
        mv_hexout(bufaddr(tg_keys) + TG_KW * ki, 20);
        mv_put(' ');
        tg_word(8);
        mv_put(' ');
        tg_word(32);
        mv_put(' ');
        let cl = 0;
        if tg_next() % 3 == 0 {
            cl = 1 + tg_next() % 100;
        }
        let j = 0;
        while j < cl && j < 128 fuel 128 {
            tg_buf[j] = tg_next() % 256;
            j = j + 1;
        }
        tg_hex(bufaddr(tg_buf), cl);
        mv_put('\n');
        let ns = tg_next() % 30;
        if tg_next() % 3 == 0 {
            ns = 0;
        }
        j = 0;
        while j < ns && j < 32 fuel 32 {
            mv_put('K'); mv_put(' ');
            if tg_next() % 4 == 0 {
                // a small slot, so repeats happen
                mv_num(tg_next() % 4);
            } else {
                tg_word(32);
            }
            mv_put(' ');
            tg_word(32);
            mv_put('\n');
            j = j + 1;
        }
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    let tests = mv_argnum(1, 400);
    let seed = mv_argnum(2, 1);
    tg_rng = wmul(seed, 0xD1B54A32D192ED03);
    let t = 0;
    while t < tests && t < 1099511627776 fuel 1099511627776 {
        let kind = t % 4;
        tg_nk = 0;
        mv_put('T'); mv_put(' '); mv_put('g');
        mv_num(seed); mv_put('-'); mv_num(t); mv_put('-'); mv_num(kind);
        mv_put('\n');
        if kind == 2 {
            mv_put('S'); mv_put('\n');
        }
        if kind == 3 {
            tg_state();
        } else {
            tg_kv_ops(kind);
        }
        mv_put('R'); mv_put(' '); mv_put('-'); mv_put('\n');
        t = t + 1;
    }
    mv_flush();
    return 0;
}
