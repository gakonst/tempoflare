// refck_root_main.tl: the from-scratch reference root (tests/refck_root.tl,
// rr_) against store/state_root.tl (sr_, over store/mpt.tl's sorted build)
// and store/mpt_mem.tl (mm_, the node's incremental trie), on random
// states. Run by scripts/test.sh (src-tl/tests/refck_root.run).
//
//   refck_root 0 seed accounts maxslots rounds canary
//     accounts with random fields (nonce and balance of every encoded
//     length, a TIP-1108 config commitment on half of them, zero and empty
//     values) and up to maxslots slots each (values of every RLP shape,
//     small-integer and random slot keys); each round changes accounts and
//     slots (new, overwritten, zeroed) and compares the three roots.
//   refck_root 1 seed keys rounds canary
//     raw tries: clustered 32-byte keys (shared prefixes of 0..63 nibbles)
//     and leaf values of 1..100 bytes, so nodes under 32 bytes are inlined
//     and extensions run long; rr_traw and mm_ updated in place (puts,
//     replaces, deletes), store/mpt.tl rebuilt from the model.
// Prints one summary line; exit 1 at the first mismatch (M lines).
// canary (rr_canary): 1 drops the commitment, 2 inlines 32-byte nodes,
// 3 breaks the branch value; each must fail.

const TA = 512;
const TS = 16384;
var t_rng: [u8; 8];
var t_addr: [u8; 10240];
var t_non: [u64; 512];
var t_bal: [u8; 16384];
var t_ch: [u8; 16384];
var t_cc: [u8; 16384];
var t_asr: [u8; 16384];
var t_na: u64;
var t_sa: [u64; 16384];
var t_sk: [u8; 524288];
var t_sv: [u8; 524288];
var t_vl: [u64; 16384];
var t_ns: u64;
var t_b: [u8; 4096];
var t_nk: [u8; 64];
var t_r1: [u8; 32];
var t_r2: [u8; 32];
var t_r3: [u8; 32];

@total fn t_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return kvr_below(bufaddr(t_rng), n);
}

@trusted("test driver: n random bytes at p") fn t_rand(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        store8(p + i, kvr_next(bufaddr(t_rng)) & 255);
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: zeroes n bytes at p") fn t_zero(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        store8(p + i, 0);
        i = i + 1;
    }
    return 0;
}

// A 32-byte word of every RLP shape: zero, one byte under 0x80, one byte
// at or above it, k random low bytes, 32 bytes.
@trusted("test driver: writes 32 bytes at p") fn t_word(p: u64) -> u64 {
    t_zero(p, 32);
    let c = t_below(6);
    if c == 0 {
        return 0;
    }
    if c == 1 {
        store8(p + 31, 1 + t_below(127));
        return 0;
    }
    if c == 2 {
        store8(p + 31, 128 + t_below(128));
        return 0;
    }
    if c == 3 || c == 4 {
        let k = 1 + t_below(32);
        t_rand(p + 32 - k, k);
        return 0;
    }
    t_rand(p, 32);
    store8(p, 1 + t_below(255));
    return 0;
}

@trusted("test driver: account a's fields") fn t_acct(a: u64) -> u64 {
    let c = t_below(5);
    if c == 0 {
        t_non[a] = 0;
    } else if c == 1 {
        t_non[a] = 1 + t_below(127);
    } else if c == 2 {
        t_non[a] = 128 + t_below(1000);
    } else {
        t_non[a] = kvr_next(bufaddr(t_rng));
    }
    t_word(bufaddr(t_bal) + 32 * a);
    if t_below(3) == 0 {
        // the empty code hash
        store8(bufaddr(t_b), 0);
        keccak256(bufaddr(t_b), 0, bufaddr(t_ch) + 32 * a);
    } else {
        t_rand(bufaddr(t_ch) + 32 * a, 32);
    }
    if t_below(2) == 0 {
        t_zero(bufaddr(t_cc) + 32 * a, 32);
    } else {
        t_word(bufaddr(t_cc) + 32 * a);
    }
    return 0;
}

@trusted("test driver: compares two 32-byte words") fn t_eq32(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// A slot of account a: key k32 (an existing one is overwritten), value v32.
@trusted("test driver: the model's slot table") fn t_setslot(a: u64, k32: u64, v32: u64) -> u64 {
    let s = 0;
    while s < t_ns fuel 16384 {
        if t_sa[s] == a && t_eq32(bufaddr(t_sk) + 32 * s, k32) == 1 {
            rr_cp(bufaddr(t_sv) + 32 * s, v32, 32);
            return 0;
        }
        s = s + 1;
    }
    if t_ns >= TS {
        return 0;
    }
    s = t_ns;
    t_ns = s + 1;
    t_sa[s] = a;
    rr_cp(bufaddr(t_sk) + 32 * s, k32, 32);
    rr_cp(bufaddr(t_sv) + 32 * s, v32, 32);
    return 0;
}

@trusted("test driver: a random slot key, a small integer a third of the time") fn t_skey(p: u64) -> u64 {
    if t_below(3) == 0 {
        t_zero(p, 32);
        store8(p + 31, t_below(8));
        return 0;
    }
    return t_rand(p, 32);
}

@trusted("test driver: rr_ over the model") fn t_root_rr(out: u64) -> u64 {
    rr_reset();
    let a = 0;
    while a < t_na fuel 512 {
        rr_account(bufaddr(t_addr) + 20 * a, t_non[a], bufaddr(t_bal) + 32 * a, bufaddr(t_ch) + 32 * a, bufaddr(t_cc) + 32 * a);
        a = a + 1;
    }
    let s = 0;
    while s < t_ns fuel 16384 {
        rr_slot(bufaddr(t_addr) + 20 * t_sa[s], bufaddr(t_sk) + 32 * s, bufaddr(t_sv) + 32 * s);
        s = s + 1;
    }
    return rr_root(out);
}

@trusted("test driver: sr_ over the model") fn t_root_sr(out: u64) -> u64 {
    sr_begin();
    let a = 0;
    while a < t_na fuel 512 {
        sr_account(bufaddr(t_addr) + 20 * a, t_non[a], bufaddr(t_bal) + 32 * a, bufaddr(t_ch) + 32 * a);
        sr_account_ext(bufaddr(t_cc) + 32 * a);
        let s = 0;
        while s < t_ns fuel 16384 {
            if t_sa[s] == a {
                sr_slot(bufaddr(t_sk) + 32 * s, bufaddr(t_sv) + 32 * s);
            }
            s = s + 1;
        }
        a = a + 1;
    }
    return sr_root(out);
}

@trusted("test driver: the 64 nibbles of a 32-byte key into t_nk") fn t_nib(k: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let b = load8(k + i);
        t_nk[2 * i] = (b >> 4) & 15;
        t_nk[2 * i + 1] = b & 15;
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: mm_ over the model, the account leaves encoded with rlp.tl") fn t_root_mm(out: u64) -> u64 {
    let b = bufaddr(t_b);
    let a = 0;
    while a < t_na fuel 512 {
        mm_reset();
        let s = 0;
        while s < t_ns fuel 16384 {
            if t_sa[s] == a && rr_zero(bufaddr(t_sv) + 32 * s, 32) == 0 {
                keccak256(bufaddr(t_sk) + 32 * s, 32, b + 2048);
                t_nib(b + 2048);
                let w = rlp_put_uint_be_s(b, 512, 0, bufaddr(t_sv) + 32 * s, 32);
                mm_put(bufaddr(t_nk), 64, b, w);
            }
            s = s + 1;
        }
        mm_root(bufaddr(t_asr) + 32 * a);
        a = a + 1;
    }
    mm_reset();
    a = 0;
    while a < t_na fuel 512 {
        let o = 0;
        o = o + rlp_put_u64_s(b, 1024, o, t_non[a]);
        o = o + rlp_put_uint_be_s(b, 1024, o, bufaddr(t_bal) + 32 * a, 32);
        o = o + rlp_put_bytes_s(b, 1024, o, bufaddr(t_asr) + 32 * a, 32);
        o = o + rlp_put_bytes_s(b, 1024, o, bufaddr(t_ch) + 32 * a, 32);
        if rr_zero(bufaddr(t_cc) + 32 * a, 32) == 0 {
            store8(b + o, 161);
            store8(b + o + 1, 0);
            rr_cp(b + o + 2, bufaddr(t_cc) + 32 * a, 32);
            o = o + 34;
        }
        let l = mpt_wrap_s(b + 1024, 1024, 0, b, o);
        keccak256(bufaddr(t_addr) + 20 * a, 20, b + 2048);
        t_nib(b + 2048);
        mm_put(bufaddr(t_nk), 64, b + 1024, l);
        a = a + 1;
    }
    return mm_root(out);
}

@trusted("test driver: prints a mismatch") fn t_mis(seed: u64, round: u64) -> u64 {
    mv_put('M'); mv_put(' '); mv_num(seed); mv_put(' '); mv_num(round); mv_put(' ');
    mv_hexout(bufaddr(t_r1), 32); mv_put(' ');
    mv_hexout(bufaddr(t_r2), 32); mv_put(' ');
    mv_hexout(bufaddr(t_r3), 32); mv_put(10);
    return 1;
}

@trusted("test driver: mode 0") fn t_states(seed: u64, na: u64, maxs: u64, rounds: u64) -> u64 {
    if na > TA {
        na = TA;
    }
    let v = bufaddr(t_b) + 3072;
    let k = bufaddr(t_b) + 3136;
    let r = 0;
    let checked = 0;
    while r < rounds fuel 100000 {
        // new accounts (all of them in round 0), changed accounts and slots
        let add = na / 4 + 1;
        if r == 0 {
            add = t_below(na + 1);
        }
        let i = 0;
        while i < add && t_na < na fuel 512 {
            let a = t_na;
            t_na = a + 1;
            t_rand(bufaddr(t_addr) + 20 * a, 20);
            t_acct(a);
            let ns = t_below(maxs + 1);
            let j = 0;
            while j < ns fuel 4096 {
                t_skey(k);
                t_word(v);
                t_setslot(a, k, v);
                j = j + 1;
            }
            i = i + 1;
        }
        if t_na > 0 {
            i = 0;
            while i < 8 fuel 8 {
                let a = t_below(t_na);
                let c = t_below(4);
                if c == 0 {
                    t_acct(a);
                } else if c == 1 && t_ns > 0 {
                    // zero or overwrite an existing slot
                    let s = t_below(t_ns);
                    t_word(v);
                    if t_below(2) == 0 {
                        t_zero(v, 32);
                    }
                    rr_cp(bufaddr(t_sv) + 32 * s, v, 32);
                } else {
                    t_skey(k);
                    t_word(v);
                    t_setslot(a, k, v);
                }
                i = i + 1;
            }
        }
        t_root_rr(bufaddr(t_r1));
        t_root_sr(bufaddr(t_r2));
        t_root_mm(bufaddr(t_r3));
        if t_eq32(bufaddr(t_r1), bufaddr(t_r2)) == 0 || t_eq32(bufaddr(t_r1), bufaddr(t_r3)) == 0 {
            return t_mis(seed, r);
        }
        checked = checked + 1;
        r = r + 1;
    }
    mv_num(checked); mv_put(' ');
    mv_num(t_na); mv_put(' ');
    mv_num(t_ns); mv_put(' ');
    mv_hexout(bufaddr(t_r1), 32); mv_put(10);
    return 0;
}

// mode 1: the model's raw entries are t_sk (key), t_sv (value bytes, up
// to 32 here: longer values repeat it), t_vl (length, 0: deleted).
var t_rv: [u8; 128];

@trusted("test driver: value bytes of entry s (length t_vl[s]) at t_rv") fn t_rawv(s: u64) -> u64 {
    let i = 0;
    while i < t_vl[s] && i < 128 fuel 128 {
        store8(bufaddr(t_rv) + i, load8(bufaddr(t_sv) + 32 * s + i % 32));
        i = i + 1;
    }
    return bufaddr(t_rv);
}

@trusted("test driver: mode 1") fn t_raw(seed: u64, nk: u64, rounds: u64) -> u64 {
    if nk > TS {
        nk = TS;
    }
    let b = bufaddr(t_b);
    mm_reset();
    rr_traw_reset();
    let r = 0;
    let checked = 0;
    let base = b + 3072;
    t_rand(base, 32);
    while r < rounds fuel 100000 {
        let ops = 1 + t_below(12);
        let i = 0;
        while i < ops fuel 12 {
            let s = 0;
            if t_ns < nk && (t_ns == 0 || t_below(3) != 0) {
                // a new key next to the base or to an existing key
                s = t_ns;
                t_ns = s + 1;
                let src = base;
                if s > 0 && t_below(2) == 0 {
                    src = bufaddr(t_sk) + 32 * t_below(s);
                }
                let l = t_below(64);
                if t_below(2) == 0 {
                    l = 56 + t_below(8);
                }
                let p = bufaddr(t_sk) + 32 * s;
                rr_cp(p, src, 32);
                t_rand(b + 3200, 32);
                let j = l;
                while j < 64 fuel 64 {
                    let m = rr_nib(b + 3200, j);
                    let q = load8(p + j / 2);
                    if j % 2 == 0 {
                        store8(p + j / 2, (q & 15) | (m * 16));
                    } else {
                        store8(p + j / 2, (q & 240) | m);
                    }
                    j = j + 1;
                }
                // a key already in the model: overwrite that one instead
                let e = 0;
                while e < s fuel 16384 {
                    if t_eq32(bufaddr(t_sk) + 32 * e, p) == 1 {
                        t_ns = s;
                        s = e;
                        e = s;
                    }
                    e = e + 1;
                }
            } else {
                s = t_below(t_ns);
            }
            let c = t_below(10);
            let vl = 1;
            if c == 0 {
                vl = 0;
            } else if c < 4 {
                vl = 1;
            } else if c < 7 {
                vl = 2 + t_below(4);
            } else if c < 9 {
                vl = 28 + t_below(8);
            } else {
                vl = 36 + t_below(64);
            }
            t_rand(bufaddr(t_sv) + 32 * s, 32);
            if c == 1 {
                store8(bufaddr(t_sv) + 32 * s, t_below(128));
            }
            t_vl[s] = vl;
            let vp = t_rawv(s);
            rr_traw_put(bufaddr(t_sk) + 32 * s, vp, vl);
            t_nib(bufaddr(t_sk) + 32 * s);
            mm_put(bufaddr(t_nk), 64, vp, vl);
            i = i + 1;
        }
        rr_traw_root(bufaddr(t_r1));
        mm_root(bufaddr(t_r3));
        let m = mpt_mark();
        let s = 0;
        while s < t_ns fuel 16384 {
            if t_vl[s] != 0 {
                let vp = t_rawv(s);
                mpt_put(bufaddr(t_sk) + 32 * s, 32, vp, t_vl[s]);
            }
            s = s + 1;
        }
        mpt_root(m, bufaddr(t_r2));
        mpt_truncate(m);
        if t_eq32(bufaddr(t_r1), bufaddr(t_r2)) == 0 || t_eq32(bufaddr(t_r1), bufaddr(t_r3)) == 0 {
            return t_mis(seed, r);
        }
        checked = checked + 1;
        r = r + 1;
    }
    mv_num(checked); mv_put(' ');
    mv_num(t_ns); mv_put(' ');
    mv_hexout(bufaddr(t_r1), 32); mv_put(10);
    return 0;
}

// mode 2: the empty trie (keccak(0x80)) and the root of one account at
// address 0x00..01 with nonce 0, balance 0, the empty code hash and no
// storage against store/state_root.tl, printed.
var t_empty: [u8; 64] = "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421";

@trusted("test driver: mode 2") fn t_fixed() -> u64 {
    rr_reset();
    rr_root(bufaddr(t_r1));
    let i = 0;
    while i < 32 fuel 32 {
        let h = mv_hexv(t_empty[2 * i]) * 16 + mv_hexv(t_empty[2 * i + 1]);
        if load8(bufaddr(t_r1) + i) != h {
            mv_put(69); mv_put(10);
            return 1;
        }
        i = i + 1;
    }
    mv_hexout(bufaddr(t_r1), 32); mv_put(10);
    t_zero(bufaddr(t_addr), 20);
    store8(bufaddr(t_addr) + 19, 1);
    t_na = 1;
    t_non[0] = 0;
    t_zero(bufaddr(t_bal), 32);
    t_zero(bufaddr(t_cc), 32);
    keccak256(bufaddr(t_b), 0, bufaddr(t_ch));
    t_root_rr(bufaddr(t_r1));
    t_root_sr(bufaddr(t_r2));
    mv_hexout(bufaddr(t_r1), 32); mv_put(10);
    if t_eq32(bufaddr(t_r1), bufaddr(t_r2)) == 0 {
        return t_mis(0, 0);
    }
    return 0;
}

fn main() -> u64 {
    let mode = mv_argnum(1, 0);
    let seed = mv_argnum(2, 1);
    let canary = 0;
    kvr_seed(bufaddr(t_rng), seed);
    mpt_init();
    sr_init();
    mm_init();
    let rc = 0;
    if mode == 2 {
        rc = t_fixed();
    } else if mode == 0 {
        canary = mv_argnum(6, 0);
        rr_canary = canary;
        rc = t_states(seed, mv_argnum(3, 40), mv_argnum(4, 8), mv_argnum(5, 20));
    } else {
        canary = mv_argnum(5, 0);
        rr_canary = canary;
        rc = t_raw(seed, mv_argnum(3, 200), mv_argnum(4, 40));
    }
    mv_flush();
    return rc;
}
