// xe's r3 provider over the in-memory store (src-tl/xe/xe_r3p_mem.tl)
// against the store itself: a base state built in store/state.tl (random
// accounts, some with clustered hashed keys; storage tries of 0, 1, 2, a
// few, clustered (shared prefixes up to 63 nibbles with one-byte values:
// inline branches and extensions), hundreds and thousands of slots), its
// root computed, then r3 started over the provider (R workers forked over
// that state, or inline) and random blocks applied to both: slot writes,
// same-value writes, deletes and new slots (some next to existing keys),
// account changes, new accounts, deleted and re-created accounts. Each
// block's r3 root must equal state.tl's root of the same writes.
//
//   xe_r3p mode seed R blocks ops canary flush [accounts]
//
// mode 0: the differential run above (R 0: inline); prints one summary
//   line, exit 1 on any mismatch. canary 1 (a NODE answer's reference off
//   by a bit) and 2 (a branch with an inline encoding answered as NODE)
//   must fail.
// mode 2: mode 0 with keys hot in one block and written again 255, 256,
//   257, 511 and 512 blocks later (t_wround below; canary 22 is r3's, the
//   rule before store/r3.tl's R3_H_HL, and must fail).
// mode 1: costs (direction only off the bench box): the provider's answers
//   in this process over a large base (ns per r3p_sum, index build), then
//   r3 over it at R workers with blocks of ops random slot writes into the
//   existing slots: the first block's worker CPU (every write a first
//   touch: reveals) against later blocks', and the parent's state.tl time
//   and minor faults per block (copy-on-write of the pages the workers
//   share); canary 9 calls mm_cow_mark after r3_start (the parent copies
//   trie paths instead of writing shared pool pages). At the end, r3's
//   memory (store/r3.tl r3_wstat 7, 17..22): the largest worker's live
//   KiB, every worker's, nodes by kind and lazy children.

// The node/iface.tl seam's results (a state backend, the precompile
// dispatch): node/iface.tl declares them, and a program that links a
// stub in its place declares the same enum.
enum IfRes {
    Ok,
    Unavailable,
    Invalid,
    NotPrecompile,
}
var if_nonce: u64;
var if_rec: u64;
var if_code: u64;
var if_shint: u64;
var if_code_len: u64;

const TA = 262144;        // model accounts (cap)
const TS = 4194304;       // model slot entries (cap)

var t_rng: [u8; 8];
var t_addr: [u8; 5242880];    // TA x 20
var t_hk: [u8; 8388608];      // TA x 32: hashed address
var t_bal: [u8; 8388608];     // TA x 32
var t_ch: [u8; 8388608];      // TA x 32
var t_cc: [u8; 8388608];      // TA x 32
var t_non: [u64; 262144];
var t_ex: [u64; 262144];      // exists
var t_rec: [u64; 262144];     // state.tl's record (0: none yet)
var t_first: [u64; 262144];   // first slot entry + 1
var t_na: u64;
var t_hs: [u8; 134217728];    // TS x 32: hashed slot (the raw slot too)
var t_sv: [u8; 134217728];    // TS x 32: value (zero: absent)
var t_sa: [u64; 4194304];     // the entry's account
var t_snx: [u64; 4194304];    // next entry of the account + 1
var t_ns: u64;

var t_v: [u8; 32];
var t_k: [u8; 32];
var t_r3: [u8; 32];
var t_st: [u8; 32];
var t_bad: u64;
var t_out: [u8; 288];
var t_ru: [u8; 144];

@total fn t_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return kvr_below(bufaddr(t_rng), n);
}

@span(return, 20) fn t_ap(a: u64) -> u64 { return mpt_sl(bufaddr(t_addr), 5242880, 20 * (a % TA), 20); }
@span(return, 32) fn t_hkp(a: u64) -> u64 { return mpt_sl(bufaddr(t_hk), 8388608, 32 * (a % TA), 32); }
@span(return, 32) fn t_balp(a: u64) -> u64 { return mpt_sl(bufaddr(t_bal), 8388608, 32 * (a % TA), 32); }
@span(return, 32) fn t_chp(a: u64) -> u64 { return mpt_sl(bufaddr(t_ch), 8388608, 32 * (a % TA), 32); }
@span(return, 32) fn t_ccp(a: u64) -> u64 { return mpt_sl(bufaddr(t_cc), 8388608, 32 * (a % TA), 32); }
@span(return, 32) fn t_hsp(s: u64) -> u64 { return mpt_sl(bufaddr(t_hs), 134217728, 32 * (s % TS), 32); }
@span(return, 32) fn t_svp(s: u64) -> u64 { return mpt_sl(bufaddr(t_sv), 134217728, 32 * (s % TS), 32); }

@span(p, 32) fn t_rand(p: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        store64(p + 8 * i, kvr_next(bufaddr(t_rng)));
        i = i + 1;
    }
    return 0;
}

// p past its first l nibbles random (the first l kept).
@span(p, 32) fn t_near(p: u64, l: u64) -> u64 {
    let k = l / 2;
    let i = 0;
    while i < 32 fuel 32 {
        if i > k || (i == k && l % 2 == 0) {
            store8(p + i, kvr_next(bufaddr(t_rng)) & 255);
        } else if i == k {
            store8(p + i, (load8(p + i) & 240) | (kvr_next(bufaddr(t_rng)) & 15));
        }
        i = i + 1;
    }
    return 0;
}

@span(p, 32) fn t_word(p: u64, v: u64) -> u64 {
    st_zero32(p);
    let k = 0;
    while k < 8 fuel 8 {
        store8(p + 31 - k, (v >> (8 * k)) & 255);
        k = k + 1;
    }
    return 0;
}

// A slot value: zero one time in six (a delete), else one byte (an inline
// leaf) half the time, else up to 32 random bytes.
@span(p, 32) fn t_val(p: u64) -> u64 {
    let c = t_below(12);
    if c < 2 {
        return st_zero32(p);
    }
    if c < 7 {
        return t_word(p, wadd(1, t_below(250)));
    }
    t_rand(p);
    let z = t_below(30);
    let i = 0;
    while i < z && i < 32 fuel 32 {
        store8(p + i, 0);
        i = i + 1;
    }
    if st_is_zero32(p) == 1 {
        store8(p + 31, 7);
    }
    return 0;
}

@span(a, 32, b, 32) fn t_eq(a: u64, b: u64) -> u64 {
    if load64(a) == load64(b) && load64(a + 8) == load64(b + 8) && load64(a + 16) == load64(b + 16) && load64(a + 24) == load64(b + 24) {
        return 1;
    }
    return 0;
}

@span(p, 32) fn t_hex(p: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let c = load8(p + i);
        let h = c >> 4;
        let l = c & 15;
        if h < 10 { mv_put('0' + h); } else { mv_put('a' + h - 10); }
        if l < 10 { mv_put('0' + l); } else { mv_put('a' + l - 10); }
        i = i + 1;
    }
    return 0;
}

// The first n bytes of the 16-byte string at p.
@span(p, 16) fn t_str(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 16 fuel 16 {
        mv_put(load8(p + i));
        i = i + 1;
    }
    return 0;
}

// ---- the model's accounts and slots ----

// 1 when account a's hashed key is an earlier account's (a clustered key
// whose random tail is a nibble or two).
fn t_adup(a: u64) -> u64 {
    let i = 0;
    while i < a && i < TA fuel TA {
        if t_eq(t_hkp(i), t_hkp(a)) == 1 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// A new model account (its fields random; its hashed key random, or near
// another account's under a shared prefix, for the base; keccak(addr) for
// one a block makes): its index.
fn t_new_acct(base: u64) -> u64 {
    let a = t_na;
    if a >= TA {
        exit(3);
    }
    t_na = a + 1;
    let i = 0;
    while i < 20 fuel 20 {
        store8(t_ap(a) + i, kvr_next(bufaddr(t_rng)) & 255);
        i = i + 1;
    }
    if base == 1 {
        let c = t_below(8);
        if a > 0 && c < 2 {
            st_cp32(t_hkp(a), t_hkp(t_below(a)));
            let l = 30;
            if c == 1 {
                l = wadd(60, t_below(4));
            }
            t_near(t_hkp(a), l);
            if t_adup(a) == 1 {
                t_rand(t_hkp(a));
            }
        } else {
            t_rand(t_hkp(a));
        }
    } else {
        st_keccak256(t_ap(a), 20, t_hkp(a));
    }
    t_non[a] = t_below(1000);
    t_word(t_balp(a), wadd(1, t_below(1000000000)));
    if t_below(4) == 0 {
        t_rand(t_chp(a));
    } else {
        st_cp32(t_chp(a), bufaddr(st_keb));
    }
    st_zero32(t_ccp(a));
    if t_below(6) == 0 {
        t_rand(t_ccp(a));
    }
    t_ex[a] = 1;
    t_first[a] = 0;
    t_rec[a] = 0;
    return a;
}

// A new slot entry of account a, its key random or next to the key of
// entry near - 1 under l shared nibbles: its index (its value zero).
fn t_new_slot(a: u64, near: u64, l: u64) -> u64 {
    let s = t_ns;
    if s >= TS {
        exit(3);
    }
    t_ns = s + 1;
    if near != 0 {
        st_cp32(t_hsp(s), t_hsp(near - 1));
        t_near(t_hsp(s), l);
    } else {
        t_rand(t_hsp(s));
    }
    st_zero32(t_svp(s));
    t_sa[s] = a;
    t_snx[s] = t_first[a % TA];
    t_first[a % TA] = s + 1;
    return s;
}

// 1 when entry s's key is another entry's of its account (a new key may
// repeat an old one when its random tail is short).
fn t_dup(s: u64) -> u64 {
    let a = t_sa[s % TS];
    let e = t_first[a % TA];
    let it = 0;
    while e != 0 && it < TS fuel TS {
        let q = e - 1;
        if q != s && t_eq(t_hsp(q), t_hsp(s)) == 1 {
            return 1;
        }
        e = t_snx[q % TS];
        it = it + 1;
    }
    return 0;
}

// ---- the base ----

// Storage of a base account: a class of size, keys random or clustered.
fn t_base_slots(a: u64, big: u64, bigp: u64) -> u64 {
    let c = t_below(10);
    let n = 0;
    let clus = 0;
    if c == 0 { n = 0; }
    else if c == 1 { n = 1; }
    else if c == 2 { n = 2; }
    else if c == 3 { n = wadd(3, t_below(6)); }
    else if c == 4 { n = wadd(2, t_below(12)); clus = 1; }
    else if c == 5 { n = wadd(20, t_below(60)); clus = 2; }
    else if c == 6 { n = wadd(100, t_below(400)); }
    else if c == 7 && big != 0 && t_below(bigp) == 0 { n = wadd(big, t_below(big)); }
    else { n = wadd(4, t_below(30)); }
    let i = 0;
    while i < n && i < TS fuel TS {
        let near = 0;
        let l = 0;
        if clus != 0 && i > 0 {
            near = t_first[a % TA];
            l = wadd(56, t_below(8));
            if clus == 2 && t_below(3) == 0 {
                l = wadd(4, t_below(40));
            }
        }
        let s = t_new_slot(a, near, l);
        if t_dup(s) == 1 {
            // a repeated key: dropped from the list (it is the head)
            t_first[a % TA] = t_snx[s % TS];
            t_ns = s;
        } else {
            t_val(t_svp(s));
            if st_is_zero32(t_svp(s)) == 1 {
                t_word(t_svp(s), wadd(1, t_below(200)));
            }
        }
        i = i + 1;
    }
    return 0;
}

fn t_base(na: u64, big: u64, bigp: u64) -> u64 {
    let i = 0;
    while i < na && i < TA fuel TA {
        let a = t_new_acct(1);
        t_base_slots(a, big, bigp);
        i = i + 1;
    }
    // into state.tl through its loaders, then every trie built and rooted
    i = 0;
    while i < t_na && i < TA fuel TA {
        let e = st_load_acct(t_ap(i), t_hkp(i), t_non[i], t_balp(i), t_chp(i));
        if e == ST_FULL {
            exit(4);
        }
        if st_is_zero32(t_ccp(i)) == 0 {
            st_load_cc(e, t_ccp(i));
        }
        t_rec[i] = e;
        let s = t_first[i];
        let it = 0;
        while s != 0 && it < TS fuel TS {
            let q = s - 1;
            if st_load_slot(e, t_hsp(q), t_hsp(q), t_svp(q)) == ST_FULL {
                exit(4);
            }
            s = t_snx[q % TS];
            it = it + 1;
        }
        i = i + 1;
    }
    st_load_done(0);
    return 0;
}

// ---- writes to both ----

fn t_put_slot(s: u64) -> u64 {
    let a = t_sa[s % TS] % TA;
    if t_ex[a] == 0 {
        return 0;
    }
    st_delta_slot_h(t_rec[a], t_hsp(s), t_hsp(s), t_svp(s));
    r3_slot(r3_prod(0), t_hkp(a), t_hsp(s), t_svp(s));
    return 0;
}

fn t_put_acct(a: u64) -> u64 {
    t_rec[a % TA] = st_delta_acct(t_ap(a), 1, t_non[a % TA], t_balp(a), t_chp(a), t_ccp(a));
    if t_rec[a % TA] == 0 {
        exit(4);
    }
    r3_acct(r3_prod(0), t_hkp(a), t_non[a % TA], t_balp(a), t_chp(a), t_ccp(a));
    return 0;
}

// Account a destroyed (its storage too) in both.
fn t_destroy(a: u64) -> u64 {
    bk_state_destroy(t_ap(a));
    r3_delacct(r3_prod(0), t_hkp(a));
    t_ex[a % TA] = 0;
    let s = t_first[a % TA];
    let it = 0;
    while s != 0 && it < TS fuel TS {
        let q = s - 1;
        st_zero32(t_svp(q));
        s = t_snx[q % TS];
        it = it + 1;
    }
    return 0;
}

// A live account: random, or TA when none was found.
fn t_live() -> u64 {
    let it = 0;
    while it < 64 fuel 64 {
        let a = t_below(t_na);
        if t_ex[a % TA] == 1 && t_hot[a % TA] == 0 {
            return a;
        }
        it = it + 1;
    }
    return TA;
}

// One random op of a block.
fn t_op() -> u64 {
    let c = t_below(100);
    if c < 50 {
        // an existing entry: a new value, the same one, or a delete
        let s = t_below(t_ns);
        let a = t_sa[s % TS] % TA;
        if t_ex[a] == 0 || t_hot[a] == 1 {
            return 0;
        }
        if t_below(8) != 0 {
            t_val(t_svp(s));
        }
        return t_put_slot(s);
    }
    if c < 75 {
        // a new slot: random, or next to one of the account's keys
        let a = t_live();
        if a >= TA {
            return 0;
        }
        let near = 0;
        let l = 0;
        if t_first[a] != 0 && t_below(2) == 0 {
            near = t_first[a];
            l = wadd(1, t_below(63));
        }
        let s = t_new_slot(a, near, l);
        if t_dup(s) == 1 {
            t_first[a] = t_snx[s % TS];
            t_ns = s;
            return 0;
        }
        t_val(t_svp(s));
        return t_put_slot(s);
    }
    if c < 88 {
        let a = t_live();
        if a >= TA {
            return 0;
        }
        t_non[a] = wadd(t_non[a], 1);
        t_word(t_balp(a), t_below(1000000000));
        if t_below(5) == 0 {
            t_rand(t_ccp(a));
        }
        if t_below(9) == 0 {
            st_zero32(t_ccp(a));
        }
        return t_put_acct(a);
    }
    if c < 94 {
        let a = t_new_acct(0);
        t_put_acct(a);
        // its first slots in the same block
        let n = t_below(4);
        let i = 0;
        while i < n && i < 4 fuel 4 {
            let s = t_new_slot(a, 0, 0);
            t_val(t_svp(s));
            t_put_slot(s);
            i = i + 1;
        }
        return 0;
    }
    let a = t_live();
    if a >= TA {
        return 0;
    }
    t_destroy(a);
    if c < 97 {
        // wipe and re-create: the old storage gone, the account back
        t_ex[a] = 1;
        t_put_acct(a);
    }
    return 0;
}

// The model's root from scratch (store/mpt.tl's sorted build): every live
// account's storage root, then the account trie.
var t_mb: [u8; 1024];
var t_mr: [u8; 32];

fn t_model_root(out: u64) -> u64 {
    let b = bufaddr(t_mb);
    let m0 = mpt_mark();
    let a = 0;
    while a < t_na && a < TA fuel TA {
        if t_ex[a] == 1 {
            let m1 = mpt_mark();
            let s = t_first[a];
            let it = 0;
            while s != 0 && it < TS fuel TS {
                let q = s - 1;
                let w = rlp_put_uint_be_s(b, 1024, 0, t_svp(q), 32);
                if st_is_zero32(t_svp(q)) == 0 {
                    mpt_put(t_hsp(q), 32, mpt_sl(b, 1024, 0, w), w);
                }
                s = t_snx[q % TS];
                it = it + 1;
            }
            mpt_root(m1, mpt_sl(b, 1024, 512, 32));
            mpt_truncate(m1);
            let o = 64;
            o = wadd(o, rlp_put_u64_s(b, 512, o, t_non[a]));
            o = wadd(o, rlp_put_uint_be_s(b, 512, o, t_balp(a), 32));
            o = wadd(o, rlp_put_bytes_s(b, 512, o, mpt_sl(b, 1024, 512, 32), 32));
            o = wadd(o, rlp_put_bytes_s(b, 512, o, t_chp(a), 32));
            if st_is_zero32(t_ccp(a)) == 0 {
                pf_w8(b, 1024, o, 0xa1);
                pf_w8(b, 1024, wadd(o, 1), 0);
                rlp_copy_from(b, 1024, wadd(o, 2), t_ccp(a), 32, 0, 32);
                o = wadd(o, 34);
            }
            if o > 400 {
                exit(5);
            }
            let pl = wsub(o, 64);
            let pp = mpt_sl(b, 1024, 64, pl);
            let l = mpt_wrap_s(b, 1024, 600, pp, pl);
            if l > 400 {
                exit(5);
            }
            mpt_put(t_hkp(a), 32, mpt_sl(b, 1024, 600, l), l);
        }
        a = a + 1;
    }
    mpt_root(m0, out);
    mpt_truncate(m0);
    return 0;
}

fn t_fail(what: u64, b: u64) -> u64 {
    mv_put('M'); mv_put(' '); mv_num(what); mv_put(' '); mv_num(b); mv_put(' ');
    t_hex(bufaddr(t_r3)); mv_put(' '); t_hex(bufaddr(t_st)); mv_put(10);
    t_bad = wadd(t_bad, 1);
    return 0;
}

var t_s1: [u8; 16] = "xe_r3p ";
var t_s2: [u8; 16] = " bad=";

// ---- mode 2: r3's leaf close numbers come round (store/r3.tl r3_heat,
// R3_H_HL) ----
//
// Block 1 makes two accounts with 15 slots each and five more accounts,
// which the random ops leave alone (t_hot). Ten groups of three of those
// slots and, in the even groups, one of the five accounts: group g is hot
// in block g + 2 (each key written twice, to the store and r3 at once, the
// two rounds a third and two thirds into the block's random ops), then
// written again GAP blocks later (once in even groups, twice in odd ones),
// GAP 255, 256, 257, 511 or 512 by g / 2, and the cycle repeats every
// GAP + 3 + g / 2 blocks; one r3 close a block. Run 600 blocks or more.
// CANARY 22 (store/r3.tl r3_config: a leaf's count goes on from its 8-bit
// close number alone) must fail, from block 259 on.
var t_hot: [u64; 262144];     // 1: an account the random ops leave alone
var t_wgs: [u64; 30];         // group g's slot entries, g * 3 + i
var t_wga: [u64; 10];         // group g's account (TA: none)
var t_wnh: u64;
var t_wnr: u64;

fn t_wgap(g: u64) -> u64 {
    let k = (g / 2) % 5;
    if k == 0 {
        return 255;
    }
    if k == 1 {
        return 256;
    }
    if k == 2 {
        return 257;
    }
    if k == 3 {
        return 511;
    }
    return 512;
}

// Group g's writes in block b: 2 hot, 1 GAP after a hot block, 0 none.
fn t_wev(g: u64, b: u64) -> u64 {
    let s = g + 2;
    if b < s {
        return 0;
    }
    let gap = t_wgap(g);
    let t = (b - s) % (gap + 3 + g / 2);
    if t == 0 {
        return 2;
    }
    if t == gap {
        return 1;
    }
    return 0;
}

// Block 1: the groups' accounts and slots.
fn t_wsetup() -> u64 {
    let h0 = t_new_acct(0);
    t_hot[h0 % TA] = 1;
    t_put_acct(h0);
    let h1 = t_new_acct(0);
    t_hot[h1 % TA] = 1;
    t_put_acct(h1);
    let i = 0;
    while i < 30 fuel 30 {
        let a = h0;
        if i % 2 == 1 {
            a = h1;
        }
        let s = t_new_slot(a, 0, 0);
        t_word(t_svp(s), wadd(1, t_below(1000)));
        t_put_slot(s);
        t_wgs[i] = s;
        i = i + 1;
    }
    let g = 0;
    while g < 10 fuel 10 {
        t_wga[g] = TA;
        if g % 2 == 0 {
            let x = t_new_acct(0);
            t_hot[x % TA] = 1;
            t_put_acct(x);
            t_wga[g] = x;
        }
        g = g + 1;
    }
    return 0;
}

// Round k (0, 1) of block b's writes to the groups' keys.
fn t_wround(b: u64, k: u64) -> u64 {
    let g = 0;
    while g < 10 fuel 10 {
        let ev = t_wev(g, b);
        if ev == 2 || (ev == 1 && (k == 0 || g % 2 == 1)) {
            if k == 0 && ev == 2 {
                t_wnh = wadd(t_wnh, 1);
            } else if k == 0 {
                t_wnr = wadd(t_wnr, 1);
            }
            let i = 0;
            while i < 3 fuel 3 {
                let s = t_wgs[(g * 3 + i) % 30];
                if t_below(4) == 0 {
                    t_rand(t_svp(s));
                } else {
                    t_word(t_svp(s), wadd(1, t_below(1000000)));
                }
                t_put_slot(s);
                i = i + 1;
            }
            let a = t_wga[g % 10];
            if a < TA {
                t_non[a] = wadd(t_non[a], 1);
                t_put_acct(a);
            }
        }
        g = g + 1;
    }
    return 0;
}

fn t_dst(seed: u64, r: u64, blocks: u64, ops: u64, canary: u64, flush: u64, wrap: u64) -> u64 {
    t_base(wadd(30, t_below(50)), 1000, 1);
    state_root(bufaddr(t_st));
    let xc = canary;
    if wrap == 1 {
        r3_config(canary, 0);
        xc = 0;
    }
    xpm_config(xc);
    let inl = 0;
    let rr = r;
    if r == 0 {
        inl = 1;
        rr = 1;
    }
    if r3_start(rr, inl, flush) != 0 {
        return 2;
    }
    let b = 1;
    while b <= blocks && b < 100000 fuel 100000 {
        st_begin_any(b);
        let n = wadd(1, t_below(ops));
        let i = 0;
        let wk = 0;
        if wrap == 1 && b == 1 {
            t_wsetup();
        }
        while i < n && i < 1000000 fuel 1000000 {
            if wrap == 1 && wk == 0 && i == n / 3 {
                t_wround(b, 0);
                wk = 1;
            }
            if wrap == 1 && wk == 1 && i == wmul(2, n) / 3 {
                t_wround(b, 1);
                wk = 2;
            }
            t_op();
            i = i + 1;
        }
        if wrap == 1 && wk == 0 {
            t_wround(b, 0);
            wk = 1;
        }
        if wrap == 1 && wk == 1 {
            t_wround(b, 1);
        }
        // forked workers read the base whenever the store roots; an inline
        // engine reads the store's live tries at its close, so the store
        // must not hold writes r3 has not applied yet: close first there
        if b % 2 == 0 && r != 0 {
            state_root(bufaddr(t_st));
            r3_close(r3_prod(0), b);
        } else {
            r3_close(r3_prod(0), b);
            state_root(bufaddr(t_st));
        }
        let e = r3_root(b, bufaddr(t_r3));
        if e != 0 {
            mv_put('E'); mv_put(' '); mv_num(e); mv_put(10);
            t_bad = wadd(t_bad, 1);
            r3_kill_all(r3_prod(0));
            mv_flush();
            return 1;
        }
        if t_eq(bufaddr(t_r3), bufaddr(t_st)) == 0 {
            t_fail(1, b);
        }
        // the model from scratch every few blocks (and at the last; every
        // block in mode 2)
        if b % 5 == 0 || b == blocks || wrap == 1 {
            t_model_root(bufaddr(t_mr));
            if t_eq(bufaddr(t_mr), bufaddr(t_st)) == 0 {
                st_cp32(bufaddr(t_r3), bufaddr(t_mr));
                t_fail(2, b);
            }
        }
        st_commit_one();
        b = b + 1;
    }
    let rv = r3_wstat(0, 6);
    r3_stop(r3_prod(0));
    t_str(bufaddr(t_s1), 7);
    mv_num(seed); mv_put(' '); mv_num(r); mv_put(' '); mv_num(blocks);
    mv_put(' '); mv_put('a'); mv_num(t_na); mv_put(' '); mv_put('s'); mv_num(t_ns);
    mv_put(' '); mv_put('v'); mv_num(rv);
    mv_put(' '); mv_put('l'); mv_num(xpm_stat(4));
    if wrap == 1 {
        mv_put(' '); mv_put('h'); mv_num(t_wnh); mv_put(' '); mv_put('g'); mv_num(t_wnr);
    }
    t_str(bufaddr(t_s2), 5); mv_num(t_bad); mv_put(10);
    if t_bad != 0 {
        return 1;
    }
    return 0;
}

// ---- mode 1: costs ----

@trusted("raw syscall: getrusage(RUSAGE_SELF) into its own 144-byte t_ru; ru_minflt is the word at byte 64") fn t_minflt() -> u64 {
    syscall6(98, 0, bufaddr(t_ru), 0, 0, 0, 0);
    return load64(bufaddr(t_ru) + 64);
}

@span(name, 16) fn t_kv(name: u64, n: u64, v: u64) -> u64 {
    mv_put(' ');
    t_str(name, n);
    mv_put('=');
    mv_num(v);
    return 0;
}

var t_n1: [u8; 16] = "sum_ns";
var t_n2: [u8; 16] = "ix_ms";
var t_n3: [u8; 16] = "ix_accts";
var t_n6: [u8; 16] = "st_us_blk";
var t_n7: [u8; 16] = "st_flt_blk";
var t_n9: [u8; 16] = "start_flt";
var t_n10: [u8; 16] = "cow";
var t_n11: [u8; 16] = "reveals_odd";
var t_n12: [u8; 16] = "odd_cpu_us";
var t_n13: [u8; 16] = "even_cpu_us";
var t_n14: [u8; 16] = "writes";
var t_n15: [u8; 16] = "slots";
var t_n16: [u8; 16] = "st_flt_wrt";
var t_n17: [u8; 16] = "w_max_kib";
var t_n18: [u8; 16] = "leaf";
var t_n19: [u8; 16] = "branch";
var t_n20: [u8; 16] = "stub";
var t_n21: [u8; 16] = "long";
var t_n22: [u8; 16] = "lazy";
var t_n23: [u8; 16] = "all_kib";
var t_n24: [u8; 16] = "rootb";
const TK = 1048576;
var t_ks: [u64; 1048576];     // mode 1: the slots of the last odd block

// Reveals summed over the R workers.
fn t_wrev(r: u64) -> u64 {
    if r3_started == 0 {
        return 0;
    }
    let c = 0;
    let w = 0;
    while w < r && w < 16 fuel 16 {
        c = wadd(c, r3_wstat(w, 6));
        w = w + 1;
    }
    return c;
}

// Worker CPU ns summed over the R workers at their last close.
fn t_wcpu(r: u64) -> u64 {
    if r3_started == 0 {
        return 0;
    }
    let c = 0;
    let w = 0;
    while w < r && w < 16 fuel 16 {
        c = wadd(c, r3_wstat(w, 10));
        w = w + 1;
    }
    return c;
}

fn t_cost(r: u64, blocks: u64, ops: u64, na: u64, canary: u64, flush: u64) -> u64 {
    // a large base: na accounts (a few with tens of thousands of slots)
    t_base(na, 20000, 200);
    state_root(bufaddr(t_st));
    // the provider in this process: random first-touch questions at
    // depths 1..6 of the account trie and of random storage tries
    let q = 100000;
    let t0 = r3s_now();
    let i = 0;
    while i < q fuel 100000 {
        t_rand(bufaddr(t_k));
        let a = t_below(t_na);
        r3p_sum(i % 2, t_hkp(a), bufaddr(t_k), wadd(1, t_below(6)), bufaddr(t_out));
        i = i + 1;
    }
    let sum_ns = wsub(wsub(r3s_now(), t0), xpm_stat(7));
    let ixns = xpm_stat(7);
    let ixn = xpm_stat(6);
    // r3 over it: the parent writes ops existing slots a block
    let inl = 0;
    let rr = r;
    if r == 0 {
        inl = 1;
        rr = 1;
    }
    let f0 = t_minflt();
    // canary 8: no r3 at all (the store's own faults and time)
    let on = 1;
    if canary == 8 {
        on = 0;
    }
    if on == 1 && r3_start(rr, inl, flush) != 0 {
        return 2;
    }
    if canary == 9 {
        mm_cow_mark();
    }
    let basef = wsub(t_minflt(), f0);
    let odd = 0;
    let even = 0;
    let stus = 0;
    let stf = 0;
    let stfw = 0;
    let rvo = 0;
    let b = 1;
    while b <= blocks && b < 100000 fuel 100000 {
        let c0 = t_wcpu(rr);
        let v0 = t_wrev(rr);
        let i2 = 0;
        let ts = 0;
        st_begin_any(b);
        let fa = t_minflt();
        while i2 < ops && i2 < TK fuel TK {
            let s = t_ks[i2];
            if b % 2 == 1 {
                s = t_below(t_ns);
                t_ks[i2] = s;
            }
            t_word(t_svp(s), wadd(1, t_below(1000000)));
            let a = t_sa[s % TS] % TA;
            let tx = r3s_now();
            st_delta_slot_h(t_rec[a], t_hsp(s), t_hsp(s), t_svp(s));
            ts = wadd(ts, wsub(r3s_now(), tx));
            if on == 1 {
                r3_slot(r3_prod(0), t_hkp(a), t_hsp(s), t_svp(s));
            }
            i2 = i2 + 1;
        }
        if on == 1 {
            r3_close(r3_prod(0), b);
        }
        let fw = wsub(t_minflt(), fa);
        let tr = r3s_now();
        state_root(bufaddr(t_st));
        ts = wadd(ts, wsub(r3s_now(), tr));
        let fl = wsub(t_minflt(), fa);
        if on == 1 {
            let e = r3_root(b, bufaddr(t_r3));
            if e != 0 || t_eq(bufaddr(t_r3), bufaddr(t_st)) == 0 {
                t_fail(1, b);
            }
        }
        st_commit_one();
        let dc = wsub(t_wcpu(rr), c0);
        if b % 2 == 1 {
            odd = wadd(odd, dc);
            rvo = wadd(rvo, wsub(t_wrev(rr), v0));
        } else {
            even = wadd(even, dc);
        }
        if b > 1 {
            stus = wadd(stus, ts);
            stf = wadd(stf, fl);
            stfw = wadd(stfw, fw);
        }
        b = b + 1;
    }
    // memory: the largest worker's live units and all of theirs, and nodes by kind summed
    // (store/r3.tl r3_wstat 7, 17..21, lazy children 22)
    let wmax = 0;
    let nk1 = 0;
    let nk2 = 0;
    let nk3 = 0;
    let nk4 = 0;
    let nlz = 0;
    let wall = 0;
    let nk5 = 0;
    if on == 1 {
        let w = 0;
        while w < rr && w < 16 fuel 16 {
            if r3_wstat(w, 7) > wmax {
                wmax = r3_wstat(w, 7);
            }
            nk1 = wadd(nk1, r3_wstat(w, 17));
            nk2 = wadd(nk2, r3_wstat(w, 18));
            nk3 = wadd(nk3, r3_wstat(w, 19));
            nk4 = wadd(nk4, r3_wstat(w, 20));
            nlz = wadd(nlz, r3_wstat(w, 22));
            wall = wadd(wall, r3_wstat(w, 7));
            nk5 = wadd(nk5, r3_wstat(w, 21));
            w = w + 1;
        }
        r3_stop(r3_prod(0));
    }
    let nb = 1;
    if blocks > 1 {
        nb = blocks - 1;
    }
    t_str(bufaddr(t_s1), 7);
    t_kv(bufaddr(t_n1), 6, sum_ns / q);
    t_kv(bufaddr(t_n2), 5, ixns / 1000000);
    t_kv(bufaddr(t_n3), 8, ixn);
    let np = wadd(blocks, 1) / 2;
    if np == 0 {
        np = 1;
    }
    let ne = blocks / 2;
    if ne == 0 {
        ne = 1;
    }
    t_kv(bufaddr(t_n12), 10, odd / 1000 / np);
    t_kv(bufaddr(t_n13), 11, even / 1000 / ne);
    t_kv(bufaddr(t_n11), 11, rvo / np);
    t_kv(bufaddr(t_n14), 6, ops);
    t_kv(bufaddr(t_n15), 5, t_ns);
    t_kv(bufaddr(t_n6), 9, stus / 1000 / nb);
    t_kv(bufaddr(t_n7), 10, stf / nb);
    t_kv(bufaddr(t_n16), 10, stfw / nb);
    t_kv(bufaddr(t_n9), 9, basef);
    t_kv(bufaddr(t_n10), 3, canary);
    t_kv(bufaddr(t_n17), 9, wmax / 8);
    t_kv(bufaddr(t_n23), 7, wall / 8);
    t_kv(bufaddr(t_n18), 4, nk1);
    t_kv(bufaddr(t_n19), 6, nk2);
    t_kv(bufaddr(t_n20), 4, nk3);
    t_kv(bufaddr(t_n21), 4, nk4);
    t_kv(bufaddr(t_n22), 4, nlz);
    t_kv(bufaddr(t_n24), 5, nk5);
    t_str(bufaddr(t_s2), 5); mv_num(t_bad); mv_put(10);
    if t_bad != 0 {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    let mode = mv_argnum(1, 0);
    let seed = mv_argnum(2, 1);
    let r = mv_argnum(3, 0);
    let blocks = mv_argnum(4, 20);
    let ops = mv_argnum(5, 60);
    let canary = mv_argnum(6, 0);
    let flush = mv_argnum(7, 0);
    if ops == 0 {
        ops = 1;
    }
    kvr_seed(bufaddr(t_rng), seed);
    keccak_use_jit();
    mpt_init();
    let na = mv_argnum(8, 20000);
    if mode == 1 {
        st_config(wadd(wmul(na, 2), 1024), 16777216, 4, 4096);
    } else {
        st_config(65536, 1048576, 4, 4096);
    }
    st_init();
    let rc = 0;
    if mode == 1 {
        rc = t_cost(r, blocks, ops, na, canary, flush);
    } else {
        rc = t_dst(seed, r, blocks, ops, canary, flush, mode / 2);
    }
    mv_flush();
    return rc;
}
