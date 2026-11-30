// drivers/cf_store_dst.tl: the deterministic simulation of the cf state
// store (cf/store.tl over cf/pg_sim.tl's device), tests/cf_store/run.sh's
// gate. From a seed: random blocks of writes (slots, accounts, code,
// TIP-1108 commitments, destroys), reads checked against a model after
// every one, nested checkpoints and reverts, roots in the middle of a
// block; each block then commits, aborts, crashes in the middle (the
// device drops what was not synced), crashes after its root, crashes in
// the middle of its commit (the device dies after a random number of
// writes, so pg_sync fails) or commits and reopens cold. After every
// commit the store's root must equal the model's, computed from scratch by
// store/mpt.tl (alloy-trie's HashBuilder: an independent trie); after
// every reopen the root and every account and slot must read back as the
// model's committed state.
//
//   cf_store_dst <blocks> <seed> [canary] [file] [print]
//     canary: cf/store.tl's cs_canary (a seeded bug; 0 none)
//     file:   a path: the device is that file (pg_sim's file mode, kept;
//             a later run with blocks 0 reopens it and checks only the
//             head: "H <block> <root>"), else memory
//     print 1: a "C <block> <root>" line at every commit
// Prints "cf_store_dst ..." with its counts and the store's counters, and
// exits 1 on the first mismatch (an "M <what> <block> <op>" line).

@trusted("test driver: the model's raw arrays, indexes below NA, NSL and NCP by construction");

enum IfRes {
    Ok,
    Unavailable,
    Invalid,
    NotPrecompile,
}

const NA = 48;                  // accounts
const NSL = 24;                 // slot keys per account
const AREC = 880;               // 8 exists | 8 nonce | 32 balance | 32 code hash | 32 commitment | 24 * 32 slots
const MSZ = 42240;              // NA * AREC
const NCP = 4;                  // checkpoint depth
const NC = 4;                   // codes
const CODE_N = 2048;            // the largest code

var m_cur: [u8; MSZ];
var m_com: [u8; MSZ];
var m_dif: [u8; MSZ];           // the committed model before a commit, the block's diff applied to it
var m_cps: [u8; 168960];        // NCP * MSZ
var m_cpj: [u64; NCP];          // the store's checkpoint at each
@capacity(NCP, drop) var m_ncp: u64;
var d_addr: [u8; 1024];         // NA * 20 (+ pad)
var d_slot: [u8; 768];          // NSL * 32
var d_code: [u8; 8192];         // NC * CODE_N
var d_clen: [u64; NC];
var d_chash: [u8; 128];         // NC * 32
var d_kempty: [u8; 32];
var d_eroot: [u8; 32];
var d_rng: u64;
var d_bad: u64;
var d_blk: u64;
var d_op: u64;
var d_print: u64;
var d_tb: [u8; 1024];
var d_root: [u8; 32];
var d_root2: [u8; 32];
var d_n: [u64; 16];             // 0 commits 1 aborts 2 crashes mid-block 3 crashes after root 4 deaths in a commit 5 cold reopens 6 reads checked 7 writes 8 reverts 9 mid roots 10 full verifies 11 deaths that committed anyway
var d_path: [u8; 4096];
var d_words: [u8; 377] = "cf_store_dst: the device already holds a store~|cf_store_dst seed=| blocks=| commits=| aborts=| crash_block=| crash_root=| crash_commit=| died_after_sync=| cold_reopens=| reads=| writes=| reverts=| mid_roots=| verifies=| rows_written=| rows_deleted=| rows_unchanged=| moved_leaf_reads=| evict_a=| evict_s=| evict_n=| pg_get=| pg_put=| pg_del=| pg_sync=| head=| root=0x|";

// Word k of d_words ('|' separated; '~' prints a newline).
fn d_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 369 fuel 369 {
        let c = d_words[i];
        if c == '|' {
            if w == k {
                return 0;
            }
            w = w + 1;
        } else if w == k {
            if c == '~' {
                put(10);
            } else {
                put(c);
            }
        }
        i = i + 1;
    }
    return 0;
}


fn d_rand() -> u64 {
    let x = d_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    d_rng = x;
    return x;
}

fn d_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return d_rand() % n;
}

fn d_arg_num(k: u64, dflt: u64) -> u64 {
    if argc() <= k {
        return dflt;
    }
    let a = sys_argv(k);
    let v = 0;
    let i = 0;
    while i < 20 fuel 20 {
        let c = load8(a + i);
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        i = i + 1;
    }
    return v;
}

fn d_hex32(p: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let b = load8(p + i);
        let hi = b >> 4;
        let lo = b & 15;
        if hi < 10 { put('0' + hi); } else { put('a' + hi - 10); }
        if lo < 10 { put('0' + lo); } else { put('a' + lo - 10); }
        i = i + 1;
    }
    return 0;
}

fn d_fail(what: u64) -> ! {
    put('M');
    put(' ');
    put_num(what);
    put(' ');
    put_num(d_blk);
    put(' ');
    put_num(d_op);
    put(10);
    flush();
    exit(1);
    return 0;
}

fn d_cpy(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

fn d_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn d_isz(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        if load8(a + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn d_ma(a: u64) -> u64 {
    return bufaddr(m_cur) + a * AREC;
}
fn d_ad(a: u64) -> u64 {
    return bufaddr(d_addr) + 20 * a;
}
fn d_sk(j: u64) -> u64 {
    return bufaddr(d_slot) + 32 * j;
}

// ---- the model's writes ----

fn m_create(a: u64) -> u64 {
    let p = d_ma(a);
    if load64(p) == 1 {
        return 0;
    }
    store64(p, 1);
    store64(p + 8, 0);
    let i = 16;
    while i < AREC fuel AREC {
        store8(p + i, 0);
        i = i + 1;
    }
    d_cpy(p + 48, bufaddr(d_kempty), 32);
    return 0;
}

fn m_destroy(a: u64) -> u64 {
    let p = d_ma(a);
    let i = 0;
    while i < AREC fuel AREC {
        store8(p + i, 0);
        i = i + 1;
    }
    d_cpy(p + 48, bufaddr(d_kempty), 32);
    return 0;
}

// a random 32-byte value: zero, small or wide
fn d_val(out: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(out + i, 0);
        i = i + 1;
    }
    let r = d_below(10);
    if r < 3 {
        return 0;
    }
    if r < 7 {
        let v = 1 + d_below(300);
        store8(out + 31, v & 255);
        store8(out + 30, v >> 8);
        return 0;
    }
    i = d_below(32);
    while i < 32 fuel 32 {
        store8(out + i, d_rand() & 255);
        i = i + 1;
    }
    return 0;
}

// ---- the oracle: the model's root from scratch (store/mpt.tl) ----

fn d_trim(w: u64) -> u64 {
    let i = 0;
    while i < 32 && load8(w + i) == 0 fuel 32 {
        i = i + 1;
    }
    return i;
}

// RLP string s (n bytes) at p
fn d_str(p: u64, s: u64, n: u64) -> u64 {
    if n == 1 && load8(s) < 128 {
        store8(p, load8(s));
        return 1;
    }
    store8(p, 128 + n);
    d_cpy(p + 1, s, n);
    return 1 + n;
}

fn d_root_of(base: u64, out: u64) -> u64 {
    let m0 = mpt_mark();
    let any = 0;
    let a = 0;
    let hk = bufaddr(d_tb);
    let sr = bufaddr(d_tb) + 32;
    let enc = bufaddr(d_tb) + 64;
    while a < NA fuel NA {
        let p = base + a * AREC;
        if load64(p) == 1 {
            // storage
            let m1 = mpt_mark();
            let ns = 0;
            let j = 0;
            while j < NSL fuel NSL {
                let w = p + 112 + 32 * j;
                let z = d_trim(w);
                if z < 32 {
                    st_keccak256(d_sk(j), 32, hk);
                    let el = d_str(enc, w + z, 32 - z);
                    mpt_put(hk, 32, enc, el);
                    ns = ns + 1;
                }
                j = j + 1;
            }
            if ns > 0 {
                mpt_root(m1, sr);
            } else {
                d_cpy(sr, bufaddr(d_eroot), 32);
            }
            mpt_truncate(m1);
            // the account: rlp([nonce, balance, storage root, code hash (, 0x00 || cc)])
            let q = enc + 3;
            let o = 0;
            let nonce = load64(p + 8);
            if nonce == 0 {
                store8(q, 128);
                o = 1;
            } else {
                let nb = bufaddr(d_tb) + 600;
                let k = 0;
                while k < 8 fuel 8 {
                    store8(nb + k, (nonce >> (56 - 8 * k)) & 255);
                    k = k + 1;
                }
                let z = 0;
                while load8(nb + z) == 0 fuel 8 {
                    z = z + 1;
                }
                o = d_str(q, nb + z, 8 - z);
            }
            let zb = d_trim(p + 16);
            if zb == 32 {
                store8(q + o, 128);
                o = o + 1;
            } else {
                o = o + d_str(q + o, p + 16 + zb, 32 - zb);
            }
            store8(q + o, 160);
            d_cpy(q + o + 1, sr, 32);
            o = o + 33;
            store8(q + o, 160);
            d_cpy(q + o + 1, p + 48, 32);
            o = o + 33;
            if d_isz(p + 80, 32) == 0 {
                store8(q + o, 161);
                store8(q + o + 1, 0);
                d_cpy(q + o + 2, p + 80, 32);
                o = o + 34;
            }
            // list header (o <= 143)
            let st = 0;
            if o <= 55 {
                store8(enc + 2, 192 + o);
                st = 2;
            } else {
                store8(enc + 1, 248);
                store8(enc + 2, o);
                st = 1;
            }
            st_keccak256(d_ad(a), 20, hk);
            mpt_put(hk, 32, enc + st, o + 3 - st);
            any = 1;
        }
        a = a + 1;
    }
    if any == 1 {
        mpt_root(m0, out);
    } else {
        d_cpy(out, bufaddr(d_eroot), 32);
    }
    mpt_truncate(m0);
    return 0;
}

// ---- checks ----

var d_bal: [u8; 32];
var d_ch: [u8; 32];
var d_w: [u8; 32];
var d_nonce: [u8; 8];

fn d_check_acct(a: u64) -> u64 {
    let p = d_ma(a);
    let ex = load64(p);
    d_n[6] = d_n[6] + 1;
    if cs_exists(d_ad(a)) != ex {
        d_fail(1);
    }
    cs_account(d_ad(a), bufaddr(d_nonce), bufaddr(d_bal), bufaddr(d_ch));
    if load64(bufaddr(d_nonce)) != load64(p + 8) || d_eq(bufaddr(d_bal), p + 16, 32) == 0 || d_eq(bufaddr(d_ch), p + 48, 32) == 0 {
        d_fail(2);
    }
    cs_cc(d_ad(a), bufaddr(d_w));
    if d_eq(bufaddr(d_w), p + 80, 32) == 0 {
        d_fail(3);
    }
    let hs = 0;
    let j = 0;
    while j < NSL fuel NSL {
        if d_isz(p + 112 + 32 * j, 32) == 0 {
            hs = 1;
        }
        j = j + 1;
    }
    if cs_has_storage(d_ad(a)) != hs {
        d_fail(4);
    }
    if ex == 1 && d_isz(p + 48, 32) == 0 && d_eq(p + 48, bufaddr(d_kempty), 32) == 0 {
        let c = cs_code(p + 48);
        if c == 0 {
            d_fail(5);
        }
        let ci = 0;
        let found = 0;
        while ci < NC fuel NC {
            if d_eq(bufaddr(d_chash) + 32 * ci, p + 48, 32) == 1 {
                found = 1;
                if cs_code_len != d_clen[ci] || d_eq(c, bufaddr(d_code) + CODE_N * ci, d_clen[ci]) == 0 {
                    d_fail(6);
                }
            }
            ci = ci + 1;
        }
        if found == 0 {
            d_fail(7);
        }
    }
    return 0;
}

fn d_check_slot(a: u64, j: u64) -> u64 {
    d_n[6] = d_n[6] + 1;
    cs_sload(d_ad(a), d_sk(j), bufaddr(d_w));
    if d_eq(bufaddr(d_w), d_ma(a) + 112 + 32 * j, 32) == 0 {
        d_fail(8);
    }
    return 0;
}

fn d_check_root(what: u64) -> u64 {
    d_root_of(bufaddr(m_cur), bufaddr(d_root));
    cs_state_root(bufaddr(d_root2));
    if d_eq(bufaddr(d_root), bufaddr(d_root2), 32) == 0 {
        d_fail(what);
    }
    return 0;
}

// Every account and slot against the model, and the root.
fn d_verify_all() -> u64 {
    d_n[10] = d_n[10] + 1;
    let a = 0;
    while a < NA fuel NA {
        d_check_acct(a);
        let j = 0;
        while j < NSL fuel NSL {
            d_check_slot(a, j);
            j = j + 1;
        }
        a = a + 1;
    }
    d_check_root(9);
    return 0;
}

fn d_reopen(crash: u64) -> u64 {
    if crash == 1 {
        ps_crash();
    }
    cs_open();
    d_cpy(bufaddr(m_cur), bufaddr(m_com), MSZ);
    m_ncp = 0;
    let h = bufaddr(d_root);
    d_root_of(bufaddr(m_com), h);
    if d_eq(h, bufaddr(cs_head_root), 32) == 0 {
        d_fail(10);
    }
    return 0;
}

// The model's account of a 20-byte address (NA when none).
fn d_find_a(p: u64) -> u64 {
    let a = 0;
    while a < NA fuel NA {
        if d_eq(d_ad(a), p, 20) == 1 {
            return a;
        }
        a = a + 1;
    }
    return NA;
}

// The commit's TLDIFF01 (cs_diff) decoded here, on its own, and applied
// to the model as committed before the block (m_dif): it must give the
// model committed after it.
fn d_diff_check() -> u64 {
    let p = bufaddr(cs_diff);
    let n = cs_diff_n;
    if n < 120 || load64(p) != 0x3130464649444c54 || d_eq(p + 48, bufaddr(cs_head_root), 32) == 0 {
        d_fail(15);
    }
    let na = load64(p + 80);
    let ns = load64(p + 88);
    let o = 104;
    let i = 0;
    while i < na fuel 4096 {
        let q = p + o;
        let a = d_find_a(q);
        if a == NA {
            d_fail(16);
        }
        let m = bufaddr(m_dif) + a * AREC;
        let fl = load64(q + 32);
        if (fl & 2) != 0 || (fl & 1) == 0 {
            let k = 0;
            while k < AREC fuel AREC {
                store8(m + k, 0);
                k = k + 1;
            }
            d_cpy(m + 48, bufaddr(d_kempty), 32);
        }
        if (fl & 1) == 1 {
            store64(m, 1);
            store64(m + 8, load64(q + 40));
            d_cpy(m + 16, q + 48, 32);
            d_cpy(m + 48, q + 80, 32);
            d_cpy(m + 80, q + 112, 32);
        }
        o = o + 144;
        i = i + 1;
    }
    i = 0;
    while i < ns fuel 65536 {
        let q = p + o;
        let a = d_find_a(q);
        let j = 0;
        let js = NSL;
        while j < NSL fuel NSL {
            if d_eq(d_sk(j), q + 32, 32) == 1 {
                js = j;
            }
            j = j + 1;
        }
        if a == NA || js == NSL {
            d_fail(17);
        }
        d_cpy(bufaddr(m_dif) + a * AREC + 112 + 32 * js, q + 64, 32);
        o = o + 96;
        i = i + 1;
    }
    if d_eq(bufaddr(m_dif), bufaddr(m_com), MSZ) == 0 {
        d_fail(18);
    }
    d_n[12] = d_n[12] + 1;
    return 0;
}

// "C <block> <root>" after a commit (print 1), flushed: a run killed
// later has every line of its commits out
fn d_cline() -> u64 {
    if d_print == 1 {
        put('C');
        put(' ');
        put_num(cs_head_num);
        put(' ');
        d_hex32(bufaddr(cs_head_root));
        put(10);
        flush();
    }
    return 0;
}

// ---- one block ----

fn d_block() -> u64 {
    cs_begin(wadd(cs_head_num, 1));
    let nops = 1 + d_below(60);
    let k = 0;
    while k < nops fuel 64 {
        d_op = k;
        let a = d_below(NA);
        if d_below(4) == 0 {
            a = d_below(6);                    // hot accounts
        }
        let p = d_ma(a);
        let r = d_below(100);
        if r < 30 || r >= 89 {
            let j = d_below(NSL);
            d_val(bufaddr(d_w));
            cs_sstore(d_ad(a), d_sk(j), bufaddr(d_w));
            m_create(a);
            d_cpy(p + 112 + 32 * j, bufaddr(d_w), 32);
            d_n[7] = d_n[7] + 1;
        } else if r < 45 {
            let nonce = d_below(4);
            if d_below(2) == 0 {
                nonce = d_rand() >> 1;
            }
            d_val(bufaddr(d_bal));
            // the code hash stays (exec writes a code hash only with its code)
            let ch = bufaddr(d_kempty);
            if load64(p) == 1 {
                d_cpy(bufaddr(d_ch), p + 48, 32);
                ch = bufaddr(d_ch);
            }
            cs_set_account(d_ad(a), nonce, bufaddr(d_bal), ch);
            m_create(a);
            store64(p + 8, nonce);
            d_cpy(p + 16, bufaddr(d_bal), 32);
            d_cpy(p + 48, ch, 32);
            d_n[7] = d_n[7] + 1;
        } else if r < 50 {
            let c = d_below(NC);
            cs_set_code(d_ad(a), bufaddr(d_code) + CODE_N * c, d_clen[c]);
            m_create(a);
            d_cpy(p + 48, bufaddr(d_chash) + 32 * c, 32);
            d_n[7] = d_n[7] + 1;
        } else if r < 53 {
            cs_destroy(d_ad(a));
            if load64(p) == 1 {
                m_destroy(a);
            }
            d_n[7] = d_n[7] + 1;
        } else if r < 56 {
            d_val(bufaddr(d_w));
            cs_set_cc(d_ad(a), bufaddr(d_w));
            m_create(a);
            d_cpy(p + 80, bufaddr(d_w), 32);
            d_n[7] = d_n[7] + 1;
        } else if r < 76 {
            d_check_acct(a);
            d_check_slot(a, d_below(NSL));
        } else if r < 81 {
            if m_ncp < NCP {
                m_cpj[m_ncp] = state_checkpoint();
                d_cpy(bufaddr(m_cps) + MSZ * m_ncp, bufaddr(m_cur), MSZ);
                m_ncp = m_ncp + 1;
            }
        } else if r < 86 {
            if m_ncp > 0 {
                m_ncp = m_ncp - 1;
                if d_below(3) != 0 {
                    state_revert(m_cpj[m_ncp]);
                    d_cpy(bufaddr(m_cur), bufaddr(m_cps) + MSZ * m_ncp, MSZ);
                    d_n[8] = d_n[8] + 1;
                }
            }
        } else {
            d_check_root(11);
            d_n[9] = d_n[9] + 1;
        }
        k = k + 1;
    }
    m_ncp = 0;
    let e = d_below(100);
    if e < 60 {
        d_check_root(12);
        d_cpy(bufaddr(m_dif), bufaddr(m_com), MSZ);
        cs_commit();
        d_cpy(bufaddr(m_com), bufaddr(m_cur), MSZ);
        d_diff_check();
        d_n[0] = d_n[0] + 1;
        d_cline();
    } else if e < 70 {
        cs_abort();
        d_cpy(bufaddr(m_cur), bufaddr(m_com), MSZ);
        d_n[1] = d_n[1] + 1;
    } else if e < 80 {
        d_reopen(1);
        d_n[2] = d_n[2] + 1;
    } else if e < 88 {
        d_check_root(13);
        d_reopen(1);
        d_n[3] = d_n[3] + 1;
    } else if e < 98 {
        ps_die_after(1 + d_below(40));
        cs_sync_soft = 1;
        let rc = cs_commit();
        cs_sync_soft = 0;
        ps_die_after(0);
        if rc == 1 {
            d_reopen(1);
            d_n[4] = d_n[4] + 1;
        } else {
            d_cpy(bufaddr(m_com), bufaddr(m_cur), MSZ);
            d_n[11] = d_n[11] + 1;
            d_cline();
        }
    } else {
        d_check_root(14);
        cs_commit();
        d_cpy(bufaddr(m_com), bufaddr(m_cur), MSZ);
        d_cline();
        d_reopen(0);
        d_n[0] = d_n[0] + 1;
        d_n[5] = d_n[5] + 1;
    }
    if d_below(8) == 0 {
        d_verify_all();
    }
    return 0;
}

fn main() -> u64 {
    let blocks = d_arg_num(1, 200);
    d_rng = 0x9E3779B97F4A7C15 ^ wmul(d_arg_num(2, 1), 0x2545F4914F6CDD1D);
    d_rand();
    cs_canary = d_arg_num(3, 0);
    cs_diff_on = 1;
    d_print = d_arg_num(5, 0);
    mpt_init();
    st_keccak256(bufaddr(d_tb), 0, bufaddr(d_kempty));
    store8(bufaddr(d_tb), 128);
    st_keccak256(bufaddr(d_tb), 1, bufaddr(d_eroot));
    // addresses, slot keys (small integers and wide words), codes
    let i = 0;
    while i < 20 * NA fuel 1024 {
        store8(bufaddr(d_addr) + i, d_rand() & 255);
        i = i + 1;
    }
    i = 0;
    while i < NSL fuel NSL {
        let s = d_sk(i);
        if i < 12 {
            store8(s + 31, i);
        } else {
            let j = 0;
            while j < 32 fuel 32 {
                store8(s + j, d_rand() & 255);
                j = j + 1;
            }
        }
        i = i + 1;
    }
    i = 0;
    while i < NC fuel NC {
        let n = 1 + d_below(CODE_N);
        d_clen[i] = n;
        let j = 0;
        while j < n fuel CODE_N {
            store8(bufaddr(d_code) + CODE_N * i + j, d_rand() & 255);
            j = j + 1;
        }
        st_keccak256(bufaddr(d_code) + CODE_N * i, n, bufaddr(d_chash) + 32 * i);
        i = i + 1;
    }
    i = 0;
    while i < NA fuel NA {
        m_destroy(i);
        i = i + 1;
    }
    d_cpy(bufaddr(m_com), bufaddr(m_cur), MSZ);
    let mode = 0;
    if argc() > 4 {
        let a = sys_argv(4);
        if load8(a) != '-' {
            mode = 1;
            let j = 0;
            while j < 4095 fuel 4095 {
                let c = load8(a + j);
                d_path[j] = c;
                if c == 0 {
                    break;
                }
                j = j + 1;
            }
        }
    }
    ps_open(mode, bufaddr(d_path));
    let had = cs_open();
    if blocks == 0 {
        put('H');
        put(' ');
        put_num(cs_head_num);
        put(' ');
        d_hex32(bufaddr(cs_head_root));
        put(10);
        flush();
        return 0;
    }
    if had == 1 {
        d_word(0);
        flush();
        exit(2);
    }
    d_verify_all();
    d_blk = 0;
    while d_blk < blocks fuel 100000000 {
        d_block();
        d_blk = d_blk + 1;
    }
    d_verify_all();
    d_word(1);
    put_num(d_arg_num(2, 1));
    d_word(2);
    put_num(blocks);
    d_word(3);
    put_num(d_n[0]);
    d_word(4);
    put_num(d_n[1]);
    d_word(5);
    put_num(d_n[2]);
    d_word(6);
    put_num(d_n[3]);
    d_word(7);
    put_num(d_n[4]);
    d_word(8);
    put_num(d_n[11]);
    d_word(9);
    put_num(d_n[5]);
    d_word(10);
    put_num(d_n[6]);
    d_word(11);
    put_num(d_n[7]);
    d_word(12);
    put_num(d_n[8]);
    d_word(13);
    put_num(d_n[9]);
    d_word(14);
    put_num(d_n[10]);
    d_word(15);
    put_num(cs_stat(7));
    d_word(16);
    put_num(cs_stat(8));
    d_word(17);
    put_num(cs_stat(10));
    d_word(18);
    put_num(cs_stat(20));
    d_word(19);
    put_num(cs_stat(21));
    d_word(20);
    put_num(cs_stat(22));
    d_word(21);
    put_num(cs_stat(23));
    d_word(22);
    put_num(ps_stat(0));
    d_word(23);
    put_num(ps_stat(3));
    d_word(24);
    put_num(ps_stat(5));
    d_word(25);
    put_num(ps_stat(6));
    d_word(26);
    put_num(cs_head_num);
    d_word(27);
    d_hex32(bufaddr(cs_head_root));
    put(10);
    put('m');
    put('e');
    put('m');
    put('=');
    put_num(cs_mem_bytes());
    put(10);
    flush();
    return 0;
}
