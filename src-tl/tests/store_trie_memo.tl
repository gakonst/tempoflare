// store/trie_iface.tl's memo of one-entry trie roots against mpt_root on a
// fresh mark: tries of one entry drawn from a small pool (memo hits, entries
// of equal lengths a byte apart, more distinct entries than memo slots so
// slots are replaced), of two entries, and of one entry past the memo's
// byte limit. Self-checking: prints 'trie_memo ok checks=N mismatches=0'
// and exits 1 on any mismatch.

var tm_m_ok: [u8; 32] = "trie_memo ok checks=";
var tm_m_bad: [u8; 32] = "trie_memo FAIL checks=";
var tm_m_mis: [u8; 16] = " mismatches=";
var tm_rng: u64;
// entry i's key at 4096 * i, its value 64 bytes on
var tm_pool: [u8; 49152];
var tm_klen: [u64; 12];
var tm_vlen: [u64; 12];
var tm_a: [u8; 64];
var tm_b: [u8; 64];
var tm_ids: [u64; 2];

// The NUL-terminated string in the n bytes at p.
@span(p, n) fn tm_puts(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 32 && load8(p + i) != 0 fuel 32 {
        put(load8(p + i));
        i = i + 1;
    }
    return 0;
}

fn tm_next() -> u64 {
    tm_rng = wadd(wmul(tm_rng, 6364136223846793005), 1442695040888963407);
    return tm_rng >> 33;
}

@pre(i < 12) fn tm_key(i: u64) -> u64 {
    return bufaddr(tm_pool) + i * 4096;
}

@pre(i < 12) fn tm_val(i: u64) -> u64 {
    return bufaddr(tm_pool) + i * 4096 + 64;
}

// The reference: the entries' root straight from mpt.tl.
fn tm_ref(n: u64, out: u64) -> u64 {
    let m = mpt_mark();
    let j = 0;
    while j < n && j < 2 fuel 2 {
        let e = tm_ids[j];
        let kl = tm_klen[e];
        let vl = tm_vlen[e];
        if kl > 64 || vl > 4032 {
            rt_fatal(1);
        }
        mpt_put(tm_key(e), kl, tm_val(e), vl);
        j = j + 1;
    }
    mpt_root(m, out);
    mpt_truncate(m);
    return 0;
}

fn tm_seam(n: u64, out: u64) -> u64 {
    trie_begin();
    let j = 0;
    while j < n && j < 2 fuel 2 {
        let e = tm_ids[j];
        let kl = tm_klen[e];
        let vl = tm_vlen[e];
        if kl > 64 || vl > 4032 {
            rt_fatal(1);
        }
        trie_put(tm_key(e), kl, tm_val(e), vl);
        j = j + 1;
    }
    return trie_root(out);
}

fn main() -> u64 {
    trie_init();
    tm_rng = 7;
    // entries 0..9: key rlp(i) style (1..3 bytes), values of 1..700 bytes;
    // 1 and 2 have 0's lengths and differ from it in one byte; 10 and 11
    // have values past the 1024-byte limit
    let i = 0;
    while i < 12 fuel 12 {
        let kl = 1 + tm_next() % 3;
        let vl = 1 + tm_next() % 700;
        if i >= 10 {
            vl = 1020 + tm_next() % 2000;
        }
        tm_klen[i] = kl;
        tm_vlen[i] = vl;
        let j = 0;
        while j < kl fuel 3 {
            tm_pool[4096 * i + j] = tm_next() & 255;
            j = j + 1;
        }
        j = 0;
        while j < vl fuel 4096 {
            tm_pool[4096 * i + 64 + j] = tm_next() & 255;
            j = j + 1;
        }
        i = i + 1;
    }
    let kl0 = tm_klen[0];
    let vl0 = tm_vlen[0];
    let s = 1;
    while s < 3 fuel 2 {
        tm_klen[s] = kl0;
        tm_vlen[s] = vl0;
        let j = 0;
        while j < kl0 && j < 64 fuel 64 {
            tm_pool[4096 * s + j] = tm_pool[j];
            j = j + 1;
        }
        j = 0;
        while j < vl0 && j < 4032 fuel 4032 {
            tm_pool[4096 * s + 64 + j] = tm_pool[64 + j];
            j = j + 1;
        }
        s = s + 1;
    }
    if vl0 > 0 && vl0 <= 4032 {
        tm_pool[4096 + 64 + vl0 - 1] = tm_pool[64 + vl0 - 1] ^ 1;
    }
    tm_pool[8192] = tm_pool[0] ^ 0x40;
    let checks = 0;
    let bad = 0;
    let r = 0;
    while r < 4000 fuel 4000 {
        let n = 1;
        if tm_next() % 8 == 0 {
            n = 2;
        }
        let pick = tm_next() % 100;
        let e = 0;
        if pick < 40 {
            e = pick % 3;
        } else if pick < 95 {
            e = 3 + pick % 7;
        } else {
            e = 10 + pick % 2;
        }
        tm_ids[0] = e;
        tm_ids[1] = (e + 1 + tm_next() % 11) % 12;
        tm_ref(n, bufaddr(tm_a));
        tm_seam(n, bufaddr(tm_b));
        let j = 0;
        while j < 32 fuel 32 {
            if tm_a[j] != tm_b[j] {
                bad = wadd(bad, 1);
                break;
            }
            j = j + 1;
        }
        checks = wadd(checks, 1);
        r = r + 1;
    }
    if bad == 0 {
        tm_puts(bufaddr(tm_m_ok), 32);
    } else {
        tm_puts(bufaddr(tm_m_bad), 32);
    }
    put_num(checks);
    tm_puts(bufaddr(tm_m_mis), 16);
    put_num(bad);
    put('\n');
    flush();
    return bad != 0;
}
