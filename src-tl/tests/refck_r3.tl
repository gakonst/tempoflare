// refck_r3.tl: a bounded refinement check of r3, the streaming state-root
// engine (store/r3.tl, docs/engine/r3.md, docs/ENGINE.md 9), against an
// abstract state machine: a map from keys to values (accounts, their
// storage) whose block step applies the block's writes in order, rooted
// from scratch by tests/refck_root.tl (rr_traw_*: its own RLP, hex-prefix
// and trie build over raw 32-byte keys, independent of store/mpt*.tl).
//
// The engine's state is the resident tries of every worker, the records
// in its rings not applied yet, the hot leaves and hash-ahead work it
// defers to the close, and the provider's base (the state at r3_start).
// abs maps it to the abstract state: every key of the universe read back
// through the engine's own walk (store/r3.tl r3_walk_get over the account
// trie and each owner's root block), a key under a part the engine never
// revealed (a stub, a lazy child, a slot of a root block never loaded, no
// root block at all) read from the base, plus the root r3_root returns and
// every storage-root record of the close (r3_sroot_get). The deferred part
// is forced by the close: abs is read only after r3_close(N) and
// r3_root(N), so the rings are drained and the hot leaves walked. Forked
// workers (R >= 1) keep their tries in their own processes, so there abs is
// observed through the root and the storage-root records only; inline
// (R = 0) the caller is worker 0 and every key is read back too.
//
// After every block step N the check is: abs(engine after close N) equals
// the reference state after block N (each key's value bytes), r3_root(N)
// equals the reference's root from scratch, and every storage-root record
// of N equals the reference account's storage root (and exists flag), with
// one record for every account the block wrote. A mismatch prints
//
//   refck_r3: REJECT close=N what=W key=K engine=<hex> ref=<hex> [seq=...]
//
// and exits 1.
//
//   refck_r3 0 R FLUSH AHK PM U K D [CANARY [ABSC [LAG [PART [PARTS]]]]]
//     exhaustive: every sequence of D blocks, each block every sequence of
//     0..K writes of universe U's write alphabet (below), from a fresh
//     engine (one child process per sequence, forked before r3_start).
//     R workers (0: inline), FLUSH writes between hash-ahead passes (0: at
//     the close only), AHK the hash-ahead depth cutoff (store/r3.tl
//     r3_config_ahead; 99: the engine's default), PM the provider's
//     answers (0 summaries, 1 leaves, 2 mixed), CANARY r3's (r3_config),
//     ABSC a wrong abs (1: the base not overlaid, so a key the engine never
//     revealed reads as absent; 2: a key absent in the engine's walk reads
//     from the base), LAG 1 roots read one block behind (block N + 1
//     posted and closed before root N is read), PART/PARTS the sequences i
//     with i % PARTS == PART.
//   refck_r3 1 R FLUSH H RW KIND P G [CANARY [AHK]]
//     the close number's wrap: G gaps, each with P leaves (KIND 0 slot
//     leaves of one account, every other group's in the base; 1 account
//     leaves) written H times in close 1 and RW times in close 1 + g,
//     nothing else written in that close: one run covers every gap 1..G.
//   refck_r3 2 R FLUSH SEED BLOCKS OPS PM [CANARY [LAG]]
//     random blocks of up to OPS writes of universe 1's alphabet (tested,
//     not a bound).
//
// Universe (hashed keys chosen directly; r3 takes hashed keys):
//   accounts A0 (base, storage), A1 (base, storage, cc set; shares 63
//   nibbles with A0), A2 (absent), and base accounts never written: F0
//   (shares 3 nibbles with A2), F1 (10 with A0), F2.
//   slot keys s0, s1 (shares 63 nibbles with s0), s2, and in the base only
//   g0 (shares 2 nibbles with s2, under A0) and g1 (under A1).
//   values 0 (delete), x = 0x05 (one byte: inline leaves and branches), y
//   (32 bytes), z = 0x80 (a one-byte value of a two-byte RLP).
//   base: A0 {s0 = y, s2 = x, g0 = y}, A1 {s1 = x, g1 = x}.
// Write alphabets (a block is a sequence of these; a slot write to an
// account absent at that point is preceded by its creation, UPD, in both
// the engine and the reference: r3's contract has no storage without an
// account):
//   U 0: SLOT(A0, {s0, s1, s2}, {0, x, y}), UPD(A0), DEL(A0): 11
//   U 1: SLOT({A0, A1, A2}, {s0, s1, s2}, {0, x, y}), UPD, CC, DEL of each: 36
//   U 2: SLOT({A0, A2}, {s0, s1}, {0, y, z}), UPD, CC, DEL of each: 18
// UPD: nonce + 1 (creates an absent account: nonce 1, cc 0), CC: cc
// toggled (creates), DEL: r3_delacct (the account and its storage gone).

const NA = 1280;          // accounts (wrap's account leaves)
const NE = 4096;          // storage entries (account, slot key)
const NSK = 5;            // exhaustive universe's slot keys
const NAU = 6;            // exhaustive universe's accounts
const NONE = 18446744073709551615;

var k_acct: [u8; 40960];  // account keys, NA x 32
var e_key: [u8; 131072];  // entry slot keys, NE x 32
var e_acct: [u64; 4096];  // entry's account
var n_ent: u64;
var n_acct: u64;

// the reference (abstract) state
var m_ex: [u64; 1280];    // exists
var m_non: [u64; 1280];   // nonce
var m_cc: [u64; 1280];    // cc set
var m_val: [u8; 131072];  // entry values, NE x 32 (zero: absent)
var m_sr: [u8; 40960];    // storage roots of the last reference root

// the base (the provider's)
var b_ex: [u64; 1280];
var b_val: [u8; 131072];
var b_av: [u8; 245760];   // base account leaves, NA x 192
var b_avl: [u64; 1280];

// this block's accounts written (one storage-root record each)
var t_acct: [u64; 1280];

var v_tab: [u8; 128];     // values 0, x, y, z
var z_eroot: [u8; 32];
var z_tmp: [u8; 4096];
var z_nib: [u8; 64];
var z_got: [u8; 32];
var z_own: [u8; 32];
var z_sr: [u8; 32];
var z_exp: [u8; 2048];    // reference roots by block % 64
var z_k: [u8; 32];
var z_arg: [u8; 64];
var z_bal: [u8; 32];
var z_code: [u8; 32];
var z_ccv: [u8; 32];
var z_v: [u8; 32];

var g_absc: u64;          // ABSC: the wrong abs
var g_inline: u64;
var g_closes: u64;
var g_reads: u64;
var g_bn: u64;            // the close being checked
var g_pm: u64;
var g_calls: u64;

// ---- small helpers ----

@trusted("the argv intrinsic: at most 60 bytes of argument i into the 64-byte z_arg; its length") fn z_argv(i: u64) -> u64 {
    return argv(i, z_arg, 0, 60);
}

fn z_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = z_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 60 fuel 60 {
        let c = z_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

@span(return, 32) fn ak(a: u64) -> u64 {
    return mpt_sl(bufaddr(k_acct), 40960, 32 * (a % NA), 32);
}

@span(return, 32) fn ek(e: u64) -> u64 {
    return mpt_sl(bufaddr(e_key), 131072, 32 * (e % NE), 32);
}

@span(return, 32) fn mv(e: u64) -> u64 {
    return mpt_sl(bufaddr(m_val), 131072, 32 * (e % NE), 32);
}

@span(return, 32) fn bv(e: u64) -> u64 {
    return mpt_sl(bufaddr(b_val), 131072, 32 * (e % NE), 32);
}

@span(return, 32) fn msr(a: u64) -> u64 {
    return mpt_sl(bufaddr(m_sr), 40960, 32 * (a % NA), 32);
}

@span(return, 32) fn vt(i: u64) -> u64 {
    return mpt_sl(bufaddr(v_tab), 128, 32 * (i % 4), 32);
}

@span(dst, 32, src, 32) fn cp32(dst: u64, src: u64) -> u64 {
    rlp_copy_from(dst, 32, 0, src, 32, 0, 32);
    return 0;
}

@span(p, 32) fn isz(p: u64) -> u64 {
    if pf_lz(p) >= 32 {
        return 1;
    }
    return 0;
}

@span(p, 32) fn hex32(p: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let b = pf_r8(p, 32, i);
        let hi = b >> 4;
        let lo = b & 15;
        if hi < 10 { put('0' + hi); } else { put('a' + hi - 10); }
        if lo < 10 { put('0' + lo); } else { put('a' + lo - 10); }
        i = i + 1;
    }
    return 0;
}

// The message table: say(k) prints the k-th '|'-separated word.
var z_words: [u8; 512] = "refck_r3: REJECT close=| what=| key=| engine=| ref=| seq=|root|sroot|sroot_missing|acct|slot|r3_error|refck_r3: ok mode=| R=| flush=| sequences=| closes=| reads=| provider_calls=| gaps=| leaves=| absent| ms=| seed=| blocks=|wrap|exh|random| ahk=| pm=| U=| K=| D=| lag=|refck_r3: REJECT what=child_exit status=|";

fn say(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 512 && w < k fuel 512 {
        if z_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 512 && z_words[i] != '|' fuel 512 {
        put(z_words[i]);
        i = i + 1;
    }
    return 0;
}

// key i: keccak(i) with its first l nibbles from q (none when l is 0; the
// next nibble then differs from q's) and nibble 0 set to n0 when n0 < 16
@span(p, 32, q, 32) fn mkkey(p: u64, i: u64, q: u64, l: u64, n0: u64) -> u64 {
    let j = 0;
    while j < 32 fuel 32 {
        z_k[j] = pf_r8(q, 32, j);
        j = j + 1;
    }
    pf_zero(p, 32);
    pf_w64(p, 32, 0, bswap(wadd(i, 7777)));
    st_keccak256(p, 32, p);
    j = 0;
    while j < l && j < 64 fuel 64 {
        let b = z_k[(j / 2) % 32];
        let o = pf_r8(p, 32, j / 2);
        if j % 2 == 0 {
            pf_w8(p, 32, j / 2, (b & 240) | (o & 15));
        } else {
            pf_w8(p, 32, j / 2, (o & 240) | (b & 15));
        }
        j = j + 1;
    }
    if l > 0 && l < 64 {
        let qb = z_k[(l / 2) % 32];
        let o2 = pf_r8(p, 32, l / 2);
        if l % 2 == 0 {
            if (qb >> 4) == (o2 >> 4) {
                pf_w8(p, 32, l / 2, o2 ^ 16);
            }
        } else {
            if (qb & 15) == (o2 & 15) {
                pf_w8(p, 32, l / 2, o2 ^ 1);
            }
        }
    }
    if n0 < 16 {
        let o3 = pf_r8(p, 32, 0);
        pf_w8(p, 32, 0, (o3 & 15) | (n0 << 4));
    }
    return 0;
}

// ---- the reference: accounts' fields, encodings, the root from scratch ----

// Account a's balance, code hash and cc (flag cc) into z_bal, z_code, z_ccv.
@total fn fields(a: u64, cc: u64) -> u64 {
    pf_zero(bufaddr(z_bal), 32);
    pf_w64(bufaddr(z_bal), 32, 24, bswap(wadd(1000, a)));
    pf_zero(bufaddr(z_code), 32);
    pf_w64(bufaddr(z_code), 32, 0, bswap(wadd(a, 0x1234567)));
    st_keccak256(bufaddr(z_code), 32, bufaddr(z_code));
    pf_zero(bufaddr(z_ccv), 32);
    if cc == 1 {
        pf_w64(bufaddr(z_ccv), 32, 0, bswap(wadd(a, 0xcc00)));
        st_keccak256(bufaddr(z_ccv), 32, bufaddr(z_ccv));
    }
    return 0;
}

// The account leaf's value (RLP list) of a with nonce, cc flag and storage
// root sr at z_tmp[0 ..]: its length.
@trusted("test driver: bounded by its own guards; a trap here fails the check") @span(sr, 32) fn acct_rlp(a: u64, nonce: u64, cc: u64, sr: u64) -> u64 {
    fields(a, cc);
    let pay = 1024;
    let o = rlp_put_u64_s(bufaddr(z_tmp), 4096, pay, nonce);
    o = o + rlp_put_uint_be_s(bufaddr(z_tmp), 4096, pay + o, bufaddr(z_bal), 32);
    pf_w8(bufaddr(z_tmp), 4096, pay + o, 0xa0);
    rlp_copy_from(bufaddr(z_tmp), 4096, pay + o + 1, sr, 32, 0, 32);
    o = o + 33;
    pf_w8(bufaddr(z_tmp), 4096, pay + o, 0xa0);
    rlp_copy_from(bufaddr(z_tmp), 4096, pay + o + 1, bufaddr(z_code), 32, 0, 32);
    o = o + 33;
    if cc == 1 {
        pf_w8(bufaddr(z_tmp), 4096, pay + o, 0xa1);
        pf_w8(bufaddr(z_tmp), 4096, pay + o + 1, 0);
        rlp_copy_from(bufaddr(z_tmp), 4096, pay + o + 2, bufaddr(z_ccv), 32, 0, 32);
        o = o + 34;
    }
    if o > 400 {
        return pf_halt(74);
    }
    return mpt_wrap_s(bufaddr(z_tmp), 4096, 0, mpt_sl(bufaddr(z_tmp), 4096, pay, o), o);
}

@span(k, 32) fn nibs(k: u64) -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        z_nib[i] = pf_nib(k, i);
        i = i + 1;
    }
    return 0;
}

@trusted("test driver: rr_traw_put reads the key's 32 bytes and the value's vl bytes, both in this driver's buffers") @span(k, 32) fn rr_put_at(k: u64, off: u64, vl: u64) -> u64 {
    if off + vl > 4096 {
        return pf_halt(77);
    }
    return rr_traw_put(k, bufaddr(z_tmp) + off, vl);
}

@trusted("test driver: rr_traw_root writes 32 bytes at out") @span(out, 32) fn rr_root_to(out: u64) -> u64 {
    return rr_traw_root(out);
}

// Storage root of account a (base 1: the base's values) into out, from
// scratch (refck_root.tl).
@trusted("test driver: bounded by its own guards; a trap here fails the check") @span(out, 32) fn sroot_of(a: u64, base: u64, out: u64) -> u64 {
    rr_traw_reset();
    let n = 0;
    let e = 0;
    while e < n_ent && e < NE fuel 4096 {
        let p = mv(e);
        if base == 1 {
            p = bv(e);
        }
        if e_acct[e] == a && isz(p) == 0 {
            let w = rlp_put_uint_be_s(bufaddr(z_tmp), 4096, 2048, p, 32);
            rr_put_at(ek(e), 2048, w);
            n = n + 1;
        }
        e = e + 1;
    }
    if n == 0 {
        cp32(out, bufaddr(z_eroot));
        return 0;
    }
    rr_root_to(out);
    return 0;
}

// The reference root from scratch into out (every storage root into m_sr).
@trusted("test driver: bounded by its own guards; a trap here fails the check") @span(out, 32) fn ref_root(out: u64) -> u64 {
    let a = 0;
    while a < n_acct && a < NA fuel 1280 {
        if m_ex[a] == 1 {
            sroot_of(a, 0, msr(a));
        }
        a = a + 1;
    }
    rr_traw_reset();
    let n = 0;
    a = 0;
    while a < n_acct && a < NA fuel 1280 {
        if m_ex[a] == 1 {
            let w = acct_rlp(a, m_non[a], m_cc[a], msr(a));
            rr_put_at(ak(a), 0, w);
            n = n + 1;
        }
        a = a + 1;
    }
    if n == 0 {
        cp32(out, bufaddr(z_eroot));
        return 0;
    }
    rr_root_to(out);
    return 0;
}

// ---- the base and the provider (store/r3.tl's seam) ----

var bs_sr: [u8; 32];

// The model as it is now becomes the base: copies and account leaves.
@total fn freeze() -> u64 {
    rlp_copy_from(bufaddr(b_val), 131072, 0, bufaddr(m_val), 131072, 0, 131072);
    let a = 0;
    while a < NA fuel 1280 {
        b_ex[a] = m_ex[a];
        b_avl[a] = 0;
        if a < n_acct && m_ex[a] == 1 {
            sroot_of(a, 1, bufaddr(bs_sr));
            let w = acct_rlp(a, m_non[a], m_cc[a], bufaddr(bs_sr));
            if w > 192 {
                return pf_halt(70);
            }
            rlp_copy_from(bufaddr(b_av), 245760, 192 * a, bufaddr(z_tmp), 4096, 0, w);
            b_avl[a] = w;
        }
        a = a + 1;
    }
    return 0;
}

// The base's leaves under the first d nibbles of key in trie st (0: the
// account trie, 1: owner's storage): their indexes (accounts or entries)
// in p_ix, their count.
var p_ix: [u64; 4096];
var p_val: [u8; 256];

@span(a, 32, b, 32) fn pcmp(a: u64, b: u64, d: u64) -> u64 {
    let i = 0;
    while i < d && i < 64 fuel 64 {
        if pf_nib(a, i) != pf_nib(b, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@span(owner, 32, key, 32) fn p_find(st: u64, owner: u64, key: u64, d: u64) -> u64 {
    let n = 0;
    if st == 0 {
        let a = 0;
        while a < n_acct && a < NA fuel 1280 {
            if b_ex[a] == 1 && pcmp(ak(a), key, d) == 1 && n < 4096 {
                p_ix[n] = a;
                n = n + 1;
            }
            a = a + 1;
        }
        return n;
    }
    let ow = NONE;
    let a2 = 0;
    while a2 < n_acct && a2 < NA fuel 1280 {
        if b_ex[a2] == 1 && pf_cmp(ak(a2), owner) == 1 {
            ow = a2;
        }
        a2 = a2 + 1;
    }
    if ow == NONE {
        return 0;
    }
    let e = 0;
    while e < n_ent && e < NE fuel 4096 {
        if e_acct[e] == ow && isz(bv(e)) == 0 && pcmp(ek(e), key, d) == 1 && n < 4096 {
            p_ix[n] = e;
            n = n + 1;
        }
        e = e + 1;
    }
    return n;
}

@span(return, 32) fn p_key(st: u64, i: u64) -> u64 {
    if st == 0 {
        return ak(p_ix[i % 4096]);
    }
    return ek(p_ix[i % 4096]);
}

// Leaf i's value bytes into buf[off ..]: its length.
@span(buf, cap) fn p_value(st: u64, i: u64, buf: u64, cap: u64, off: u64) -> u64 {
    let x = p_ix[i % 4096];
    if st == 0 {
        let n = b_avl[x % NA];
        if n > 192 {
            return 0;
        }
        rlp_copy_from(buf, cap, off, bufaddr(b_av), 245760, 192 * (x % NA), n);
        return n;
    }
    let w = rlp_put_uint_be_s(bufaddr(p_val), 256, 0, bv(x), 32);
    rlp_copy_from(buf, cap, off, bufaddr(p_val), 256, 0, w);
    return w;
}

@span(owner, 32, key, 32, out, 288) fn r3p_sum(st: u64, owner: u64, key: u64, d: u64, out: u64) -> u64 {
    g_calls = wadd(g_calls, 1);
    let n = p_find(st, owner, key, d);
    if n == 0 {
        return R3Sum.Empty;
    }
    if n == 1 {
        rlp_copy_from(out, 288, 0, p_key(st, 0), 32, 0, 32);
        let vl = p_value(st, 0, out, 288, 96);
        pf_w64(out, 288, 88, vl);
        return R3Sum.Leaf;
    }
    let b = 64;
    let i = 1;
    while i < n && i < 4096 fuel 4096 {
        let c = pf_lcpn(p_key(st, 0), p_key(st, i));
        if c < b {
            b = c;
        }
        i = i + 1;
    }
    let pick = 0;
    if g_pm == 1 {
        pick = 1;
    } else if g_pm == 2 && (pf_r8(key, 32, 31) + d) % 2 == 0 {
        pick = 1;
    }
    // a deep branch may encode inline: never a NODE answer
    if b >= 48 {
        pick = 1;
    }
    if pick == 1 && n <= R3_LVCAP {
        return R3Sum.Leaves;
    }
    if b >= 64 {
        return pf_halt(71);
    }
    // the branch at depth b: mpt_mem's root over the suffixes from b (the
    // store's side of the seam)
    mm_reset();
    i = 0;
    while i < n && i < 4096 fuel 4096 {
        nibs(p_key(st, i));
        let vl2 = p_value(st, i, bufaddr(z_tmp), 4096, 0);
        let kl = 64 - b;
        mm_put(mpt_sl(bufaddr(z_nib), 64, b, kl), kl, mpt_sl(bufaddr(z_tmp), 4096, 0, vl2), vl2);
        i = i + 1;
    }
    rlp_copy_from(out, 288, 0, p_key(st, 0), 32, 0, 32);
    pf_w64(out, 288, 32, b);
    pf_w64(out, 288, 40, 33);
    pf_w8(out, 288, 48, 0xa0);
    mm_root(mpt_sl(out, 288, 49, 32));
    return R3Sum.Node;
}

@span(owner, 32, key, 32, buf, 917504) fn r3p_leaves(st: u64, owner: u64, key: u64, d: u64, buf: u64, cap: u64) -> u64 {
    let n = p_find(st, owner, key, d);
    if n > cap || cap > R3_LVCAP {
        return 0;
    }
    let i = 0;
    while i < n && i < R3_LVCAP fuel 4096 {
        let e = R3_LE * i;
        rlp_copy_from(buf, 917504, e, p_key(st, i), 32, 0, 32);
        let vl = p_value(st, i, buf, 917504, e + 40);
        pf_w64(buf, 917504, e + 32, vl);
        i = i + 1;
    }
    return n;
}

// No v2 tries: no bucket records.
@span(owner, 32) fn r3p_depth(st: u64, owner: u64) -> u64 {
    return 0;
}

@span(owner, 32, key, 32) fn r3p_cnt(st: u64, owner: u64, key: u64, d: u64) -> u64 {
    return 0;
}

// ---- the operations (engine and reference at once) ----

const OP_SLOT = 0;
const OP_UPD = 1;
const OP_CC = 2;
const OP_DEL = 3;

@total fn post_acct(a: u64) -> u64 {
    fields(a, m_cc[a % NA]);
    r3_acct(r3_prod(0), ak(a), m_non[a % NA], bufaddr(z_bal), bufaddr(z_code), bufaddr(z_ccv));
    t_acct[a % NA] = 1;
    return 0;
}

// Create account a when absent (nonce 1, cc 0, empty storage).
@total fn ensure(a: u64) -> u64 {
    if m_ex[a % NA] == 1 {
        return 0;
    }
    m_ex[a % NA] = 1;
    m_non[a % NA] = 1;
    m_cc[a % NA] = 0;
    return post_acct(a);
}

// Entry e set to the value at p (zero deletes).
@span(p, 32) fn op_slot(e: u64, p: u64) -> u64 {
    let a = e_acct[e % NE];
    ensure(a);
    cp32(mv(e), p);
    r3_slot(r3_prod(0), ak(a), ek(e), p);
    t_acct[a % NA] = 1;
    return 0;
}

@total fn op_upd(a: u64) -> u64 {
    if m_ex[a % NA] == 0 {
        return ensure(a);
    }
    m_non[a % NA] = wadd(m_non[a % NA], 1);
    return post_acct(a);
}

@total fn op_cc(a: u64) -> u64 {
    if m_ex[a % NA] == 0 {
        m_ex[a % NA] = 1;
        m_non[a % NA] = 1;
        m_cc[a % NA] = 1;
        return post_acct(a);
    }
    m_cc[a % NA] = 1 - (m_cc[a % NA] & 1);
    return post_acct(a);
}

@total fn op_del(a: u64) -> u64 {
    m_ex[a % NA] = 0;
    m_non[a % NA] = 0;
    m_cc[a % NA] = 0;
    let e = 0;
    while e < n_ent && e < NE fuel 4096 {
        if e_acct[e] == a {
            pf_zero(mv(e), 32);
        }
        e = e + 1;
    }
    r3_delacct(r3_prod(0), ak(a));
    t_acct[a % NA] = 1;
    return 0;
}

// ---- the check after close bn: abs(engine) against the reference ----

@total fn reject_head(what: u64) -> u64 {
    say(0);
    put_num(g_bn);
    say(1);
    say(what);
    return 0;
}

// The leaf value of key r3_kw in root block rb as abs reads it: 1 and its
// bytes at z_tmp[3072 ..] (length in z_len), 0 absent, 2 unrevealed (the
// base answers).
var z_len: u64;

@total fn eng_leaf(rb: u64) -> u64 {
    let l = r3_walk_get(rb);
    if l >= R3_PU {
        return 2;
    }
    if l == 0 {
        return 0;
    }
    let vl = r3_vlen(l);
    if vl > 176 {
        return pf_halt(76);
    }
    rlp_copy_from(bufaddr(z_tmp), 4096, 3072, r3_pool(), R3_PB, r3_bo(l, R3_B_VAL), vl);
    z_len = vl;
    return 1;
}

// The root block of owner key p if the engine has one (0: none), without
// making one (r3_owner makes it).
@span(p, 32) fn eng_owner(p: u64) -> u64 {
    r3_kload(p, 1);
    let i = r3_dhash();
    let l = 0;
    while l < 64 && r3_dir[i] != 0 fuel 64 {
        if r3_oeq(r3_dir[i]) == 1 {
            return r3_dir[i];
        }
        i = (i + 1) & (R3_DCAP - 1);
        l = l + 1;
    }
    return 0;
}

// Compare abs's value (z_tmp[3072 .. + z_len], or absent when ex is 0)
// with the reference's (z_tmp[0 .. rl], absent when rl is 0).
@total fn cmp_val(ex: u64, rl: u64) -> u64 {
    if ex == 0 || rl == 0 {
        if ex == 0 && rl == 0 {
            return 1;
        }
        return 0;
    }
    if z_len != rl || rl > 1024 {
        return 0;
    }
    let i = 0;
    while i < rl && i < 1024 fuel 1024 {
        if z_tmp[3072 + i] != z_tmp[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total fn show_val(ex: u64, off: u64, n: u64) -> u64 {
    if ex == 0 {
        say(21);
        return 0;
    }
    let i = 0;
    while i < n && i < 256 fuel 256 {
        let b = z_tmp[(off + i) % 4096];
        let hi = b >> 4;
        let lo = b & 15;
        if hi < 10 { put('0' + hi); } else { put('a' + hi - 10); }
        if lo < 10 { put('0' + lo); } else { put('a' + lo - 10); }
        i = i + 1;
    }
    return 0;
}

// Every account of the universe read back (inline only): 0 or 1 (a
// mismatch, printed).
@total fn check_accts() -> u64 {
    let a = 0;
    while a < n_acct && a < NA fuel 1280 {
        r3_kload(ak(a), 0);
        let ex = eng_leaf(1);
        g_reads = wadd(g_reads, 1);
        if ex == 2 || (ex == 0 && g_absc == 2) {
            // unrevealed: the base's leaf
            ex = 0;
            if b_ex[a] == 1 && g_absc != 1 {
                let n = b_avl[a];
                rlp_copy_from(bufaddr(z_tmp), 4096, 3072, bufaddr(b_av), 245760, 192 * a, n);
                z_len = n;
                ex = 1;
            }
        }
        let rl = 0;
        if m_ex[a] == 1 {
            rl = acct_rlp(a, m_non[a], m_cc[a], msr(a));
        }
        if cmp_val(ex, rl) != 1 {
            reject_head(9);
            say(2);
            hex32(ak(a));
            say(3);
            show_val(ex, 3072, z_len);
            say(4);
            show_val(rl, 0, rl);
            return 1;
        }
        a = a + 1;
    }
    return 0;
}

@total fn check_slots() -> u64 {
    let e = 0;
    while e < n_ent && e < NE fuel 4096 {
        let a = e_acct[e] % NA;
        let rb = eng_owner(ak(a));
        let ex = 2;
        if rb != 0 {
            let n0 = pf_nib(ek(e), 0);
            if ((r3_g(rb, R3_W_LD) >> n0) & 1) == 1 {
                r3_kload(ek(e), 0);
                ex = eng_leaf(rb);
            }
        }
        g_reads = wadd(g_reads, 1);
        if ex == 2 || (ex == 0 && g_absc == 2) {
            ex = 0;
            if b_ex[a] == 1 && isz(bv(e)) == 0 && g_absc != 1 {
                z_len = rlp_put_uint_be_s(bufaddr(z_tmp), 4096, 3072, bv(e), 32);
                ex = 1;
            }
        }
        let rl = 0;
        if isz(mv(e)) == 0 {
            rl = rlp_put_uint_be_s(bufaddr(z_tmp), 4096, 0, mv(e), 32);
        }
        if cmp_val(ex, rl) != 1 {
            reject_head(10);
            say(2);
            hex32(ak(a));
            put('/');
            hex32(ek(e));
            say(3);
            show_val(ex, 3072, z_len);
            say(4);
            show_val(rl, 0, rl);
            return 1;
        }
        e = e + 1;
    }
    return 0;
}

// The reference state of the last close (abs of the last step): an
// account whose fields or storage root differ from it now changed in this
// block, and r3 owes it a storage-root record (docs/engine/r3.md: "every
// account block N's writes changed").
var p_ex: [u64; 1280];
var p_non: [u64; 1280];
var p_cc: [u64; 1280];
var p_sr: [u8; 40960];

@span(return, 32) fn psr(a: u64) -> u64 {
    return mpt_sl(bufaddr(p_sr), 40960, 32 * (a % NA), 32);
}

@total fn snap() -> u64 {
    let a = 0;
    while a < n_acct && a < NA fuel 1280 {
        p_ex[a] = m_ex[a];
        p_non[a] = m_non[a];
        p_cc[a] = m_cc[a];
        cp32(psr(a), msr(a));
        a = a + 1;
    }
    return 0;
}

@total fn changed(a: u64) -> u64 {
    let i = a % NA;
    if p_ex[i] != m_ex[i] {
        return 1;
    }
    if m_ex[i] == 0 {
        return 0;
    }
    if p_non[i] != m_non[i] || p_cc[i] != m_cc[i] || pf_cmp(psr(i), msr(i)) != 1 {
        return 1;
    }
    return 0;
}

// The storage-root records of bn: each equal to the reference's, one for
// every account whose state changed in the block. 0 or 1.
@total fn check_sroots(bn: u64) -> u64 {
    let n = r3_sroot_n(bn);
    if n > 1048576 {
        reject_head(7);
        return 1;
    }
    let k = 0;
    while k < n && k < 1048576 fuel 1048576 {
        let ex = r3_sroot_get(bn, k, bufaddr(z_own), bufaddr(z_sr));
        let a = 0;
        let found = NONE;
        while a < n_acct && a < NA fuel 1280 {
            if pf_cmp(ak(a), bufaddr(z_own)) == 1 {
                found = a;
            }
            a = a + 1;
        }
        if found == NONE || ex > 1 || ex != m_ex[found % NA] || (ex == 1 && pf_cmp(bufaddr(z_sr), msr(found)) != 1) {
            reject_head(7);
            say(2);
            hex32(bufaddr(z_own));
            say(3);
            put_num(ex);
            put(':');
            hex32(bufaddr(z_sr));
            say(4);
            if found != NONE {
                put_num(m_ex[found % NA]);
                put(':');
                hex32(msr(found));
            }
            return 1;
        }
        t_acct[found % NA] = 2;
        k = k + 1;
    }
    let a2 = 0;
    let bad = 0;
    while a2 < n_acct && a2 < NA fuel 1280 {
        if changed(a2) == 1 && t_acct[a2] != 2 && bad == 0 {
            reject_head(8);
            say(2);
            hex32(ak(a2));
            bad = 1;
        }
        t_acct[a2] = 0;
        a2 = a2 + 1;
    }
    return bad;
}

@total fn clear_touch() -> u64 {
    let a = 0;
    while a < NA fuel 1280 {
        t_acct[a] = 0;
        a = a + 1;
    }
    return 0;
}

// Close bn, then (rd: the block whose root to read now, NONE: none) the
// check of block rd. The reference root of bn is kept by bn % 64, and abs
// is read for bn (the state the engine holds after the close).
@total fn close_check(bn: u64, rd: u64) -> u64 {
    let c = close_check1(bn, rd);
    snap();
    return c;
}

// REF: the reference's block step ends: the block's writes are already
// applied to the abstract map (op_slot, op_upd, op_cc, op_del), and its
// root is computed from scratch (refck_root.tl), kept by bn % 64.
@total fn r3k_ref_step(bn: u64) -> u64 {
    return ref_root(mpt_sl(bufaddr(z_exp), 2048, 32 * (bn % 64), 32));
}

// ABS: the engine's state after close bn read as the abstract map (every
// universe key through r3's walk, the base under what it never revealed;
// inline only, the forked workers' tries are in their processes) and
// compared with the reference's: 0 equal, 1 a mismatch (printed). The
// root and the storage-root records are the rest of abs (close_check1).
@total fn r3k_abs(bn: u64) -> u64 {
    g_bn = bn;
    if g_inline == 1 {
        if check_accts() != 0 || check_slots() != 0 {
            return 1;
        }
    }
    return 0;
}

@total fn close_check1(bn: u64, rd: u64) -> u64 {
    r3_close(r3_prod(0), bn);
    g_closes = wadd(g_closes, 1);
    r3k_ref_step(bn);
    if r3k_abs(bn) != 0 {
        return 1;
    }
    if rd == NONE {
        return 0;
    }
    g_bn = rd;
    let e = r3_root(rd, bufaddr(z_got));
    if e != 0 {
        reject_head(11);
        say(3);
        put_num(e);
        return 1;
    }
    let want = mpt_sl(bufaddr(z_exp), 2048, 32 * (rd % 64), 32);
    if pf_cmp(bufaddr(z_got), want) != 1 {
        reject_head(6);
        say(3);
        hex32(bufaddr(z_got));
        say(4);
        hex32(want);
        return 1;
    }
    if rd == bn {
        return check_sroots(bn);
    }
    // lagged: the reference's storage roots are bn's now, so rd's records
    // are not compared (the root is)
    clear_touch();
    return 0;
}

// ---- the universe ----

var u_ent: [u64; 36];     // exhaustive universe: entry of (account, slot key) = u_ent[a * NSK + s]
var u_s0: [u8; 32];

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn universe() -> u64 {
    // accounts: A0, A1, A2, F0, F1, F2
    mkkey(ak(0), 1, ak(0), 0, 1);
    mkkey(ak(1), 2, ak(0), 63, 99);
    mkkey(ak(2), 3, ak(0), 0, 9);
    mkkey(ak(3), 4, ak(2), 3, 99);
    mkkey(ak(4), 5, ak(0), 10, 99);
    mkkey(ak(5), 6, ak(0), 0, 14);
    n_acct = NAU;
    // slot keys s0, s1, s2, g0, g1 (the same under every account)
    mkkey(bufaddr(u_s0), 11, bufaddr(u_s0), 0, 2);
    let a = 0;
    let n = 0;
    while a < NAU fuel 6 {
        let s = 0;
        while s < NSK fuel 5 {
            let e = n;
            e_acct[e % NE] = a;
            if s == 0 {
                cp32(ek(e), bufaddr(u_s0));
            } else if s == 1 {
                mkkey(ek(e), 12, bufaddr(u_s0), 63, 99);
            } else if s == 2 {
                mkkey(ek(e), 13, bufaddr(u_s0), 0, 11);
            } else if s == 3 {
                mkkey(ek(e), 14, ek(wsub(e, 1)), 2, 99);
            } else {
                mkkey(ek(e), 15, bufaddr(u_s0), 0, 5);
            }
            u_ent[(a * NSK + s) % 36] = e;
            n = n + 1;
            s = s + 1;
        }
        a = a + 1;
    }
    n_ent = n;
    // the base: A0 {s0 = y, s2 = x, g0 = y}, A1 (cc) {s1 = x, g1 = x}, F0..F2
    let i = 0;
    while i < NA fuel 1280 {
        m_ex[i] = 0;
        m_non[i] = 0;
        m_cc[i] = 0;
        t_acct[i] = 0;
        i = i + 1;
    }
    m_ex[0] = 1; m_non[0] = 1;
    m_ex[1] = 1; m_non[1] = 2; m_cc[1] = 1;
    m_ex[3] = 1; m_non[3] = 3;
    m_ex[4] = 1; m_non[4] = 4;
    m_ex[5] = 1; m_non[5] = 5;
    cp32(mv(u_ent[0]), vt(2));
    cp32(mv(u_ent[2]), vt(1));
    cp32(mv(u_ent[3]), vt(2));
    cp32(mv(u_ent[NSK + 1]), vt(1));
    cp32(mv(u_ent[NSK + 4]), vt(1));
    return freeze();
}

// Universe u's write alphabet: write w as (kind, account, entry, value).
var w_kind: [u64; 64];
var w_a: [u64; 64];
var w_e: [u64; 64];
var w_v: [u64; 64];
@range(65) var n_w: u64;

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn w_add(kind: u64, a: u64, s: u64, v: u64) -> u64 {
    let n = n_w;
    if n >= 64 {
        return 0;
    }
    w_kind[n] = kind;
    w_a[n] = a;
    w_e[n] = u_ent[(a * NSK + s) % 36];
    w_v[n] = v;
    n_w = n + 1;
    return 0;
}

@total fn alphabet(u: u64) -> u64 {
    n_w = 0;
    let na = 1;
    let ns = 3;
    let nv = 3;
    if u == 1 {
        na = 3;
    } else if u == 2 {
        na = 2;
        ns = 2;
    }
    let ai = 0;
    while ai < na fuel 3 {
        // U 2: A0 and A2
        let a = ai;
        if u == 2 && ai == 1 {
            a = 2;
        }
        let s = 0;
        while s < ns fuel 3 {
            let v = 0;
            while v < nv fuel 3 {
                let vv = v;
                if u == 2 && v == 1 {
                    vv = 2;
                } else if u == 2 && v == 2 {
                    vv = 3;
                }
                w_add(OP_SLOT, a, s, vv);
                v = v + 1;
            }
            s = s + 1;
        }
        w_add(OP_UPD, a, 0, 0);
        if u != 0 {
            w_add(OP_CC, a, 0, 0);
        }
        w_add(OP_DEL, a, 0, 0);
        ai = ai + 1;
    }
    return n_w;
}

@total fn do_write(w: u64) -> u64 {
    let i = w % 64;
    let k = w_kind[i];
    if k == OP_SLOT {
        return op_slot(w_e[i], vt(w_v[i]));
    }
    if k == OP_UPD {
        return op_upd(w_a[i]);
    }
    if k == OP_CC {
        return op_cc(w_a[i]);
    }
    return op_del(w_a[i]);
}

var w_name: [u8; 16] = "SUCD0xyz";

@total fn show_write(w: u64) -> u64 {
    let i = w % 64;
    put(w_name[w_kind[i] % 4]);
    put('A');
    put_num(w_a[i]);
    if w_kind[i] == OP_SLOT {
        put('s');
        put_num(w_e[i] % NSK);
        put('=');
        put(w_name[4 + w_v[i] % 4]);
    }
    return 0;
}

// ---- mode 0: every sequence ----

// Block b (an index into all sequences of 0..K writes of n_w) as its
// writes into blk_w, their count.
var blk_w: [u64; 8];

@total fn decode_block(b: u64, k: u64) -> u64 {
    // blocks of length 0, then 1 (n_w of them), then 2 (n_w^2), ...
    let x = b;
    let len = 0;
    let cnt = 1;
    while len < k && len < 8 && x >= cnt fuel 8 {
        x = x - cnt;
        len = len + 1;
        cnt = wmul(cnt, n_w);
    }
    let j = 0;
    while j < len && j < 8 && n_w > 0 fuel 8 {
        blk_w[j] = x % n_w;
        x = x / n_w;
        j = j + 1;
    }
    return len;
}

@total fn n_blocks(k: u64) -> u64 {
    let t = 0;
    let c = 1;
    let j = 0;
    while j <= k && j < 8 fuel 8 {
        t = wadd(t, c);
        c = wmul(c, n_w);
        j = j + 1;
    }
    return t;
}

@total fn show_seq(i: u64, nb: u64, k: u64, d: u64) -> u64 {
    say(5);
    let x = i;
    let j = 0;
    while j < d && j < 8 && nb > 0 fuel 8 {
        let b = x % nb;
        x = x / nb;
        put('[');
        let len = decode_block(b, k);
        let m = 0;
        while m < len && m < 8 fuel 8 {
            if m > 0 {
                put(' ');
            }
            show_write(blk_w[m]);
            m = m + 1;
        }
        put(']');
        j = j + 1;
    }
    return 0;
}

// The run of sequence i (in a fresh child): 0, or 1 rejected (printed).
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn run_seq(i: u64, nb: u64, k: u64, d: u64, r: u64, flush: u64, lag: u64) -> u64 {
    let inl = 0;
    let rr = r;
    if r == 0 {
        inl = 1;
        rr = 1;
    }
    if r3_start(rr, inl, flush) != 0 {
        return 2;
    }
    let x = i;
    let bad = 0;
    let j = 0;
    while j < d && j < 8 && bad == 0 && nb > 0 fuel 8 {
        let b = x % nb;
        x = x / nb;
        let len = decode_block(b, k);
        let m = 0;
        while m < len && m < 8 fuel 8 {
            do_write(blk_w[m]);
            m = m + 1;
        }
        let rd = j + 1;
        if lag == 1 {
            rd = j;
            if j == 0 {
                rd = NONE;
            }
        }
        bad = close_check(j + 1, rd);
        j = j + 1;
    }
    if bad == 0 && lag == 1 && d > 0 {
        // the last root: an empty block's close comes first
        bad = close_check(d + 1, d);
    }
    if bad != 0 {
        put(' ');
        show_seq(i, nb, k, d);
        put(10);
        flush();
        r3_kill_all(r3_prod(0));
        return 1;
    }
    r3_stop(r3_prod(0));
    return 0;
}

// A lane: every sequence i with i % parts == part, each in a child (its
// first start maps r3's shared memory when g_pre is 1, so later children's
// starts are restarts). 0, or 1 at the first rejected sequence (printed).
var g_pre: u64;
var g_nb: u64;
var g_tot: u64;
var g_k: u64;
var g_d: u64;
var g_lag: u64;

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn exh_lane(r: u64, flush: u64, part: u64, parts: u64) -> u64 {
    let nb = g_nb;
    let tot = g_tot;
    let k = g_k;
    let d = g_d;
    let lag = g_lag;
    if g_pre == 1 {
        if r3_start(1, 0, 0) != 0 {
            return 2;
        }
        r3_stop(r3_prod(0));
    }
    let nseq = 0;
    let i = part;
    while i < tot && i < 100000000 fuel 100000000 {
        let pid = r3s_fork();
        if pid > 18446744073709547520 {
            return 2;
        }
        if pid == 0 {
            let rc = run_seq(i, nb, k, d, r, flush, lag);
            flush();
            return r3s_exit(rc);
        }
        r3s_reap(pid, 0);
        let st = r3s_wstatus();
        nseq = nseq + 1;
        if st != 0 {
            if st != 256 {
                // the child stopped without its own line (r3 halted it)
                say(34);
                put_num(st);
                show_seq(i, nb, k, d);
                put(10);
            }
            flush();
            return 1;
        }
        i = wadd(i, parts);
    }
    return 0;
}

// Every sequence, in J lanes (child processes) at once: lane l runs the
// sequences i with i % (PARTS J) == PART J + l.
@trusted("test driver: bounded by its own guards; a trap here fails the check") fn exh(r: u64, flush: u64, u: u64, part: u64, parts: u64, jobs: u64) -> u64 {
    let k = g_k;
    let d = g_d;
    let lag = g_lag;
    alphabet(u);
    let nb = n_blocks(k);
    let tot = 1;
    let j = 0;
    while j < d && j < 8 fuel 8 {
        tot = wmul(tot, nb);
        j = j + 1;
    }
    let t0 = r3s_now();
    let lane = 0;
    while lane < jobs && lane < 16 fuel 16 {
        let pid = r3s_fork();
        if pid > 18446744073709547520 {
            return 2;
        }
        if pid == 0 {
            g_nb = nb;
            g_tot = tot;
            let rc = exh_lane(r, flush, wadd(wmul(part, jobs), lane), wmul(parts, jobs));
            flush();
            return r3s_exit(rc);
        }
        lane = lane + 1;
    }
    let bad = 0;
    lane = 0;
    while lane < jobs && lane < 16 fuel 16 {
        r3s_reap(18446744073709551615, 0);
        if r3s_wstatus() != 0 {
            bad = 1;
        }
        lane = lane + 1;
    }
    if bad != 0 {
        return 1;
    }
    let nseq = 0;
    if tot > part {
        nseq = (tot - part + parts - 1) / parts;
    }
    say(12);
    say(26);
    say(13);
    put_num(r);
    say(14);
    put_num(flush);
    say(30);
    put_num(u);
    say(31);
    put_num(k);
    say(32);
    put_num(d);
    say(33);
    put_num(lag);
    say(15);
    put_num(nseq);
    say(16);
    put_num(wmul(nseq, d + lag));
    say(22);
    put_num(wsub(r3s_now(), t0) / 1000000);
    put(10);
    flush();
    return 0;
}

// ---- mode 1: the close number's wrap ----
//
// Leaf group g (1..G) holds P leaves; every group is written H times in
// close 1 and group g RW times in close 1 + g, alone in that close. KIND 0:
// slot leaves of account A0 (even groups' leaves in the base, beside 16
// base slots never written); KIND 1: account leaves (new accounts; r3 puts
// an account leaf once a close, so they never count as hot).

@span(p, 32) fn wval(p: u64, n: u64) -> u64 {
    pf_zero(p, 32);
    pf_w64(p, 32, 24, bswap(wadd(n, 1)));
    return 0;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn wrap(r: u64, flush: u64, h: u64, rw: u64, kind: u64, p: u64, g: u64) -> u64 {
    mkkey(ak(0), 1, ak(0), 0, 1);
    n_acct = 1;
    n_ent = 0;
    let i = 0;
    while i < NA fuel 1280 {
        m_ex[i] = 0;
        m_non[i] = 0;
        m_cc[i] = 0;
        t_acct[i] = 0;
        i = i + 1;
    }
    m_ex[0] = 1;
    m_non[0] = 1;
    if p == 0 {
        p = 1;
    }
    let nl = wmul(g, p);
    if nl > 1200 {
        nl = 1200;
    }
    // filler slots of A0 in the base (never written)
    let f = 0;
    while f < 16 fuel 16 {
        let e = n_ent;
        e_acct[e % NE] = 0;
        mkkey(ek(e), wadd(50000, f), ek(e), 0, 99);
        wval(mv(e), f);
        n_ent = e + 1;
        f = f + 1;
    }
    let base_ent = n_ent;
    let l = 0;
    while l < nl && l < 1200 fuel 1200 {
        if kind == 0 {
            let e2 = n_ent;
            e_acct[e2 % NE] = 0;
            mkkey(ek(e2), wadd(100000, l), ek(e2), 0, 99);
            if (l / p) % 2 == 0 {
                wval(mv(e2), wadd(9000, l));
            }
            n_ent = e2 + 1;
        } else {
            mkkey(ak(n_acct), wadd(200000, l), ak(0), 0, 99);
            n_acct = n_acct + 1;
        }
        l = l + 1;
    }
    freeze();
    ref_root(bufaddr(z_got));
    snap();
    let rr = r;
    let inl = 0;
    if r == 0 {
        inl = 1;
        rr = 1;
    }
    let t0 = r3s_now();
    if r3_start(rr, inl, flush) != 0 {
        return 2;
    }
    let vn = 1;
    // close 1: every group written h times
    let c = 0;
    while c < h && c < 4 fuel 4 {
        l = 0;
        while l < nl && l < 1200 fuel 1200 {
            vn = wadd(vn, 1);
            if kind == 0 {
                wval(bufaddr(z_v), vn);
                op_slot(wadd(base_ent, l), bufaddr(z_v));
            } else {
                op_upd(wadd(1, l));
            }
            l = l + 1;
        }
        c = c + 1;
    }
    if close_check(1, 1) != 0 {
        put(10);
        flush();
        r3_kill_all(r3_prod(0));
        return 1;
    }
    let gi = 1;
    while gi <= g && gi <= 1200 fuel 1200 {
        // close 1 + gi: group gi written rw times, alone
        c = 0;
        while c < rw && c < 4 fuel 4 {
            let q = 0;
            while q < p && q < 4 fuel 4 {
                let lf = wadd(wmul(gi - 1, p), q);
                if lf < nl {
                    vn = wadd(vn, 1);
                    if kind == 0 {
                        wval(bufaddr(z_v), vn);
                        op_slot(wadd(base_ent, lf), bufaddr(z_v));
                    } else {
                        op_upd(wadd(1, lf));
                    }
                }
                q = q + 1;
            }
            c = c + 1;
        }
        if close_check(wadd(1, gi), wadd(1, gi)) != 0 {
            say(19);
            put_num(gi);
            put(10);
            flush();
            r3_kill_all(r3_prod(0));
            return 1;
        }
        gi = gi + 1;
    }
    r3_stop(r3_prod(0));
    say(12);
    say(25);
    say(13);
    put_num(r);
    say(14);
    put_num(flush);
    say(19);
    put_num(g);
    say(20);
    put_num(nl);
    say(16);
    put_num(g_closes);
    say(17);
    put_num(g_reads);
    say(18);
    put_num(g_calls);
    say(22);
    put_num(wsub(r3s_now(), t0) / 1000000);
    put(10);
    flush();
    return 0;
}

// ---- mode 2: random blocks of universe 1 (tested) ----

var wr_rng: u64;

fn rnd() -> u64 {
    let x = wr_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    wr_rng = x;
    return x;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn random(r: u64, flush: u64, seed: u64, blocks: u64, ops: u64, lag: u64) -> u64 {
    alphabet(1);
    wr_rng = rotl(seed, 23) ^ 88172645463325252 ^ seed;
    let rr = r;
    let inl = 0;
    if r == 0 {
        inl = 1;
        rr = 1;
    }
    let t0 = r3s_now();
    if r3_start(rr, inl, flush) != 0 {
        return 2;
    }
    let n = 1;
    while n <= blocks && n < 100000 fuel 100000 {
        let m = rnd() % (ops + 1);
        let j = 0;
        while j < m && j < 1000 && n_w > 0 fuel 1000 {
            do_write(rnd() % n_w);
            j = j + 1;
        }
        let rd = n;
        if lag == 1 {
            rd = n - 1;
            if n == 1 {
                rd = NONE;
            }
        }
        if close_check(n, rd) != 0 {
            say(23);
            put_num(seed);
            put(10);
            flush();
            r3_kill_all(r3_prod(0));
            return 1;
        }
        n = n + 1;
    }
    r3_stop(r3_prod(0));
    say(12);
    say(27);
    say(13);
    put_num(r);
    say(14);
    put_num(flush);
    say(23);
    put_num(seed);
    say(24);
    put_num(blocks);
    say(16);
    put_num(g_closes);
    say(17);
    put_num(g_reads);
    say(22);
    put_num(wsub(r3s_now(), t0) / 1000000);
    put(10);
    flush();
    return 0;
}

@trusted("test driver: bounded by its own guards; a trap here fails the check") fn main() -> u64 {
    let mode = z_num(1, 0);
    let r = z_num(2, 0);
    if r > 16 {
        r = 16;
    }
    let flush = z_num(3, 0);
    keccak_use_jit();
    mm_init();
    z_tmp[0] = 0x80;
    st_keccak256(bufaddr(z_tmp), 1, bufaddr(z_eroot));
    // r3's generated encoders built once here, so each child's r3_start
    // finds them (store/r3.tl r3_start)
    if r3_bmj == 0 {
        r3_bmj = r3_bmj_build();
    }
    if r3_lmj == 0 {
        r3_lmj = r3_lmj_build();
    }
    if r3_bbj == 0 {
        r3_bbj = r3_bbj_build();
    }
    // values: 0, x = 0x05, y = 32 bytes, z = 0x80
    pf_zero(bufaddr(v_tab), 128);
    v_tab[63] = 5;
    let i = 0;
    while i < 32 fuel 32 {
        v_tab[64 + i] = 0xa5 ^ i;
        i = i + 1;
    }
    v_tab[127] = 0x80;
    if r == 0 {
        g_inline = 1;
    }
    if mode == 1 {
        r3_config(z_num(9, 0), 0);
        let ahk = z_num(10, 99);
        if ahk <= 64 {
            r3_config_ahead(ahk);
        }
        return wrap(r, flush, z_num(4, 2), z_num(5, 1), z_num(6, 0), z_num(7, 1), z_num(8, 600));
    }
    universe();
    ref_root(bufaddr(z_got));
    snap();
    if mode == 2 {
        g_pm = z_num(7, 2);
        r3_config(z_num(8, 0), 0);
        return random(r, flush, z_num(4, 1), z_num(5, 100), z_num(6, 4), z_num(9, 0));
    }
    let ahk2 = z_num(4, 99);
    if ahk2 <= 64 {
        r3_config_ahead(ahk2);
    }
    g_pm = z_num(5, 0);
    r3_config(z_num(9, 0), 0);
    g_absc = z_num(10, 0);
    // PRE (argument 14, default 1): the parent starts and stops one forked
    // worker first, so r3's shared mapping exists and every child's start
    // is r3_respawn's restart (r3_reset_sh: control words, export counts,
    // summaries, roots and records reset; rings restart at head 0), the
    // path disk3's restarts take; PRE 0: each child maps its own (r3_start
    // from nothing)
    // JOBS (argument 15, default 1): lanes at once
    let parts = z_num(13, 1);
    if parts == 0 {
        parts = 1;
    }
    let jobs = z_num(15, 1);
    if jobs == 0 || jobs > 16 {
        jobs = 1;
    }
    g_k = z_num(7, 1);
    g_d = z_num(8, 2);
    g_lag = z_num(11, 0);
    g_pre = z_num(14, 1);
    return exh(r, flush, z_num(6, 0), z_num(12, 0), parts, jobs);
}
@halts("a test or tool: bad input or a failed check stops it");
@kinds("a test or tool driver: compares its OP_ kinds as numbers");

// r3's eviction (store/r3.tl r3_evict): this provider keeps one view, so
// it refuses to move it and nothing is evicted.
@total fn r3p_advance(view: u64) -> u64 {
    return 1;
}
