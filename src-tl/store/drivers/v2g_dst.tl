// v2g_dst.tl: datadir v2 under given roots (store/v2_wal.tl v2_given_settle,
// v2_finalize_given, v2_keep_given; store/v2_merge.tl's export and import)
// against a model rooted from scratch by store/mpt_mem.tl (tests/store/v2g.sh).
//
//   v2g_dst SEED BASE BLOCKS BUCKET PATH SRC R RESTART CANARY [BENCH BOPS NOREC PINNED NODEF]
//
// A datadir v2 (a file at PATH, or the simulated device when PATH is 0) grows
// BASE blocks of random contents through v2's own roots, then switches to
// given roots and runs BLOCKS more: each block's random writes (puts,
// deletes, wipes and re-creations, slot writes and deletes) are staged and
// applied to the model, whose root and storage roots mpt_mem computes from
// scratch. SRC 0 hands the model's root and storage roots to v2 (an
// owner's storage root whose storage changed is left out of a keep now and
// then: the keep must be refused, then taken once given); SRC 1 streams the writes to r3 over store/v3_r3p.tl
// (R workers, 0 inline, holding generation-only reader epochs) and hands r3's
// root and exported storage roots, r3's root checked against the model's;
// RESTART n restarts r3 every n blocks over the pages with the layers
// streamed (v3p_catchup). A block is kept (up to 3 deep, no wipe) or
// finalized from staging; a kept chain is finalized whole or popped (the
// model back to the finalized state). After every block, reads of random
// accounts (their storage roots too) and slots through the layers equal the
// model's. Merges every 1-7 blocks or past a small budget (forked over a
// file: the merge roots the layers, checks the newest given root and
// exports its summaries; the node takes them at adoption). Now and then the
// store is dropped without a close (a merge in flight is killed) and opened
// again: the WAL replays with v2's roots, and the root and block must be the
// last finalized ones. At the end a clean close, an open (the root against
// the superblock's) and one block rooted by v2 itself must equal the model.
// CANARY k > 0 flips a bit of the root handed to the k-th finalization from
// staging: a merge (exit 116) or the reopen must catch it.
// The last line: "v2g_dst seed= blocks= given= kept= fins= pops= refused=
// reopens= imports= sums= restarts= bkrec= bkcmp= depthrestarts= fail="
// (bkrec: r3's bucket records handed to v2, bkcmp: records the merges
// checked against a rebuild: every merge here, v2g_selfcheck). CANARY 1000:
// the first record of each block's set has its leaf count off by one.
// BENCH 1 (the 10th argument) times the block path instead, blocks of about
// 2-10k writes, no model and no checks: SRC 1 (r3's root, then the keep
// with r3's storage roots) against SRC 2 (v2's own root, v2_keep_root),
// each block kept and finalized from its kept layer as disk3 does; it
// prints "v2g_bench src= blocks= writes/block= stage_us= root_us= fin_us="
// per block (stage: the writes staged, and streamed to r3 for SRC 1; root:
// r3's close to root, or v2_root_pending; fin: the keep and the kept
// finalization, with SRC 1's v2g_prep and storage roots).

const GA = 160;
const GS = 600;
const G_SIM = 268435456;
const G_SVB = 3072000;            // GA * GS * 32

var g_rng: u64;
var g_fail: u64;
var g_bn: BlockNum;
var g_src: u64;
var g_r: u64;
var g_addr: [u8; 5120];
var g_raw: [u8; 19200];
var g_ahk: [u8; 5120];
var g_shk: [u8; 19200];
// the model (tip), and the finalized state's copy
var m_ae: [u64; 160];
var m_an: [u64; 160];
var m_bal: [u8; 5120];
var m_code: [u8; 5120];
var m_cc: [u8; 5120];
var m_sr: [u8; 5120];
var p_sr: [u8; 5120];             // the storage roots before this block
var m_sv: [u8; 3072000];
var f_ae: [u64; 160];
var f_an: [u64; 160];
var f_bal: [u8; 5120];
var f_code: [u8; 5120];
var f_cc: [u8; 5120];
var f_sv: [u8; 3072000];
var g_froot: [u8; 32];            // the finalized state's root
var g_tch: [u64; 160];            // this block: 1 touched (account), 2 slots too, 4 wiped
var g_root: [u8; 32];
var g_root3: [u8; 32];
var g_tmp: [u8; 4096];
var g_nib: [u8; 64];
var g_eroot: [u8; 32];
var g_kempty: [u8; 32];
var g_acc: [u8; 96];
var g_val: [u8; 32];
var g_rec: [u8; 136];
var g_k32: [u8; 32];
var g_r32: [u8; 32];
var g_path: [u8; 4096];
var g_kept: [u64; 4];             // the kept chain's block numbers
var g_nk: u64;
var g_fin: u64;                   // the last finalized block
var g_given: u64;
var g_keeps: u64;
var g_fins: u64;
var g_pops: u64;
var g_refused: u64;
var g_reopens: u64;
var g_restarts: u64;
var g_k3: u64;                    // r3's next close
var g_canary: u64;
// r3's bucket records (SRC 1 with forked workers): each block's, copied
// right after its close, held per block (b % 4: a kept chain is at most 3
// deep) and handed to v2 right before the block's finalization (from
// staging or kept), as node/state_disk3_r3.tl does
const G_BKS = 16777216;           // one block's records
var g_bkb: [u8; 67108864];        // 4 * G_BKS
var g_bkl: [u64; 4];
var g_bkrec: u64;                 // records handed
var g_norec: u64;                 // 1: hand none (the BENCH's no-records column)
var g_pinned: u64;                // 1: no records and no depth restarts (r3's workers keep their reader epochs from one restart or reopen to the next)
var g_loads: u64;                 // v2's trie loads at r3's (re)start
var g_drest: u64;                 // restarts for a depth change
var g_ru: [u8; 144];
var g_ruex: u64;                  // child CPU us of r3 workers reaped at restarts (not merges)
var g_nfg: u64;                   // finalizations from staging under given roots
var g_srs: [u8; 75497472];        // storage roots for v2 (hashed owner | root | exists)
var g_bench: u64;                 // BENCH 1: timings only (no model, no checks)
var g_bops: u64;                  // BENCH: ops per block, on average (the 11th argument; 400: ~9k writes)
var g_ns_stage: u64;
var g_ns_root: Nanos;
var g_ns_fin: u64;
var g_nwr: u64;                   // writes staged
var g_ns_prep: u64;
var g_qfin: [u64; 4];             // BENCH: the root plus finalization ns by quarter of the run
var g_ns_keep: u64;
var g_bw: [u8; 256] = "v2g_bench src=| blocks=| writes/block=| stage_us=| root_us=| fin_us=| fail=| prep_us=| keep_us=| fin_us_by_quarter=| merges=| stalls=| merge_cpu_us/fin=| merge_cpu_us/merge=| records/fin=| installs/checks/kept/dropped=| depthrestarts=|";

fn g_bword(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 256 && w < k fuel 256 {
        if g_bw[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 256 && g_bw[i] != '|' fuel 256 {
        put(g_bw[i]);
        i = i + 1;
    }
    return 0;
}
var g_words: [u8; 192] = "v2g_dst seed=| blocks=| given=| kept=| fins=| pops=| refused=| reopens=| imports=| sums=| restarts=| fail=| bkrec=| bkcmp=| depthrestarts=|";

fn g_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 192 && w < k fuel 192 {
        if g_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 192 && g_words[i] != '|' fuel 192 {
        put(g_words[i]);
        i = i + 1;
    }
    return 0;
}

fn g_rand() -> u64 {
    let x = g_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    g_rng = x;
    return x;
}

fn g_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return g_rand() % n;
}

fn g_ok(c: u64, tag: u64) -> u64 {
    if c == 0 {
        g_fail = wadd(g_fail, 1);
        if g_fail < 12 {
            put('F');
            put('A');
            put('I');
            put('L');
            put(' ');
            put_num(tag);
            put(' ');
            put_num(g_bn);
            put(10);
            flush();
        }
    }
    return 0;
}

@span(p, 32) fn g_rand32(p: u64, lz: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if i < lz {
            pf_w8(p, 32, i, 0);
        } else {
            pf_w8(p, 32, i, g_rand() & 255);
        }
        i = i + 1;
    }
    return 0;
}

@span(p, 32) fn g_isz(p: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        if load64(p + 8 * i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@span(return, 20) fn g_ap(a: u64) -> u64 {
    if a >= GA {
        exit(70);
    }
    return mpt_sl(bufaddr(g_addr), 5120, a * 32 + 12, 20);
}

@span(return, 32) fn g_ah(a: u64) -> u64 {
    if a >= GA {
        exit(70);
    }
    return mpt_sl(bufaddr(g_ahk), 5120, a * 32, 32);
}

@span(return, 32) fn g_sp(s: u64) -> u64 {
    if s >= GS {
        exit(70);
    }
    return mpt_sl(bufaddr(g_raw), 19200, s * 32, 32);
}

@span(return, 32) fn g_sh(s: u64) -> u64 {
    if s >= GS {
        exit(70);
    }
    return mpt_sl(bufaddr(g_shk), 19200, s * 32, 32);
}

@span(return, 32) fn m_32(p: u64, a: u64) -> u64 {
    if a >= GA {
        exit(70);
    }
    return mpt_sl(p, 5120, a * 32, 32);
}

@span(return, 32) fn m_slot(a: u64, s: u64) -> u64 {
    if a >= GA || s >= GS {
        exit(70);
    }
    return mpt_sl(bufaddr(m_sv), G_SVB, (a * GS + s) * 32, 32);
}

@trusted("argv(i) into its own 4096-byte g_path, at most 4000 bytes") fn g_argv(i: u64) -> u64 {
    return argv(i, g_path, 0, 4000);
}

@total fn g_sim(seed: u64) -> u64 {
    sd_init(G_SIM, seed);
    return 0;
}

fn g_arg(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = g_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 64 fuel 64 {
        let c = g_path[j];
        if c >= '0' && c <= '9' {
            v = wadd(wmul(v, 10), c - '0');
        }
        j = j + 1;
    }
    return v;
}

// --- the model -------------------------------------------------------------------

// The finalized copy taken from the tip (fin 1), or the tip from it (0).
fn m_copy(fin: u64) -> u64 {
    let a = 0;
    while a < GA fuel GA {
        if fin == 1 {
            f_ae[a] = m_ae[a];
            f_an[a] = m_an[a];
        } else {
            m_ae[a] = f_ae[a];
            m_an[a] = f_an[a];
        }
        a = a + 1;
    }
    if fin == 1 {
        rlp_copy_from(bufaddr(f_bal), 5120, 0, bufaddr(m_bal), 5120, 0, 5120);
        rlp_copy_from(bufaddr(f_code), 5120, 0, bufaddr(m_code), 5120, 0, 5120);
        rlp_copy_from(bufaddr(f_cc), 5120, 0, bufaddr(m_cc), 5120, 0, 5120);
        rlp_copy_from(bufaddr(f_sv), G_SVB, 0, bufaddr(m_sv), G_SVB, 0, G_SVB);
        rlp_copy_from(bufaddr(g_froot), 32, 0, bufaddr(g_root), 32, 0, 32);
    } else {
        rlp_copy_from(bufaddr(m_bal), 5120, 0, bufaddr(f_bal), 5120, 0, 5120);
        rlp_copy_from(bufaddr(m_code), 5120, 0, bufaddr(f_code), 5120, 0, 5120);
        rlp_copy_from(bufaddr(m_cc), 5120, 0, bufaddr(f_cc), 5120, 0, 5120);
        rlp_copy_from(bufaddr(m_sv), G_SVB, 0, bufaddr(f_sv), G_SVB, 0, G_SVB);
    }
    return 0;
}

@span(k, 32) fn g_nibs(k: u64) -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        g_nib[i] = pf_nib(k, i);
        i = i + 1;
    }
    return 0;
}

// Account a's storage root (mpt_mem from scratch) into m_sr.
fn m_sroot(a: u64) -> u64 {
    mm_reset();
    let n = 0;
    let s = 0;
    while s < GS fuel GS {
        let v = m_slot(a, s);
        if g_isz(v) == 0 {
            let w = rlp_put_uint_be_s(bufaddr(g_tmp), 4096, 0, v, 32);
            if w > 4096 {
                return pf_halt(73);
            }
            g_nibs(g_sh(s));
            mm_put(bufaddr(g_nib), 64, mpt_sl(bufaddr(g_tmp), 4096, 0, w), w);
            n = wadd(n, 1);
        }
        s = s + 1;
    }
    if n == 0 {
        rlp_copy_from(m_32(bufaddr(m_sr), a), 32, 0, bufaddr(g_eroot), 32, 0, 32);
        return 0;
    }
    mm_root(m_32(bufaddr(m_sr), a));
    return 0;
}

// Account a's leaf at g_tmp[0 ..]: its length.
fn m_acct_rlp(a: u64) -> u64 {
    let pay = 1024;
    let o = rlp_put_u64_s(bufaddr(g_tmp), 4096, pay, m_an[a % GA]);
    o = o + rlp_put_uint_be_s(bufaddr(g_tmp), 4096, pay + o, m_32(bufaddr(m_bal), a), 32);
    pf_w8(bufaddr(g_tmp), 4096, pay + o, 0xa0);
    rlp_copy_from(bufaddr(g_tmp), 4096, pay + o + 1, m_32(bufaddr(m_sr), a), 32, 0, 32);
    o = o + 33;
    pf_w8(bufaddr(g_tmp), 4096, pay + o, 0xa0);
    rlp_copy_from(bufaddr(g_tmp), 4096, pay + o + 1, m_32(bufaddr(m_code), a), 32, 0, 32);
    o = o + 33;
    if g_isz(m_32(bufaddr(m_cc), a)) == 0 {
        pf_w8(bufaddr(g_tmp), 4096, pay + o, 0xa1);
        pf_w8(bufaddr(g_tmp), 4096, pay + o + 1, 0);
        rlp_copy_from(bufaddr(g_tmp), 4096, pay + o + 2, m_32(bufaddr(m_cc), a), 32, 0, 32);
        o = o + 34;
    }
    if o > 400 {
        return pf_halt(74);
    }
    let ol = o;
    return mpt_wrap_s(bufaddr(g_tmp), 4096, 0, mpt_sl(bufaddr(g_tmp), 4096, pay, ol), ol);
}

// The model's root into out (every storage root first).
@span(out, 32) fn m_root(out: u64) -> u64 {
    let a = 0;
    while a < GA fuel GA {
        if m_ae[a] == 1 {
            m_sroot(a);
        }
        a = a + 1;
    }
    mm_reset();
    let n = 0;
    a = 0;
    while a < GA fuel GA {
        if m_ae[a] == 1 {
            let w = m_acct_rlp(a);
            if w > 4096 {
                return pf_halt(73);
            }
            g_nibs(g_ah(a));
            mm_put(bufaddr(g_nib), 64, mpt_sl(bufaddr(g_tmp), 4096, 0, w), w);
            n = wadd(n, 1);
        }
        a = a + 1;
    }
    if n == 0 {
        rlp_copy_from(out, 32, 0, bufaddr(g_eroot), 32, 0, 32);
        return 0;
    }
    mm_root(out);
    return 0;
}

// --- a block's writes: v2, the model, and r3 (SRC 1) ---------------------------------

var g_r3on: u64;

fn g_live() -> u64 {
    return g_r3on;
}

fn g_put_acct(a: u64) -> u64 {
    if a >= GA {
        return 0;
    }
    let m = bufaddr(g_acc);
    let nonce = g_below(1000);
    g_rand32(mpt_sl(m, 96, 0, 32), wadd(20, g_below(13)));
    if g_below(3) == 0 {
        rlp_copy_from(m, 96, 32, bufaddr(g_kempty), 32, 0, 32);
    } else {
        g_rand32(mpt_sl(m, 96, 32, 32), 0);
    }
    g_rand32(mpt_sl(m, 96, 64, 32), 32);
    if g_below(4) == 0 {
        g_rand32(mpt_sl(m, 96, 64, 32), 0);
    }
    g_nwr = wadd(g_nwr, 1);
    g_ok(v2_put_account(g_ap(a), nonce, mpt_sl(m, 96, 0, 32), mpt_sl(m, 96, 32, 32), mpt_sl(m, 96, 64, 32)) == 0, 1);
    if g_live() == 1 {
        r3_acct(r3_prod(0), g_ah(a), nonce, mpt_sl(m, 96, 0, 32), mpt_sl(m, 96, 32, 32), mpt_sl(m, 96, 64, 32));
    }
    m_ae[a] = 1;
    m_an[a] = nonce;
    rlp_copy_from(m_32(bufaddr(m_bal), a), 32, 0, m, 96, 0, 32);
    rlp_copy_from(m_32(bufaddr(m_code), a), 32, 0, m, 96, 32, 32);
    rlp_copy_from(m_32(bufaddr(m_cc), a), 32, 0, m, 96, 64, 32);
    g_tch[a] = g_tch[a] | 1;
    return 0;
}

fn g_del_acct(a: u64) -> u64 {
    g_ok(v2_del_account(g_ap(a)) == 0, 3);
    if g_live() == 1 {
        r3_delacct(r3_prod(0), g_ah(a));
    }
    m_ae[a % GA] = 0;
    let s = 0;
    while s < GS fuel GS {
        pf_zero(m_slot(a, s), 32);
        s = s + 1;
    }
    g_tch[a % GA] = g_tch[a % GA] | 5;
    return 0;
}

fn g_put_slot(a: u64, s: u64) -> u64 {
    let v = bufaddr(g_val);
    let w = g_below(8);
    if w == 0 {
        g_rand32(v, 32);
    } else if w == 1 {
        g_rand32(v, 0);
    } else {
        g_rand32(v, wadd(29, g_below(4)));
        if g_val[31] == 0 {
            g_val[31] = 1;
        }
    }
    g_nwr = wadd(g_nwr, 1);
    g_ok(v2_put_slot(g_ap(a), g_sp(s), v) == 0, 2);
    if g_live() == 1 {
        r3_slot(r3_prod(0), g_ah(a), g_sh(s), v);
    }
    rlp_copy_from(m_slot(a, s), 32, 0, v, 32, 0, 32);
    g_tch[a % GA] = g_tch[a % GA] | 3;
    return 0;
}

// A block's random writes (wipe 0: none).
fn g_stage(wipe: u64, big: u64) -> u64 {
    let a0 = 0;
    while a0 < GA fuel GA {
        g_tch[a0] = 0;
        a0 = a0 + 1;
    }
    let ops = wadd(1, g_below(40));
    if big == 1 {
        ops = wadd(ops, 200);
    }
    if g_bench == 1 {
        ops = wadd(g_bops / 2, g_below(wadd(g_bops, 1)));
    }
    let k = 0;
    while k < ops && k < 3200 fuel 3200 {
        let a = g_below(GA) % GA;
        let w = g_below(100);
        if w < 10 {
            g_put_acct(a);
        } else if w < 13 && m_ae[a] == 1 && wipe == 1 {
            g_del_acct(a);
            if g_below(2) == 0 {
                g_put_acct(a);
            }
        } else if w < 22 && m_ae[a] == 1 {
            let n = wadd(20, g_below(300));
            let j = 0;
            while j < n && j < 400 fuel 400 {
                g_put_slot(a, g_below(GS));
                j = j + 1;
            }
        } else if m_ae[a] == 1 {
            g_put_slot(a, g_below(GS));
        }
        k = k + 1;
    }
    return 0;
}

// --- r3 (SRC 1) ------------------------------------------------------------------------

fn g_r3_start() -> u64 {
    let n = g_r;
    let inl = 0;
    if g_r == 0 {
        n = 1;
        inl = 1;
    }
    let w = 0;
    while w < 16 fuel 16 {
        v3p_slot[w] = 0;
        if inl == 0 && w < n {
            v3p_slot[w] = v2e_reserve_gen();
            g_ok(v3p_slot[w] != 0, 50);
        }
        w = w + 1;
    }
    if r3_started == 1 {
        g_ok(r3_respawn(n, inl, 0) == 0, 51);
    } else {
        g_ok(r3_start(n, inl, 0) == 0, 51);
    }
    g_r3on = 1;
    g_loads = v2g_stat(11);
    // r3 is over the pages: every layer (finalized and kept) streamed
    v3p_catchup(v2l_count());
    return 0;
}

fn g_r3_stop() -> u64 {
    g_r3on = 0;
    r3_stop(r3_prod(0));
    let w = 0;
    while w < 16 fuel 16 {
        if v3p_slot[w] != 0 {
            v2e_release(v3p_slot[w]);
            v3p_slot[w] = 0;
        }
        w = w + 1;
    }
    return 0;
}

// --- the given root and storage roots --------------------------------------------------

// The storage roots for the staged batch into g_srs (from the model, or
// from r3's export of the last close), one changed owner's left out when
// drop is 1: their bytes; g_left 1 when one was left out.
var g_left: u64;

@span(hk, 32, root, 32) fn g_rec(k: u64, hk: u64, root: StorageRoot, ex: u64) -> u64 {
    let o = wmul(k, 72);
    if o > 75497472 - 72 {
        return pf_halt(70);
    }
    rlp_copy_from(bufaddr(g_srs), 75497472, o, hk, 32, 0, 32);
    rlp_copy_from(bufaddr(g_srs), 75497472, wadd(o, 32), root, 32, 0, 32);
    pf_w64(bufaddr(g_srs), 75497472, wadd(o, 64), ex);
    return 0;
}

fn g_give(drop: u64) -> u64 {
    g_left = 0;
    let n = 0;
    if g_src == 1 {
        let m = r3_sroot_n(wsub(g_k3, 1));
        g_ok(m != R3_SR_NONE, 61);
        if m == R3_SR_NONE || m > 1048576 {
            return 0;
        }
        let k = 0;
        while k < m && k < 1048576 fuel 1048576 {
            let ex = r3_sroot_get(wsub(g_k3, 1), k, bufaddr(g_k32), bufaddr(g_r32));
            g_rec(k, bufaddr(g_k32), bufaddr(g_r32), ex);
            k = k + 1;
        }
        return wmul(m, 72);
    }
    let a = 0;
    while a < GA fuel GA {
        if g_tch[a] != 0 {
            if drop == 1 && g_left == 0 && (g_tch[a] & 2) != 0 && m_ae[a] == 1 && v2_eq32(m_32(bufaddr(m_sr), a), m_32(bufaddr(p_sr), a)) == 0 {
                g_left = 1;
            } else {
                rlp_copy_from(bufaddr(g_k32), 32, 0, g_ah(a), 32, 0, 32);
                rlp_copy_from(bufaddr(g_r32), 32, 0, m_32(bufaddr(m_sr), a), 32, 0, 32);
                g_rec(n, bufaddr(g_k32), bufaddr(g_r32), m_ae[a]);
                n = wadd(n, 1);
            }
        }
        a = a + 1;
    }
    return wmul(n, 72);
}

// The tip's root: the model's, and r3's checked against it (SRC 1).
fn g_roots() -> u64 {
    if g_bench == 1 {
        let t0 = r3s_now();
        if g_src == 1 {
            r3_close(r3_prod(0), g_k3);
            g_ok(r3_root(g_k3, bufaddr(g_root)) == 0, 64);
            g_k3 = wadd(g_k3, 1);
        } else {
            g_ok(v2_root_pending(bufaddr(g_root)) == 0, 66);
        }
        g_ns_root = wadd(g_ns_root, wsub(r3s_now(), t0));
        return 0;
    }
    m_root(bufaddr(g_root));
    if g_src == 1 {
        r3_close(r3_prod(0), g_k3);
        let e = r3_root(g_k3, bufaddr(g_root3));
        if e != 0 {
            put_num(e);
            put(10);
            g_ok(0, 64);
            flush();
            exit(1);
        }
        g_k3 = wadd(g_k3, 1);
        g_ok(v2_eq32(bufaddr(g_root), bufaddr(g_root3)), 65);
    }
    return 0;
}

// --- reads against the model ---------------------------------------------------------

fn g_reads() -> u64 {
    let r = bufaddr(g_rec);
    let i = 0;
    while i < 12 fuel 12 {
        let a = g_below(GA) % GA;
        let ex = v2_account(g_ap(a), r);
        g_ok(ex == m_ae[a], 70);
        if ex == 1 && m_ae[a] == 1 {
            g_ok(load64(r) == m_an[a], 71);
            g_ok(v2_eq32(mpt_sl(r, 136, 8, 32), m_32(bufaddr(m_bal), a)), 72);
            g_ok(v2_eq32(mpt_sl(r, 136, 72, 32), m_32(bufaddr(m_sr), a)), 73);
            let s = g_below(GS) % GS;
            g_ok(v2_slot(g_ap(a), g_sp(s), bufaddr(g_val)) == 1 - g_isz(m_slot(a, s)), 74);
            g_ok(v2_eq32(bufaddr(g_val), m_slot(a, s)), 75);
        }
        i = i + 1;
    }
    return 0;
}

// --- bucket records ----------------------------------------------------------------------

@trusted("raw syscall: getrusage(RUSAGE_CHILDREN, its own 144-byte g_ru): the user and system time of reaped children, in us") fn g_ru_children() -> u64 {
    syscall6(98, 18446744073709551615, bufaddr(g_ru), 0, 0, 0, 0);
    let p = bufaddr(g_ru);
    return wadd(wadd(wmul(load64(p), 1000000), load64(p + 8)), wadd(wmul(load64(p + 16), 1000000), load64(p + 24)));
}

// Block b's records from r3's last close into its buffer (none inline,
// gone or past G_BKS).
fn g_bk_copy(b: u64) -> u64 {
    let i = b % 4;
    g_bkl[i] = 0;
    if g_src != 1 || g_r == 0 || g_norec == 1 || g_k3 == 0 {
        return 0;
    }
    let n = r3_bk_n(wsub(g_k3, 1));
    if n == R3_SR_NONE || n > G_BKS / 296 {
        return 0;
    }
    let k = 0;
    while k < n && k < 56680 fuel 56680 {
        let o = wadd(wmul(i, G_BKS), wmul(k, 296));
        if o > 67108864 - 296 {
            return 0;
        }
        r3_bk_get(wsub(g_k3, 1), k, mpt_sl(bufaddr(g_bkb), 67108864, o, 296));
        k = k + 1;
    }
    if g_canary >= 1000 && n > 0 {
        // canary 1000: the first record's leaf count off by one (the
        // merges' self-check must halt: V2_HALT + 26)
        let cp = mpt_sl(bufaddr(g_bkb), 67108864, wadd(wmul(i, G_BKS), 124), 1);
        store8(cp, load8(cp) ^ 1);
    }
    g_bkl[i] = wmul(n, 296);
    return 0;
}

// Block b's records pending, right before its finalization.
fn g_bk_hand(b: u64) -> u64 {
    if g_src != 1 {
        return 0;
    }
    let i = b % 4;
    let n = g_bkl[i];
    if n > G_BKS {
        return 0;
    }
    g_bkrec = wadd(g_bkrec, n / 296);
    g_ok(v2g_buckets(b, mpt_sl(bufaddr(g_bkb), 67108864, wmul(i, G_BKS), n), n) == 0, 85);
    return 0;
}

// r3 restarted after an adoption that loaded a trie at a new depth (r3
// learns depths at a start), between blocks.
fn g_depth_restart() -> u64 {
    if g_src != 1 || g_r == 0 || g_pinned == 1 || v2g_stat(11) == g_loads {
        return 0;
    }
    let c0 = g_ru_children();
    g_r3_stop();
    g_ruex = wadd(g_ruex, wsub(g_ru_children(), c0));
    g_r3_start();
    g_drest = wadd(g_drest, 1);
    return 0;
}

// --- kept chains ------------------------------------------------------------------------

fn g_kept_final() -> u64 {
    let i = 0;
    while i < g_nk && i < 4 fuel 4 {
        g_bk_hand(g_kept[i]);
        g_ok(v2_finalize_kept(g_kept[i]) == 0, 80);
        g_fin = g_kept[i];
        i = i + 1;
    }
    g_nk = 0;
    m_copy(1);
    return 0;
}

fn g_kept_pop() -> u64 {
    let i = 0;
    while i < g_nk && i < 4 fuel 4 {
        g_ok(v2_unfin_pop() == 0, 81);
        i = i + 1;
    }
    g_nk = 0;
    g_pops = wadd(g_pops, 1);
    m_copy(0);
    if g_src == 1 {
        // r3 back to the finalized state: the popped blocks' keys again
        g_r3_stop();
        g_r3_start();
    }
    rlp_copy_from(bufaddr(g_root), 32, 0, bufaddr(g_froot), 32, 0, 32);
    return 0;
}

// Dropped without a close and opened again: the last finalized block and
// its root, the model back there.
fn g_reopen() -> u64 {
    if g_src == 1 {
        g_r3_stop();
    }
    v2w_drop();
    g_ok(v2w_open(bufaddr(g_path)) == 0, 90);
    g_ok(v2_block() == g_fin, 91);
    v2_root(bufaddr(g_root3));
    g_ok(v2_eq32(bufaddr(g_root3), bufaddr(g_froot)), 92);
    g_nk = 0;
    m_copy(0);
    rlp_copy_from(bufaddr(g_root), 32, 0, bufaddr(g_froot), 32, 0, 32);
    g_ok(v2_given_settle() == 0, 93);
    if g_src == 1 {
        g_r3_start();
    }
    g_reopens = wadd(g_reopens, 1);
    return 0;
}

fn main() -> u64 {
    let seed = g_arg(1, 1);
    let base = g_arg(2, 10);
    let blocks = g_arg(3, 60);
    let bucket = g_arg(4, 4);
    g_src = g_arg(6, 0);
    g_r = g_arg(7, 0);
    let restart = g_arg(8, 0);
    let canary = g_arg(9, 0);
    g_bench = g_arg(10, 0);
    g_norec = g_arg(12, 0);
    // PINNED 1 (the 13th argument): r3 as it ran before records and depth
    // restarts: no records (a trie at a new depth would drop them all) and
    // the workers' reader epochs held from one restart or reopen to the next,
    // across many merges and adoptions (tests/bugrev/v2_retired_reopen needs
    // a pinned generation to outlive the merges that retire its pages)
    g_pinned = g_arg(13, 0);
    if g_pinned == 1 {
        g_norec = 1;
    }
    if g_bench == 0 && g_arg(14, 0) == 0 {
        // every given-roots merge checks the bucket records it would take
        // (store/v2_root.tl's self-check); BENCH, or NODEF 1 (the 14th
        // argument), keeps the node's default (every TL_V2_RECHECK-th merge,
        // 16, and a sample of the buckets in the merges between)
        v2g_selfcheck = 1;
    }
    g_bops = g_arg(11, 400);
    let file = 0;
    if argc() > 5 {
        let pn = g_argv(5);
        if pn < 4096 {
            g_path[pn] = 0;
        }
        if pn != 1 || g_path[0] != '0' {
            file = 1;
        }
    }
    if file == 0 {
        g_path[0] = 0;
    }
    g_rng = wadd(wmul(seed, 2654435761), 991);
    mm_init();
    keccak_use_jit();
    v2_config(bucket);
    v2r_config(1, 1 - file);
    v2wd_reserve(8388608);
    v2w_config(1 + seed % 7, 65536 + (seed % 3) * 262144, 0);
    if g_bench == 1 {
        // the node's merge cadence (every 32 layers, a 2 GiB budget)
        v2w_config(0, 0, 268435456);
    }
    let i = 0;
    while i < GA fuel GA {
        g_rand32(mpt_sl(bufaddr(g_addr), 5120, i * 32, 32), 12);
        st_keccak256(g_ap(i), 20, g_ah(i));
        i = i + 1;
    }
    i = 0;
    while i < GS fuel GS {
        g_rand32(g_sp(i), 0);
        if g_below(2) == 0 {
            // short keys, unique (the model keeps one value per index)
            g_rand32(g_sp(i), 32);
            pf_w8(g_sp(i), 32, 30, i >> 8);
            pf_w8(g_sp(i), 32, 31, i & 255);
        }
        st_keccak256(g_sp(i), 32, g_sh(i));
        i = i + 1;
    }
    if file == 0 {
        g_sim(seed);
    }
    g_ok(v2w_create(bufaddr(g_path), seed % 2) == 0, 30);
    rlp_copy_from(bufaddr(g_eroot), 32, 0, bufaddr(v2_eroot), 32, 0, 32);
    rlp_copy_from(bufaddr(g_kempty), 32, 0, bufaddr(v2_kempty), 32, 0, 32);
    let b = 1;
    while b <= base && b < 100000 fuel 100000 {
        g_bn = b;
        g_stage(1, 1);
        g_ok(v2_finalize(b) == 0, 32);
        m_root(bufaddr(g_root));
        v2_root(bufaddr(g_root3));
        g_ok(v2_eq32(bufaddr(g_root), bufaddr(g_root3)), 33);
        if g_fail != 0 {
            let z = 0;
            while z < GA fuel GA {
                let ex = v2_account(g_ap(z), bufaddr(g_rec));
                if ex != m_ae[z] || (ex == 1 && (v2_eq32(mpt_sl(bufaddr(g_rec), 136, 72, 32), m_32(bufaddr(m_sr), z)) == 0 || load64(bufaddr(g_rec)) != m_an[z] || v2_eq32(mpt_sl(bufaddr(g_rec), 136, 40, 32), m_32(bufaddr(m_code), z)) == 0 || v2_eq32(mpt_sl(bufaddr(g_rec), 136, 104, 32), m_32(bufaddr(m_cc), z)) == 0)) {
                    put_num(z); put(' '); put_num(ex); put(' '); put_num(m_ae[z]); put(' '); put_num(g_tch[z]); put(10);
                }
                z = z + 1;
            }
            flush();
            exit(1);
        }
        b = b + 1;
    }
    g_fin = base;
    m_copy(1);
    if g_bench == 1 {
        return g_bench_run(b, blocks);
    }
    g_ok(v2_given_settle() == 0, 34);
    g_ok(v2g_on == 1, 35);
    g_canary = canary;
    if g_src == 1 {
        g_r3_start();
    }
    let k = 0;
    while k < blocks && k < 100000 fuel 100000 {
        g_bn = b;
        if g_src == 1 && g_r > 0 && restart > 0 && k > 0 && k % restart == 0 {
            g_r3_stop();
            g_r3_start();
            g_restarts = wadd(g_restarts, 1);
        }
        g_depth_restart();
        // a kept chain full, or now and then: finalized whole or popped
        if g_nk > 0 && (g_nk >= 3 || g_below(4) == 0) {
            // (r3 inline restarts on nothing: no pop or reopen inline)
            if g_below(4) == 0 && (g_src == 0 || g_r > 0) {
                g_kept_pop();
                b = wadd(g_fin, 1);
                g_bn = b;
            } else {
                g_kept_final();
            }
        }
        let keep = 0;
        if g_below(3) != 0 {
            keep = 1;
        }
        if keep == 0 && g_nk > 0 {
            g_kept_final();
        }
        rlp_copy_from(bufaddr(p_sr), 5120, 0, bufaddr(m_sr), 5120, 0, 5120);
        g_stage(1 - keep, g_below(4) == 0);
        g_roots();
        g_bk_copy(b);
        let drop = 0;
        if g_src == 0 && keep == 1 && g_below(8) == 0 {
            drop = 1;
        }
        let srn = g_give(drop);
        if srn > 75497472 {
            return pf_halt(70);
        }
        let rt = bufaddr(g_root);
        if keep == 1 {
            let rc = v2_keep_given(b, rt, mpt_sl(bufaddr(g_srs), 75497472, 0, srn), srn);
            if g_left == 1 {
                g_ok(rc == 9, 40);
                g_refused = wadd(g_refused, 1);
                let srn2 = g_give(0);
                if srn2 > 75497472 {
                    return pf_halt(70);
                }
                rc = v2_keep_given(b, rt, mpt_sl(bufaddr(g_srs), 75497472, 0, srn2), srn2);
            }
            g_ok(rc == 0, 41);
            if g_nk < 4 {
                g_kept[g_nk] = b;
            }
            g_nk = wadd(g_nk, 1);
            g_keeps = wadd(g_keeps, 1);
        } else {
            g_nfg = wadd(g_nfg, 1);
            if g_canary != 0 && g_canary < 1000 && g_nfg == g_canary {
                g_root[31] = g_root[31] ^ 1;
            }
            g_bk_hand(b);
            let rc2 = v2_finalize_given(b, rt, mpt_sl(bufaddr(g_srs), 75497472, 0, srn), srn);
            g_ok(rc2 == 0, 43);
            g_fin = b;
            m_copy(1);
            g_fins = wadd(g_fins, 1);
        }
        g_given = wadd(g_given, 1);
        g_reads();
        b = wadd(b, 1);
        if file == 1 && g_below(12) == 0 && (g_src == 0 || g_r > 0) {
            g_reopen();
            b = wadd(g_fin, 1);
        }
        k = k + 1;
        if g_fail != 0 {
            break;
        }
    }
    if g_nk > 0 {
        g_kept_final();
    }
    if g_src == 1 {
        g_r3_stop();
    }
    g_ok(v2w_close() == 0, 95);
    if file == 1 {
        // opened again: the root against the superblock's, then one block
        // rooted by v2 itself over the summaries the merges left
        g_ok(v2w_open(bufaddr(g_path)) == 0, 96);
        v2_root(bufaddr(g_root3));
        g_ok(v2_eq32(bufaddr(g_root3), bufaddr(g_froot)), 97);
        g_stage(1, 1);
        g_ok(v2_root_pending(bufaddr(g_root3)) == 0, 98);
        m_root(bufaddr(g_root));
        g_ok(v2_eq32(bufaddr(g_root), bufaddr(g_root3)), 99);
        g_ok(v2_finalize(wadd(g_fin, 1)) == 0, 100);
        g_ok(v2w_close() == 0, 101);
    }
    g_word(0);
    put_num(seed);
    g_word(1);
    put_num(blocks);
    g_word(2);
    put_num(g_given);
    g_word(3);
    put_num(g_keeps);
    g_word(4);
    put_num(g_fins);
    g_word(5);
    put_num(g_pops);
    g_word(6);
    put_num(g_refused);
    g_word(7);
    put_num(g_reopens);
    g_word(8);
    put_num(v2g_stat(5));
    g_word(9);
    put_num(v2g_stat(6));
    g_word(10);
    put_num(g_restarts);
    g_word(12);
    put_num(g_bkrec);
    g_word(13);
    put_num(v2f_stat(1));
    g_word(14);
    put_num(g_drest);
    g_word(11);
    put_num(g_fail);
    put(10);
    flush();
    if g_fail != 0 {
        return 1;
    }
    return 0;
}

// BENCH 1: the block path timed (see the header), every block kept and the
// chain finalized two blocks behind, as the pipelined node does.
fn g_bench_run(b0: u64, blocks: u64) -> u64 {
    if g_src == 1 {
        g_ok(v2_given_settle() == 0, 34);
        g_r3_start();
    }
    let b = b0;
    let k = 0;
    while k < blocks && k < 100000 fuel 100000 {
        g_bn = b;
        g_depth_restart();
        let t0 = r3s_now();
        g_stage(0, 0);
        g_ns_stage = wadd(g_ns_stage, wsub(r3s_now(), t0));
        g_roots();
        let t1 = r3s_now();
        g_bk_copy(b);
        if g_src == 1 {
            let sn = g_give(0);
            if sn > 75497472 {
                return pf_halt(70);
            }
            let tp = r3s_now();
            g_ns_prep = wadd(g_ns_prep, wsub(tp, t1));
            g_ok(v2_keep_given(b, bufaddr(g_root), mpt_sl(bufaddr(g_srs), 75497472, 0, sn), sn) == 0, 41);
            g_ns_keep = wadd(g_ns_keep, wsub(r3s_now(), tp));
        } else {
            g_ok(v2_keep_root(b) == 0, 41);
            g_ns_keep = wadd(g_ns_keep, wsub(r3s_now(), t1));
        }
        if g_nk < 4 {
            g_kept[g_nk] = b;
        }
        g_nk = wadd(g_nk, 1);
        if g_nk >= 3 {
            g_bk_hand(g_kept[0]);
            g_ok(v2_finalize_kept(g_kept[0]) == 0, 80);
            g_kept[0] = g_kept[1];
            g_kept[1] = g_kept[2];
            g_nk = 2;
        }
        let tq = wsub(r3s_now(), t1);
        g_ns_fin = wadd(g_ns_fin, tq);
        let qi = 4;
        if blocks > 0 {
            qi = wmul(k, 4) / blocks;
        }
        if qi < 4 {
            g_qfin[qi] = wadd(g_qfin[qi], tq);
        }
        b = wadd(b, 1);
        k = k + 1;
        if g_fail != 0 {
            break;
        }
    }
    // the merges' CPU: every child reaped so far but r3's restarted workers
    let ru = wsub(g_ru_children(), g_ruex);
    let nm = v2m_stat(1);
    if g_src == 1 {
        g_r3_stop();
    }
    v2w_close();
    let n = blocks;
    if n == 0 {
        n = 1;
    }
    g_bword(0);
    put_num(g_src);
    g_bword(1);
    put_num(blocks);
    g_bword(2);
    put_num(g_nwr / n);
    g_bword(3);
    put_num(g_ns_stage / n / 1000);
    g_bword(4);
    put_num(g_ns_root / n / 1000);
    g_bword(5);
    put_num(g_ns_fin / n / 1000);
    g_bword(7);
    put_num(g_ns_prep / n / 1000);
    g_bword(8);
    put_num(g_ns_keep / n / 1000);
    g_bword(9);
    let q = 0;
    while q < 4 fuel 4 {
        if q > 0 {
            put(',');
        }
        put_num(g_qfin[q] / (n / 4 + 1) / 1000);
        q = q + 1;
    }
    g_bword(10);
    put_num(v2m_stat(1));
    g_bword(11);
    put_num(v2m_stat(2));
    g_bword(12);
    put_num(ru / n);
    g_bword(13);
    if nm == 0 {
        nm = 1;
    }
    put_num(ru / nm);
    g_bword(14);
    put_num(g_bkrec / n);
    g_bword(15);
    put_num(v2f_stat(0));
    put('/');
    put_num(v2f_stat(1));
    put('/');
    put_num(v2f_stat(2));
    put('/');
    put_num(v2f_stat(3));
    g_bword(16);
    put_num(g_drest);
    g_bword(6);
    put_num(g_fail);
    put(10);
    flush();
    return g_fail;
}

