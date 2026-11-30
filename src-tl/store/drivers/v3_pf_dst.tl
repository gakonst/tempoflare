// v3_pf_dst.tl: store/v3_pf.tl's batched reads against store/v2.tl's own
// reads (tests/store/v3_pf.sh).
//
//   v3_pf_dst SEED BLOCKS BUCKET PRE PATH URING KEPT
// A datadir v2 with random contents (PD_NA accounts with up to PD_NS slots,
// puts, deletes, wipes, re-creations) grows block by block through the M2
// path: blocks finalized through the WAL into delta layers (merged into
// pages every 1-7 blocks or past a small layer budget; over a real file
// the merges run in a forked process and are adopted later), with KEPT 1
// also kept (rooted, unfinalized) layers, popped now and then and
// finalized from the bottom, and reopens (WAL recovery or after a clean
// close). Before a block, while its writes are staged (invisible to reads
// of the committed state) and after it, a batch of random keys (known and
// unknown accounts, known and unknown slots, duplicates) goes through
// v3p_run, with v2's page cache now and then emptied or ignored and
// v3p_warm on or off; every key's answer must equal v2_account's or
// v2_slot's at that moment (existence and bytes). PATH 0 is the
// simulated device (store/v2_sim_batch.tl: page by page); else a datadir
// file (store/v2_file_batch.tl: io_uring, or pread with URING 0).
// ARG 8: a store/v3_pf.tl canary (v3p_pfcanary), which must make it fail.
// The last line: "v3_pf_dst seed= blocks= checks= keys= layer= pages=
// shared= pchits= ios= bad= kept= pops= ring= urpreads= fail=" (ring: 1
// the io_uring ring was up, 2 pread only), exit status 0 when fail=0.

const PD_NA = 48;
const PD_NS = 300;
const PD_SIM = 134217728;
const PD_KMAX = 6;

var pd_rng: u64;
var pd_fail: u64;
var pd_checks: u64;
var pd_addr: [u8; 1536];        // PD_NA * 32
var pd_raw: [u8; 9600];         // PD_NS * 32
var pd_unk: [u8; 32];
var pd_acc: [u8; 96];           // an account put: balance | code hash | cc
var pd_val: [u8; 32];
var pd_want: [u8; 136];
var pd_got: [u8; 136];
var pd_scr: [u8; 136];
var pd_root: [u8; 32];
var pd_side: [u8; 136];
var pd_bad: u64;                // side-table answers that differed from v2's
var pd_hits: u64;
var pd_hk: [u8; 32];
var pd_tv: [u8; 136];
var pd_ws: [u8; 8];
var pd_path: [u8; 4096];
var pd_file: u64;
@capacity(6, drop) var pd_kn: u64;   // kept layers
var pd_kept: u64;
var pd_pops: u64;
var pd_put: [u8; 48];           // this batch: 1 put, 2 wiped, 3 wiped then put
var pd_words: [u8; 200] = "v3_pf_dst seed=| blocks=| checks=| keys=| layer=| pages=| shared=| pchits=| ios=| bad=| kept=| pops=| ring=| urpreads=| side_hits=| side_stale=| side_bad=| fail=|";

fn pd_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 200 && w < k fuel 200 {
        if pd_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 200 && pd_words[i] != '|' fuel 200 {
        put(pd_words[i]);
        i = i + 1;
    }
    return 0;
}

fn pd_r() -> u64 {
    let x = pd_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    pd_rng = x;
    return x;
}

fn pd_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return pd_r() % n;
}

fn pd_ok(c: u64, tag: u64) -> u64 {
    if c == 0 {
        pd_fail = wadd(pd_fail, 1);
        if pd_fail < 12 {
            put('F');
            put('A');
            put('I');
            put('L');
            put(' ');
            put_num(tag);
            put(10);
            flush();
        }
    }
    return 0;
}

@span(a, n, b, n) fn pd_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 4096 fuel 4096 {
        if pf_r8(a, n, i) != pf_r8(b, n, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@span(p, 32) fn pd_rand32(p: u64, lz: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if i < lz {
            pf_w8(p, 32, i, 0);
        } else {
            pf_w8(p, 32, i, pd_r() & 255);
        }
        i = i + 1;
    }
    return 0;
}

@span(return, 32) fn pd_ap(a: u64) -> u64 {
    if a >= PD_NA {
        exit(70);
    }
    return mpt_sl(bufaddr(pd_addr), 1536, a * 32, 32);
}

@span(return, 32) fn pd_sp(s: u64) -> u64 {
    if s >= PD_NS {
        exit(70);
    }
    return mpt_sl(bufaddr(pd_raw), 9600, s * 32, 32);
}

@trusted("argv(i) into its own 4096-byte pd_path, at most 4000 bytes") fn pd_argv(i: u64) -> u64 {
    return argv(i, pd_path, 0, 4000);
}

fn pd_sim(seed: u64) -> u64 {
    sd_init(PD_SIM, seed);
    return 0;
}

fn pd_fork() -> u64 {
    return syscall6(57, 0, 0, 0, 0, 0, 0);
}

fn pd_wait(pid: u64) -> u64 {
    syscall6(61, pid, bufaddr(pd_ws), 0, 0, 0, 0);
    return load64(bufaddr(pd_ws)) & 0xFFFF;
}

fn pd_arg(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = pd_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 64 fuel 64 {
        let c = pd_path[j];
        if c >= '0' && c <= '9' {
            v = wadd(wmul(v, 10), c - '0');
        }
        j = j + 1;
    }
    return v;
}

// Account a exists once this batch is applied.
fn pd_exists(a: u64) -> u64 {
    if a >= PD_NA {
        return 0;
    }
    let f = pd_put[a];
    if f == 1 || f == 3 {
        return 1;
    }
    if f == 2 {
        return 0;
    }
    return v2_account(pd_ap(a), bufaddr(pd_scr));
}

fn pd_put_acct(a: u64) -> u64 {
    if a >= PD_NA {
        return 0;
    }
    let m = bufaddr(pd_acc);
    let nonce = pd_below(1000);
    pd_rand32(mpt_sl(m, 96, 0, 32), wadd(20, pd_below(13)));
    if pd_below(3) == 0 {
        rlp_copy_from(m, 96, 32, bufaddr(v2_kempty), 32, 0, 32);
    } else {
        pd_rand32(mpt_sl(m, 96, 32, 32), 0);
    }
    pd_rand32(mpt_sl(m, 96, 64, 32), 32);
    if pd_below(4) == 0 {
        pd_rand32(mpt_sl(m, 96, 64, 32), 0);
    }
    pd_ok(v2_put_account(pd_ap(a), nonce, mpt_sl(m, 96, 0, 32), mpt_sl(m, 96, 32, 32), mpt_sl(m, 96, 64, 32)) == 0, 1);
    if pd_put[a] == 2 {
        pd_put[a] = 3;
    } else if pd_put[a] == 0 {
        pd_put[a] = 1;
    }
    return 0;
}

fn pd_put_slot(a: u64, s: u64) -> u64 {
    let v = bufaddr(pd_val);
    if pd_below(4) == 0 {
        pd_rand32(v, 32);
    } else {
        pd_rand32(v, wadd(29, pd_below(4)));
        if pd_val[31] == 0 {
            pd_val[31] = 1;
        }
    }
    pd_ok(v2_put_slot(pd_ap(a), pd_sp(s), v) == 0, 2);
    return 0;
}

// A block's random writes, staged.
fn pd_stage() -> u64 {
    let a0 = 0;
    while a0 < PD_NA fuel PD_NA {
        pd_put[a0] = 0;
        a0 = a0 + 1;
    }
    let ops = wadd(1, pd_below(30));
    let k = 0;
    while k < ops && k < 100 fuel 100 {
        let a = pd_below(PD_NA) % PD_NA;
        let w = pd_below(100);
        if w < 10 {
            pd_put_acct(a);
        } else if w < 12 && pd_exists(a) == 1 {
            pd_ok(v2_del_account(pd_ap(a)) == 0, 3);
            pd_put[a] = 2;
            if pd_below(2) == 0 {
                pd_put_acct(a);
            }
        } else if w < 18 && pd_exists(a) == 1 {
            let n = wadd(20, pd_below(150));
            let j = 0;
            while j < n && j < 200 fuel 200 {
                pd_put_slot(a, pd_below(PD_NS));
                j = j + 1;
            }
        } else if pd_exists(a) == 1 {
            pd_put_slot(a, pd_below(PD_NS));
        }
        k = k + 1;
    }
    return 0;
}

// A batch of n random keys through v3p_run, every answer against v2's.
fn pd_check(n: u64) -> u64 {
    v3p_reset();
    let unk = bufaddr(pd_unk);
    let i = 0;
    while i < n && i < 16384 fuel 16384 {
        let w = pd_below(10);
        let a = pd_below(PD_NA);
        let s = pd_below(PD_NS);
        let r = 0;
        if w < 3 {
            r = v3p_acct(pd_ap(a));
        } else if w == 3 {
            pd_rand32(unk, 12);
            r = v3p_acct(mpt_sl(unk, 32, 12, 20));
        } else if w < 9 {
            r = v3p_slotk(pd_ap(a), pd_sp(s));
        } else {
            pd_rand32(unk, 0);
            if pd_below(2) == 0 {
                r = v3p_slotk(pd_ap(a), unk);
            } else {
                r = v3p_slotk(mpt_sl(unk, 32, 12, 20), pd_sp(s));
            }
        }
        pd_ok(r != V3P_NONE, 10);
        i = i + 1;
    }
    if pd_below(3) == 0 {
        v2_pc_clear();
    }
    v3p_nopc = 0;
    if pd_below(4) == 0 {
        v3p_nopc = 1;
    }
    v3p_warm = pd_below(2);
    let e0 = v3p_vepoch();
    let top = v3p_view_top();
    // half the batches take the side table's entries first, as the
    // validator's block-begin batch does (v3p_sfirst): those answers too
    // must be v2's now
    v3p_sfirst = pd_below(2);
    v3p_run();
    v3p_sfirst = 0;
    let want = bufaddr(pd_want);
    let got = bufaddr(pd_got);
    i = 0;
    while i < v3p_count() && i < 16384 fuel 16384 {
        let k = 0;
        while k < 136 fuel 136 {
            pd_want[k] = 0xA5;
            pd_got[k] = 0xA5;
            k = k + 1;
        }
        if v3p_kind(i) == V3pKey.Acct {
            let g = v2_account(v3p_addrp(i), want);
            let p = v3p_out_acct(i, got);
            pd_ok(g == p, 11);
            pd_ok(pd_eq(want, got, 136), 12);
        } else {
            let g2 = v2_slot(v3p_addrp(i), v3p_slotp(i), mpt_sl(want, 136, 0, 32));
            let p2 = v3p_out_slot(i, mpt_sl(got, 136, 0, 32));
            pd_ok(g2 == p2, 13);
            pd_ok(pd_eq(want, got, 136), 14);
        }
        pd_checks = wadd(pd_checks, 1);
        pd_probe(i);
        i = i + 1;
    }
    v3p_side_put(e0, top);
    return 0;
}

// Key i of the batch as the validator would probe the side table (entries
// earlier batches left, at older views): a taken entry must be v2's answer
// now.
fn pd_probe(i: u64) -> u64 {
    let out = bufaddr(pd_side);
    let r = v3p_side_get(v3p_kind(i), v3p_hkp(i), v3p_hsp(i), out);
    if r == 0 {
        return 0;
    }
    pd_hits = wadd(pd_hits, 1);
    let want = bufaddr(pd_want);
    let g = 0;
    let n = 136;
    if v3p_kind(i) == V3pKey.Acct {
        g = v2_account(v3p_addrp(i), want);
    } else {
        g = v2_slot(v3p_addrp(i), v3p_slotp(i), mpt_sl(want, 136, 0, 32));
        n = 32;
    }
    let ok = 1;
    if g + 1 != r {
        ok = 0;
    } else if g == 1 && pd_eq(mpt_sl(want, 136, 0, 32), mpt_sl(out, 136, 0, 32), 32) == 0 {
        ok = 0;
    } else if g == 1 && n == 136 && pd_eq(want, out, 136) == 0 {
        ok = 0;
    }
    if ok == 0 {
        pd_bad = wadd(pd_bad, 1);
        pd_ok(0, 50);
    }
    return 0;
}

fn pd_keep(b: u64) -> u64 {
    v3p_note_staged();
    return v2_keep_root(b);
}

fn pd_reopen() -> u64 {
    pd_kn = 0;
    if pd_below(2) == 0 {
        pd_ok(v2w_close() == 0, 40);
    } else {
        v2w_drop();
    }
    pd_ok(v2w_open(bufaddr(pd_path)) == 0, 41);
    v2d_batch_open();
    v3p_open_epoch();
    return 0;
}

// Mode T (argument 9 1): the side table across processes. A forked child
// (admission) rewrites entries of 64 account keys n times, each value 136
// copies of one byte that changes with every write, while this process
// (the validator) probes them: every entry it takes must be one write's
// whole value (a torn copy would mix two), and the probes must see the
// seqlock move (torn > 0) and take entries (hits > 0). Canary 6 (the
// seqlock unchecked) must be caught.
fn pd_torn(n: u64) -> u64 {
    v3p_side_init();
    v3p_open_epoch();
    let e = v3p_vepoch();
    let hk = bufaddr(pd_hk);
    let val = bufaddr(pd_tv);
    let pid = pd_fork();
    if pid == 0 {
        let r = 1;
        while r <= n && r < 1000000000 fuel 1000000000 {
            let k = 0;
            while k < 32 fuel 32 {
                pd_hk[k] = r % 64;
                k = k + 1;
            }
            k = 0;
            while k < 136 fuel 136 {
                pd_tv[k] = (r / 64) & 255;
                k = k + 1;
            }
            v3p_side_put1(V3pKey.Acct, hk, hk, 1, val, e, v3p_hz(0, 1));
            r = r + 1;
        }
        exit(0);
    }
    let out = bufaddr(pd_side);
    let probes = 0;
    let mixed = 0;
    let p = 0;
    while p < n && p < 1000000000 fuel 1000000000 {
        let k2 = 0;
        let x = pd_below(64) & 63;
        while k2 < 32 fuel 32 {
            pd_hk[k2] = x;
            k2 = k2 + 1;
        }
        if v3p_side_get(V3pKey.Acct, hk, hk, out) == 2 {
            let b0 = pd_side[0];
            let j = 1;
            while j < 136 fuel 136 {
                if pd_side[j] != b0 {
                    mixed = 1;
                }
                j = j + 1;
            }
        }
        probes = wadd(probes, 1);
        p = p + 1;
    }
    pd_ok(pd_wait(pid) == 0, 60);
    pd_ok(mixed == 0, 61);
    put_num(probes);
    put(32);
    put_num(v3p_sstat(1));
    put(32);
    put_num(v3p_sstat(3));
    put(10);
    if v3p_pfcanary != 6 {
        pd_ok(v3p_sstat(1) > 0, 62);
    }
    pd_word(17);
    put_num(pd_fail);
    put(10);
    flush();
    if pd_fail != 0 {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    // every given-roots merge checks the bucket records it would take
    // (store/v2_root.tl's self-check)
    v2g_selfcheck = 1;
    let seed = pd_arg(1, 1);
    let blocks = pd_arg(2, 40);
    let bucket = pd_arg(3, 2);
    let pre = pd_arg(4, 1);
    let uring = pd_arg(6, 1);
    let kept = pd_arg(7, 1);
    v3p_pfcanary = pd_arg(8, 0);
    if pd_arg(9, 0) == 1 {
        pd_rng = wadd(seed, 77);
        return pd_torn(blocks);
    }
    let file = 0;
    if argc() > 5 {
        let pn = pd_argv(5);
        if pn < 4096 {
            pd_path[pn] = 0;
        }
        if pn != 1 || pd_path[0] != '0' {
            file = 1;
        }
    }
    if file == 0 {
        pd_path[0] = 0;
    }
    pd_file = file;
    if uring == 0 {
        ur_force_off();
    }
    pd_rng = wadd(wmul(seed, 2654435761), 12345);
    mm_init();
    v2_config(bucket);
    v2r_config(1, 1 - file);
    v2wd_reserve(8388608);
    v2w_config(1 + seed % 7, 65536 + (seed % 3) * 262144, 0);
    let i = 0;
    while i < PD_NA fuel PD_NA {
        pd_rand32(pd_ap(i), 12);
        i = i + 1;
    }
    i = 0;
    while i < PD_NS fuel PD_NS {
        pd_rand32(pd_sp(i), 0);
        if pd_below(2) == 0 {
            pd_rand32(pd_sp(i), 30);
        }
        i = i + 1;
    }
    if file == 0 {
        pd_sim(seed);
    }
    v3p_side_init();
    pd_ok(v2w_create(bufaddr(pd_path), pre) == 0, 30);
    v2d_batch_open();
    v3p_open_epoch();
    let root = bufaddr(pd_root);
    let b = 1;
    while b <= blocks && b < 100000 fuel 100000 {
        if pd_below(6) == 0 {
            pd_check(wadd(1, pd_below(200)));
        }
        pd_stage();
        if pd_below(4) == 0 {
            pd_check(wadd(1, pd_below(200)));
        }
        if kept == 1 && (pd_kn > 0 || pd_below(2) == 0) {
            pd_ok(v2_root_pending(root) == 0, 31);
            if pd_below(8) == 0 {
                v2_abort();
            } else if pd_kn < PD_KMAX && pd_keep(b) == 0 {
                pd_kn = pd_kn + 1;
                pd_kept = wadd(pd_kept, 1);
            } else {
                v2_abort();
            }
        } else {
            v3p_note_staged();
            pd_ok(v2_finalize(b) == 0, 32);
        }
        if pd_kn > 0 && pd_below(5) == 0 {
            pd_check(wadd(1, pd_below(100)));
            v3p_note_pop();
            pd_ok(v2_unfin_pop() == 0, 33);
            if pd_kn > 0 {
                pd_kn = pd_kn - 1;
            }
            pd_pops = wadd(pd_pops, 1);
        }
        if pd_kn > 0 && (pd_kn >= 3 || pd_below(3) == 0) {
            pd_ok(v2_finalize_kept(v2_unfin_block(0)) == 0, 34);
            if pd_kn > 0 {
                pd_kn = pd_kn - 1;
            }
        }
        if pd_below(15) == 0 {
            pd_reopen();
        }
        pd_check(wadd(1, pd_below(300)));
        b = b + 1;
    }
    v3p_note_unfin();
    v2_unfin_drop();
    pd_check(500);
    pd_ok(v2w_close() == 0, 42);
    pd_ok(v2w_open(bufaddr(pd_path)) == 0, 43);
    v2d_batch_open();
    v3p_open_epoch();
    pd_check(2000);
    v2w_close();
    pd_word(0);
    put_num(seed);
    pd_word(1);
    put_num(blocks);
    pd_word(2);
    put_num(pd_checks);
    pd_word(3);
    put_num(v3p_pfstat(1));
    pd_word(4);
    put_num(v3p_pfstat(2));
    pd_word(5);
    put_num(v3p_pfstat(3));
    pd_word(6);
    put_num(v3p_pfstat(4));
    pd_word(7);
    put_num(v3p_pfstat(5));
    pd_word(8);
    put_num(v3p_pfstat(6));
    pd_word(9);
    put_num(v3p_pfstat(7));
    pd_word(10);
    put_num(pd_kept);
    pd_word(11);
    put_num(pd_pops);
    pd_word(12);
    put_num(ur_state);
    pd_word(13);
    put_num(ur_n_pread);
    pd_word(14);
    put_num(pd_hits);
    pd_word(15);
    put_num(v3p_sstat(4));
    pd_word(16);
    put_num(pd_bad);
    pd_word(17);
    put_num(pd_fail);
    put(10);
    flush();
    if pd_fail != 0 {
        return 1;
    }
    return 0;
}
