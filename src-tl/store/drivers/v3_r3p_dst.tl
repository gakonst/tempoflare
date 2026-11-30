// v3_r3p_dst.tl: store/r3.tl's roots over store/v3_r3p.tl (its provider over
// datadir v2) against store/v2.tl's own roots (tests/store/v3_r3p.sh).
//
//   v3_r3p_dst SEED BASE BLOCKS BUCKET R PATH RESTART [CANARY [BIG]]
//
// A datadir v2 (a file at PATH, or the simulated device when PATH is 0)
// grows BASE blocks of random contents (RP_NA accounts with up to RP_NS
// slots: puts, deletes, wipes and re-creations) through the M2 path (the
// WAL, delta layers, merges every 1-7 blocks or past a small layer budget:
// over a file in a forked merger whose adoptions free pages). Then r3
// starts over the provider with R workers (0: inline), each forked worker
// holding a reader epoch reserved for it, and BLOCKS more blocks of random
// writes go both to v2 (staged) and to r3 (streamed with hashed keys); after
// each, r3's root (close and wait) must equal v2_root_pending's, and v2
// finalizes the block, so v2 merges, adopts and frees pages while the
// workers answer from their pinned view (the base). RESTART n > 0 restarts
// r3 every n blocks (the workers stopped and released, new ones forked on
// the store as it is then). BUCKET small makes tries with buckets (D >= 1),
// so the provider answers summaries above D and leaves below it. The last
// line: "v3_r3p_dst seed= blocks= roots= sums= leafreads= restarts=
// v2rootus= r3rootus= fail=" (the time in v2_root_pending, and from r3's
// close to its root with the block's writes streamed as they were staged;
// BIG 1: blocks of 8 times the writes)
// (sums and leafreads: the inline provider's counters, 0 with forked
// workers), exit status 0 when fail=0. CANARY (store/v3_r3p.tl
// v3p_canary): 1 a NODE answer's hash off by a bit, 2 the workers hold no
// reader epoch (the merger reuses pages their view names); each must fail.

const RP_NA = 160;
const RP_NS = 600;
const RP_SIM = 268435456;

var rp_rng: u64;
var rp_fail: u64;
var rp_roots: Len;
var rp_restarts: u64;
var rp_addr: [u8; 5120];        // RP_NA * 32 (20-byte addresses at 12)
var rp_raw: [u8; 19200];        // RP_NS * 32
var rp_ahk: [u8; 5120];         // keccak(addr)
var rp_shk: [u8; 19200];        // keccak(slot)
var rp_acc: [u8; 96];           // an account put: balance | code hash | cc
var rp_val: [u8; 32];
var rp_scr: [u8; 136];
var rp_root: [u8; 32];
var rp_root3: [u8; 32];
var rp_path: [u8; 4096];
var rp_put: [u8; 160];          // this batch: 1 put, 2 wiped, 3 wiped then put
var rp_nw: u64;
var rp_bn: BlockNum;
var rp_v2ns: u64;               // v2_root_pending's time, summed
var rp_r3ns: u64;               // r3's close to root, summed (writes streamed as staged)
var rp_big: u64;                // BIG: every block's writes x 8
var rp_words: [u8; 128] = "v3_r3p_dst seed=| blocks=| roots=| sums=| leafreads=| restarts=| v2rootus=| r3rootus=| fail=|";

fn rp_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 128 && w < k fuel 128 {
        if rp_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 128 && rp_words[i] != '|' fuel 128 {
        put(rp_words[i]);
        i = i + 1;
    }
    return 0;
}

fn rp_r() -> u64 {
    let x = rp_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    rp_rng = x;
    return x;
}

fn rp_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return rp_r() % n;
}

fn rp_ok(c: u64, tag: u64) -> u64 {
    if c == 0 {
        rp_fail = wadd(rp_fail, 1);
        if rp_fail < 12 {
            put('F');
            put('A');
            put('I');
            put('L');
            put(' ');
            put_num(tag);
            put(' ');
            put_num(rp_bn);
            put(10);
            flush();
        }
    }
    return 0;
}

@span(p, 32) fn rp_rand32(p: u64, lz: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if i < lz {
            pf_w8(p, 32, i, 0);
        } else {
            pf_w8(p, 32, i, rp_r() & 255);
        }
        i = i + 1;
    }
    return 0;
}

@span(return, 20) fn rp_ap(a: u64) -> u64 {
    if a >= RP_NA {
        exit(70);
    }
    return mpt_sl(bufaddr(rp_addr), 5120, a * 32 + 12, 20);
}

@span(return, 32) fn rp_ah(a: u64) -> u64 {
    if a >= RP_NA {
        exit(70);
    }
    return mpt_sl(bufaddr(rp_ahk), 5120, a * 32, 32);
}

@span(return, 32) fn rp_sp(s: u64) -> u64 {
    if s >= RP_NS {
        exit(70);
    }
    return mpt_sl(bufaddr(rp_raw), 19200, s * 32, 32);
}

@span(return, 32) fn rp_sh(s: u64) -> u64 {
    if s >= RP_NS {
        exit(70);
    }
    return mpt_sl(bufaddr(rp_shk), 19200, s * 32, 32);
}

@trusted("argv(i) into its own 4096-byte rp_path, at most 4000 bytes") fn rp_argv(i: u64) -> u64 {
    return argv(i, rp_path, 0, 4000);
}

fn rp_sim(seed: u64) -> u64 {
    sd_init(RP_SIM, seed);
    return 0;
}

fn rp_arg(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = rp_argv(i);
    let v = 0;
    let j = 0;
    while j < n && j < 64 fuel 64 {
        let c = rp_path[j];
        if c >= '0' && c <= '9' {
            v = wadd(wmul(v, 10), c - '0');
        }
        j = j + 1;
    }
    return v;
}

// Account a exists once this batch is applied.
fn rp_exists(a: u64) -> u64 {
    if a >= RP_NA {
        return 0;
    }
    let f = rp_put[a];
    if f == 1 || f == 3 {
        return 1;
    }
    if f == 2 {
        return 0;
    }
    return v2_account(rp_ap(a), bufaddr(rp_scr));
}

fn rp_put_acct(a: u64, live: u64) -> u64 {
    if a >= RP_NA {
        return 0;
    }
    let m = bufaddr(rp_acc);
    let nonce = rp_below(1000);
    rp_rand32(mpt_sl(m, 96, 0, 32), wadd(20, rp_below(13)));
    if rp_below(3) == 0 {
        rlp_copy_from(m, 96, 32, bufaddr(v2_kempty), 32, 0, 32);
    } else {
        rp_rand32(mpt_sl(m, 96, 32, 32), 0);
    }
    rp_rand32(mpt_sl(m, 96, 64, 32), 32);
    if rp_below(4) == 0 {
        rp_rand32(mpt_sl(m, 96, 64, 32), 0);
    }
    rp_ok(v2_put_account(rp_ap(a), nonce, mpt_sl(m, 96, 0, 32), mpt_sl(m, 96, 32, 32), mpt_sl(m, 96, 64, 32)) == 0, 1);
    if live == 1 {
        r3_acct(r3_prod(0), rp_ah(a), nonce, mpt_sl(m, 96, 0, 32), mpt_sl(m, 96, 32, 32), mpt_sl(m, 96, 64, 32));
        rp_nw = wadd(rp_nw, 1);
    }
    if rp_put[a] == 2 {
        rp_put[a] = 3;
    } else if rp_put[a] == 0 {
        rp_put[a] = 1;
    }
    return 0;
}

fn rp_put_slot(a: u64, s: u64, live: u64) -> u64 {
    let v = bufaddr(rp_val);
    let w = rp_below(8);
    if w == 0 {
        rp_rand32(v, 32);
    } else if w == 1 {
        rp_rand32(v, 0);
    } else {
        rp_rand32(v, wadd(29, rp_below(4)));
        if rp_val[31] == 0 {
            rp_val[31] = 1;
        }
    }
    rp_ok(v2_put_slot(rp_ap(a), rp_sp(s), v) == 0, 2);
    if live == 1 {
        r3_slot(r3_prod(0), rp_ah(a), rp_sh(s), v);
        rp_nw = wadd(rp_nw, 1);
    }
    return 0;
}

// A block's random writes, staged into v2 (and streamed to r3 when live).
fn rp_stage(live: u64, big: u64) -> u64 {
    let a0 = 0;
    while a0 < RP_NA fuel RP_NA {
        rp_put[a0] = 0;
        a0 = a0 + 1;
    }
    let ops = wadd(1, rp_below(40));
    if big == 1 {
        ops = wadd(ops, 200);
    }
    if rp_big == 1 {
        ops = wmul(ops, 8);
    }
    let k = 0;
    while k < ops && k < 3200 fuel 3200 {
        let a = rp_below(RP_NA) % RP_NA;
        let w = rp_below(100);
        if w < 10 {
            rp_put_acct(a, live);
        } else if w < 13 && rp_exists(a) == 1 {
            rp_ok(v2_del_account(rp_ap(a)) == 0, 3);
            if live == 1 {
                r3_delacct(r3_prod(0), rp_ah(a));
                rp_nw = wadd(rp_nw, 1);
            }
            rp_put[a] = 2;
            if rp_below(2) == 0 {
                rp_put_acct(a, live);
            }
        } else if w < 22 && rp_exists(a) == 1 {
            let n = wadd(20, rp_below(300));
            let j = 0;
            while j < n && j < 400 fuel 400 {
                rp_put_slot(a, rp_below(RP_NS), live);
                j = j + 1;
            }
        } else if rp_exists(a) == 1 {
            rp_put_slot(a, rp_below(RP_NS), live);
        }
        k = k + 1;
    }
    return 0;
}

// r3 started over the store as it is: R forked workers, each with a reader
// epoch reserved before the fork (0: inline, reading the live view).
fn rp_start(r: u64) -> u64 {
    let n = r;
    let inl = 0;
    if r == 0 {
        n = 1;
        inl = 1;
    }
    let w = 0;
    while w < 16 fuel 16 {
        v3p_slot[w] = 0;
        if inl == 0 && w < n && v3p_canary != 2 {
            v3p_slot[w] = v2e_reserve();
            rp_ok(v3p_slot[w] != 0, 50);
        }
        w = w + 1;
    }
    rp_ok(r3_start(n, inl, 0) == 0, 51);
    return 0;
}

fn rp_stop() -> u64 {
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

fn main() -> u64 {
    // every given-roots merge checks the bucket records it would take
    // (store/v2_root.tl's self-check)
    v2g_selfcheck = 1;
    let seed = rp_arg(1, 1);
    let base = rp_arg(2, 20);
    let blocks = rp_arg(3, 40);
    let bucket = rp_arg(4, 4);
    let r = rp_arg(5, 2);
    let restart = rp_arg(7, 0);
    v3p_canary = rp_arg(8, 0);
    rp_big = rp_arg(9, 0);
    let file = 0;
    if argc() > 6 {
        let pn = rp_argv(6);
        if pn < 4096 {
            rp_path[pn] = 0;
        }
        if pn != 1 || rp_path[0] != '0' {
            file = 1;
        }
    }
    if file == 0 {
        rp_path[0] = 0;
    }
    rp_rng = wadd(wmul(seed, 2654435761), 777);
    mm_init();
    keccak_use_jit();
    v2_config(bucket);
    v2_patch_checks(1);
    v2r_config(1, 1 - file);
    v2wd_reserve(8388608);
    v2w_config(1 + seed % 7, 65536 + (seed % 3) * 262144, 0);
    let i = 0;
    while i < RP_NA fuel RP_NA {
        rp_rand32(mpt_sl(bufaddr(rp_addr), 5120, i * 32, 32), 12);
        st_keccak256(rp_ap(i), 20, rp_ah(i));
        i = i + 1;
    }
    i = 0;
    while i < RP_NS fuel RP_NS {
        rp_rand32(rp_sp(i), 0);
        if rp_below(2) == 0 {
            rp_rand32(rp_sp(i), 30);
        }
        st_keccak256(rp_sp(i), 32, rp_sh(i));
        i = i + 1;
    }
    if file == 0 {
        rp_sim(seed);
    }
    rp_ok(v2w_create(bufaddr(rp_path), seed % 2) == 0, 30);
    let root = bufaddr(rp_root);
    let root3 = bufaddr(rp_root3);
    let b = 1;
    while b <= base && b < 100000 fuel 100000 {
        rp_stage(0, 1);
        rp_ok(v2_finalize(b) == 0, 32);
        b = b + 1;
    }
    rp_start(r);
    let k = 0;
    while k < blocks && k < 100000 fuel 100000 {
        if restart > 0 && k > 0 && k % restart == 0 {
            rp_stop();
            rp_start(r);
            rp_restarts = wadd(rp_restarts, 1);
        }
        rp_bn = b;
        rp_stage(1, rp_below(4) == 0);
        let t0 = r3s_now();
        rp_ok(v2_root_pending(root) == 0, 33);
        let t1 = r3s_now();
        r3_close(r3_prod(0), k);
        let e = r3_root(k, root3);
        let t2 = r3s_now();
        rp_v2ns = wadd(rp_v2ns, wsub(t1, t0));
        rp_r3ns = wadd(rp_r3ns, wsub(t2, t1));
        rp_ok(e == 0, 34);
        rp_ok(v2_eq32(root, root3), 35);
        rp_roots = wadd(rp_roots, 1);
        rp_ok(v2_finalize(b) == 0, 36);
        b = b + 1;
        k = k + 1;
        if rp_fail != 0 {
            break;
        }
    }
    rp_stop();
    rp_ok(v2w_close() == 0, 42);
    rp_word(0);
    put_num(seed);
    rp_word(1);
    put_num(blocks);
    rp_word(2);
    put_num(rp_roots);
    rp_word(3);
    put_num(v3p_stat(0));
    rp_word(4);
    put_num(v3p_stat(1));
    rp_word(5);
    put_num(rp_restarts);
    rp_word(6);
    put_num(rp_v2ns / 1000);
    rp_word(7);
    put_num(rp_r3ns / 1000);
    rp_word(8);
    put_num(rp_fail);
    put(10);
    flush();
    if rp_fail != 0 {
        return 1;
    }
    return 0;
}
