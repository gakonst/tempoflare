// v3_rt_fork.tl: the record table's one writer (store/v3_rt.tl v3t_own,
// docs/engine/disk3.md "Fork safety"): a process forked from the table's
// owner never inserts into it, on a read miss or anywhere else, and reads
// it only as a forked reader (committed values, misses from the store).
//
//   v3_rt_fork SEED MODE
//
// The owner maps the table (v3t_init; even seeds shrink the indexes to 16
// account and 512 slot cells, so buckets fill and fills move cells) over a committed state of FA accounts x FS
// slots that never changes (the store: the same words in every process,
// from SEED), fills a few keys from it, and forks a child that runs MODE:
//   0 no child;
//   1 a forked reader: it holds the reader slot (v3t_rdhold_set) and reads
//     random keys through f_get (node/state_disk3.tl d3_rd's dispatch: the
//     owner finds or fills, a holder of the reader slot takes v3t_rd_a /
//     v3t_rd_s's committed value or, on a miss, the store's), while the
//     owner fills random keys and evicts with tiny budgets, a spin inside
//     every change (v3t_slow); every value it takes must be the store's,
//     and it exits 0;
//   2 the owner's path in the child (d3_acct / d3_slot reached without
//     d3_rd): a key the owner never fills misses and must halt in v3t_own
//     (exit 92) before it writes;
//   3, 4, 5 the child makes its own token (v3t_own) to fill an account
//     (v3t_afill), a slot (v3t_sfill) or a slot with its hashed key
//     (v3t_sfill_h) the owner never fills: it must halt (exit 92);
//   6 a forked reader's own child (the reader holds the slot, then forks):
//     it must not hold it (v3t_rdheld 0) and halts at its first read
//     (exit 92, as d3_rd's d3_nord), while the reader exits 0;
//   7, 8 the child makes its own token to write: eviction with no budget
//     (v3t_evict: every clean entry's index cell), or an account in a block
//     it opens (v3t_begin, its own words, then v3t_aput on the owner's
//     entry of account 0): it must halt (exit 92), the entry's version head
//     still empty.
// Words in a shared page say whether the child got to its call and past it
// (and in mode 6 the grandchild's exit status and hold). In modes 2-8 the
// owner is idle while the child runs, and its index cells, live counts and
// slab high-water marks must be the ones before the fork. After the child,
// and again after the owner's own fills and evictions, every account and
// slot index cell names a used entry of a key of the state at its hash (no
// key twice, none the child tried), as many cells as live entries
// (v3t_stat), each resident value the store's. Prints "v3_rt_fork seed=
// mode= status= reached= past= reads= bad= cells= hits= misses= again=
// ok=" (the reader's resident values, store answers and reads again; and
// "FAIL: a forked child inserted" when its call returned) and exits 1
// unless ok. Mode 1 must meet resident values and misses both.

const FA = 12;                   // accounts of the state (the alien one is FA)
const FS = 24;                   // slots of each
const FO = 20000;                // the reader's reads (mode 1)
const FCAP = 50000000;           // the owner's operations at most while it runs

var f_arg: [u8; 32];
var f_addr: [u8; 320];           // FA + 1 addresses, 20 bytes each (24 apart)
var f_slot: [u8; 832];           // FS + 1 slot keys, 32 bytes each
var f_b: [u8; 128];              // the store's account (v3t_rd_a's layout)
var f_o: [u8; 128];              // an account read
var f_v: [u8; 32];               // the store's slot
var f_w: [u8; 32];               // a slot read
var f_z: [u8; 32];
var f_st: [u8; 8];
var f_seen: [u8; 512];           // f_check: account keys (FA + 1) and slot keys met
var f_rng: u64;
var f_seed: u64;
var f_bad: u64;
var f_nh: u64;                   // the reader's resident values taken
var f_nm: u64;                   // its misses the store answered
var f_nt: u64;                   // its reads again (torn, or a newer view)
var f_m_bad: [u8; 48] = "v3_rt_fork: FAIL: a forked child inserted";

@trusted("the argv intrinsic: at most 28 bytes of argument i into the 32-byte f_arg; its length") fn f_argv(i: u64) -> u64 {
    return argv(i, f_arg, 0, 28);
}

fn f_reap(pid: u64) -> u64 {
    store64(bufaddr(f_st), 0);
    let r = syscall6(61, pid, bufaddr(f_st), 0, 0, 0, 0);
    if r != pid {
        return 512;
    }
    let s = load64(bufaddr(f_st)) & 65535;
    if (s & 127) != 0 {
        return 256 + (s & 127);
    }
    return (s >> 8) & 255;
}

@total fn f_num(i: u64, def: u64) -> u64 {
    if argc() <= i {
        return def;
    }
    let n = f_argv(i);
    let v = 0;
    let k = 0;
    while k < n && k < 28 fuel 28 {
        let c = f_arg[k];
        if c >= '0' && c <= '9' && v < 100000000 {
            v = v * 10 + (c - '0');
        }
        k = k + 1;
    }
    return v;
}

@total fn f_mix(x0: u64) -> u64 {
    let x = wadd(x0, 0x9E3779B97F4A7C15);
    x = wmul(x ^ (x >> 30), 0xBF58476D1CE4E5B9);
    x = wmul(x ^ (x >> 27), 0x94D049BB133111EB);
    return x ^ (x >> 31);
}

@total fn f_rand() -> u64 {
    f_rng = f_mix(f_rng);
    return f_rng;
}

@total fn f_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return f_rand() % n;
}

// Address i (0..FA, FA the alien) and slot key j (0..FS, FS the alien).
@span(return, 20) fn f_ap(i: u64) -> u64 {
    return mpt_sl(bufaddr(f_addr), 320, wmul(24, i), 20);
}

@span(return, 32) fn f_sp(j: u64) -> u64 {
    return mpt_sl(bufaddr(f_slot), 832, wmul(32, j), 32);
}

// The store's word k of key (i, j) (j FS + 1 names the account).
@total fn f_word(i: u64, j: u64, k: u64) -> u64 {
    return f_mix(wadd(wmul(f_seed, 1000003), wadd(wmul(i, 4099), wadd(wmul(j, 131), k))));
}

@total fn f_exists(i: u64) -> u64 {
    if i < FA && f_word(i, FS + 1, 0) % 4 != 3 {
        return 1;
    }
    return 0;
}

// Slot (i, j)'s committed value into f_v: zero for an absent account,
// often zero otherwise.
fn f_store_s(i: u64, j: u64) -> u64 {
    let v = bufaddr(f_v);
    pf_zero(v, 32);
    if f_exists(i) == 1 && j < FS && f_word(i, j, 0) % 3 != 0 {
        pf_w64(v, 32, 24, f_word(i, j, 1));
        pf_w64(v, 32, 0, f_word(i, j, 2) & 255);
    }
    return 0;
}

// Account i's committed state into f_b (v3t_rd_a's layout: exists @0,
// nonce @8, balance @16, code hash @48, cc @80, storage mark @112): all
// zero but the mark 1 when it does not exist.
fn f_store_a(i: u64) -> u64 {
    let b = bufaddr(f_b);
    pf_zero(b, 128);
    if f_exists(i) == 0 {
        pf_w64(b, 128, 112, 1);
        return 0;
    }
    pf_w64(b, 128, 0, 1);
    pf_w64(b, 128, 8, f_word(i, FS + 1, 1) % 1000);
    pf_w64(b, 128, 40, f_word(i, FS + 1, 2));
    pf_w64(b, 128, 48, f_word(i, FS + 1, 3));
    pf_w64(b, 128, 72, f_word(i, FS + 1, 4));
    if f_word(i, FS + 1, 5) % 2 == 0 {
        pf_w64(b, 128, 104, f_word(i, FS + 1, 6));
    }
    let mark = 1;
    let j = 0;
    while j < FS fuel 24 {
        f_store_s(i, j);
        if v3t_zero(bufaddr(f_v)) == 0 {
            mark = 2;
        }
        j = j + 1;
    }
    pf_w64(b, 128, 112, mark);
    return 0;
}

// --- the owner's path (node/state_disk3.tl d3_acct, d3_slot) --------------------

// Account i's entry, filled from the store on a miss.
fn f_acct(i: u64) -> u64 {
    let e = v3t_afind(f_ap(i));
    if e != 0 {
        return e;
    }
    let o = v3t_own(1);
    f_store_a(i);
    let b = bufaddr(f_b);
    return v3t_afill(o, f_ap(i), pf_r64(b, 128, 0), pf_r64(b, 128, 8), mpt_sl(b, 128, 16, 32), mpt_sl(b, 128, 48, 32), mpt_sl(b, 128, 80, 32), pf_r64(b, 128, 112));
}

// Slot (i, j)'s entry, filled from the store on a miss.
fn f_slote(i: u64, j: u64) -> u64 {
    let s = v3t_sfind(f_ap(i), f_sp(j));
    if s != 0 {
        return s;
    }
    let o = v3t_own(2);
    let a = f_acct(i);
    f_store_s(i, j);
    return v3t_sfill(o, a, f_ap(i), f_sp(j), bufaddr(f_v));
}

// --- reads: d3_rd's dispatch ---------------------------------------------------

// 1 when account i's read (f_o, v3t_rd_a's first 112 bytes) is the store's.
fn f_same_a(i: u64) -> u64 {
    f_store_a(i);
    let k = 0;
    while k < 14 fuel 14 {
        if pf_r64(bufaddr(f_o), 128, 8 * k) != pf_r64(bufaddr(f_b), 128, 8 * k) {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Key (i, sl): account i (sl 0) or slot (i, sl - 1), as d3_rd dispatches a
// read: the owner's path, a reader's (committed values, a miss from the
// store), else a halt (92). 1 when the value read is the store's.
fn f_get(i: u64, sl: u64) -> u64 {
    if v3t_isown() == 1 {
        if sl == 0 {
            let e = f_acct(i);
            pf_zero(bufaddr(f_o), 128);
            v3t_aget(e, mpt_sl(bufaddr(f_o), 128, 0, 112));
            // the storage mark is not v3t_aget's: compare the rest
            pf_w64(bufaddr(f_o), 128, 112, v3t_asrne(e));
            return f_same_a(i);
        }
        let s = f_slote(i, sl - 1);
        v3t_sget(s, bufaddr(f_w));
        f_store_s(i, sl - 1);
        return pf_cmp(bufaddr(f_w), bufaddr(f_v));
    }
    if v3t_rdheld() == 0 {
        flush();
        exit(92);
        return 0;
    }
    let t = 0;
    while t < 100000 fuel 100000 {
        let ev = v3t_rd_epoch();
        let r = 0;
        if sl == 0 {
            r = v3t_rd_a(f_ap(i), bufaddr(f_o), ev);
        } else {
            r = v3t_rd_s(f_ap(i), f_sp(sl - 1), bufaddr(f_w), ev);
        }
        if r == 1 {
            f_nh = wadd(f_nh, 1);
            if sl == 0 {
                return f_same_a(i);
            }
            f_store_s(i, sl - 1);
            return pf_cmp(bufaddr(f_w), bufaddr(f_v));
        }
        if r == 0 {
            // the store's (it never changes: the miss holds at any view)
            if v3t_rd_miss_ok(ev) == 1 {
                f_nm = wadd(f_nm, 1);
                return 1;
            }
        }
        f_nt = wadd(f_nt, 1);
        t = t + 1;
    }
    return 0;
}

// --- the table's invariants (in the owner) --------------------------------------

// Which address of the state (0..FA) the 20 bytes at p + off are: FA + 1
// for none.
@span(p, n) fn f_which_a(p: u64, n: u64, off: Off) -> u64 {
    let k = 0;
    while k <= FA fuel 13 {
        if off <= n && n - off >= 24 && v3t_aeq(p, n, off, f_ap(k)) == 1 {
            return k;
        }
        k = k + 1;
    }
    return FA + 1;
}

// Which slot key (0..FS) the 32 bytes at p + off are: FS + 1 for none.
@span(p, n) fn f_which_s(p: u64, n: u64, off: Off) -> u64 {
    let k = 0;
    while k <= FS fuel 25 {
        if v3t_eq32(p, n, off, f_sp(k), 32, 0) == 1 {
            return k;
        }
        k = k + 1;
    }
    return FS + 1;
}

// A count of the lanes of the index that name an entry, and checks: each
// names a used entry of a key of the state (not an alien one) at its hash,
// once, found again by a probe, its committed value the store's.
fn f_check() -> u64 {
    pf_zero(bufaddr(f_seen), 512);
    let n = 0;
    let i = 0;
    while i < v3t_acap && i < 33554432 fuel 33554432 {
        let c = v3t_r(v3t_aixc(i), 8, 0);
        // a bucket's header (cell 0 of 8) names no entry
        if c != 0 && (i & 7) != 0 {
            n = wadd(n, 1);
            let e = c & V3T_IDX;
            if e == 0 || e > v3t_ahw {
                f_bad = wadd(f_bad, 1);
            } else {
                let hit = f_which_a(v3t_a(e), V3T_AE, 24);
                if hit >= FA || (v3t_r(v3t_a(e), V3T_AE, 0) & 1) == 0 || pf_r8(bufaddr(f_seen), 512, hit) != 0 {
                    f_bad = wadd(f_bad, 1);
                } else {
                    pf_w8(bufaddr(f_seen), 512, hit, 1);
                    if v3t_afind(f_ap(hit)) != e || v3t_r(v3t_a(e), V3T_AE, 16) != v3t_ahash(f_ap(hit)) {
                        f_bad = wadd(f_bad, 1);
                    }
                    pf_zero(bufaddr(f_o), 128);
                    v3t_aget(e, mpt_sl(bufaddr(f_o), 128, 0, 112));
                    pf_w64(bufaddr(f_o), 128, 112, v3t_asrne(e));
                    if f_same_a(hit) == 0 {
                        f_bad = wadd(f_bad, 1);
                    }
                }
            }
        }
        i = i + 1;
    }
    if n != v3t_stat(0) {
        f_bad = wadd(f_bad, 1);
    }
    let m = 0;
    i = 0;
    while i < v3t_scap && i < 268435456 fuel 268435456 {
        let c = v3t_r(v3t_sixc(i), 8, 0);
        if c != 0 && (i & 7) != 0 {
            m = wadd(m, 1);
            let e = c & V3T_IDX;
            if e == 0 || e > v3t_shw {
                f_bad = wadd(f_bad, 1);
            } else {
                let ai = f_which_a(v3t_s(e), V3T_SE, 32);
                let sj = f_which_s(v3t_s(e), V3T_SE, 64);
                let x = wadd(16, wadd(wmul(ai, FS), sj));
                if ai >= FA || sj >= FS || (v3t_r(v3t_s(e), V3T_SE, 0) & 1) == 0 || x >= 512 {
                    f_bad = wadd(f_bad, 1);
                } else if pf_r8(bufaddr(f_seen), 512, x) != 0 {
                    f_bad = wadd(f_bad, 1);
                } else {
                    pf_w8(bufaddr(f_seen), 512, x, 1);
                    if v3t_sfind(f_ap(ai), f_sp(sj)) != e || v3t_r(v3t_s(e), V3T_SE, 24) != v3t_afind(f_ap(ai)) {
                        f_bad = wadd(f_bad, 1);
                    }
                    v3t_sget(e, bufaddr(f_w));
                    f_store_s(ai, sj);
                    if pf_cmp(bufaddr(f_w), bufaddr(f_v)) == 0 {
                        f_bad = wadd(f_bad, 1);
                    }
                }
            }
        }
        i = i + 1;
    }
    if m != v3t_stat(1) {
        f_bad = wadd(f_bad, 1);
    }
    return wadd(n, m);
}

// A sum over every index cell (a change anywhere moves it).
fn f_cells() -> u64 {
    let h = 0;
    let i = 0;
    while i < v3t_acap && i < 33554432 fuel 33554432 {
        h = f_mix(wadd(h, v3t_r(v3t_aixc(i), 8, 0)));
        i = i + 1;
    }
    i = 0;
    while i < v3t_scap && i < 268435456 fuel 268435456 {
        h = f_mix(wadd(h, v3t_r(v3t_sixc(i), 8, 0)));
        i = i + 1;
    }
    return wadd(h, wadd(wmul(v3t_stat(0), 3), wadd(wmul(v3t_stat(1), 5), wadd(wmul(v3t_ahw, 7), wmul(v3t_shw, 11)))));
}

// The owner's work: n random reads (fills on misses), an eviction with tiny
// budgets every 64, until the word at sh + 16 is set (n 0: no bound but
// FCAP).
@span(sh, 4096) fn f_owner(sh: u64, n: u64) -> u64 {
    let k = 0;
    while k < FCAP fuel FCAP {
        if n != 0 && k >= n {
            return k;
        }
        if n == 0 && pf_r64(sh, 4096, 16) != 0 {
            return k;
        }
        let i = f_below(FA);
        let sl = 0;
        if f_below(3) != 0 {
            sl = 1 + f_below(FS);
        }
        if f_get(i, sl) != 1 {
            f_bad = wadd(f_bad, 1);
        }
        if k % 64 == 63 {
            v3t_evict(v3t_own(0), f_below(6), f_below(40));
        }
        k = k + 1;
    }
    return k;
}

// --- the child ------------------------------------------------------------------

// The child's call (MODE 2-5), with the token it makes after its fork.
@span(sh, 4096) fn f_child(sh: u64, mode: u64) -> u64 {
    pf_w64(sh, 4096, 0, 1);
    if mode == 2 {
        // the alien key misses: the owner's path fills it
        f_acct(FA);
    } else if mode == 3 {
        let o = v3t_own(3);
        f_store_a(0);
        v3t_afill(o, f_ap(FA), 1, 5, bufaddr(f_z), bufaddr(f_z), bufaddr(f_z), 1);
    } else if mode == 4 {
        let o = v3t_own(4);
        let a = v3t_afind(f_ap(0));
        v3t_sfill(o, a, f_ap(0), f_sp(FS), bufaddr(f_z));
    } else if mode == 5 {
        let o = v3t_own(5);
        let a = v3t_afind(f_ap(0));
        v3t_sfill_h(o, a, f_ap(0), f_sp(FS), bufaddr(f_z), bufaddr(f_z));
    } else if mode == 7 {
        v3t_evict(v3t_own(7), 0, 0);
    } else {
        v3t_begin();
        let o = v3t_own(8);
        v3t_aput(o, v3t_afind(f_ap(0)), 1, 9, bufaddr(f_z), bufaddr(f_z), bufaddr(f_z));
    }
    pf_w64(sh, 4096, 8, 1);
    return 0;
}

// Mode 1: FO reads as the forked reader; their misses count at sh + 24,
// a value not the store's at sh + 32.
@span(sh, 4096) fn f_reader(sh: u64) -> u64 {
    v3t_rdhold_set();
    pf_w64(sh, 4096, 0, 1);
    let k = 0;
    while k < FO fuel FO {
        let i = f_below(FA);
        let sl = 0;
        if f_below(3) != 0 {
            sl = 1 + f_below(FS);
        }
        if f_get(i, sl) != 1 {
            pf_w64(sh, 4096, 32, wadd(pf_r64(sh, 4096, 32), 1));
        }
        k = k + 1;
    }
    pf_w64(sh, 4096, 24, k);
    pf_w64(sh, 4096, 56, f_nh);
    pf_w64(sh, 4096, 64, f_nm);
    pf_w64(sh, 4096, 72, f_nt);
    pf_w64(sh, 4096, 8, 1);
    return 0;
}

// Mode 6: the reader forks; its child says whether it holds the reader
// slot (sh + 48) and reads; the reader puts that child's status at sh + 40.
@span(sh, 4096) fn f_reader2(sh: u64) -> u64 {
    v3t_rdhold_set();
    f_get(0, 1);
    pf_w64(sh, 4096, 0, 1);
    flush();
    let pid = r3s_fork();
    if pid == 0 {
        pf_w64(sh, 4096, 48, 1 + v3t_rdheld());
        f_get(1, 0);
        pf_w64(sh, 4096, 8, 1);
        r3s_exit(0);
    }
    if pid > 18446744073709547520 {
        r3s_exit(3);
    }
    pf_w64(sh, 4096, 40, f_reap(pid));
    return 0;
}

// The child forked; in mode 1 the owner works while it reads. Its status.
@span(sh, 4096) fn f_fork_child(sh: u64, mode: u64) -> u64 {
    flush();
    let pid = r3s_fork();
    if pid == 0 {
        f_rng = wadd(f_rng, 0x5851F42D4C957F2D);
        if mode == 1 {
            f_reader(sh);
        } else if mode == 6 {
            f_reader2(sh);
        } else {
            f_child(sh, mode);
        }
        r3s_exit(0);
    }
    if pid > 18446744073709547520 {
        return 512;
    }
    if mode == 1 {
        // until the reader is done (it sets sh + 8 after its reads)
        let k = 0;
        while k < FCAP fuel FCAP {
            if pf_r64(sh, 4096, 8) != 0 {
                break;
            }
            f_owner(sh, 64);
            k = k + 64;
        }
    }
    return f_reap(pid);
}

@total fn f_say(k: u64, v: u64) -> u64 {
    put(' ');
    if k == 0 {
        put('s'); put('e'); put('e'); put('d');
    } else if k == 1 {
        put('m'); put('o'); put('d'); put('e');
    } else if k == 2 {
        put('s'); put('t'); put('a'); put('t'); put('u'); put('s');
    } else if k == 3 {
        put('r'); put('e'); put('a'); put('c'); put('h'); put('e'); put('d');
    } else if k == 4 {
        put('p'); put('a'); put('s'); put('t');
    } else if k == 5 {
        put('r'); put('e'); put('a'); put('d'); put('s');
    } else if k == 6 {
        put('b'); put('a'); put('d');
    } else {
        put('o'); put('k');
    }
    put('=');
    put_num(v);
    return 0;
}

fn main() -> u64 {
    f_seed = f_num(1, 1);
    let mode = f_num(2, 1);
    v3t_init(1);
    if f_seed % 2 == 0 {
        v3t_acap = 16;
        v3t_amaxn = 12;
        v3t_scap = 512;
        v3t_smaxn = 384;
    }
    f_rng = wadd(wmul(f_seed, 2654435761), 777);
    let i = 0;
    while i <= FA fuel 13 {
        let a = f_ap(i);
        pf_w64(a, 20, 0, f_word(i, 99, 7));
        pf_w64(a, 20, 8, f_word(i, 99, 8));
        i = i + 1;
    }
    i = 0;
    while i <= FS fuel 25 {
        let p = f_sp(i);
        if i < 12 {
            pf_w8(p, 32, 31, i);
        } else {
            pf_w64(p, 32, 0, f_word(99, i, 9));
            pf_w64(p, 32, 24, f_word(99, i, 10));
        }
        i = i + 1;
    }
    let sh = r3s_shm(4096);
    let ok = 1;
    // a few keys resident before the fork (account 0 with a slot)
    f_owner(sh, 200);
    f_get(0, 1);
    f_check();
    let before = f_cells();
    let st = 0;
    if mode != 0 {
        v3t_slow = 64;
        st = f_fork_child(sh, mode);
        v3t_slow = 0;
    }
    let reached = pf_r64(sh, 4096, 0);
    let past = pf_r64(sh, 4096, 8);
    let reads = pf_r64(sh, 4096, 24);
    if (mode >= 2 && mode <= 5) || mode == 7 || mode == 8 {
        if st != 92 || reached != 1 || past != 0 || f_cells() != before {
            ok = 0;
        }
    }
    // no version of account 0 (the owner opened no block; mode 8's child
    // wrote it)
    let a0 = v3t_afind(f_ap(0));
    if a0 != 0 && v3t_r(v3t_a(a0), V3T_AE, 8) != 0 {
        ok = 0;
    }
    if mode == 8 && a0 == 0 {
        ok = 0;
    }
    // the reader met resident values and misses both
    if mode == 1 && (st != 0 || reads != FO || pf_r64(sh, 4096, 32) != 0 || pf_r64(sh, 4096, 56) == 0 || pf_r64(sh, 4096, 64) == 0) {
        ok = 0;
    }
    if mode == 6 && (st != 0 || reached != 1 || past != 0 || pf_r64(sh, 4096, 40) != 92 || pf_r64(sh, 4096, 48) != 1 || f_cells() != before) {
        ok = 0;
    }
    if mode > 8 {
        ok = 0;
    }
    f_check();
    // the owner goes on: its own fills and evictions, the table whole
    f_owner(sh, 5000);
    let cells = f_check();
    if v3t_afind(f_ap(FA)) != 0 {
        f_bad = wadd(f_bad, 1);
    }
    if f_bad != 0 {
        ok = 0;
    }
    flush();
    if past != 0 && mode >= 2 {
        let k = 0;
        while k < 48 fuel 48 {
            let c = f_m_bad[k];
            if c == 0 {
                break;
            }
            put(c);
            k = k + 1;
        }
        put(10);
    }
    put('v'); put('3'); put('_'); put('r'); put('t'); put('_'); put('f'); put('o'); put('r'); put('k');
    f_say(0, f_seed);
    f_say(1, mode);
    f_say(2, st);
    f_say(3, reached);
    f_say(4, past);
    f_say(5, reads);
    f_say(6, f_bad);
    put(' '); put('c'); put('e'); put('l'); put('l'); put('s'); put('=');
    put_num(cells);
    put(' '); put('h'); put('i'); put('t'); put('s'); put('=');
    put_num(pf_r64(sh, 4096, 56));
    put(' '); put('m'); put('i'); put('s'); put('s'); put('e'); put('s'); put('=');
    put_num(pf_r64(sh, 4096, 64));
    put(' '); put('a'); put('g'); put('a'); put('i'); put('n'); put('=');
    put_num(pf_r64(sh, 4096, 72));
    f_say(7, ok);
    put(10);
    flush();
    if ok == 0 {
        return 1;
    }
    return 0;
}
