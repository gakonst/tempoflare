// r3_fork.tl: r3's one producer (store/r3.tl r3_prod): a forked child of
// the process that started r3 halts at its first publish, before it writes
// a ring record or a head, and the producer's state is untouched.
//
//   r3_fork R MODE
//
// R workers (0: inline). Block 1 (accounts and slots) is closed and rooted;
// then a child is forked that makes its own token (r3_prod, after the fork)
// and calls MODE's entry: 1 r3_slot, 2 r3_acct, 3 r3_delacct, 4 r3_close,
// 5 r3_stop, 6 r3_kill_all, 7 r3_wsr (0: no child). In mode 7 the first run
// writes its slots through a write set (r3_ws_attach before the start, one
// WSR a block; an attach after the start must be refused) and the run
// after the restart writes them as SLOT records, so block 2's two roots
// also say a WSR roots as r3_slot does; the restart must clear the
// workers' write-set marks (r3_ws_done of a new range is 0 until done). It must halt in r3_prod (exit
// 100, "r3: a publish outside the producer"); a word in shared memory says
// whether it got there and whether it got past. Then the parent writes
// block 2 and roots it, stops r3 (after which it is not the producer
// either, with workers: an inline r3's stop and restart change nothing), restarts it (r3_respawn) and writes both blocks again without a
// child: block 2's two roots must be the same. Prints "r3_fork R= mode=
// reached= past= roots= ok=" and exits 1 unless ok ("FAIL: a forked child
// published" when the child got past).
//
// Modes 8 and 9 (R > 0; docs/engine/r3_bound.md): no publishing child;
// after the stop the parent resets the rings (r3_rings_reset) and another
// forked process (a stager) forks the new workers (r3_fork_workers), which
// root both blocks again: block 2's root must be the first run's. Mode 8
// makes a page the workers never touch read-only in them; mode 9 (a
// canary) makes r3's own shared map read-only, so every worker faults at
// its first write and the parent must stop on the dead workers (an error
// or a halt) instead of waiting: it must fail.

var f_arg: [u8; 32];
var f_a: [u8; 32];
var f_s: [u8; 32];
var f_v: [u8; 32];
var f_z: [u8; 32];
var f_ch: [u8; 32];
var f_root: [u8; 32];
var f_r2: [u8; 32];
var f_m_bad: [u8; 40] = "r3_fork: FAIL: a forked child published";
var f_wsm: u64;            // 1: slots go through the write set (mode 7's first run)
var f_wh: u64;             // the write set's head
var f_ro: [u8; 512];       // r3_fork_workers' read-only regions (modes 8, 9)
const F_WCAP = 4096;
const F_KCAP = 1024;

// Slot j of account i (keys at f_a, f_s, the value at f_v) into the write
// set: kid (i * 4 + j + 1) * 16 + the slot's first nibble, its key-table
// row, then the entry.
fn f_ws_put(i: u64, j: u64) -> u64 {
    let kid = (((i & 7) * 4 + (j & 3) + 1) << 4) | (f_s[0] >> 4);
    let ke = r3_kte(kid);
    rlp_copy_from(ke, 128, 0, bufaddr(f_a), 32, 0, 32);
    rlp_copy_from(ke, 128, 32, bufaddr(f_s), 32, 0, 32);
    let e = r3_wse(f_wh);
    pf_w64(e, 40, 0, kid);
    rlp_copy_from(e, 40, 8, bufaddr(f_v), 32, 0, 32);
    f_wh = wadd(f_wh, 1);
    return 0;
}

@trusted("the argv intrinsic: at most 28 bytes of argument i into the 32-byte f_arg; its length") fn f_argv(i: u64) -> u64 {
    return argv(i, f_arg, 0, 28);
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

// Key i (account or slot) into the 32-byte buffer at p: keccak of i.
@span(p, 32) fn f_key(p: u64, i: u64) -> u64 {
    pf_zero(p, 32);
    pf_w64(p, 32, 0, i + 1);
    st_keccak256(p, 32, p);
    return 0;
}

// Block b's writes: 8 accounts, each with 4 slots (block 2 rewrites some
// and deletes one account).
fn f_block(b: u64) -> u64 {
    let p = r3_prod(1);
    let w0 = f_wh;
    let i = 0;
    while i < 8 fuel 8 {
        f_key(bufaddr(f_a), i);
        pf_zero(bufaddr(f_v), 32);
        f_v[31] = (b * 16 + i + 1) & 255;
        if b == 2 && i == 3 {
            r3_delacct(p, bufaddr(f_a));
        } else {
            r3_acct(p, bufaddr(f_a), b + i, bufaddr(f_v), bufaddr(f_ch), bufaddr(f_z));
            let j = 0;
            while j < 4 fuel 4 {
                if b == 1 || j < 2 {
                    f_key(bufaddr(f_s), 100 + j);
                    f_v[30] = (j + 1) & 255;
                    if f_wsm == 1 {
                        f_ws_put(i, j);
                    } else {
                        r3_slot(p, bufaddr(f_a), bufaddr(f_s), bufaddr(f_v));
                    }
                }
                j = j + 1;
            }
        }
        i = i + 1;
    }
    if f_wsm == 1 {
        r3_wsr(p, w0, wsub(f_wh, w0));
    }
    r3_close(p, b);
    return 0;
}

// The child's publish (MODE), with the token it makes after its fork.
fn f_child(mode: u64) -> u64 {
    let p = r3_prod(2);
    f_key(bufaddr(f_a), 5);
    f_key(bufaddr(f_s), 100);
    pf_zero(bufaddr(f_v), 32);
    f_v[31] = 99;
    if mode == 1 {
        r3_slot(p, bufaddr(f_a), bufaddr(f_s), bufaddr(f_v));
    } else if mode == 2 {
        r3_acct(p, bufaddr(f_a), 77, bufaddr(f_v), bufaddr(f_ch), bufaddr(f_z));
    } else if mode == 3 {
        r3_delacct(p, bufaddr(f_a));
    } else if mode == 4 {
        r3_close(p, 2);
    } else if mode == 5 {
        r3_stop(p);
    } else if mode == 7 {
        r3_wsr(p, 0, 1);
    } else {
        r3_kill_all(p);
    }
    return 0;
}

// The child forked: it says it got to its publish (word 0) and past it
// (word 1) in the shared page at sh; the parent reaps it.
@span(sh, 4096) fn f_fork_child(sh: u64, mode: u64) -> u64 {
    let pid = r3s_fork();
    if pid == 0 {
        pf_w64(sh, 4096, 0, 1);
        f_child(mode);
        pf_w64(sh, 4096, 8, 1);
        r3s_exit(0);
    }
    if pid > 18446744073709547520 {
        return 1;
    }
    r3s_reap(pid, 0);
    return 0;
}

// The stager (modes 8, 9): a child forks r workers over r3's mapping, the
// region at a (n bytes) read-only in them, then reaps them until all are
// gone (they leave on the parent's stop, or die) and exits. Its pid, or
// 0 when the fork failed.
fn f_stager(r: u64, a: u64, n: u64) -> u64 {
    let pid = r3s_fork();
    if pid == 0 {
        pf_w64(bufaddr(f_ro), 512, 0, a);
        pf_w64(bufaddr(f_ro), 512, 8, n);
        if r3_fork_workers(r, 0, bufaddr(f_ro), 1) != 0 {
            r3s_exit(3);
        }
        let k = 0;
        while r3_reap_forked() > 0 && k < 600000 fuel 600000 {
            r3s_wait(bufaddr(f_ro) + 504, 0, 1000000);
            k = k + 1;
        }
        r3s_exit(0);
    }
    if pid > 18446744073709547520 {
        return 0;
    }
    return pid;
}

fn f_start(r: u64, first: u64) -> u64 {
    let inl = 0;
    let n = r;
    if r == 0 {
        inl = 1;
        n = 1;
    }
    if first == 1 {
        return r3_start(n, inl, 0);
    }
    return r3_respawn(n, inl, 0);
}

@total fn f_say(k: u64, v: u64) -> u64 {
    put(' ');
    if k == 0 {
        put('R');
    } else if k == 1 {
        put('m'); put('o'); put('d'); put('e');
    } else if k == 2 {
        put('r'); put('e'); put('a'); put('c'); put('h'); put('e'); put('d');
    } else if k == 3 {
        put('p'); put('a'); put('s'); put('t');
    } else if k == 4 {
        put('r'); put('o'); put('o'); put('t'); put('s');
    } else {
        put('o'); put('k');
    }
    put('=');
    put_num(v);
    return 0;
}

fn main() -> u64 {
    let r = f_num(1, 2);
    let mode = f_num(2, 1);
    if mode == 10 {
        return w_main();
    }
    if mode == 11 {
        return x_main(r, f_num(3, 0));
    }
    if r > 16 {
        r = 16;
    }
    keccak_use_jit();
    f_key(bufaddr(f_ch), 1000);
    let sh = r3s_shm(4096);
    let ok = 1;
    if mode == 7 {
        if r3_ws_attach(r3s_shm(40 * F_WCAP), F_WCAP, r3s_shm(128 * F_KCAP), F_KCAP) != 0 {
            ok = 0;
        }
        f_wsm = 1;
    }
    if f_start(r, 1) != 0 {
        return pf_halt(81);
    }
    if mode == 7 && r3_ws_attach(r3s_shm(40 * F_WCAP), F_WCAP, r3s_shm(128 * F_KCAP), F_KCAP) != 1 {
        ok = 0;
    }
    if r3_isprod() != 1 {
        ok = 0;
    }
    f_block(1);
    if r3_root(1, bufaddr(f_root)) != 0 {
        ok = 0;
    }
    let refork = 0;
    if mode >= 8 && r > 0 {
        refork = 1;
    }
    if mode != 0 && mode < 8 && f_fork_child(sh, mode) != 0 {
        ok = 0;
    }
    let reached = pf_r64(sh, 4096, 0);
    let past = pf_r64(sh, 4096, 8);
    f_block(2);
    let e1 = r3_root(2, bufaddr(f_root));
    if f_wsm == 1 && r3_ws_done(f_wh) != 1 {
        ok = 0;
    }
    f_wsm = 0;
    r3_stop(r3_prod(3));
    if r > 0 && r3_isprod() != 0 {
        ok = 0;
    }
    // again without the child: the same root of block 2 (modes 8, 9:
    // from workers another process forks)
    let spid = 0;
    if refork == 1 {
        if r3_rings_reset(r, 0) != 0 {
            return pf_halt(83);
        }
        if mode == 8 {
            spid = f_stager(r, r3s_shm(4096), 4096);
        } else {
            spid = f_stager(r, r3_sh(), R3_SHB);
        }
        if spid == 0 {
            return pf_halt(84);
        }
    } else if f_start(r, 0) != 0 {
        return pf_halt(82);
    }
    if r3_isprod() != 1 {
        ok = 0;
    }
    // the restart cleared every worker's write-set mark: no range of the
    // new workers counts as done before they finish it (an inline r3's
    // stop and restart change nothing)
    if mode == 7 && r > 0 && r3_ws_done(1) != 0 {
        ok = 0;
    }
    f_block(1);
    f_block(2);
    let e2 = r3_root(2, bufaddr(f_r2));
    r3_stop(r3_prod(4));
    if spid != 0 && r3s_reap(spid, 0) != spid {
        ok = 0;
    }
    let same = 0;
    if e1 == 0 && e2 == 0 && pf_cmp(bufaddr(f_root), bufaddr(f_r2)) == 1 {
        same = 1;
    }
    if mode != 0 && mode < 8 && (reached != 1 || past != 0) {
        ok = 0;
    }
    if same == 0 {
        ok = 0;
    }
    flush();
    if past != 0 {
        let i = 0;
        while i < 40 fuel 40 {
            let c = f_m_bad[i];
            if c == 0 {
                break;
            }
            put(c);
            i = i + 1;
        }
        put(10);
    }
    put('r'); put('3'); put('_'); put('f'); put('o'); put('r'); put('k');
    f_say(0, r);
    f_say(1, mode);
    f_say(2, reached);
    f_say(3, past);
    f_say(4, same);
    f_say(5, ok);
    put(10);
    flush();
    if ok == 0 {
        return 1;
    }
    return 0;
}

// ---- mode 10: the 8-bit close number's wrap (r3_heat) ----
//
//   r3_fork R 10 GAP [CANARY]
//
// A leaf written twice in one close (hot) and next written GAP closes
// later must root as a fresh engine roots the same final state in one
// close; at GAP 256 the leaf header's 8-bit close number has come round.
// CANARY 22 (store/r3.tl) counts a leaf as hot from that number alone, as
// r3 did before R3_H_HL, and must fail at GAP 256. Prints "r3_wrap R= gap=
// same=" and exits 1 unless the roots agree.

var w_a: [u8; 32];
var w_b: [u8; 32];
var w_s: [u8; 32];
var w_v: [u8; 32];
var w_z: [u8; 32];
var w_ch: [u8; 32];
var w_r1: [u8; 32];
var w_r2: [u8; 32];

@span(p, 32) fn w_key(p: u64, i: u64) -> u64 {
    pf_zero(p, 32);
    pf_w64(p, 32, 0, wadd(i, 1));
    st_keccak256(p, 32, p);
    return 0;
}

// slot j of account a (0: A, 1: B) set to value v
fn w_slot(a: u64, j: u64, v: u64) -> u64 {
    let p = r3_prod(1);
    if a == 0 {
        w_key(bufaddr(w_a), 1);
    } else {
        w_key(bufaddr(w_a), 2);
    }
    w_key(bufaddr(w_s), wadd(1000, j));
    pf_zero(bufaddr(w_v), 32);
    pf_w64(bufaddr(w_v), 32, 24, bswap(v));
    r3_slot(p, bufaddr(w_a), bufaddr(w_s), bufaddr(w_v));
    return 0;
}

fn w_accts() -> u64 {
    let p = r3_prod(2);
    pf_zero(bufaddr(w_v), 32);
    w_v[31] = 9;
    w_key(bufaddr(w_a), 1);
    r3_acct(p, bufaddr(w_a), 1, bufaddr(w_v), bufaddr(w_ch), bufaddr(w_z));
    w_key(bufaddr(w_a), 2);
    r3_acct(p, bufaddr(w_a), 1, bufaddr(w_v), bufaddr(w_ch), bufaddr(w_z));
    return 0;
}

fn w_start(r: u64, first: u64) -> u64 {
    let inl = 0;
    let n = r;
    if r == 0 {
        inl = 1;
        n = 1;
    }
    if first == 1 {
        return r3_start(n, inl, 0);
    }
    return r3_respawn(n, inl, 0);
}

fn w_main() -> u64 {
    let r = f_num(1, 0);
    let gap = f_num(3, 256);
    if r > 16 {
        r = 16;
    }
    if gap > 2000 {
        gap = 2000;
    }
    keccak_use_jit();
    r3_config(f_num(4, 0), 0);
    w_key(bufaddr(w_ch), 777);
    if w_start(r, 1) != 0 {
        return 3;
    }
    // close 1: accounts, slot 0 of A written twice (hot), slot 1 of A once
    w_accts();
    w_slot(0, 0, 5);
    w_slot(0, 0, 6);
    w_slot(0, 1, 7);
    let bn = 1;
    r3_close(r3_prod(3), bn);
    if r3_root(bn, bufaddr(w_r1)) != 0 {
        return 4;
    }
    // closes 2 .. gap: another account's slots only
    let b = 1;
    while b < gap && b < 2000 fuel 2000 {
        bn = wadd(bn, 1);
        w_slot(1, b, wadd(b, 100));
        r3_close(r3_prod(4), bn);
        if r3_root(bn, bufaddr(w_r1)) != 0 {
            return 5;
        }
        b = b + 1;
    }
    // close gap + 1: slot 0 of A again, once
    bn = wadd(bn, 1);
    w_slot(0, 0, 8);
    r3_close(r3_prod(5), bn);
    if r3_root(bn, bufaddr(w_r1)) != 0 {
        return 6;
    }
    r3_stop(r3_prod(6));
    // the same final state in one close of a fresh engine
    if w_start(r, 0) != 0 {
        return 7;
    }
    w_accts();
    w_slot(0, 0, 8);
    w_slot(0, 1, 7);
    b = 1;
    while b < gap && b < 2000 fuel 2000 {
        w_slot(1, b, wadd(b, 100));
        b = b + 1;
    }
    r3_close(r3_prod(7), 1);
    if r3_root(1, bufaddr(w_r2)) != 0 {
        return 8;
    }
    r3_stop(r3_prod(8));
    let same = pf_cmp(bufaddr(w_r1), bufaddr(w_r2));
    put('r'); put('3'); put('_'); put('w'); put('r'); put('a'); put('p');
    put(' '); put('R'); put('='); put_num(r);
    put(' '); put('g'); put('a'); put('p'); put('='); put_num(gap);
    put(' '); put('s'); put('a'); put('m'); put('e'); put('=');
    if same == 1 {
        put('1');
    } else {
        put('0');
    }
    put(10);
    flush();
    if same != 1 {
        return 1;
    }
    return 0;
}

// ---- mode 11: reading a close's exports across close bn + 2 ----
//
//   r3_fork R 11 [CANARY]
//
// Block bn writes slots of X_NA accounts (storage-root records, and with
// the provider's bucket depth 1 bucket records); after its root a forked
// reader snapshots bn's records and keeps reading them (r3_sroot_n /
// r3_sroot_get, r3_bk_n / r3_bk_get) while the parent closes bn + 1 and
// bn + 2, whose workers rewrite bn's areas. Every read must give the
// snapshot's record, report the records gone, or halt (R3_HALT + 58: the
// area's tag changed during the read); a record that differs is a fail.
// CANARY 23 (store/r3.tl) rewrites the areas under the old tag and must
// fail. X_ROUNDS rounds. Prints "r3_window R= rounds= reads= halts= bad="
// and exits 1 on a bad read (or when no read happened).

const X_NA = 192;
const X_ROUNDS = 24;
var x_a: [u8; 32];
var x_s: [u8; 32];
var x_v: [u8; 32];
var x_z: [u8; 32];
var x_ch: [u8; 32];
var x_r: [u8; 32];
var x_o2: [u8; 32];
var x_r2: [u8; 32];
var x_snap: [u8; 65536];     // the storage-root records (72 bytes each)
var x_bks: [u8; 1212416];    // the bucket records (296 bytes each, 4096)
var x_rec: [u8; 296];

// Key (a, c) into the 32-byte buffer at p: keccak of the two words.
@span(p, 32) fn x_key(p: u64, a: u64, c: u64) -> u64 {
    pf_zero(p, 32);
    pf_w64(p, 32, 0, a);
    pf_w64(p, 32, 8, c);
    st_keccak256(p, 32, p);
    return 0;
}

// Block b: every account updated, two slots of each set to values of b.
fn x_block(b: u64) -> u64 {
    let p = r3_prod(11);
    pf_zero(bufaddr(x_v), 32);
    x_v[31] = 5;
    let i = 0;
    while i < X_NA fuel X_NA {
        x_key(bufaddr(x_a), 5000, i);
        r3_acct(p, bufaddr(x_a), b, bufaddr(x_v), bufaddr(x_ch), bufaddr(x_z));
        let j = 0;
        while j < 2 fuel 2 {
            x_key(bufaddr(x_s), b, j);
            pf_zero(bufaddr(x_v), 32);
            pf_w64(bufaddr(x_v), 32, 24, bswap(wadd(wmul(b, 1000), wadd(i, 1))));
            r3_slot(p, bufaddr(x_a), bufaddr(x_s), bufaddr(x_v));
            j = j + 1;
        }
        pf_zero(bufaddr(x_v), 32);
        x_v[31] = 5;
        i = i + 1;
    }
    r3_close(p, b);
    return 0;
}

// The reader: 0 when every read agreed or found the records gone, 1 on a
// record that differs from the snapshot (a halt exits 145 itself).
fn x_reader(bn: R3Close, sn: u64, bk: u64, sh: u64) -> u64 {
    let it = 0;
    let reads = 0;
    while it < 200000 fuel 200000 {
        it = it + 1;
        let n = r3_sroot_n(bn);
        let m = r3_bk_n(bn);
        if n == R3_SR_NONE && m == R3_SR_NONE {
            pf_w64(sh, 4096, 16, reads);
            return 0;
        }
        if n != R3_SR_NONE {
            let k = 0;
            while k < n && k < sn && k < 900 fuel 900 {
                let ex = r3_sroot_get(bn, k, bufaddr(x_o2), bufaddr(x_r2));
                let o = wmul(k, 72);
                if pf_cmp(bufaddr(x_o2), mpt_sl(bufaddr(x_snap), 65536, o, 32)) != 1 || pf_cmp(bufaddr(x_r2), mpt_sl(bufaddr(x_snap), 65536, wadd(o, 32), 32)) != 1 || ex != pf_r64(bufaddr(x_snap), 65536, wadd(o, 64)) {
                    return 1;
                }
                reads = wadd(reads, 1);
                k = k + 1;
            }
            if n != sn {
                return 1;
            }
        }
        if m != R3_SR_NONE {
            let q = 0;
            while q < m && q < bk && q < 4096 fuel 4096 {
                r3_bk_get(bn, q, bufaddr(x_rec));
                let i = 0;
                while i < 296 fuel 296 {
                    if x_rec[i] != load8(mpt_sl(bufaddr(x_bks), 1212416, wadd(wmul(q, 296), i), 1)) {
                        return 1;
                    }
                    i = i + 1;
                }
                reads = wadd(reads, 1);
                q = q + 1;
            }
            if m != bk {
                return 1;
            }
        }
        // a whole pass done: the parent may close bn + 1 and bn + 2 now
        pf_w64(sh, 4096, 16, reads);
        pf_w64(sh, 4096, 24, 1);
    }
    pf_w64(sh, 4096, 16, reads);
    return 0;
}

fn x_main(r: u64, can: u64) -> u64 {
    if r == 0 {
        r = 1;
    }
    keccak_use_jit();
    r3_config(can, 0);
    r3ns_depth = 1;
    x_key(bufaddr(x_ch), 4242, 0);
    if f_start(r, 1) != 0 {
        return 3;
    }
    let sh = r3s_shm(4096);
    let reads = 0;
    let halts = 0;
    let bad = 0;
    let bn = 1;
    let rd = 0;
    while rd < X_ROUNDS fuel 64 {
        x_block(bn);
        if r3_root(bn, bufaddr(x_r)) != 0 {
            return 4;
        }
        // the snapshot of bn's records
        let sn = r3_sroot_n(bn);
        let bk = r3_bk_n(bn);
        if sn == R3_SR_NONE || sn > 900 || bk == R3_SR_NONE || bk > 4096 {
            return 5;
        }
        let k = 0;
        while k < sn && k < 900 fuel 900 {
            let o = wmul(k, 72);
            let ex = r3_sroot_get(bn, k, mpt_sl(bufaddr(x_snap), 65536, o, 32), mpt_sl(bufaddr(x_snap), 65536, wadd(o, 32), 32));
            pf_w64(bufaddr(x_snap), 65536, wadd(o, 64), ex);
            k = k + 1;
        }
        let q = 0;
        while q < bk && q < 4096 fuel 4096 {
            r3_bk_get(bn, q, mpt_sl(bufaddr(x_bks), 1212416, wmul(q, 296), 296));
            q = q + 1;
        }
        pf_w64(sh, 4096, 16, 0);
        pf_w64(sh, 4096, 24, 0);
        let pid = r3s_fork();
        if pid == 0 {
            r3s_exit(x_reader(bn, sn, bk, sh));
        }
        if pid > 18446744073709547520 {
            return 6;
        }
        // bn + 1 and bn + 2 closed while the reader reads bn's areas (once
        // it has read them whole once)
        let wt = 0;
        while pf_r64(sh, 4096, 24) == 0 && wt < 100000 fuel 100000 {
            r3s_wait(sh + 24, 0, 100000);
            wt = wt + 1;
        }
        x_block(wadd(bn, 1));
        x_block(wadd(bn, 2));
        if r3_root(wadd(bn, 2), bufaddr(x_r)) != 0 {
            return 7;
        }
        r3s_reap(pid, 0);
        let st = r3s_wstatus();
        reads = wadd(reads, pf_r64(sh, 4096, 16));
        if (st & 127) == 0 && ((st >> 8) & 255) == 145 {
            halts = wadd(halts, 1);
        } else if st != 0 {
            bad = wadd(bad, 1);
        }
        bn = wadd(bn, 3);
        rd = rd + 1;
    }
    r3_stop(r3_prod(12));
    put('r'); put('3'); put('_'); put('w'); put('i'); put('n'); put('d'); put('o'); put('w');
    put(' '); put('R'); put('='); put_num(r);
    put(' '); put('r'); put('o'); put('u'); put('n'); put('d'); put('s'); put('='); put_num(X_ROUNDS);
    put(' '); put('r'); put('e'); put('a'); put('d'); put('s'); put('='); put_num(reads);
    put(' '); put('h'); put('a'); put('l'); put('t'); put('s'); put('='); put_num(halts);
    put(' '); put('b'); put('a'); put('d'); put('='); put_num(bad);
    put(10);
    flush();
    if bad != 0 || reads == 0 {
        return 1;
    }
    return 0;
}
