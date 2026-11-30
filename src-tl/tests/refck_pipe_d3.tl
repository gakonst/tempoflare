// refck_pipe_d3.tl: src-tl/tests/refck_pipe.tl's store side for
// STATE_FILES=disk3: node/state_disk3.tl with its pipelined store
// interface (node/state_disk3_pipe.tl: a deferred block's root closed in
// r3 with the block open, collected at pp_st_attach, the slot kept as v2's
// next layer) over a fresh datadir v2 in /dev/shm (else /tmp), made and
// removed by the run. The knobs are read from the environment at the
// store's open, so the run executes itself again with them (rk_mode_env):
// TL_PIPE=1, TL_D3_R3=1, TL_D3_R3_W=<workers> (0: r3 inline),
// TL_D3_R3_WARM=0, for canaries 1 and 2 TL_D3P_CANARY, and with an
// epoch argument TL_D3_R3_EPOCH.
// What node/state_disk3.tl needs that this build does not link:
// tests/node/state_disk/build.sh's stubs.

fn sf_exec_full() -> u64 { return 0; }
var if_nohist: u64;
var if_root_here: u64;
var if_par_veto: u64;
fn imp_env(key: u64, klen: u64, def: u64) -> u64 { return def; }
@span(a, n, b, n) @pre(n <= 512) fn st_eq(a: u64, b: u64, n: u64) -> u64 { return mem_eq(a, b, n); }
@span(p, 32) fn st_zero32(p: u64) -> u64 { store64(p, 0); store64(p + 8, 0); store64(p + 16, 0); store64(p + 24, 0); return 0; }

var rkd_mark: [u8; 16] = "REFCK_PIPE_X=";
var rkd_exe: [u8; 16] = "/proc/self/exe";
var rkd_shm: [u8; 16] = "/dev/shm";
var rkd_env: [u8; 512];
var rkd_envp: [u8; 128];
var rkd_av: [u8; 256];
var rkd_path: [u8; 4096];
var rkd_wal: [u8; 4096];
var rkd_z: [u8; 32];
var rkd_dst: [u8; 256];
var rkd_lr: [u8; 32];
var rkd_made: u64;
var rkd_hnum: [u64; 256];          // finalized blocks' numbers + 1 by number % 256
var rkd_hroot: [u8; 8192];         // and their reference roots
var rkd_txt: [u8; 256] = "TL_PIPE=1|TL_D3_R3=1|TL_D3_R3_WARM=0|REFCK_PIPE_X=1|TL_D3_R3_W=|TL_D3P_CANARY=|/refck_pipe_|.v2|/tmp|.wal|refck_pipe_d3: no store|TL_D3_R3_EPOCH=|";

// Segment id of rkd_txt appended at p: the new end.
@trusted("test driver: writes at most 64 bytes at p, inside the caller's buffer") fn rkd_cat(p: u64, id: u64) -> u64 {
    let seg = 0;
    let i = 0;
    let q = p;
    while i < 256 fuel 256 {
        let c = rkd_txt[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            seg = seg + 1;
            if seg > id {
                break;
            }
        } else if seg == id {
            store8(q, c);
            q = q + 1;
        }
        i = i + 1;
    }
    return q;
}

@trusted("test driver: writes at most 20 digits at p") fn rkd_num(p: u64, v: u64) -> u64 {
    let d = 1;
    while d <= v / 10 fuel 20 {
        d = d * 10;
    }
    let q = p;
    let x = v;
    while d > 0 fuel 20 {
        store8(q, '0' + (x / d) % 10);
        q = q + 1;
        d = d / 10;
    }
    return q;
}

// Executes itself again with the store's knobs in the environment (once:
// REFCK_PIPE_X=1 marks the second run).
@trusted("raw syscall: execve(2) of /proc/self/exe with argv copies (sys_argv) and an envp of NUL-terminated strings in its own buffers, both 0-terminated arrays") fn rk_mode_env(workers: u64, canary: u64) -> u64 {
    if d3_env_num(bufaddr(rkd_mark), 13, 0, 0) == 1 {
        return 0;
    }
    let e = bufaddr(rkd_env);
    let ep = bufaddr(rkd_envp);
    let n = 0;
    let id = 0;
    while id < 6 fuel 6 {
        if id < 5 || canary == 1 || canary == 2 {
            store64(ep + 8 * n, e);
            n = n + 1;
            e = rkd_cat(e, id);
            if id == 4 {
                e = rkd_num(e, workers);
            } else if id == 5 {
                e = rkd_num(e, canary);
            }
            store8(e, 0);
            e = e + 1;
        }
        id = id + 1;
    }
    if rk_epoch > 0 {
        store64(ep + 8 * n, e);
        n = n + 1;
        e = rkd_cat(e, 11);
        e = rkd_num(e, rk_epoch);
        store8(e, 0);
        e = e + 1;
    }
    store64(ep + 8 * n, 0);
    let av = bufaddr(rkd_av);
    let i = 0;
    while i < argc() && i < 30 fuel 30 {
        store64(av + 8 * i, sys_argv(i));
        i = i + 1;
    }
    store64(av + 8 * i, 0);
    syscall6(59, bufaddr(rkd_exe), av, ep, 0, 0, 0);
    exit(3);
    return 0;
}

// A fresh datadir v2 (slot preimages kept), opened as the node's F line.
@trusted("raw syscall: access(2) of /dev/shm; the datadir path built in its own 4096-byte rkd_path") fn rk_mode_setup(workers: u64, canary: u64) -> u64 {
    let p = bufaddr(rkd_path);
    let q = p;
    if syscall6(21, bufaddr(rkd_shm), 0, 0, 0, 0, 0) == 0 {
        let i = 0;
        while i < 8 fuel 8 {
            store8(q, rkd_shm[i]);
            q = q + 1;
            i = i + 1;
        }
    } else {
        q = rkd_cat(q, 8);
    }
    q = rkd_cat(q, 6);
    q = rkd_num(q, d3_getpid());
    q = rkd_cat(q, 7);
    store8(q, 0);
    let w = bufaddr(rkd_wal);
    let i = 0;
    while i < 4000 && load8(p + i) != 0 fuel 4000 {
        store8(w + i, load8(p + i));
        i = i + 1;
    }
    let we = rkd_cat(w + i, 9);
    store8(we, 0);
    syscall6(87, p, 0, 0, 0, 0, 0);
    syscall6(87, w, 0, 0, 0, 0, 0);
    // a WAL ring of 8 MiB, not v2's 1 GiB (the store's open keeps the
    // size the file has)
    v2w_config(0, 0, 8388608);
    if v2w_create(p, 1) != 0 {
        rkd_fail();
    }
    v2w_close();
    rkd_made = 1;
    if prestate_load_file(p) != 0 {
        rkd_fail();
    }
    prestate_reset();
    ovl_head(bufaddr(rkd_z));
    return 0;
}

@trusted("test driver: writes the message into its own 512-byte rkd_env") fn rkd_fail() -> ! {
    let e = rkd_cat(bufaddr(rkd_env), 10);
    store8(e, 0);
    let i = 0;
    while i < 64 && rkd_env[i] != 0 fuel 64 {
        put(rkd_env[i]);
        i = i + 1;
    }
    put(10);
    flush();
    rk_cleanup();
    exit(3);
    return 0;
}

fn rk_head_num() -> u64 { return 0; }

// The store's own root (v2's, given at each finalization), which the
// head's state_root must equal too.
@span(out32, 32) fn rk_head_root(out32: u64) -> u64 {
    ovl_home();
    state_root(bufaddr(rkd_lr));
    d3_store_root(out32);
    if rk_eq32(out32, bufaddr(rkd_lr)) == 0 {
        rk_fail_root(11, rk_num[RK_HEAD], bufaddr(rkd_lr), out32);
    }
    return 0;
}

// The reference cell of block number bn on the current chain (the head
// or a sealed block), RK_NONE when none.
@trusted("test driver: cell indexes below RK_B + 1") fn rkd_cell_of(bn: u64) -> u64 {
    if rk_num[RK_HEAD] == bn {
        return RK_HEAD;
    }
    let i = 0;
    while i < rk_qn fuel 64 {
        let b = rk_qat(i);
        if rk_num[b] == bn {
            return b;
        }
        i = i + 1;
    }
    return RK_NONE;
}

// The store's staged state: every v2 layer's root that of its block (the
// head and the sealed blocks, or a finalized block below the head), and
// the values v2 answers (its newest layer's, else its pages') the map of
// the newest layer's block.
@trusted("test driver: cell indexes below RK_B + 1; v2's reads into its own buffers") fn ppk_store_abs(num: u64) -> u64 {
    // the head's root by its number, for the layers below it later
    let hn = rk_num[RK_HEAD];
    rkd_hnum[hn % 256] = wadd(hn, 1);
    rk_cp32(bufaddr(rkd_hroot) + 32 * (hn % 256), rk_rootp(RK_HEAD));
    let n = v2l_count();
    let l = 0;
    while l < n && l < 4096 fuel 4096 {
        let bn = v2l_block(l);
        v2l_root(l, bufaddr(rkd_lr));
        let c = rkd_cell_of(bn);
        let want = 0;
        if c != RK_NONE {
            want = rk_rootp(c);
        } else if rkd_hnum[bn % 256] == wadd(bn, 1) && bn < hn {
            want = bufaddr(rkd_hroot) + 32 * (bn % 256);
        } else {
            rk_fail_kv(13, num, l, bn, hn);
        }
        if rk_eq32(bufaddr(rkd_lr), want) == 0 {
            rk_fail_root(13, bn, bufaddr(rkd_lr), want);
        }
        l = l + 1;
    }
    let top = hn;
    if n > 0 {
        top = v2l_block(n - 1);
    }
    let c = rkd_cell_of(top);
    if c == RK_NONE {
        rk_fail_kv(13, num, n, top, hn);
    }
    let m = rk_map(c);
    let a = 0;
    while a < RK_NA fuel 2 {
        let ad = rk_ad(a);
        let non = load64(m + 8 * (4 * a));
        let bal = load64(m + 8 * (4 * a + 1));
        let d = bufaddr(rkd_dst);
        rk_zero_n(d, 136);
        let f = v2_account(ad, d);
        let gn = 0;
        let gb = 0;
        if f == 1 {
            gn = load64(d);
            gb = rk_unbe(d + 8);
        }
        if gn != non {
            rk_fail_kv(14, top, 4 * a, gn, non);
        }
        if gb != bal {
            rk_fail_kv(14, top, 4 * a + 1, gb, bal);
        }
        let s = 0;
        while s < RK_NS fuel 2 {
            let v = load64(m + 8 * (4 * a + 2 + s));
            v2_slot(rk_ad(a), rk_sl(s), bufaddr(rkd_lr));
            let g = rk_unbe(bufaddr(rkd_lr));
            if g != v {
                rk_fail_kv(14, top, 4 * a + 2 + s, g, v);
            }
            s = s + 1;
        }
        a = a + 1;
    }
    return 0;
}

// The datadir removed.
@trusted("raw syscalls: unlink(2) of the paths in its own buffers") fn rk_cleanup() -> u64 {
    if rkd_made == 1 {
        syscall6(87, bufaddr(rkd_path), 0, 0, 0, 0, 0);
        syscall6(87, bufaddr(rkd_wal), 0, 0, 0, 0, 0);
    }
    return 0;
}

// Canary 2 is the store's own (TL_D3P_CANARY=2).
fn rk_attach_canary(r: u64) -> u64 { return 0; }
