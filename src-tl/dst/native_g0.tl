// The DST's native side over gen0 (src-tl/gen0.tl), the backend whose
// modules the node links: load_gen runs gen0 on the parsed program in this
// process (as the gen0 driver does, without its check) and hands the module
// to scripts/dst-host.sh, which builds it into a module host
// (dst/g0host.tl) and runs that on a pair of pipes. tl0c emits a static ELF
// at fixed addresses, so the module cannot be loaded into the DST's own
// process as gen.tl's JIT pages were (dst/native.tl). native_run(op) sends
// the cells the DST wrote itself since the last call (dst/store.tl's
// dirty list), then the op and its arguments; the host runs the module and
// answers with the outcome and every cell the op wrote, which go into
// dst/store.tl's store, where the DST compares them with the interpreter.
// The module's outcome is 0, the 1-based error of errs.tl's table (as gen0
// numbers it), or LR_FAULT, which no error index equals. A walk the host
// ended where interp.tl reverts it (DN_WALK + its statement, g0host.tl's
// GH_WALK) reverts with the walk's token, as interp.tl names that revert:
// the token joins the error table at its first such revert (dn_walk_e).
// Needs rt.tl, sys.tl, u256.tl, parse.tl, errs.tl, gen0.tl and
// dst/store.tl; runs from the repository root (scripts/dst-host.sh,
// src-tl and seed/tlc).

const DST_MAX_OPS = 64;
const DST_MAX_ERRS = 256;
const DN_MISS = 4294967294;
const DN_READY = 8314034186051424256;
const DN_WALK = 1099511627776;
const DN_FD_SAVE = 63;

var dst_err_s: [u64; DST_MAX_ERRS];
var dst_err_e: [u64; DST_MAX_ERRS];
@range(256) var dst_n_err: u64;
var dst_argi: [u64; MAX_PARAMS];
var dn_on: u64;
// The 1-based error index of the walk token's entry; 0 until a walk reverts.
var dn_walk_e: u64;
var dn_pid: u64;
var dn_wfd: u64;
var dn_rfd: u64;
var dn_sh: [u8; 8] = "/bin/sh";
var dn_scr: [u8; 24] = "scripts/dst-host.sh";
var dn_avb: [u8; 24];
var dn_px: [u8; 4097] = "g0m";
var dn_path: [u8; 4097] = "stdin";
var dn_end: [u8; 32] = "// ---- end of gen0 module\n";
var dn_dead_m: [u8; 64] = "dst: the gen0 module host stopped\n";
var dn_ob: [u8; 65536];
@range(65536) var dn_on_n: u64;
var dn_in: [u8; 65536];
@range(65536) var dn_ip: u64;
@range(65536) var dn_fill: u64;

// gen0's diagnostics flush (tlc.tl's, which is not in the DST's builds).
@total fn tlc_eflush() -> u64 {
    sys_write_part(2, bufaddr(out), 0, n_out);
    n_out = 0;
    return 0;
}

fn bytes_eq(s1: u64, e1: u64, s2: u64, e2: u64) -> u64 {
    if e1 < s1 || e2 < s2 || s1 > MAX_SRC || s2 > MAX_SRC {
        rt_fatal(2);
        return 0;
    }
    if e1 - s1 != e2 - s2 {
        return 0;
    }
    let i = 0;
    while i < e1 - s1 && i < 1048576 fuel 1048576 {
        let p = s1 + i;
        let q = s2 + i;
        if p >= MAX_SRC || q >= MAX_SRC {
            rt_fatal(2);
            return 0;
        }
        if src[p] != src[q] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// The host is gone (EOF on its stdout): exit with the script's status (128
// + the signal when the host trapped), or 79 when it exited 0.
@total fn dn_dead() -> ! {
    flush();
    write(2, dn_dead_m, 0, 34);
    let st = sys_wait(dn_pid);
    if st == 0 {
        st = 79;
    }
    exit(st);
    return 0;
}

@total fn dn_flush() -> u64 {
    let k = 0;
    let n = dn_on_n;
    let it = 0;
    while k < n && it < 1073741824 fuel 1073741824 {
        it = it + 1;
        let r = write(dn_wfd, dn_ob, k, n - k);
        if r > n - k {
            if rt_retry(r, dn_wfd, 4) == 0 {
                dn_dead();
                return 0;
            }
        } else if r == 0 {
            dn_dead();
            return 0;
        } else {
            k = k + r;
        }
    }
    dn_on_n = 0;
    return 0;
}

@total fn dn_w(v: u64) -> u64 {
    if dn_on_n > 65536 - 8 {
        dn_flush();
    }
    let k = 0;
    while k < 8 fuel 8 {
        let i = dn_on_n;
        if i >= 65536 {
            return 0;
        }
        dn_ob[i] = (v >> (8 * k)) & 255;
        dn_on_n = i + 1;
        k = k + 1;
    }
    return 0;
}

@total fn dn_byte() -> u64 {
    if dn_ip >= dn_fill {
        let it = 0;
        let r = 0;
        while it < 1048576 fuel 1048576 {
            it = it + 1;
            r = read(dn_rfd, dn_in, 0, 65536);
            if r > 65536 && rt_retry(r, dn_rfd, 1) == 1 {
                continue;
            }
            break;
        }
        if r == 0 || r > 65536 {
            dn_dead();
            return 0;
        }
        dn_fill = r;
        dn_ip = 0;
    }
    let i = dn_ip;
    if i >= 65536 {
        rt_fatal(2);
        return 0;
    }
    dn_ip = i + 1;
    return dn_in[i];
}

@total fn dn_word() -> u64 {
    let v = 0;
    let k = 0;
    while k < 8 fuel 8 {
        let b = dn_byte();
        v = v | (b << (8 * k));
        k = k + 1;
    }
    return v;
}

// Limb j of limb slot u.
@total fn dn_limb(u: u64, j: u64) -> u64 {
    if u >= U_LIMBS / 4 || j >= 4 {
        rt_fatal(2);
        return 0;
    }
    return limb[u * 4 + j];
}

// Cell (v, a, b) of the store, as four words.
fn dn_put_cell(v: u64, a: u64, b: u64) -> u64 {
    dn_w(v);
    dn_w(a);
    dn_w(b);
    let p = cell_addr(v, a, b);
    let j = 0;
    while j < 4 fuel 4 {
        dn_w(load64(p + 8 * j));
        j = j + 1;
    }
    return 0;
}

// The DST's own writes since the last call: the pool and a zeroed store
// after store_clear, then the cells cell_set wrote (all of them when
// more than dst/store.tl's list holds).
fn dn_sync() -> u64 {
    if dst_reset != 0 {
        let np = dst_pool;
        let ns = n_states;
        if ns > MAX_STATES {
            rt_fatal(2);
            return 0;
        }
        dn_w(3);
        dn_w(ns);
        let v = 0;
        while v < ns fuel MAX_STATES {
            dn_w(st_kind[v]);
            v = v + 1;
        }
        dn_w(np);
        let i = 0;
        while i < np && i < DST_POOL fuel DST_POOL {
            let j = 0;
            while j < 4 fuel 4 {
                dn_w(dn_limb(SL_POOL + i, j));
                j = j + 1;
            }
            i = i + 1;
        }
        dst_reset = 0;
    }
    if dst_dirty_all != 0 {
        let np = dst_pool;
        let ns = n_states;
        if np > DST_POOL || ns > MAX_STATES {
            rt_fatal(2);
            return 0;
        }
        dn_w(2);
        dn_w(ns * np * np);
        let v = 0;
        while v < ns fuel MAX_STATES {
            let a = 0;
            while a < np fuel DST_POOL {
                let b = 0;
                while b < np fuel DST_POOL {
                    dn_put_cell(v, a, b);
                    b = b + 1;
                }
                a = a + 1;
            }
            v = v + 1;
        }
        dst_dirty_all = 0;
        dst_ndirty = 0;
    }
    let n = dst_ndirty;
    if n > 0 {
        dn_w(2);
        dn_w(n);
        let k = 0;
        while k < n && k < DST_DIRTY fuel DST_DIRTY {
            dn_put_cell(dst_dirty[k * 3], dst_dirty[k * 3 + 1], dst_dirty[k * 3 + 2]);
            k = k + 1;
        }
        dst_ndirty = 0;
    }
    return 0;
}

// gen0's module of the parsed program, built into a module host of its
// own (the last program's host is stopped first). Exits 79 if gen0 refuses
// the program or the host does not build, 75 past the DST's op and error
// tables.
fn load_gen() -> u64 {
    if dn_on != 0 {
        sys_close(dn_wfd);
        sys_close(dn_rfd);
        sys_wait(dn_pid);
        dn_on = 0;
    }
    if n_ops > DST_MAX_OPS {
        rt_fatal(75);
        return 0;
    }
    let av = bufaddr(dn_avb);
    store64(av, bufaddr(dn_sh));
    store64(av + 8, bufaddr(dn_scr));
    store64(av + 16, 0);
    dn_pid = sys_spawn_pipes(av);
    dn_wfd = sys_wfd;
    dn_rfd = sys_rfd;
    dn_on = 1;
    dn_ip = 0;
    dn_fill = 0;
    dn_on_n = 0;
    // gen0 prints the module on stdout: point stdout at the host's stdin
    // while it runs.
    flush();
    syscall6(33, 1, DN_FD_SAVE, 0, 0, 0, 0);
    syscall6(33, dn_wfd, 1, 0, 0, 0, 0);
    let g = gen0(bufaddr(dn_px), bufaddr(dn_path));
    flush();
    if g == 0 {
        let i = 0;
        while i < 27 fuel 27 {
            put(dn_end[i]);
            i = i + 1;
        }
        flush();
    }
    syscall6(33, DN_FD_SAVE, 1, 0, 0, 0, 0);
    sys_close(DN_FD_SAVE);
    if g != 0 {
        rt_fatal(79);
        return 0;
    }
    let ne = g_n_errs;
    if ne > DST_MAX_ERRS {
        rt_fatal(75);
        return 0;
    }
    let e = 0;
    while e < ne fuel DST_MAX_ERRS {
        dst_err_s[e] = g_err_s[e];
        dst_err_e[e] = g_err_e[e];
        e = e + 1;
    }
    dst_n_err = ne;
    dn_walk_e = 0;
    if dn_word() != DN_READY {
        rt_fatal(79);
        return 0;
    }
    dst_reset = 1;
    dst_dirty_all = 1;
    return 0;
}

// Nothing to map: the module runs in its host.
@total fn map_code() -> u64 {
    return 0;
}

// Run op in the module host on the store with arguments SL_ARG0..: 0, the
// 1-based error index or LR_FAULT. Exits 79 when the module named a key
// outside the pool (as dst/native.tl's pool_index did).
fn native_run(op: u64) -> u64 {
    if dn_on == 0 || op >= n_ops || op >= MAX_OPS {
        rt_fatal(2);
        return 0;
    }
    dn_sync();
    let np = op_np[op];
    if np > MAX_PARAMS {
        rt_fatal(2);
        return 0;
    }
    dn_w(4);
    dn_w(op);
    dn_w(op_rollback(op));
    dn_w(np);
    let j = 0;
    while j < np * 4 && j < 48 fuel 48 {
        dn_w(dn_limb(SL_ARG0 + j / 4, j % 4));
        j = j + 1;
    }
    dn_flush();
    let r = dn_word();
    let n = dn_word();
    let k = 0;
    // the cells the op wrote, each once: at most g0host.tl's GH_LOG
    while k < n && k < 81920 fuel 81920 {
        let v = dn_word();
        let a = dn_word();
        let b = dn_word();
        let p = cell_addr(v, a, b);
        let q = 0;
        while q < 4 fuel 4 {
            store64(p + 8 * q, dn_word());
            q = q + 1;
        }
        k = k + 1;
    }
    if r == DN_MISS {
        rt_fatal(79);
        return 0;
    }
    if r >= DN_WALK && r - DN_WALK < MAX_STMTS {
        return dn_walk_err(r - DN_WALK);
    }
    return r;
}

// The error index of the revert a walk past interp.tl's limits makes
// (statement s, a walk: parse.tl walk_stmt's kind 4 with no array): its
// token, the walk keyword, added to the table the first time.
fn dn_walk_err(s: u64) -> u64 {
    if s >= MAX_STMTS || s >= n_stmts || sk[s] != 4 || s_b[s] != NIL {
        rt_fatal(2);
        return 0;
    }
    if dn_walk_e != 0 {
        return dn_walk_e;
    }
    let t = s_f[s];
    let ne = dst_n_err;
    if t >= MAX_TOKS || ne >= DST_MAX_ERRS {
        rt_fatal(75);
        return 0;
    }
    dst_err_s[ne] = tk_s[t];
    dst_err_e[ne] = tk_e[t];
    dst_n_err = ne + 1;
    dn_walk_e = ne + 1;
    return ne + 1;
}
@halts("a test or tool: bad input or a failed check stops it");
