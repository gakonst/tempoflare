// d3_nonce_bench.tl: the expiring-nonce mark on STATE_FILES=disk3, timed
// per block, for tests/node/state_disk3/nonce_bench.sh (built by
// tests/node/state_disk/build.sh disk3 with DRIVER= this file in place of
// drivers/node_state_disk.tl). Never linked into a node.
//
//   d3_nonce_bench <blocks> <txs per block> <store> [warm blocks] < genesis lines
//
// Each block is opened at the head, runs <txs> marks of node/pc_lg_nonce.tl's
// check_and_mark as state reads and writes (seen[new hash], the pointer,
// ring[ptr], seen[ring[ptr]] read; seen[old] zeroed, ring[ptr] and
// seen[new] set, the pointer moved on), then is rooted, sealed and
// committed. After the warm blocks it adds up the marks' wall time and the
// process's minor faults (getrusage) around them, and the same for the
// root, seal and commit (the between-blocks work included), and prints
//   "B <blocks> K <txs> exec_ns_per_tx <n> exec_minflt_per_block <n>
//    commit_us_per_block <n> commit_minflt_per_block <n> sum <checksum>"
// then the backend's nonce line (node/state_disk3_hot.tl).
// The node/iface.tl seam's results (a state backend, the precompile
// dispatch): node/iface.tl declares them, and a program that links a
// stub in its place declares the same enum.
enum IfRes {
    Ok,
    Unavailable,
    Invalid,
    NotPrecompile,
}
var if_nonce: u64;
var if_rec: u64;
var if_code: u64;
var if_shint: u64;
var if_code_len: u64;
// src-tl/tests/d3pf_front.tl's draw pool (unused here: TL_V3_PF stays off)
const D_NADDR = 1;
const D_NGS = 1;
var d_addrs: u64;
var d_gs: u64;
@capacity(D_NGS, drop) var d_gsn: u64;
var nb_ts: [u8; 16];
var nb_ru: [u8; 1024];
var nb_arg: [u8; 24];
var nb_path: [u8; 4096];
var nb_naddr: [u8; 32] = "NONCE";
var nb_b: [u8; 512];
var nb_rng: u64;
var nb_sum: u64;
var nb_w: [u8; 160] = " exec_ns_per_tx | exec_minflt_per_block | commit_us_per_block | commit_minflt_per_block | sum |";

fn nb_rand() -> u64 {
    let x = nb_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    nb_rng = x;
    return x;
}

fn nb_now_ns() -> u64 {
    syscall6(228, 1, bufaddr(nb_ts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(nb_ts)), 1000000000), load64(bufaddr(nb_ts) + 8));
}

// The process's minor faults: field 10 (minflt) of /proc/self/stat, the
// counter getrusage(RUSAGE_SELF)'s ru_minflt reports, read through sys.tl
// (tests/node/state_disk/build.sh links it with a DRIVER).
var nb_statp: [u8; 16] = "/proc/self/stat";
fn nb_minflt() -> u64 {
    let n = sys_read_file(bufaddr(nb_statp), bufaddr(nb_ru), 1024);
    if n > 1024 {
        return 0;
    }
    // after the last ')' (the end of comm): state ppid pgrp session tty_nr
    // tpgid flags minflt
    let i = 0;
    let at = 0;
    while i < n fuel 1024 {
        if nb_ru[i] == ')' {
            at = i + 1;
        }
        i = i + 1;
    }
    let f = 0;
    while at < n && f < 8 fuel 1024 {
        if nb_ru[at] == ' ' {
            f = f + 1;
        }
        at = at + 1;
    }
    let v = 0;
    while at < n fuel 1024 {
        let c = nb_ru[at];
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        at = at + 1;
    }
    return v;
}

// Argument k into buf's first m bytes (sys.tl's copy in sys_arg).
fn nb_argv_num(k: u64) -> u64 {
    let l = sys_argv_raw(k);
    let i = 0;
    while i < l && i < 20 fuel 20 {
        nb_arg[i] = sys_arg[i];
        i = i + 1;
    }
    return l;
}

fn nb_argv_path(k: u64) -> u64 {
    let l = sys_argv_raw(k);
    let i = 0;
    while i < l && i < 4000 fuel 4000 {
        nb_path[i] = sys_arg[i];
        i = i + 1;
    }
    return l;
}

// Word k of nb_w ('|' separated).
fn nb_word(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 160 fuel 160 {
        if nb_w[i] == '|' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 160 && nb_w[i] != '|' fuel 160 {
        put(nb_w[i]);
        i = i + 1;
    }
    return 0;
}

fn nb_arg_num(k: u64, dflt: u64) -> u64 {
    if argc() <= k {
        return dflt;
    }
    let i = 0;
    while i < 24 fuel 24 {
        nb_arg[i] = 0;
        i = i + 1;
    }
    nb_argv_num(k);
    let v = 0;
    i = 0;
    while i < 20 fuel 20 {
        let c = nb_arg[i];
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        i = i + 1;
    }
    return v;
}

fn nb_be(p: u64, v: u64) -> u64 {
    let i = 0;
    while i < 24 fuel 24 {
        store8(p + i, 0);
        i = i + 1;
    }
    i = 0;
    while i < 8 fuel 8 {
        store8(p + 24 + i, (v >> (8 * (7 - i))) & 255);
        i = i + 1;
    }
    return 0;
}

fn nb_unbe(p: u64) -> u64 {
    let v = 0;
    let i = 24;
    while i < 32 fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

// keccak(a32 . b) into out: ring slots (b 2), seen slots (b 1).
fn nb_nslot(a: u64, b: u64, out: u64) -> u64 {
    let k = bufaddr(nb_b) + 384;
    st_cp32(k, a);
    nb_be(k + 32, b);
    st_keccak256(k, 64, out);
    return 0;
}

fn nb_fold(p: u64) -> u64 {
    nb_sum = wmul(nb_sum ^ load64(p) ^ load64(p + 24), 0x100000001B3);
    return 0;
}

// One check_and_mark of a fresh hash at the pointer (block number num).
fn nb_mark(num: u64) -> u64 {
    let b = bufaddr(nb_b);
    let n = bufaddr(nb_naddr);
    let h = b + 64;
    store64(h, nb_rand());
    store64(h + 8, nb_rand());
    store64(h + 16, nb_rand());
    store64(h + 24, nb_rand());
    // seen[h]: the replay check
    nb_nslot(h, 1, b + 160);
    state_sload(n, b + 160, b + 192);
    nb_fold(b + 192);
    // the pointer
    let s3 = b;
    nb_be(s3, 3);
    state_sload(n, s3, b + 32);
    let p = nb_unbe(b + 32);
    // ring[p] and the seen slot of the hash it held
    nb_be(b + 96, p);
    nb_nslot(b + 96, 2, b + 128);
    state_sload(n, b + 128, b + 224);
    nb_fold(b + 224);
    if (load64(b + 224) | load64(b + 232) | load64(b + 240) | load64(b + 248)) != 0 {
        nb_nslot(b + 224, 1, b + 256);
        state_sload(n, b + 256, b + 288);
        nb_fold(b + 288);
        nb_be(b + 288, 0);
        state_sstore(n, b + 256, b + 288);
    }
    state_sstore(n, b + 128, h);
    nb_be(b + 288, num + 1000);
    state_sstore(n, b + 160, b + 288);
    let q = wadd(p, 1);
    if q >= 3000000 {
        q = 0;
    }
    nb_be(b + 288, q);
    state_sstore(n, s3, b + 288);
    return 0;
}

fn main() -> u64 {
    read_in();
    let pa = rt_alloc(64);
    let pb = rt_alloc(64);
    let pc = rt_alloc(1048576);
    let head = rt_alloc(32);
    let r = rt_alloc(32);
    let dig = rt_alloc(32);
    d_addrs = rt_alloc(32);
    d_gs = rt_alloc(64);
    let blocks = nb_arg_num(1, 40);
    let txs = nb_arg_num(2, 2000);
    let warm = nb_arg_num(4, 4);
    nb_rng = 0x9E3779B97F4A7C15;
    prestate_reset();
    let it = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'A' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            let nonce = get_dec();
            let cl = get_hex(pc, 1048576);
            prestate_account(pa, pb, nonce, pc, cl);
        } else if tag == 'S' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            get_hex(pc, 1048576);
            prestate_slot(pa, pb, pc);
        } else {
            skip_line();
        }
    }
    nb_argv_path(3);
    let e = prestate_load_file(bufaddr(nb_path));
    if e != 0 {
        put_num(e);
        put('\n');
        flush();
        exit(3);
    }
    prestate_reset();
    state_root(head);
    // the ring and seen tables built before the first block (a node's
    // builder runs while it starts)
    d3h_poll(1);
    let ens = 0;
    let ef = 0;
    let cus = 0;
    let cf = 0;
    let nb = 0;
    let s = 0;
    while s < blocks && s < 1000000 fuel 1000000 {
        let num = s + 1;
        if ovl_open(0) != IfRes.Ok {
            exit(4);
        }
        if state_begin_block(num, head) != IfRes.Ok {
            exit(5);
        }
        let f0 = nb_minflt();
        let t0 = nb_now_ns();
        let k = 0;
        while k < txs && k < 1000000 fuel 1000000 {
            nb_mark(num);
            k = k + 1;
        }
        let t1 = nb_now_ns();
        let f1 = nb_minflt();
        state_root(r);
        st_cp32(dig, r);
        store64(dig, num);
        if ovl_seal(dig) != IfRes.Ok {
            exit(6);
        }
        if ovl_commit(dig) != IfRes.Ok {
            exit(7);
        }
        st_cp32(head, r);
        let t2 = nb_now_ns();
        let f2 = nb_minflt();
        if s >= warm {
            ens = wadd(ens, wsub(t1, t0));
            ef = wadd(ef, wsub(f1, f0));
            cus = wadd(cus, wsub(t2, t1) / 1000);
            cf = wadd(cf, wsub(f2, f1));
            nb = wadd(nb, 1);
        }
        s = s + 1;
    }
    if nb == 0 {
        nb = 1;
    }
    if txs == 0 {
        txs = 1;
    }
    put('B');
    put(' ');
    put_num(blocks);
    put(' ');
    put('K');
    put(' ');
    put_num(txs);
    nb_word(0);
    put_num(ens / nb / txs);
    nb_word(1);
    put_num(ef / nb);
    nb_word(2);
    put_num(cus / nb);
    nb_word(3);
    put_num(cf / nb);
    nb_word(4);
    put_num(nb_sum);
    put('\n');
    flush();
    d3h_log(0);
    return 0;
}
