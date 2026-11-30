// ep_sync DIR: consensus/epoch.tl's state file is durable before ep_save
// returns. A forked child runs ep_save(DIR/epoch.state) under ptrace(2); the
// parent records every syscall it makes and checks the crash-safe sequence:
// the temp file (opened O_WRONLY|O_CREAT|O_TRUNC) is fdatasync'd (or
// fsync'd) before the rename over the state file, and the directory
// (opened O_RDONLY|O_DIRECTORY) is fsync'd after it, so a power loss after
// ep_save returns leaves the new state, never an empty file, the old bytes
// or an undone rename. Then ep_load reads the state back, and an ep_save
// into a missing directory returns 0. Prints the trace (syscall numbers,
// open's flags, the fd synced or closed, the result); exits 0 when all
// hold, 1 otherwise. Linux x86_64 (the user_regs_struct layout below).

const ES_N = 256;              // syscalls recorded
const ES_PN = 4200;            // the path buffers
const ES_ON = 200;             // outcome bytes saved
const ES_EPOCH = 7;

var es_nr: [u64; ES_N];
var es_a0: [u64; ES_N];
var es_a1: [u64; ES_N];
var es_rv: [u64; ES_N];
@capacity(ES_N, drop) var es_n: u64;   // recorded (a longer trace is cut)
var es_regs: [u8; 216];        // user_regs_struct: rax 10, rsi 13, rdi 14, orig_rax 15
var es_st: [u8; 8];
var es_path: [u8; ES_PN];
var es_bad: [u8; ES_PN];
var es_bound: [u8; 32];
var es_share: [u8; 32];
var es_out: [u8; ES_ON];
var es_name: [u8; 16] = "/epoch.state";
var es_nodir: [u8; 24] = "/missing/epoch.state";
var es_fail: u64;

var es_m_yes: [u8; 8] = " yes\n";
var es_m_no: [u8; 8] = " NO\n";
var es_m_sync: [u8; 48] = "temp file synced before the rename:";
var es_m_dir: [u8; 48] = "directory synced after the rename:";
var es_m_load: [u8; 48] = "ep_load reads the saved state:";
var es_m_save: [u8; 48] = "ep_save returned 1:";
var es_m_miss: [u8; 48] = "ep_save into a missing directory returns 0:";
var es_m_trace: [u8; 8] = "trace:";

// Byte string t (n bytes) to stdout.
@span(t, n) fn es_puts(t: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 256 fuel 256 {
        put(mem_ld8(t, n, i));
        i = i + 1;
    }
    return 0;
}

// "label yes" or "label NO" (which fails the run).
@span(t, 48) fn es_check(t: u64, ok: u64) -> u64 {
    let n = ep_strlen(t, 48);
    if n > 48 {
        n = 48;
    }
    es_puts(t, n);
    if ok != 0 {
        es_puts(bufaddr(es_m_yes), 5);
    } else {
        es_puts(bufaddr(es_m_no), 4);
        es_fail = 1;
    }
    return 0;
}

// Recorded syscall i as " nr(arg)=ret": open's flags, the fd of a sync or
// close.
fn es_show(i: u64) -> u64 {
    if i >= ES_N {
        return 0;
    }
    let nr = es_nr[i];
    put(32);
    put_num(nr);
    if nr == 2 {
        put(40);
        put_num(es_a1[i]);
        put(41);
    } else if nr == 74 || nr == 75 || nr == 3 {
        put(40);
        put_num(es_a0[i]);
        put(41);
    }
    put(61);
    if sk_bad(es_rv[i]) {
        put(45);
        put_num(wsub(0, es_rv[i]));
    } else {
        put_num(es_rv[i]);
    }
    return 0;
}

// The first recorded syscall at or after i with number nr that did not fail
// (and, for k 0 or 1, whose argument k is v); ES_N when none.
fn es_find(i: u64, nr: u64, k: u64, v: u64) -> u64 {
    let j = i;
    while j < es_n && j < ES_N fuel ES_N {
        if es_nr[j] == nr && sk_bad(es_rv[j]) == 0 {
            if k == 2 || (k == 0 && es_a0[j] == v) || (k == 1 && es_a1[j] == v) {
                return j;
            }
        }
        j = j + 1;
    }
    return ES_N;
}

// The first sync (fdatasync 75 or fsync 74) of fd at or after i; ES_N when
// none.
fn es_sync(i: u64, fd: u64) -> u64 {
    let a = es_find(i, 75, 0, fd);
    let b = es_find(i, 74, 0, fd);
    if b < a {
        return b;
    }
    return a;
}

// ptrace(2) and mkdir(2), which the checker's syscall table does not know.
@trusted("ptrace(2) of this driver's own child: GETREGS writes 27 words at es_regs") fn es_ptrace(req: u64, pid: u64, data: u64) -> u64 {
    return syscall6(101, req, pid, 0, data, 0, 0);
}
@trusted("mkdir(2) of the NUL-terminated argument path") fn es_mkdir(path: u64) -> u64 {
    return syscall6(83, path, 448, 0, 0, 0, 0);
}

// Runs ep_save in a traced child, recording its syscalls in es_nr .. es_rv.
// The child's exit status (0: ep_save returned 1); 95 and up when tracing
// failed.
fn es_trace() -> u64 {
    flush();
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if sk_bad(pid) {
        return 99;
    }
    if pid == 0 {
        // PTRACE_TRACEME, then stop until the parent traces syscalls
        es_ptrace(0, 0, 0);
        syscall6(62, syscall6(39, 0, 0, 0, 0, 0, 0), 19, 0, 0, 0, 0);
        let r = ep_save(bufaddr(es_path), ES_PN, ES_EPOCH, bufaddr(es_bound), 1, bufaddr(es_share), bufaddr(es_out), ES_ON);
        if r == 1 {
            exit(0);
        }
        exit(3);
        return 0;
    }
    let w = syscall6(61, pid, bufaddr(es_st), 0, 0, 0, 0);
    if w != pid {
        return 98;
    }
    if (mem_ld64(bufaddr(es_st), 1, 0) & 255) != 127 {
        return 98;
    }
    let entry = 1;
    let k = 0;
    while k < 1048576 fuel 1048576 {
        k = k + 1;
        // PTRACE_SYSCALL (the SIGSTOP is not delivered)
        es_ptrace(24, pid, 0);
        let r = syscall6(61, pid, bufaddr(es_st), 0, 0, 0, 0);
        if r != pid {
            return 97;
        }
        let st = mem_ld64(bufaddr(es_st), 1, 0) & 4294967295;
        if (st & 127) == 0 {
            return (st >> 8) & 255;
        }
        if (st & 255) != 127 {
            return 96;
        }
        // PTRACE_GETREGS: entry and exit stops alternate
        es_ptrace(12, pid, bufaddr(es_regs));
        if entry == 1 {
            if es_n < ES_N {
                es_nr[es_n] = mem_ld64(bufaddr(es_regs), 27, 15);
                es_a0[es_n] = mem_ld64(bufaddr(es_regs), 27, 14);
                es_a1[es_n] = mem_ld64(bufaddr(es_regs), 27, 13);
            }
            entry = 0;
        } else {
            if es_n < ES_N {
                es_rv[es_n] = mem_ld64(bufaddr(es_regs), 27, 10);
                es_n = es_n + 1;
            }
            entry = 1;
        }
    }
    return 95;
}

// 1 when the n bytes at a (an address ep_load set into its buffer) equal
// the n bytes at b.
@trusted("a is ep_s_share, ep_s_bound or ep_s_out after ep_load returned 1: inside ep_sbuf with n bytes (ep_load checked the length)") fn es_same(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 65536 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn main() -> u64 {
    if argc() < 2 {
        exit(2);
    }
    let d = sys_argv(1);
    let dn = sys_n;
    if dn == 0 || dn > 4000 {
        exit(2);
    }
    // mkdir DIR 0700 (an existing one is fine)
    es_mkdir(d);
    let i = 0;
    while i < dn && i < 4000 fuel 4096 {
        es_path[i] = mem_ld8(d, 4097, i);
        es_bad[i] = mem_ld8(d, 4097, i);
        i = i + 1;
    }
    let j = 0;
    while j < 12 fuel 12 {
        es_path[dn + j] = es_name[j];
        j = j + 1;
    }
    j = 0;
    while j < 20 fuel 20 {
        es_bad[dn + j] = es_nodir[j];
        j = j + 1;
    }
    j = 0;
    while j < 32 fuel 32 {
        es_bound[j] = j + 1;
        es_share[j] = 200 - j;
        j = j + 1;
    }
    j = 0;
    while j < ES_ON fuel ES_ON {
        es_out[j] = (j * 7) & 255;
        j = j + 1;
    }
    let code = es_trace();
    es_puts(bufaddr(es_m_trace), 6);
    let t = 0;
    while t < es_n && t < ES_N fuel ES_N {
        let nr = es_nr[t];
        if nr == 1 || nr == 2 || nr == 3 || nr == 74 || nr == 75 || nr == 82 {
            es_show(t);
        }
        t = t + 1;
    }
    put(10);
    es_check(bufaddr(es_m_save), code == 0);
    // the temp file: O_WRONLY|O_CREAT|O_TRUNC, synced before the rename
    let o = es_find(0, 2, 1, 577);
    let rn = es_find(0, 82, 2, 0);
    let ok = 0;
    if o < ES_N && rn < ES_N {
        ok = es_sync(o + 1, es_rv[o]) < rn;
    }
    es_check(bufaddr(es_m_sync), ok);
    // the directory: O_RDONLY|O_DIRECTORY, synced after the rename
    ok = 0;
    if rn < ES_N {
        let dd = es_find(rn + 1, 2, 1, 65536);
        if dd < ES_N {
            ok = es_sync(dd + 1, es_rv[dd]) < ES_N;
        }
    }
    es_check(bufaddr(es_m_dir), ok);
    ok = 0;
    if ep_load(bufaddr(es_path)) == 1 && ep_s_epoch == ES_EPOCH && ep_s_hasshare == 1 && ep_s_outn == ES_ON {
        ok = es_same(ep_s_share, bufaddr(es_share), 32) == 1 && es_same(ep_s_bound, bufaddr(es_bound), 32) == 1 && es_same(ep_s_out, bufaddr(es_out), ES_ON) == 1;
    }
    es_check(bufaddr(es_m_load), ok);
    es_check(bufaddr(es_m_miss), ep_save(bufaddr(es_bad), ES_PN, ES_EPOCH, bufaddr(es_bound), 1, bufaddr(es_share), bufaddr(es_out), ES_ON) == 0);
    flush();
    if es_fail != 0 {
        exit(1);
    }
    return 0;
}
