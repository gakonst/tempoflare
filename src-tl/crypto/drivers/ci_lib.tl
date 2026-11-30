// Harness for the Rust-free, Python-free crypto checks (src-tl/tests/
// crypto_*.tl, run by scripts/test.sh from the repository root with no
// arguments): each check forks, the child runs a crypto driver's main (the
// copies in drivers/*_lib.tl, main renamed) with a frozen vector file
// (tests/crypto/<suite>/frozen/) on fd 0 and a pipe on fd 1; the parent
// reads the pipe to its end, waits and compares it line by line (optionally one
// whitespace-separated field of each line) with the expected file. Uses
// syscall6/bufaddr (read, write, close, dup2, fork, wait4, pipe2) and
// sys.tl's sys_open and sys_execve (build after rt.tl and sys.tl). Not
// constant time: test code only, no secrets. Names ci_.
//
// Checked, with no @trusted of its own: the child's output, the expected
// file and gzip's output are read into static CI_CAP-byte arrays (ci_gb,
// ci_eb, ci_zb) and read back by index; every NUL-terminated string the
// harness reads (labels, paths, its messages) is a global of at least
// CI_STR bytes, a span the scans stop at. The child's stdout is a pipe the
// parent drains before it waits; an input made in memory is a pipe a
// forked writer fills.

const CI_CAP = 4194304;
const CI_STR = 64;

var ci_st: [u8; 16];
var ci_fds: [u8; 8];
var ci_gb: [u8; CI_CAP];
var ci_eb: [u8; CI_CAP];
var ci_zb: [u8; CI_CAP];
@range(CI_CAP) var ci_n: u64;
@range(CI_CAP) var ci_ngot: u64;
var ci_mfd: u64;
var ci_infd: u64;
var ci_code: u64;
@range(CI_CAP) var ci_fs: u64;
@range(CI_CAP) var ci_fe: u64;
var ci_pass: u64;
var ci_total: u64;
var ci_fail: u64;
var ci_first: u64;

@span(a, CI_STR)
fn ci_puts(a: u64) -> u64 {
    let i = 0;
    while i < CI_STR && load8(a + i) != 0 fuel CI_STR {
        put(load8(a + i));
        i = i + 1;
    }
    return 0;
}

@span(msg, CI_STR, path, CI_STR)
fn ci_err(msg: u64, path: u64) -> ! {
    ci_puts(msg);
    put(' ');
    ci_puts(path);
    put('\n');
    flush();
    exit(1);
    return 0;
}

var ci_m_open: [u8; CI_STR] = "FAIL cannot open";
var ci_m_sys: [u8; CI_STR] = "FAIL syscall";

fn ci_neg(v: u64) -> u64 {
    return v >= 0x8000000000000000;
}

fn ci_die() -> ! {
    ci_err(bufaddr(ci_m_sys), bufaddr(ci_m_sys));
    return 0;
}

var ci_gz1: [u8; 16] = "/usr/bin/gzip";
var ci_gz2: [u8; 16] = "/bin/gzip";
var ci_gza: [u8; 8] = "-dc";
var ci_m_gz: [u8; CI_STR] = "FAIL gzip -dc";

// The argv of gzip -dc, av[0] the path sys_execve runs.
var ci_av: [u8; 24];

fn ci_gzip_exec() -> ! {
    let av = bufaddr(ci_av);
    store64(av, bufaddr(ci_gz1));
    store64(av + 8, bufaddr(ci_gza));
    store64(av + 16, 0);
    sys_execve(av);
    store64(av, bufaddr(ci_gz2));
    sys_execve(av);
    exit(127);
    return 0;
}

// A pipe: its read end returned, its write end in ci_wfd.
var ci_wfd: u64;

fn ci_pipe() -> u64 {
    let fds = bufaddr(ci_fds);
    if syscall6(293, fds, 0, 0, 0, 0, 0) != 0 {
        ci_die();
        return 0;
    }
    let w = load64(fds);
    ci_wfd = w >> 32;
    return w & 4294967295;
}

@span(path, CI_STR)
fn ci_open_raw(path: u64) -> u64 {
    let fd = sys_open(path, 0, 0);
    if ci_neg(fd) {
        ci_err(bufaddr(ci_m_open), path);
    }
    return fd;
}

// The rest of fd into the CI_CAP bytes at b; returns the count.
@span(b, CI_CAP)
fn ci_slurp(fd: u64, b: u64) -> u64 {
    let n = 0;
    let k = 0;
    while n < CI_CAP && k < CI_CAP fuel CI_CAP {
        k = k + 1;
        let r = syscall6(0, fd, b + n, CI_CAP - n, 0, 0, 0);
        if ci_neg(r) || r > CI_CAP - n {
            ci_die();
            return 0;
        }
        if r == 0 {
            break;
        }
        n = n + r;
        if n == CI_CAP {
            ci_die();
            return 0;
        }
    }
    return n;
}

// A pipe whose read end returns the n bytes at a: a forked writer fills
// it (an input made in memory).
@span(a, n)
fn ci_memin(a: u64, n: u64) -> u64 {
    flush();
    let rfd = ci_pipe();
    let wfd = ci_wfd;
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if ci_neg(pid) {
        ci_die();
        return 0;
    }
    if pid == 0 {
        syscall6(3, rfd, 0, 0, 0, 0, 0);
        let p = 0;
        let k = 0;
        while p < n && k < CI_CAP fuel CI_CAP {
            k = k + 1;
            let w = syscall6(1, wfd, a + p, n - p, 0, 0, 0);
            if ci_neg(w) || w == 0 || w > n - p {
                exit(1);
                return 0;
            }
            p = p + w;
        }
        exit(0);
    }
    syscall6(3, wfd, 0, 0, 0, 0, 0);
    return rfd;
}

// A path ending in ".gz" (the bigger frozen vector files) opens as a
// pipe holding its decompressed bytes: a forked child runs the system's
// gzip -dc with the file on stdin and a pipe on stdout, which the parent
// reads into ci_zb (at most CI_CAP bytes) before it checks gzip's status.
@span(path, CI_STR)
fn ci_open(path: u64) -> u64 {
    let n = 0;
    while n < CI_STR && load8(path + n) != 0 fuel CI_STR {
        n = n + 1;
    }
    if n == CI_STR {
        ci_err(bufaddr(ci_m_open), path);
    }
    let gz = 0;
    if n > 3 && n < CI_STR {
        gz = load8(path + n - 3) == '.' && load8(path + n - 2) == 'g' && load8(path + n - 1) == 'z';
    }
    let fd = ci_open_raw(path);
    if gz == 0 {
        return fd;
    }
    flush();
    let rfd = ci_pipe();
    let wfd = ci_wfd;
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if ci_neg(pid) {
        ci_err(bufaddr(ci_m_sys), path);
    }
    if pid == 0 {
        syscall6(33, fd, 0, 0, 0, 0, 0);
        syscall6(33, wfd, 1, 0, 0, 0, 0);
        syscall6(3, rfd, 0, 0, 0, 0, 0);
        syscall6(3, wfd, 0, 0, 0, 0, 0);
        ci_gzip_exec();
    }
    syscall6(3, wfd, 0, 0, 0, 0, 0);
    let n = ci_slurp(rfd, bufaddr(ci_zb));
    syscall6(3, rfd, 0, 0, 0, 0, 0);
    let r = syscall6(61, pid, bufaddr(ci_st), 0, 0, 0, 0);
    if r != pid || ci_st[0] != 0 || ci_st[1] != 0 || n > CI_CAP {
        ci_err(bufaddr(ci_m_gz), path);
        return 0;
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    return ci_memin(bufaddr(ci_zb), n);
}

// The file at path into ci_eb, ci_n bytes.
@span(path, CI_STR)
fn ci_file(path: u64) -> u64 {
    let fd = ci_open(path);
    let n = ci_slurp(fd, bufaddr(ci_eb));
    if n > CI_CAP {
        ci_die();
        return 0;
    }
    ci_n = n;
    syscall6(3, fd, 0, 0, 0, 0, 0);
    return ci_n;
}

// Fork with infd on the child's stdin and a fresh pipe on its stdout;
// returns 0 in the child (which then runs the driver and exits with its
// result) and the pid in the parent.
fn ci_spawn(infd: u64) -> u64 {
    flush();
    ci_infd = infd;
    ci_mfd = ci_pipe();
    let wfd = ci_wfd;
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if ci_neg(pid) {
        ci_die();
    }
    if pid == 0 {
        syscall6(33, infd, 0, 0, 0, 0, 0);
        syscall6(33, wfd, 1, 0, 0, 0, 0);
        syscall6(3, ci_mfd, 0, 0, 0, 0, 0);
        syscall6(3, wfd, 0, 0, 0, 0, 0);
        return 0;
    }
    syscall6(3, wfd, 0, 0, 0, 0, 0);
    return pid;
}

// Wait for the child: ci_code (exit status, or 128 + signal) and its
// stdout in ci_gb, ci_ngot bytes.
fn ci_join(pid: u64) -> u64 {
    let n = ci_slurp(ci_mfd, bufaddr(ci_gb));
    if n > CI_CAP {
        ci_die();
        return 0;
    }
    ci_ngot = n;
    let r = syscall6(61, pid, bufaddr(ci_st), 0, 0, 0, 0);
    if r != pid {
        ci_die();
    }
    let s = ci_st[0] + 256 * ci_st[1];
    if (s & 127) == 0 {
        ci_code = (s >> 8) & 255;
    } else {
        ci_code = 128 + (s & 127);
    }
    syscall6(3, ci_mfd, 0, 0, 0, 0, 0);
    syscall6(3, ci_infd, 0, 0, 0, 0, 0);
    return ci_code;
}

// Byte i of the child's output (w = 0) or of ci_file's bytes (w = 1).
fn ci_at(w: u64, i: u64) -> u64 {
    if i >= CI_CAP {
        return 0;
    }
    if w == 0 {
        return ci_gb[i];
    }
    return ci_eb[i];
}

fn ci_ws(c: u64) -> u64 {
    return c == ' ' || c == 9 || c == 13;
}

// Field k (1-based, runs of blanks separate, as awk) of the line a..e of
// buffer w, or the whole line for k = 0: ci_fs..ci_fe (empty past the last
// field).
fn ci_field(w: u64, a: u64, e: u64, k: u64) -> u64 {
    if a > e || e > CI_CAP {
        ci_die();
        return 0;
    }
    if k == 0 {
        ci_fs = a;
        ci_fe = e;
        return 0;
    }
    let p = a;
    let f = 0;
    while p < e && f < CI_CAP fuel CI_CAP {
        while p < e && ci_ws(ci_at(w, p)) fuel CI_CAP {
            p = p + 1;
        }
        if p == e {
            break;
        }
        let s = p;
        while p < e && ci_ws(ci_at(w, p)) == 0 fuel CI_CAP {
            p = p + 1;
        }
        f = f + 1;
        if f == k {
            ci_fs = s;
            ci_fe = p;
            return 0;
        }
    }
    ci_fs = e;
    ci_fe = e;
    return 0;
}

fn ci_eol(w: u64, p: u64, e: u64) -> u64 {
    if e > CI_CAP {
        ci_die();
        return 0;
    }
    let q = p;
    while q < e && ci_at(w, q) != '\n' fuel CI_CAP {
        q = q + 1;
    }
    return q;
}

// Compare field gk of each line of the child's output with field ek of the
// same line of ci_file's n bytes; returns the number of expected lines that
// match, and ci_first the 1-based first differing line (0 if none). Extra
// output lines count as a mismatch of line count + 1.
var ci_nlines: u64;

fn ci_cmp(gk: u64, n: u64, ek: u64) -> u64 {
    let ge = ci_ngot;
    let ee = n;
    if ee > CI_CAP {
        ci_die();
        return 0;
    }
    let gp = 0;
    let ep = 0;
    let ok = 0;
    let ln = 0;
    ci_first = 0;
    while ep < ee && ln < CI_CAP fuel CI_CAP {
        ln = ln + 1;
        let el = ci_eol(1, ep, ee);
        let gl = ci_eol(0, gp, ge);
        if el > ee || gl > ge {
            ci_die();
            return 0;
        }
        ci_field(1, ep, el, ek);
        let es = ci_fs;
        let ef = ci_fe;
        if es > ef {
            ci_die();
            return 0;
        }
        let en = ef - es;
        let same = 0;
        if gp < ge {
            ci_field(0, gp, gl, gk);
            let gs = ci_fs;
            let gf = ci_fe;
            if gs <= gf && gf - gs == en {
                same = 1;
                let i = 0;
                while i < en fuel CI_CAP {
                    if ci_at(0, gs + i) != ci_at(1, es + i) {
                        same = 0;
                        break;
                    }
                    i = i + 1;
                }
            }
        }
        if same == 1 {
            ok = wadd(ok, 1);
        } else if ci_first == 0 {
            ci_first = ln;
        }
        ep = el + 1;
        gp = gl + 1;
        if gp > ge {
            gp = ge;
        }
    }
    ci_nlines = ln;
    if gp < ge && ci_first == 0 {
        ci_first = ln + 1;
    }
    return ok;
}

var ci_m_pass: [u8; CI_STR] = "PASS ";
var ci_m_fail: [u8; CI_STR] = "FAIL ";
var ci_m_vec: [u8; CI_STR] = " vectors";
var ci_m_exit: [u8; CI_STR] = ", exit ";
var ci_m_line: [u8; CI_STR] = ", first bad line ";

// One result line "PASS|FAIL label: ok/total vectors[, exit N][, first bad
// line L]"; adds to the totals.
@span(label, CI_STR)
fn ci_report(label: u64, ok: u64, total: u64) -> u64 {
    let good = ok == total && ci_code == 0 && ci_first == 0;
    if good {
        ci_puts(bufaddr(ci_m_pass));
    } else {
        ci_puts(bufaddr(ci_m_fail));
        ci_fail = wadd(ci_fail, 1);
    }
    ci_puts(label);
    put(':');
    put(' ');
    put_num(ok);
    put('/');
    put_num(total);
    ci_puts(bufaddr(ci_m_vec));
    if ci_code != 0 {
        ci_puts(bufaddr(ci_m_exit));
        put_num(ci_code);
    }
    if ci_first != 0 {
        ci_puts(bufaddr(ci_m_line));
        put_num(ci_first);
    }
    put('\n');
    flush();
    ci_pass = wadd(ci_pass, ok);
    ci_total = wadd(ci_total, total);
    return good;
}

// The child's output against the expected file, fields gk and ek.
@span(label, CI_STR, path, CI_STR)
fn ci_expect(label: u64, path: u64, gk: u64, ek: u64) -> u64 {
    let n = ci_file(path);
    let ok = ci_cmp(gk, n, ek);
    return ci_report(label, ok, ci_nlines);
}

// The start of the child's last line, and ci_fe its end (before a final
// newline).
fn ci_lastline() -> u64 {
    let e = ci_ngot;
    if e > 0 && ci_at(0, e - 1) == '\n' {
        e = e - 1;
    }
    let s = e;
    while s > 0 && ci_at(0, s - 1) != '\n' fuel CI_CAP {
        s = s - 1;
    }
    ci_fe = e;
    return s;
}

// Self-checking drivers (p256, webauthn, bls): pass is exit 0; ok/total
// are the driver's own counts; prints the driver's last line too.
@span(label, CI_STR)
fn ci_self(label: u64, ok: u64, total: u64) -> u64 {
    ci_first = 0;
    let r = ci_report(label, ok, total);
    let s = ci_lastline();
    let e = ci_fe;
    put(' ');
    put(' ');
    let i = s;
    while i < e fuel CI_CAP {
        put(ci_at(0, i));
        i = i + 1;
    }
    put('\n');
    flush();
    return r;
}

var ci_m_num: [u8; CI_STR] = "FAIL number";

// The decimal number that starts field k of the child's last line.
fn ci_lastnum(k: u64) -> u64 {
    let s = ci_lastline();
    ci_field(0, s, ci_fe, k);
    let v = 0;
    let p = ci_fs;
    let e = ci_fe;
    let d = 0;
    while p < e && d < 20 fuel 20 {
        let c = ci_at(0, p);
        if c < '0' || c > '9' {
            return v;
        }
        if v >= 1844674407370955161 {
            ci_err(bufaddr(ci_m_num), bufaddr(ci_m_num));
            return 0;
        }
        v = v * 10 + (c - '0');
        p = p + 1;
        d = d + 1;
    }
    return v;
}

var ci_m_sum: [u8; CI_STR] = "crypto ";
var ci_m_of: [u8; CI_STR] = " vectors pass, failed checks: ";

@span(label, CI_STR)
fn ci_done(label: u64) -> u64 {
    ci_puts(bufaddr(ci_m_sum));
    ci_puts(label);
    put(':');
    put(' ');
    put_num(ci_pass);
    put('/');
    put_num(ci_total);
    ci_puts(bufaddr(ci_m_of));
    put_num(ci_fail);
    put('\n');
    flush();
    return ci_fail != 0;
}
