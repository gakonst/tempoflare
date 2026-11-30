// Per-contract EVM profile (TL_EVPROF=1): ev_exec_frame calls ap_enter and
// ap_leave around ev_run; rows keyed by the analysed code copy (one per code
// hash) sum frames, gas used, self and inclusive ns. At the 2^k-th top-level
// frame (and every 4096) ./tl-evprof.txt gets "total frames gas self_ns",
// then the top 64 by self ns: "<code hash> len frames gas self_ns incl_ns".
@deterministic;

const AP_N = 8192;
var ap_state: u64;               // 0 unread, 1 off, 2 on
var ap_envp: [u8; 24] = "/proc/self/environ";
var ap_key: [u8; 16] = "TL_EVPROF=1";
var ap_outp: [u8; 16] = "tl-evprof.txt";
var ap_ts: [u8; 16];
var ap_t0: [u64; 1026];
var ap_ch: [u64; 1026];
var ap_k: [u64; AP_N];
var ap_v: [u64; 40960];          // per row: len frames gas self incl
var ap_tot: [u64; 4];
var ap_ln: [u8; 256];
var ap_ll: u64;
var ap_pk: [u64; 64];
@range(140737488355328) var ap_eb: u64;   // the environment's bytes (1 MiB mmap)

@span(return, 1048576) fn ap_ebp() -> u64 {
    if ap_eb == 0 { rt_fatal(99); return 0; }
    return ap_eb;
}

// The first call reads the environment once (TL_EVPROF on or off).
@once fn ap_init() -> u64 {
    if ap_state == 0 {
        ap_state = 1;
        let n = ap_env_read();
        let i = 0;
        let m = 0;
        // read(2) returns at most 1048000 bytes, so i < 1048000 cuts nothing
        while i < n && i < 1048000 && slt(n, 0) == 0 fuel 1048576 {
            if span_ld8(ap_ebp(), 1048576, i) == 0 {
                m = 0;
            } else if m >= 0 && m < 11 && span_ld8(ap_ebp(), 1048576, i) == ap_key[m] {
                m = m + 1;
                if m == 11 && (i + 1 == n || span_ld8(ap_ebp(), 1048576, i + 1) == 0) {
                    ap_state = 2;
                }
            } else {
                m = 99;
            }
            i = i + 1;
        }
    }
    return 0;
}

// The profile's OS seam (tl0c/det.tl): the clock it times frames with, the
// environment read that turns it on, and the profile file it writes.
world aot_prof_os {
    clock: ap_now;
    env: ap_env_read;
    disk: ap_sys;
}

fn ap_enter(depth: u64) -> u64 {
    ap_init();
    if ap_state == 2 && depth <= 1024 {
        ap_ch[depth] = 0;
        ap_t0[depth] = ap_now();
    }
    return 0;
}

@trusted("clock_gettime(2) into the 16-byte ap_ts, read as seconds and nanoseconds") fn ap_now() -> u64 {
    syscall6(228, 1, bufaddr(ap_ts), 0, 0, 0, 0);
    return load64(bufaddr(ap_ts)) * 1000000000 + load64(bufaddr(ap_ts) + 8);
}

fn ap_leave(depth: u64, code: u64, clen: u64, gin: Gas, left: Gas) -> u64 {
    if depth > 1024 {
        return 0;
    }
    let dt = wsub(ap_now(), ap_t0[depth]);
    let me = 0;
    let ch = ap_ch[depth];
    if dt > ch {
        me = dt - ch;
    }
    if depth > 0 {
        ap_ch[depth - 1] = wadd(ap_ch[depth - 1], dt);
    }
    let used = 0;
    if gin > left {
        used = gin - left;
    }
    ap_tot[0] = wadd(ap_tot[0], 1);
    ap_tot[1] = wadd(ap_tot[1], used);
    ap_tot[2] = wadd(ap_tot[2], me);
    let e = (wmul(code >> 3, 2654435761) >> 7) & (AP_N - 1);
    let k = 0;
    while k < 64 && ap_k[e] != 0 && ap_k[e] != code fuel 64 {
        e = (e + 1) & (AP_N - 1);
        k = k + 1;
    }
    if ap_k[e] == 0 || ap_k[e] == code {
        ap_k[e] = code;
        let r = 5 * (e & 8191);
        ap_v[r] = clen;
        ap_v[r + 1] = wadd(ap_v[r + 1], 1);
        ap_v[r + 2] = wadd(ap_v[r + 2], used);
        ap_v[r + 3] = wadd(ap_v[r + 3], me);
        ap_v[r + 4] = wadd(ap_v[r + 4], dt);
    }
    if depth == 0 {
        let t = wadd(ap_tot[3], 1);
        ap_tot[3] = t;
        if (t & wsub(t, 1)) == 0 || (t & 4095) == 0 {
            ap_dump();
        }
    }
    return 0;
}

fn ap_c(c: u64) -> u64 {
    if ap_ll < 255 {
        ap_ln[ap_ll] = c & 255;
        ap_ll = ap_ll + 1;
    }
    return 0;
}

fn ap_num(v: u64) -> u64 {
    ap_c(' ');
    let p = 1;
    let d = 0;
    while d < 19 && p <= v / 10 fuel 19 {     // p <= 10^19 after at most 19
        p = wmul(p, 10);
        d = d + 1;
    }
    d = 0;
    while d < 20 && p > 0 fuel 20 {           // at most 20 digits
        ap_c('0' + v / p % 10);
        p = p / 10;
        d = d + 1;
    }
    return 0;
}

fn ap_dump() -> u64 {
    let fd = ap_sys(0, 0);
    if slt(fd, 0) == 1 {
        return 0;
    }
    ap_ll = 0;
    ap_c('T');
    ap_num(ap_tot[0]);
    ap_num(ap_tot[1]);
    ap_num(ap_tot[2]);
    let np = 0;
    while np <= 64 fuel 65 {
        ap_c(10);
        ap_sys(1, fd);
        ap_ll = 0;
        let best = AP_N;
        let e = 0;
        while e < AP_N && np < 64 fuel AP_N {
            if ap_k[e] != 0 && (best == AP_N || ap_v[5 * e + 3] > ap_v[5 * (best & 8191) + 3]) {
                let q = 0;
                while q < np && ap_pk[q & 63] != e fuel 64 {
                    q = q + 1;
                }
                if q == np {
                    best = e;
                }
            }
            e = e + 1;
        }
        if best == AP_N {
            break;
        }
        ap_pk[np & 63] = best;
        np = np + 1;
        let r = 5 * (best & 8191);
        keccak256_mem(ap_k[best & 8191], ap_v[r]);
        let j = 0;
        while j < 64 fuel 64 {
            let h = (kout[j / 2] >> (4 - 4 * (j % 2))) & 15;
            let c = h + 48;
            if h > 9 {
                c = h + 87;
            }
            ap_c(c);
            j = j + 1;
        }
        let f = 0;
        while f < 5 fuel 5 {
            ap_num(ap_v[r + f]);
            f = f + 1;
        }
    }
    ap_sys(2, fd);
    return 0;
}

// ---- system calls and crypto (not checked yet) ----

// mmap ap_eb once and read /proc/self/environ into it: read(2)'s result
// (at most 1048000 bytes), or the negative error.
@trusted("open, read and close of /proc/self/environ into the 1 MiB ap_eb, at most 1048000 bytes") fn ap_env_read() -> u64 {
    ap_eb = mmap(1048576);
    let fd = syscall6(2, bufaddr(ap_envp), 0, 0, 0, 0, 0);
    let n = 0;
    if slt(fd, 0) == 0 {
        n = syscall6(0, fd, ap_eb, 1048000, 0, 0, 0);
        syscall6(3, fd, 0, 0, 0, 0, 0);
    }
    return n;
}

// op 0 opens ./tl-evprof.txt (O_WRONLY|O_CREAT|O_TRUNC, 0644), 1 writes
// ap_ln[0..ap_ll) to fd, 2 closes fd.
@trusted("open, write of ap_ln[0..ap_ll) (ap_ll <= 255) and close of the profile file") fn ap_sys(op: u64, fd: u64) -> u64 {
    if op == 0 {
        return syscall6(2, bufaddr(ap_outp), 577, 420, 0, 0, 0);
    }
    if op == 1 {
        return syscall6(1, fd, bufaddr(ap_ln), ap_ll, 0, 0, 0);
    }
    return syscall6(3, fd, 0, 0, 0, 0, 0);
}

