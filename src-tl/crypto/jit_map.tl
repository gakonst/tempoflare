// A perf map of generated code: /tmp/perf-<pid>.map, one "START SIZE name"
// line per generated function (hex, as perf reads the map of a JIT), so
// perf report and scripts/prof.sh name samples in the mmap'd pages the
// builders write (x86_jit.tl's keccak, sha256 and blake2b, secp256k1_jit.tl,
// bls12381_jit.tl, bn254_jit.tl). Off unless the environment has
// TL_PERFMAP set to something other than empty or 0, read once from
// /proc/self/environ at the first jm_on (the builders run once a process,
// so off costs that one read). A builder names a whole function with
// jm_fn, or the routines of a page with jm_mark (each start offset, in the
// order of its names) and jm_page, which sorts them and sizes each to the
// next start. Names are words of a space-separated list (a global byte
// string); a missing word reads jit<k>. Needs only rt.tl's builtins.

// 0 not read yet, 1 off, 2 on
var jm_state: u64;
var jm_fd: u64;
var jm_env_path: [u8; 24] = "/proc/self/environ";
// The world seam of the JIT map (tl0c/det.tl): the environment switch and
// the perf map file.
world jit { env: jm_env_read; disk: jm_open, jm_open_line, jm_write_line; }
var jm_key: [u8; 16] = "TL_PERFMAP=";
var jm_tmp: [u8; 16] = "/tmp/perf-";
var jm_ext: [u8; 8] = ".map";
var jm_line: [u8; 256];
var jm_len: u64;
var jm_at: [u64; 128];
var jm_ix: [u64; 128];
var jm_n: u64;

var jm_dig: [u8; 20];

// 1 when one of the n bytes of NUL-separated environment strings at b
// turns the map on: a string TL_PERFMAP=V with V neither empty nor "0".
// pos is the length of the current string so far, capped at 13; ok that
// its first min(pos, 11) bytes match jm_key, zero that its byte 11 is '0'.
@span(b, n) @pre(n < 1048576)
fn jm_env_scan(b: u64, n: u64) -> u64 {
    let on = 0;
    let pos = 0;
    let ok = 1;
    let zero = 0;
    let i = 0;
    while i < n fuel 1048576 {
        let c = load8(b + i);
        if c == 0 {
            if ok == 1 && pos >= 12 && (pos > 12 || zero == 0) {
                on = 1;
            }
            pos = 0;
            ok = 1;
            zero = 0;
        } else {
            if pos < 11 {
                if c != jm_key[pos] {
                    ok = 0;
                }
            }
            if pos == 11 && c == '0' {
                zero = 1;
            }
            if pos < 13 {
                pos = pos + 1;
            }
        }
        i = i + 1;
    }
    if ok == 1 && pos >= 12 && (pos > 12 || zero == 0) {
        on = 1;
    }
    return on;
}

// Reads /proc/self/environ (at most 1 MiB - 1 bytes) into a fresh mapping,
// scans it and unmaps it.
@trusted("raw mmap, open, read, close and munmap (2) of /proc/self/environ into its own 1 MiB mapping; n < cap holds for the scan")
fn jm_env_read() -> u64 {
    let cap = 1048576;
    let b = mmap(cap);
    let n = 0;
    let fd = syscall6(2, bufaddr(jm_env_path), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 0 {
        let more = 1;
        while more == 1 && n < cap - 1 fuel 1048576 {
            let r = syscall6(0, fd, b + n, cap - 1 - n, 0, 0, 0);
            if r == 0 || slt(r, 0) == 1 {
                more = 0;
            } else {
                n = n + r;
            }
        }
        syscall6(3, fd, 0, 0, 0, 0, 0);
    }
    let on = jm_env_scan(b, n);
    syscall6(11, b, cap, 0, 0, 0, 0);
    return on;
}

fn jm_on() -> u64 {
    if jm_state != 0 {
        return jm_state == 2;
    }
    jm_state = 1;
    if jm_env_read() == 1 {
        jm_state = 2;
    }
    return jm_state == 2;
}

@pre(c < 256) fn jm_putc(c: u64) -> u64 {
    if jm_len < 255 {
        jm_line[jm_len] = c;
        jm_len = jm_len + 1;
    }
    return 0;
}

fn jm_puthex(v: u64) -> u64 {
    let k = 0;
    let started = 0;
    while k < 16 fuel 16 {
        let d = (v >> (60 - 4 * k)) & 15;
        if d != 0 || started == 1 || k == 15 {
            started = 1;
            if d < 10 {
                jm_putc('0' + d);
            } else {
                jm_putc('a' + d - 10);
            }
        }
        k = k + 1;
    }
    return 0;
}

// v in decimal: its digits low first at jm_dig[19], jm_dig[18], ... (a
// u64 has at most 20).
fn jm_putdec(v: u64) -> u64 {
    let x = v;
    let n = 0;
    let lo = 19;
    while n < 20 fuel 20 {
        lo = 19 - n;
        jm_dig[lo] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    let j = lo;
    while j < 20 fuel 20 {
        jm_putc(jm_dig[j]);
        j = j + 1;
    }
    return 0;
}

@halts("halt primitive: stops the process") fn jm_halt() -> ! {
    exit(70);
}

// jm_ix[j]: a mark's index, below 128 (jm_page stores only i < jm_n <= 128).
@pre(j < 128) fn jm_ixat(j: u64) -> u64 {
    let x = jm_ix[j];
    if x >= 128 {
        jm_halt();
    }
    return x;
}

// O_WRONLY | O_CREAT | O_APPEND, mode 0644
@trusted("raw open(2) of the NUL-terminated path jm_open wrote into jm_line") fn jm_open_line() -> u64 {
    return syscall6(2, bufaddr(jm_line), 1089, 420, 0, 0, 0);
}

@total fn jm_write_line() -> u64 {
    syscall6(1, jm_fd, bufaddr(jm_line), jm_len, 0, 0, 0);
    return 0;
}

// Byte i of the caller's NUL-terminated name list; jm_fn reads only up to
// its NUL.
@trusted("raw load of byte i at names: the caller's NUL-terminated names (i at most its NUL), or a page an x86_jit.tl builder returned (crypto/jit_bound.tl, i below XJ_PAGE)") fn jm_nb(names: u64, i: u64) -> u64 {
    return load8(names + i);
}

// Opens the map for appending once; 0 when it can't be opened (then off).
fn jm_open() -> u64 {
    if jm_fd != 0 {
        return 1;
    }
    jm_len = 0;
    let i = 0;
    while i < 15 && jm_tmp[i] != 0 fuel 15 {
        jm_putc(jm_tmp[i]);
        i = i + 1;
    }
    jm_putdec(syscall6(39, 0, 0, 0, 0, 0, 0));
    i = 0;
    while i < 7 && jm_ext[i] != 0 fuel 7 {
        jm_putc(jm_ext[i]);
        i = i + 1;
    }
    jm_putc(0);
    let fd = jm_open_line();
    if slt(fd, 0) == 1 {
        jm_state = 1;
        return 0;
    }
    jm_fd = fd;
    return 1;
}

// One line for the function at addr, size bytes, named by word k of the
// space-separated names at address names.
fn jm_fn(addr: u64, size: u64, names: u64, k: u64) -> u64 {
    if jm_on() == 0 {
        return 0;
    }
    if jm_open() == 0 {
        return 0;
    }
    jm_len = 0;
    jm_puthex(addr);
    jm_putc(' ');
    jm_puthex(size);
    jm_putc(' ');
    let q = 0;
    let w = 0;
    while q < 4096 && w < k && jm_nb(names, q) != 0 fuel 4096 {
        if jm_nb(names, q) == ' ' {
            w = w + 1;
        }
        q = q + 1;
    }
    let c = jm_nb(names, q);
    if c == 0 || c == ' ' {
        jm_putc('j');
        jm_putc('i');
        jm_putc('t');
        jm_putdec(k);
    } else {
        let m = 0;
        while m < 200 && c != 0 && c != ' ' fuel 200 {
            jm_putc(c);
            m = m + 1;
            c = jm_nb(names, q + m);
        }
    }
    jm_putc(10);
    jm_write_line();
    return 0;
}

// The next routine of a page starts at offset off (names' next word).
fn jm_mark(off: u64) -> u64 {
    if jm_n < 128 {
        jm_at[jm_n] = off;
        jm_n = jm_n + 1;
    }
    return 0;
}

// The marked routines of the page at base whose code ends at offset end:
// each runs to the next mark above it (or end). Clears the marks. A page
// lies below 2^47 and its code is shorter than 4 GiB; a mark at or past end
// names nothing.
@pre(base < 0x800000000000 && end <= 0xffffffff)
fn jm_page(base: u64, end: u64, names: u64) -> u64 {
    let n = jm_n;
    jm_n = 0;
    let i = 0;
    while i < n fuel 128 {
        let j = i;
        let go = 1;
        let t = 0;
        while t < i && go == 1 fuel 128 {
            go = 0;
            t = t + 1;
            if j > 0 {
                if jm_at[jm_ixat(j - 1)] > jm_at[i] {
                    jm_ix[j] = jm_ix[j - 1];
                    j = j - 1;
                    go = 1;
                }
            }
        }
        jm_ix[j] = i;
        i = i + 1;
    }
    i = 0;
    while i < n fuel 128 {
        let k = jm_ixat(i);
        let next = end;
        let j = i + 1;
        while j < n && next == end fuel 128 {
            if jm_at[jm_ixat(j)] > jm_at[k] {
                next = jm_at[jm_ixat(j)];
            }
            j = j + 1;
        }
        let a = jm_at[k];
        if next > a && a < end {
            jm_fn(base + a, next - a, names, k);
        }
        i = i + 1;
    }
    return 0;
}
