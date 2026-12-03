// The Chain DO core: tempolang's stateless witness follower
// (drivers/node_follow.tl over node/state_store.tl and node/witness.tl) as
// a step machine for the host ABI (README.md, "The host ABI").
//
// This file is the core's world and its line feed. The follower reads
// vector lines (B / T / F / A / S / W / Z / R, node/fetch.sh's) and prints
// a blk line per block; here each line goes into vectors.tl's inb and
// drivers/node_follow.tl's fol_tag, one at a time, and what the follower
// prints (rt.tl put/flush, a write to fd 1) lands in fo_out through
// tf_syscall6, the syscalls tl0c/wasm.tl's wasm-tf sends to the program.

// Not @deterministic: it drives drivers/node_follow.tl, whose clock reads,
// forks and waits det.tl reports; the core's own time and randomness come
// only from the host's now() and rand() (tf_syscall6).
@kinds("the host ABI's event kinds, compared as the numbers tf_step gets");

const FO_CAP = 262144;                 // the follower's output kept between drains
const FO_LINE = 4096;                  // the longest output line parsed
var fo_out: [u8; 262144];              // FO_CAP
@range(FO_CAP) var fo_n: u64;
var fo_lost: u64;                      // output bytes past FO_CAP (dropped)

// ---- the syscalls (tl0c/wasm.tl: wasm-tf calls tf_syscall6) ----

// What the follower asks the kernel for, answered over the host's imports:
// clock_gettime (228) from now(), getrandom (318) from rand(), write (1)
// to fd 1 into fo_out and to fd 2 as a log line, exit (60, 231) as halt;
// read (0) is the end of the input, getpid and getppid are 1, poll is
// ready, sigaction, sigprocmask, nanosleep and fcntl succeed, and anything
// else is ENOSYS (-38), as tests/wasm/run.mjs answers a sys-mode module.
@trusted("tl0c/wasm.tl's wasm-tf syscall ABI: b of clock_gettime is the caller's 16-byte timespec, a and b of getrandom and b and c of write the caller's buffer and its length, as the kernel would take them") fn tf_syscall6(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> u64 {
    if n == 228 {
        let t = tf_now();
        store64(b, t / 1000000000);
        store64(b + 8, t % 1000000000);
        return 0;
    }
    if n == 318 {
        tf_rand(a, b);
        return b;
    }
    if n == 1 {
        if a == 1 {
            fo_put(b, c);
        } else {
            tf_log(b, c);
        }
        return c;
    }
    if n == 0 {
        return 0;
    }
    if n == 39 || n == 110 || n == 7 {
        return 1;
    }
    if n == 60 || n == 231 {
        tf_halt(a);
        return 0;
    }
    if n == 13 || n == 14 || n == 35 || n == 72 {
        return 0;
    }
    if n == 1000 || ((n == 1002 || n == 1003 || n == 1004) && a >= 1048576) {
        fo_note(n, a, b);
        return 0;
    }
    if n == 1002 || n == 1003 || n == 1004 {
        return 0;
    }
    return wsub(0, 38);
}

// The heap's notes (tl0c/wasm.tl w_note, w_nomem) as a log line: "heap
// map|arena|full <bytes> left <bytes>" (tests/cf/follow_host.mjs TF_TRACE=2
// adds the callers).
var fo_nb: [u8; 96];
var fo_nw: [u8; 32] = "heap map arena full  left alloc ";
@total fn fo_note(n: u64, a: u64, b: u64) -> u64 {
    let k = fo_str(0, 0, 5);
    if n == 1003 {
        k = fo_str(k, 9, 6);
    } else if n == 1004 {
        k = fo_str(k, 26, 6);
    } else if n == 1000 {
        k = fo_str(k, 15, 5);
    } else {
        k = fo_str(k, 5, 4);
    }
    k = fo_dec(k, a);
    k = fo_str(k, 20, 6);
    k = fo_dec(k, b);
    if k > 96 {
        k = 96;
    }
    tf_log(bufaddr(fo_nb), k);
    return 0;
}

// fo_nw's n bytes at w into fo_nb at k (cut at 96); the offset after them.
@total @pre(w < 32 && n <= 32) fn fo_str(k: u64, w: u64, n: u64) -> u64 {
    let o = k;
    let i = 0;
    while i < n && o < 96 fuel 32 {
        let q = w + i;
        if q >= 32 {
            break;
        }
        fo_nb[o] = fo_nw[q];
        o = o + 1;
        i = i + 1;
    }
    return o;
}

// v in decimal into fo_nb at k (cut at 96); the offset after it.
var fo_dd: [u8; 20];
@total fn fo_dec(k: u64, v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        fo_dd[19 - n] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    let j = 20 - n;
    let o = k;
    while j < 20 && o < 96 fuel 20 {
        fo_nb[o] = fo_dd[j];
        o = o + 1;
        j = j + 1;
    }
    return o;
}

// Appends the n bytes at p to fo_out (what does not fit is counted lost).
@total @span(p, n) fn fo_put(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < FO_CAP fuel FO_CAP {
        let k = fo_n;
        if k >= FO_CAP {
            break;
        }
        fo_out[k] = load8(p + i);
        fo_n = k + 1;
        i = i + 1;
    }
    if i < n {
        fo_lost = wadd(fo_lost, n - i);
    }
    return 0;
}

// ---- the line feed ----

// The follower's output so far reaches fo_out.
fn fo_flush() -> u64 {
    flush();
    return 0;
}

// The line inb[0..n) through the follower (n < IN_CAP).
fn fo_run(n: u64) -> u64 {
    if n >= IN_CAP {
        tf_halt(71);
        return 0;
    }
    inb[n] = 10;
    in_len = n + 1;
    ip = 0;
    let t = get_tag();
    if t != 0 {
        fol_tag(t);
        tfr_after_line();
    }
    return 0;
}

// One vector line (the n bytes at p, no newline) through the follower.
@span(p, n) fn fo_line(p: u64, n: u64) -> u64 {
    if n >= IN_CAP {
        tf_halt(71);
        return 0;
    }
    let i = 0;
    while i < n && i < IN_CAP fuel IN_CAP {
        inb[i] = load8(p + i);
        i = i + 1;
    }
    return fo_run(n);
}

// One vector line, the input buffer's bytes [off, off + n).
fn fo_line_in(off: u64, n: u64) -> u64 {
    if n >= IN_CAP {
        tf_halt(71);
        return 0;
    }
    let i = 0;
    while i < n && i < IN_CAP fuel IN_CAP {
        inb[i] = tf_in8(wadd(off, i));
        i = i + 1;
    }
    return fo_run(n);
}

// ---- config ----

var fc_rpc: [u8; 2048];                // TF_URL_CAP
@range(TF_URL_CAP) var fc_rpcn: u64;
var fc_start: u64;
var fc_ready: u64;
var fc_r8: [u8; 8];
var fc_s_rpc: [u8; 3] = "rpc";
var fc_s_start: [u8; 5] = "start";
var fc_s_poll: [u8; 7] = "poll_ms";
var fc_s_lines: [u8; 7] = "#lines\n";
var fc_s_mem: [u8; 4] = "#mem";
var fc_l_c: [u8; 6] = "C 4217";
var fc_l_e: [u8; 7] = "E 21600";

