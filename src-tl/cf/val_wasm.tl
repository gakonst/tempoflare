// The Validator DO core's imports, exports and syscalls (tlc build0
// wasm-tf): src-tl/cf/follow_wasm.tl's imports and exports, and
// tf_syscall6 for what drivers/sx_validator.tl asks of the kernel: the
// clock and randomness from the host, its stdout and stderr lines to the
// host's log, no files (open fails: no journal, no environment) and no
// processes. Last in the build list.

// The heap's notes (tl0c/wasm.tl w_note, w_nomem) of 1 MiB or more as a
// log line: "heap <note> <bytes> left <bytes>" (1000 exhausted, 1002 a
// mapping, 1003 the arena carved, 1004 an arena allocation).
var tfw_nb: [u8; 64];
@total fn tfw_dec(k: u64, v: u64) -> u64 {
    let d = 1;
    let x = v;
    while x >= 10 && d < 20 fuel 20 {
        x = x / 10;
        d = d + 1;
    }
    let i = 0;
    let y = v;
    while i < d && i < 20 fuel 20 {
        let at = wadd(k, wsub(wsub(d, 1), i));
        if at < 64 {
            tfw_nb[at] = '0' + y % 10;
        }
        y = y / 10;
        i = i + 1;
    }
    return wadd(k, d);
}
@total fn tfw_note(n: u64, a: u64, b: u64) -> u64 {
    tfw_nb[0] = 'h';
    tfw_nb[1] = 'e';
    tfw_nb[2] = 'a';
    tfw_nb[3] = 'p';
    tfw_nb[4] = ' ';
    let k = tfw_dec(5, n);
    if k < 63 {
        tfw_nb[k] = ' ';
    }
    k = tfw_dec(wadd(k, 1), a);
    if k < 63 {
        tfw_nb[k] = ' ';
    }
    k = tfw_dec(wadd(k, 1), b);
    if k > 64 {
        k = 64;
    }
    tf_log(bufaddr(tfw_nb), k);
    return 0;
}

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
        tf_log(b, c);
        return c;
    }
    if n == 39 || n == 110 {
        return 1;
    }
    if n == 60 || n == 231 {
        tf_halt(a);
        return 0;
    }
    if n == 13 || n == 14 || n == 35 || n == 72 || n == 3 {
        return 0;
    }
    if n == 1000 || ((n == 1002 || n == 1003 || n == 1004) && a >= 1048576) {
        tfw_note(n, a, b);
        return 0;
    }
    if n == 1002 || n == 1003 || n == 1004 {
        return 0;
    }
    // open, openat and everything else: ENOENT for opens, ENOSYS otherwise
    if n == 2 || n == 257 {
        return wsub(0, 2);
    }
    return wsub(0, 38);
}

@import("tf", "now") @total fn tf_now() -> u64 {
    return 0;
}

@import("tf", "rand") @total @span(p, n) fn tf_rand(p: u64, n: u64) -> u64 {
    return 0;
}

@import("tf", "log") @total @span(p, n) fn tf_log(p: u64, n: u64) -> u64 {
    return 0;
}

@import("tf", "halt") @total fn tf_halt(code: u64) -> u64 {
    return 0;
}

@import("tf", "pg_get") @total @span(kp, kl, vp, vc) fn pg_get(t: u64, kp: u64, kl: u64, vp: u64, vc: u64) -> u64 {
    return TF_NONE;
}

@import("tf", "pg_put") @total @span(kp, kl, vp, vl) fn pg_put(t: u64, kp: u64, kl: u64, vp: u64, vl: u64) -> u64 {
    return 0;
}

@import("tf", "pg_del") @total @span(kp, kl) fn pg_del(t: u64, kp: u64, kl: u64) -> u64 {
    return 0;
}

@import("tf", "pg_sync") @total fn pg_sync() -> u64 {
    return 0;
}

@export("tf_in") fn tfx_in() -> u64 {
    return tf_in();
}

@export("tf_out") fn tfx_out() -> u64 {
    return tf_out();
}

@export("tf_init") fn tfx_init(p: u64, n: u64) -> u64 {
    return tfs_init(p, n);
}

@export("tf_step") fn tfx_step(k: u64, n: u64) -> u64 {
    return tfs_step(k, n);
}
