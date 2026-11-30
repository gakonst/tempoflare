// tl0c/mem.tl's default-on rules (tlc mem0), each a shape the node's
// builds use: a halting wrapper never returns 0 (shm: "if m == 0 {
// exit }"), so first-use blocks and functions on its result count once
// (buf_get, the first-use block; tab_init, its flag set after the calls);
// a block under a local flag runs once per call (main's "if done == 0");
// a counter's bound is its increments times their loops' trips (n in
// count_map); a call's value is its returns' largest form (cells(cap));
// "if p == 0 { p = mmap(...) }" before the return makes p nonzero
// (pick); a call into a cycle that maps nothing adds no mappings (walk);
// a mapping of a file descriptor is a file mapping (fmap, beside the
// bound); @mem_once is the counted escape for a once-only body no rule
// proves (two_flag). The bound is finite: @mem_budget(1 GiB) holds.
// Runs: exit 0.
const PG = 1048576;
var buf: u64;
var tab: u64;
var tab_ok: u64;
var big: u64;
var ctl: u64;
var live: u64;
@trusted("raw mmap: 0 when it fails") fn rawmap(n: u64) -> u64 {
    let m = syscall6(9, 0, n, 3, 34, 18446744073709551615, 0);
    if m > 18446744073709547520 {
        return 0;
    }
    return m;
}
fn shm(n: u64) -> u64 {
    let m = rawmap(n);
    if m == 0 {
        exit(97);
    }
    return m;
}
fn buf_get() -> u64 {
    if buf == 0 {
        buf = shm(PG);
    }
    return buf;
}
fn tab_init() -> u64 {
    if tab_ok == 1 {
        return 0;
    }
    tab = shm(4 * PG);
    tab_ok = 1;
    return 0;
}
fn cells(cap: u64) -> u64 {
    let c = cap / 512;
    if c < 4096 {
        return 4096;
    }
    return c;
}
fn count_map(k: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < 64 fuel 64 {
        if (k >> i) & 1 == 1 {
            n = wadd(n, 1);
        }
        i = i + 1;
    }
    return mmap(wmul(n, 4096) + 64);
}
@trusted("mmap(2) at a hint, else anywhere: halts when both fail") fn pick(a: u64, n: u64) -> u64 {
    let p = 0;
    if a != 0 {
        let q = syscall6(9, a, n, 3, 34, 18446744073709551615, 0);
        if q < 18446744073709547520 {
            p = q;
        }
    }
    if p == 0 {
        p = syscall6(9, 0, n, 3, 34, 18446744073709551615, 0);
        if p > 18446744073709547520 {
            exit(97);
        }
    }
    return p;
}
@rec(8) fn walk(d: u64, k: u64) -> u64 {
    if d == 0 || k == 0 {
        return 0;
    }
    return walk(d - 1, k / 2) + 1;
}
@trusted("mmap(2) of a file read-only") fn fmap(fd: u64, n: u64) -> u64 {
    return syscall6(9, 0, n, 1, 2, fd, 0);
}
@mem_once("its rest runs only with ctl == 0 and live != 0 and leaves ctl nonzero or live 0") fn two_flag() -> u64 {
    if live == 0 || ctl != 0 {
        return 0;
    }
    ctl = rawmap(PG);
    if ctl == 0 {
        live = 0;
    }
    return 0;
}
@mem_budget(1073741824) fn main() -> u64 {
    live = 1;
    big = mmap(cells(1048576) * 8);
    let i = 0;
    let done = 0;
    while i < 1000 fuel 1000 {
        buf_get();
        tab_init();
        two_flag();
        if walk(8, i) > 64 {
            return 1;
        }
        if done == 0 {
            let q = shm(2 * PG);
            store8(q, 1);
            done = 1;
        }
        i = i + 1;
    }
    let c = count_map(255);
    let p = pick(0, PG);
    fmap(0, 0);
    store8(c, 1);
    store8(p, 1);
    store8(big, 1);
    return 0;
}
@legacy;
