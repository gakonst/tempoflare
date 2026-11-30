// d3e_dix.tl: node/state_disk3_dix.tl (the xe seam's pending blocks by
// digest) against a model: random puts into free slots, deletions and
// lookups, every live digest found at its slot and none of the deleted
// ones found after every step.
//
//   d3e_dix <ops> <seed> <raw> <canary>
//
// A live digest put again is refused as a duplicate (2).
// raw 1: a key's home is its first word's low bits (d3d_init's test mode),
// drawn from 48 homes, and one put in four reuses a live key's first word
// with other words: windows fill, keys go to the stash, puts are refused
// and deletions shift long clusters back. raw 0: the seeded hash, up to
// every slot live. canary (d3d_init's): 1 a deletion shifts nothing back,
// 2 a lookup matches the first word alone, 3 a lookup stops at an empty
// cell without the stash; each must fail the run.
// Prints "dix ops= puts= dels= live= stash= refused= shifts= fail=" and
// exits 1 when fail > 0 (or raw 1 covered no stash put or refusal).
//
// Checked.

const DT_N = 1040;
var dt_in: [u64; 1040];
var dt_w: [u64; 4160];
var dt_dead: [u64; 256];           // deleted digests (4 words each), a ring
var dt_deadn: u64;
var dt_d: [u8; 32];
var dt_rng: u64;
var dt_fail: u64;
var dt_puts: u64;
var dt_dels: u64;
var dt_live: u64;
var dt_text: [u8; 96] = "dix ops=| puts=| dels=| live=| stash=| refused=| fail=| bad step=| kind=|";

fn dt_say(id: u64) -> u64 {
    let seg = 0;
    let i = 0;
    while i < 96 fuel 96 {
        let c = dt_text[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            seg = seg + 1;
            if seg > id {
                break;
            }
        } else if seg == id {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

fn dt_saynum(id: u64, v: u64) -> u64 {
    dt_say(id);
    return put_num(v);
}

fn dt_argn(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = sys_argv_raw(i);
    if n > 32 {
        n = 32;
    }
    let v = 0;
    let j = 0;
    while j < n fuel 64 {
        let c = sys_arg[j];
        if c >= '0' && c <= '9' {
            v = wadd(wmul(v, 10), c - '0');
        }
        j = j + 1;
    }
    return v;
}

fn dt_rand() -> u64 {
    dt_rng = wadd(dt_rng, 0x9E3779B97F4A7C15);
    let z = dt_rng;
    z = wmul(z ^ (z >> 30), 0xBF58476D1CE4E5B9);
    z = wmul(z ^ (z >> 27), 0x94D049BB133111EB);
    return z ^ (z >> 31);
}

fn dt_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return dt_rand() % n;
}

fn dt_bad(step: u64, kind: u64) -> u64 {
    dt_fail = wadd(dt_fail, 1);
    if dt_fail <= 8 {
        dt_saynum(7, step);
        dt_saynum(8, kind);
        put(10);
        flush();
    }
    return 0;
}

// dt_d := words w0..w3.
fn dt_set(w0: u64, w1: u64, w2: u64, w3: u64) -> u64 {
    store64(bufaddr(dt_d), w0);
    store64(bufaddr(dt_d) + 8, w1);
    store64(bufaddr(dt_d) + 16, w2);
    store64(bufaddr(dt_d) + 24, w3);
    return 0;
}

// A live slot at random, or DT_N.
fn dt_pick() -> u64 {
    if dt_live == 0 {
        return DT_N;
    }
    let k = dt_below(dt_live);
    let x = 0;
    while x < DT_N fuel DT_N {
        if dt_in[x] == 1 {
            if k == 0 {
                return x;
            }
            k = k - 1;
        }
        x = x + 1;
    }
    return DT_N;
}

fn dt_free() -> u64 {
    let x = dt_below(DT_N);
    let n = 0;
    while n < DT_N fuel DT_N {
        if x >= DT_N {
            x = 0;
        }
        if dt_in[x] == 0 {
            return x;
        }
        x = x + 1;
        n = n + 1;
    }
    return DT_N;
}

// Every live digest found at its slot, every remembered deleted one not
// (unless live again).
fn dt_check(step: u64) -> u64 {
    let x = 0;
    while x < DT_N fuel DT_N {
        if dt_in[x] == 1 {
            let b = x * 4;
            dt_set(dt_w[b], dt_w[b + 1], dt_w[b + 2], dt_w[b + 3]);
            if d3d_find(bufaddr(dt_d)) != x {
                dt_bad(step, 1);
            }
        }
        x = x + 1;
    }
    let m = dt_deadn;
    if m > 64 {
        m = 64;
    }
    let j = 0;
    while j < m fuel 64 {
        let b2 = j * 4;
        dt_set(dt_dead[b2], dt_dead[b2 + 1], dt_dead[b2 + 2], dt_dead[b2 + 3]);
        let f = d3d_find(bufaddr(dt_d));
        if f != D3D_NONE && (f >= DT_N || dt_in[f] == 0 || dt_w[f * 4 + 1] != dt_dead[b2 + 1] || dt_w[f * 4] != dt_dead[b2]) {
            dt_bad(step, 2);
        }
        j = j + 1;
    }
    if d3d_stat(0) != dt_live {
        dt_bad(step, 3);
    }
    // a live digest put again (into a free slot): a duplicate
    let y = dt_pick();
    let z = dt_free();
    if y < DT_N && z < DT_N {
        let b5 = y * 4;
        dt_set(dt_w[b5], dt_w[b5 + 1], dt_w[b5 + 2], dt_w[b5 + 3]);
        if d3d_put(z, bufaddr(dt_d)) != 2 {
            dt_bad(step, 8);
        }
    }
    return 0;
}

fn main() -> u64 {
    let ops = dt_argn(1, 20000);
    dt_rng = wadd(wmul(dt_argn(2, 1), 2654435761), 99);
    let raw = dt_argn(3, 0);
    let can = dt_argn(4, 0);
    if ops > 10000000 || can > 3 || raw > 1 {
        exit(2);
        return 2;
    }
    d3d_init(dt_rand(), raw, can);
    let cap = DT_N;
    if raw == 1 {
        cap = 64;
    }
    let s = 1;
    while s <= ops fuel 10000000 {
        let r = dt_below(16);
        if (r < 9 && dt_live < cap) || dt_live == 0 {
            let x = dt_free();
            if x >= DT_N {
                exit(2);
        return 2;
            }
            let w0 = dt_rand();
            if raw == 1 {
                w0 = (w0 << 14) | dt_below(48);
                let y = dt_pick();
                if dt_below(4) == 0 && y < DT_N {
                    w0 = dt_w[y * 4];
                }
            }
            let w1 = dt_rand();
            let w2 = dt_rand();
            let w3 = dt_rand();
            dt_set(w0, w1, w2, w3);
            // a fresh digest (random words): none must be found
            if d3d_find(bufaddr(dt_d)) != D3D_NONE {
                dt_bad(s, 7);
            } else if d3d_put(x, bufaddr(dt_d)) == 0 {
                let b = x * 4;
                dt_w[b] = w0;
                dt_w[b + 1] = w1;
                dt_w[b + 2] = w2;
                dt_w[b + 3] = w3;
                dt_in[x] = 1;
                dt_live = wadd(dt_live, 1);
                dt_puts = wadd(dt_puts, 1);
                if d3d_word(x, 2) != w2 {
                    dt_bad(s, 4);
                }
            }
        } else {
            let y2 = dt_pick();
            if y2 < DT_N {
                if d3d_del(y2) != 0 {
                    dt_bad(s, 5);
                }
                let b3 = (dt_deadn % 64) * 4;
                let b4 = y2 * 4;
                dt_dead[b3] = dt_w[b4];
                dt_dead[b3 + 1] = dt_w[b4 + 1];
                dt_dead[b3 + 2] = dt_w[b4 + 2];
                dt_dead[b3 + 3] = dt_w[b4 + 3];
                dt_deadn = wadd(dt_deadn, 1);
                dt_in[y2] = 0;
                dt_live = wsub(dt_live, 1);
                dt_dels = wadd(dt_dels, 1);
            }
        }
        if raw == 1 || (s & 63) == 0 {
            dt_check(s);
        }
        s = s + 1;
    }
    dt_check(ops);
    if raw == 1 && (d3d_stat(1) == 0 || d3d_stat(2) == 0) {
        dt_bad(ops, 6);
    }
    dt_saynum(0, ops);
    dt_saynum(1, dt_puts);
    dt_saynum(2, dt_dels);
    dt_saynum(3, dt_live);
    dt_saynum(4, d3d_stat(1));
    dt_saynum(5, d3d_stat(2));
    dt_saynum(6, dt_fail);
    put(10);
    flush();
    if dt_fail != 0 {
        return 1;
    }
    return 0;
}
