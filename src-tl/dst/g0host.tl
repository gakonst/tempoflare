// The DST's module host: gen0's module of the program under test (prefix
// g0m), run op by op on frames from stdin. dst/native_g0.tl starts it
// through scripts/dst-host.sh, which builds it per program from rt.tl,
// exec/word.tl, node/pc_lg.tl, the module (which sets its own constants)
// and this file. Its cells are a store
// of its own laid out as dst/store.tl's, cells[state][a][b] over the DST's
// key pool: a key word the module reads or writes stands for its index in
// the pool, and a key the state does not have (a scalar's, a map's second)
// for index 0, as the DST's store keeps them.
//
// Frames are u64 words, little-endian. On stdin:
//   2 SET n, then n x (state, a, b, 4 limbs): cells the DST wrote itself
//   3 RESET ns, ns state kinds (0 scalar, 1 map, 2 two-key map), n, then
//     n key words of 4 limbs: the pool; every cell 0
//   4 CALL op rollback nargs, then nargs words of 4 limbs
// The reply to a CALL, on stdout: r (0, the 1-based error, LR_FAULT,
// GH_WALK + s when walk statement s went past interp.tl's limits, or
// GH_MISS when the module named a key outside the pool), n, then
// n x (state, a, b, 4 limbs): every cell the op wrote, once each in the
// order of their first writes, with its value after the op. A rollback op
// that fails puts back what it wrote (the cells are still listed, with
// their old values). The host writes GH_READY first and exits 0 at the end
// of stdin.
//
// Walks: interp.tl reverts a walk with its token once it would start a
// link past IT_WALK_FUEL (65,536) links, or with IT_WALK_JR (16,384)
// writes journalled in the op, its stand-in for the gas the node meters on
// every link read; the DST has no gas, so a cyclic list would run the
// module to its 2^24-link cap. scripts/dst-host.sh puts a call of gh_walk
// at the top of each walk loop of the host's copy of the module (gen0's
// "while lr_iszero(CUR) == 0 && jS < 16777216 ..." head, jS the walk's
// links so far, where interp.tl's n counts the same), which ends the op
// with GH_WALK + S under interp.tl's own condition. Then every write of
// the op is put back, as interp.tl's revert does for any op, and the
// reply lists the cells with their old values, as for a rollback op.

const GH_READY = 8314034186051424256;
const GH_MISS = 4294967294;
const GH_STATES = 64;
const GH_POOL = 32;
const GH_CELLS = 65536;
// interp.tl's journal: its op's statements and a walk's IT_WALK_JR more
const GH_LOG = 81920;
const GH_WALK = 1099511627776;
const GH_WALK_FUEL = 65536;
const GH_WALK_JR = 16384;

var gh_c: [u64; 262144];
var gh_pool: [u64; 128];
var gh_kind: [u64; 64];
@range(32) var gh_np: u64;
var gh_miss: u64;
var gh_ls: [u64; 81920];
var gh_la: [u64; 81920];
var gh_lb: [u64; 81920];
var gh_old: [u64; 327680];
@range(81921) var gh_nlog: u64;
// gh_call's reply: gh_seen[cell] is gh_stamp once the cell is counted and
// gh_stamp + 1 once it is listed.
var gh_seen: [u64; 65536];
var gh_stamp: u64;
var gh_args: [u8; 384];
var gh_in: [u8; 65536];
@range(65536) var gh_ip: u64;
@range(65536) var gh_fill: u64;
var pa_data: u64;
var pa_len: u64;

// The next byte of stdin; exits 0 at its end.
@total fn gh_byte() -> u64 {
    if gh_ip >= gh_fill {
        let it = 0;
        let r = 0;
        while it < 1048576 fuel 1048576 {
            it = it + 1;
            r = read(0, gh_in, 0, 65536);
            if r > 65536 && rt_retry(r, 0, 1) == 1 {
                continue;
            }
            break;
        }
        if r == 0 || r > 65536 {
            flush();
            exit(0);
            return 0;
        }
        gh_fill = r;
        gh_ip = 0;
    }
    let i = gh_ip;
    if i >= 65536 {
        exit(3);
        return 0;
    }
    gh_ip = i + 1;
    return gh_in[i];
}

@total fn gh_word() -> u64 {
    let v = 0;
    let k = 0;
    while k < 8 fuel 8 {
        let b = gh_byte();
        v = v | (b << (8 * k));
        k = k + 1;
    }
    return v;
}

@total fn gh_put(v: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        put((v >> (8 * k)) & 255);
        k = k + 1;
    }
    return 0;
}

// The pool index of the key word at k; a word outside the pool sets
// gh_miss.
@total @span(k, 32) fn gh_key(k: u64) -> u64 {
    let l0 = load64(k);
    let l1 = load64(k + 8);
    let l2 = load64(k + 16);
    let l3 = load64(k + 24);
    let i = 0;
    while i < gh_np && i < GH_POOL fuel GH_POOL {
        let q = i * 4;
        if q + 3 >= 128 {
            return 0;
        }
        if gh_pool[q] == l0 && gh_pool[q + 1] == l1 && gh_pool[q + 2] == l2 && gh_pool[q + 3] == l3 {
            return i;
        }
        i = i + 1;
    }
    gh_miss = 1;
    return 0;
}

// Cell (s, a, b)'s index, or GH_CELLS outside the store.
@total fn gh_ix(s: u64, a: u64, b: u64) -> u64 {
    let np = gh_np;
    if s >= GH_STATES || np > GH_POOL || a >= np || b >= np {
        return GH_CELLS;
    }
    let ix = (s * np + a) * np + b;
    if ix >= GH_CELLS {
        return GH_CELLS;
    }
    return ix;
}

@total fn gh_cell_get(ix: u64, j: u64) -> u64 {
    if ix >= GH_CELLS || j >= 4 {
        return 0;
    }
    let q = ix * 4 + j;
    if q >= 262144 {
        return 0;
    }
    return gh_c[q];
}

@total fn gh_cell_set(ix: u64, j: u64, v: u64) -> u64 {
    if ix >= GH_CELLS || j >= 4 {
        return 0;
    }
    let q = ix * 4 + j;
    if q >= 262144 {
        return 0;
    }
    gh_c[q] = v;
    return 0;
}

// Cell (s, k0, k1)'s index, or GH_CELLS outside the store.
@total @span(k0, 32, k1, 32) fn gh_cell(s: u64, k0: u64, k1: u64) -> u64 {
    if s >= GH_STATES {
        return GH_CELLS;
    }
    let k = gh_kind[s];
    let a = 0;
    let b = 0;
    if k != 0 {
        a = gh_key(k0);
    }
    if k == 2 {
        b = gh_key(k1);
    }
    return gh_ix(s, a, b);
}

@total @span(d, 32, k0, 32, k1, 32) fn g0m_get(d: u64, s: u64, k0: u64, k1: u64) -> u64 {
    let ix = gh_cell(s, k0, k1);
    if ix >= GH_CELLS {
        gh_miss = 1;
    }
    let j = 0;
    while j < 4 fuel 4 {
        store64(d + 8 * j, gh_cell_get(ix, j));
        j = j + 1;
    }
    return 0;
}

// Each write is logged for the reply with the cell's old value, which a
// failed rollback op puts back.
@total @span(k0, 32, k1, 32, v, 32) fn g0m_put(s: u64, k0: u64, k1: u64, v: u64) -> u64 {
    let ix = gh_cell(s, k0, k1);
    if ix >= GH_CELLS {
        gh_miss = 1;
        return 0;
    }
    let n = gh_nlog;
    if n >= GH_LOG {
        exit(4);
        return 0;
    }
    // ix = (s * np + a) * np + b
    let np = gh_np;
    if np == 0 {
        return 0;
    }
    gh_ls[n] = s;
    gh_la[n] = (ix / np) % np;
    gh_lb[n] = ix % np;
    let j = 0;
    while j < 4 fuel 4 {
        let q = n * 4 + j;
        if q >= 327680 {
            return 0;
        }
        gh_old[q] = gh_cell_get(ix, j);
        gh_cell_set(ix, j, load64(v + 8 * j));
        j = j + 1;
    }
    gh_nlog = n + 1;
    return 0;
}

// A fresh op's unpacked read and a fresh let's packed word ("node fresh"):
// the host's cells are not packed words, so there is nothing to forget.
@total fn g0m_pfresh() -> u64 {
    return 0;
}

@total fn g0m_pforget(s: u64, k0: u64, k1: u64) -> u64 {
    return 0;
}

// 1 when a walk at the top of a loop with j links behind it would go past
// interp.tl's limits (see the header): the op then ends with GH_WALK + S.
@total fn gh_walk(j: u64) -> u64 {
    if j >= GH_WALK_FUEL || gh_nlog >= GH_WALK_JR {
        return 1;
    }
    return 0;
}

// Put back a failed rollback op's writes, newest first.
@total fn gh_rollback() -> u64 {
    let k = gh_nlog;
    while k > 0 fuel 81921 {
        k = k - 1;
        if k >= GH_LOG {
            return 0;
        }
        let ix = gh_ix(gh_ls[k], gh_la[k], gh_lb[k]);
        let j = 0;
        while j < 4 fuel 4 {
            let q = k * 4 + j;
            if q >= 327680 {
                return 0;
            }
            gh_cell_set(ix, j, gh_old[q]);
            j = j + 1;
        }
    }
    return 0;
}

fn gh_call() -> u64 {
    let op = gh_word();
    let rb = gh_word();
    let na = gh_word();
    if na > 12 {
        exit(3);
        return 0;
    }
    let i = 0;
    while i < na * 4 && i < 48 fuel 48 {
        store64(bufaddr(gh_args) + 8 * i, gh_word());
        i = i + 1;
    }
    gh_nlog = 0;
    gh_miss = 0;
    let r = g0m_call(op, bufaddr(gh_args));
    let wk = 0;
    if r >= GH_WALK && r - GH_WALK < GH_WALK {
        wk = 1;
    }
    if (r != 0 && rb != 0) || wk != 0 {
        gh_rollback();
    }
    if gh_miss != 0 {
        r = GH_MISS;
    }
    gh_put(r);
    gh_reply();
    flush();
    return 0;
}

// The cells the op wrote, each once (see the header): their count, then
// each cell.
fn gh_reply() -> u64 {
    if gh_stamp > 18446744073709551612 {
        // unreachable in a run: 2^63 calls
        exit(3);
        return 0;
    }
    gh_stamp = gh_stamp + 2;
    let st = gh_stamp;
    let nl = gh_nlog;
    let n = 0;
    let k = 0;
    while k < nl && k < GH_LOG fuel GH_LOG {
        let ix = gh_ix(gh_ls[k], gh_la[k], gh_lb[k]);
        if ix < GH_CELLS && gh_seen[ix] != st && n < GH_CELLS {
            gh_seen[ix] = st;
            n = n + 1;
        }
        k = k + 1;
    }
    gh_put(n);
    k = 0;
    while k < nl && k < GH_LOG fuel GH_LOG {
        let ix = gh_ix(gh_ls[k], gh_la[k], gh_lb[k]);
        if ix < GH_CELLS && gh_seen[ix] == st {
            gh_seen[ix] = st + 1;
            gh_put(gh_ls[k]);
            gh_put(gh_la[k]);
            gh_put(gh_lb[k]);
            let j = 0;
            while j < 4 fuel 4 {
                gh_put(gh_cell_get(ix, j));
                j = j + 1;
            }
        }
        k = k + 1;
    }
    return 0;
}

fn main() -> u64 {
    w_init();
    gh_put(GH_READY);
    flush();
    let it = 0;
    while it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        let tag = gh_word();
        if tag == 2 {
            let n = gh_word();
            let k = 0;
            while k < n && k < 1048576 fuel 1048576 {
                let s = gh_word();
                let a = gh_word();
                let b = gh_word();
                let ix = gh_ix(s, a, b);
                let j = 0;
                while j < 4 fuel 4 {
                    gh_cell_set(ix, j, gh_word());
                    j = j + 1;
                }
                k = k + 1;
            }
        } else if tag == 3 {
            let ns = gh_word();
            let t = 0;
            while t < ns && t < 1048576 fuel 1048576 {
                let k = gh_word();
                if t < GH_STATES {
                    gh_kind[t] = k;
                }
                t = t + 1;
            }
            let n = gh_word();
            if n > GH_POOL {
                exit(3);
                return 0;
            }
            let i = 0;
            while i < n * 4 && i < 128 fuel 128 {
                gh_pool[i] = gh_word();
                i = i + 1;
            }
            gh_np = n;
            let q = 0;
            while q < GH_STATES * n * n * 4 && q < 262144 fuel 262144 {
                gh_c[q] = 0;
                q = q + 1;
            }
        } else if tag == 4 {
            gh_call();
        } else {
            exit(3);
            return 0;
        }
    }
    return 0;
}
@halts("a test or tool: bad input or a failed check stops it");
