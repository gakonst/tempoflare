// Live follower support (node lane, follow): streaming stdin for the vector
// lines of node/fetch.sh, a wall clock, and the ring of recent parents the
// follower rolls back to on a reorg. Build after node/vectors.tl and
// node/import.tl; the driver is drivers/node_follow.tl.
//
// vectors.tl's read_in() reads stdin to EOF; a follower cannot wait for EOF,
// so fol_line() reads only until the next complete line is buffered and
// compacts consumed input so a run of any length fits in inb.

@deterministic;

var fol_eof: u64;
var fol_scan: u64;   // inb[ip..fol_scan] holds no newline
var fol_ts: [u8; 16]; // struct timespec
var fol_skip: u64;   // dropping the rest of a line longer than IN_CAP
var fol_ncap: u64;   // lines dropped that way (cap_full CapKind.Input)

@total fn fol_init() -> u64 {
    fol_ring_init();
    return 0;
}

// The follower's world seam (tl0c/det.tl): its clock read.
world follow_os { clock: fol_now_us; }
// Wall clock in microseconds (clock_gettime(CLOCK_REALTIME), syscall 228).
@total fn fol_now_us() -> u64 {
    syscall6(228, 0, bufaddr(fol_ts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(fol_ts)), 1000000), load64(bufaddr(fol_ts) + 8) / 1000);
}

// Moves inb[ip..in_len] to the front (fol_line calls it with ip <= fol_scan
// <= in_len <= IN_CAP).
@halts("unreviewed") fn fol_compact() -> u64 {
    let m = in_len;
    let p = ip;
    if m > IN_CAP || p > m || fol_scan < p {
        exit(5);
    }
    let j = p;
    while j < m && j >= p fuel IN_CAP {
        inb[j - p] = inb[j];
        j = j + 1;
    }
    fol_scan = fol_scan - p;
    in_len = m - p;
    ip = 0;
    return 0;
}

// Blocks until inb[ip..] starts with a complete line (leading blanks
// skipped). 1 when one is there (or an unterminated last line at EOF), 0 at
// EOF with nothing left.
fn fol_line() -> u64 {
    let it = 0;
    while it < 1000000000 fuel 1000000000 {
        it = it + 1;
        let m = in_len;
        if m > IN_CAP {
            exit(5);
        }
        if fol_skip == 1 {
            // Drop input up to the end of the oversized line.
            let p = ip;
            while p < m && inb[p] != '\n' fuel IN_CAP {
                p = p + 1;
            }
            ip = p;
            if p < m {
                fol_skip = 0;
            } else {
                ip = 0;
                in_len = 0;
                m = 0;
                fol_scan = 0;
            }
        }
        skip_sp();
        let s = fol_scan;
        if s < ip {
            s = ip;
        }
        // eight bytes at a time while none is a newline (a zero byte of
        // x ^ 0x0a.. sets its top bit in (x - 0x01..) & ~x & 0x80..)
        let base = bufaddr(inb);
        while s <= m && m - s >= 8 fuel IN_CAP {
            let x = load64(base + s) ^ 0x0a0a0a0a0a0a0a0a;
            if (wsub(x, 0x0101010101010101) & not(x) & 0x8080808080808080) != 0 {
                break;
            }
            s = s + 8;
        }
        while s < m fuel IN_CAP {
            if inb[s] == '\n' {
                fol_scan = s;
                return 1;
            }
            s = s + 1;
        }
        fol_scan = s;
        if fol_eof == 1 {
            if ip < m {
                return 1;
            }
            return 0;
        }
        if ip > 0 && (ip > IN_CAP / 4 || m == IN_CAP) {
            fol_compact();
            m = in_len;
            if m > IN_CAP {
                exit(5);
            }
        }
        if m == IN_CAP && fol_skip == 0 {
            // One line longer than the buffer: drop it (its block never
            // imports; the next block re-anchors) and count it.
            cap_hit(CapKind.Input);
            fol_ncap = wadd(fol_ncap, 1);
            fol_skip = 1;
            ip = m;
            continue;
        }
        let r = read(0, inb, m, IN_CAP - m);
        if r == 0 || r > IN_CAP - m {
            fol_eof = 1;
        } else {
            in_len = m + r;
        }
    }
    return 0;
}

// ---- ring of accepted blocks: the parent record imp_advance leaves ----
// Slot number % FOL_RING holds block number's hash and the imp_p_* fields
// it set, so a block whose parent is a recent block other than the last
// one (a reorg, or the fetcher re-sending from a common ancestor) links to
// it instead.
const FOL_RING = 1024;
const FOL_NONE = 18446744073709551615;
var fol_r_num: [u64; FOL_RING];
var fol_r_ms: [Millis; FOL_RING];
var fol_r_gl: [u64; FOL_RING];
var fol_r_gu: [u64; FOL_RING];
var fol_r_bf: [u64; FOL_RING];
var fol_r_ex: [u64; FOL_RING];
var fol_r_bu: [u64; FOL_RING];
var fol_r_hash: [u8; FOL_RING * 32];
var fol_r_root: StateRoot;   // 32 per slot

@total fn fol_ring_init() -> u64 {
    fol_r_root = nd_alloc(FOL_RING * 32);
    let i = 0;
    while i < FOL_RING fuel FOL_RING {
        fol_r_num[i] = FOL_NONE;
        i = i + 1;
    }
    return 0;
}

// After imp_advance: remember the parent record it set.
@total fn fol_ring_save() -> u64 {
    let s: u64 = imp_p_number % FOL_RING;
    fol_r_num[s] = imp_p_number;
    fol_r_ms[s] = imp_p_ms;
    fol_r_gl[s] = imp_p_gas_limit;
    fol_r_gu[s] = imp_p_gas_used;
    fol_r_bf[s] = imp_p_base_fee;
    fol_r_ex[s] = imp_p_excess;
    fol_r_bu[s] = imp_p_blob_used;
    mem_copy(bufaddr(fol_r_hash) + s * 32, imp_p_hash, 32);
    mem_copy(fol_r_root + s * 32, imp_p_state_root, 32);
    return 0;
}

// 1 when block num with hash h32 is in the ring.
@total @span(h32, 32) fn fol_ring_has(num: u64, h32: u64) -> u64 {
    let s = num % FOL_RING;
    if fol_r_num[s] != num {
        return 0;
    }
    return mem_eq(bufaddr(fol_r_hash) + s * 32, h32, 32);
}

// Makes ring block num the parent again (caller checked fol_ring_has).
@total fn fol_ring_restore(num: u64) -> u64 {
    let s = num % FOL_RING;
    imp_have_parent = 1;
    imp_p_number = num;
    imp_p_ms = fol_r_ms[s];
    imp_p_gas_limit = fol_r_gl[s];
    imp_p_gas_used = fol_r_gu[s];
    imp_p_base_fee = fol_r_bf[s];
    imp_p_excess = fol_r_ex[s];
    imp_p_blob_used = fol_r_bu[s];
    mem_copy(imp_p_hash, bufaddr(fol_r_hash) + s * 32, 32);
    mem_copy(imp_p_state_root, fol_r_root + s * 32, 32);
    return 0;
}

// Forgets ring blocks above num (they are on the abandoned branch).
@halts("unreviewed") fn fol_ring_drop_above(num: u64, upto: u64) -> u64 {
    if num == 0xffffffffffffffff || upto == 0xffffffffffffffff {
        rt_fatal(97);                   // num + 1 or the walk past upto overflows: halts as the old loop trapped
        return 0;
    }
    let k = wadd(num, 1);
    let n = 0;
    while n < FOL_RING && k <= upto fuel FOL_RING {
        n = n + 1;
        let s = k % FOL_RING;
        if fol_r_num[s] == k {
            fol_r_num[s] = FOL_NONE;
        }
        k = wadd(k, 1);
    }
    if k <= upto {
        rt_fatal(97);                   // more than FOL_RING blocks: halts where the old walk ran out of fuel
    }
    return 0;
}
