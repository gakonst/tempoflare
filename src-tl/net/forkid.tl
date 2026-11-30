// EIP-2124 fork identifiers: FORK_HASH = CRC32 (IEEE) of the genesis hash
// followed by each passed fork's activation as a big-endian u64, block
// forks first, then timestamp forks (EIP-6122); FORK_NEXT = the first fork
// not yet passed, or 0. Forks at block 0, at or before the genesis
// timestamp, and repeats are skipped, as reth's ForkFilter does.
//
// Build: net/forkid.tl YOURS.tl.
// API: fi_add_block(n) / fi_add_time(t) after fi_reset() (ascending or
// not: duplicates and order are handled); fi_compute(genesis32,
// genesis_time, head_number, head_time) -> FORK_HASH, with FORK_NEXT in
// fi_next. fi_crc(addr, n, crc) is plain CRC-32 continuation (start 0).
// fi_validate(genesis32, gtime, head, htime, rhash, rnext) -> ForkIdCheck.Ok |
// ForkIdCheck.Stale | ForkIdCheck.Incompat: EIP-2124's rules for a remote (hash, next)
// against the local forks (geth's forkid.newFilter, reth's ForkFilter).

// An EIP-2124 FORK_HASH: a CRC-32 value (fi_crc), compared and sent as
// 4 bytes; not the address of a 32-byte hash.
unit ForkHash;

var fi_tab: [u64; 256];
var fi_ready: u64;
var fi_blocks: [u64; 64];
@range(64) var fi_nb: u64;
var fi_times: [Timestamp; 64];
@range(64) var fi_nt: u64;
var fi_next: u64;
var fi_be: [u8; 8];

@total fn fi_init() -> u64 {
    if fi_ready == 1 {
        return 0;
    }
    let i = 0;
    while i < 256 fuel 256 {
        let c = i;
        let k = 0;
        while k < 8 fuel 8 {
            if (c & 1) == 1 {
                c = (c >> 1) ^ 0xedb88320;
            } else {
                c = c >> 1;
            }
            k = k + 1;
        }
        fi_tab[i] = c;
        i = i + 1;
    }
    fi_ready = 1;
    return 0;
}

// CRC-32 of crc's message followed by addr[0..n] (crc 0 for a new one).
@span(addr, n) fn fi_crc(addr: u64, n: u64, crc: u64) -> u64 {
    fi_init();
    if n > 1099511627776 {
        // the loop's fuel ran out
        rt_fatal(70);
        return 0;
    }
    let c = crc ^ 0xffffffff;
    let i = 0;
    while i < n fuel 1099511627776 {
        c = fi_tab[(c ^ mem_ld8(addr, n, i)) & 255] ^ (c >> 8);
        i = i + 1;
    }
    return c ^ 0xffffffff;
}

@total fn fi_reset() -> u64 {
    fi_nb = 0;
    fi_nt = 0;
    return 0;
}

// Insert v into fi_blocks (w = 0) or fi_times (w = 1), kept sorted,
// skipping duplicates; at most 64 each.
fn fi_get(w: u64, i: u64) -> u64 {
    if i >= 64 {
        // the array index trapped
        rt_fatal(70);
        return 0;
    }
    if w == 0 {
        return fi_blocks[i];
    }
    return fi_times[i];
}

fn fi_put(w: u64, i: u64, v: u64) -> u64 {
    if i >= 64 {
        // the array index trapped
        rt_fatal(70);
        return 0;
    }
    if w == 0 {
        fi_blocks[i] = v;
    } else {
        fi_times[i] = v;
    }
    return 0;
}

fn fi_ins(w: u64, n: u64, v: u64) -> u64 {
    if n > 64 {
        // fi_get(w, 64) trapped
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n fuel 64 {
        let x = fi_get(w, i);
        if x == v {
            return n;
        }
        if x > v {
            break;
        }
        i = i + 1;
    }
    if n >= 64 {
        return n;
    }
    let j = n;
    // j - i <= n < 64 shifts
    let t = 0;
    while t < 64 && j > i fuel 64 {
        fi_put(w, j, fi_get(w, j - 1));
        j = j - 1;
        t = t + 1;
    }
    fi_put(w, i, v);
    return n + 1;
}

fn fi_add_block(v: u64) -> u64 {
    if v == 0 {
        return 0;
    }
    let n = fi_ins(0, fi_nb, v);
    if n > 64 {
        rt_fatal(70);
        return 0;
    }
    fi_nb = n;
    return 0;
}

fn fi_add_time(v: Timestamp) -> u64 {
    let n = fi_ins(1, fi_nt, v);
    if n > 64 {
        rt_fatal(70);
        return 0;
    }
    fi_nt = n;
    return 0;
}

fn fi_upd(crc: u64, v: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        fi_be[k] = (v >> (56 - 8 * k)) & 255;
        k = k + 1;
    }
    return fi_crc(fi_be, 8, crc);
}

@span(genesis, 32) fn fi_compute(genesis: u64, gtime: Timestamp, head: BlockNum, htime: u64) -> ForkHash {
    let h = fi_crc(genesis, 32, 0);
    fi_next = 0;
    let nb = fi_nb;
    let nt = fi_nt;
    let i = 0;
    while i < nb fuel 64 {
        let f = fi_blocks[i];
        if f > head {
            fi_next = f;
            return h;
        }
        h = fi_upd(h, f);
        i = i + 1;
    }
    i = 0;
    while i < nt fuel 64 {
        let f = fi_times[i];
        if f > gtime {
            if f > htime {
                fi_next = f;
                return h;
            }
            h = fi_upd(h, f);
        }
        i = i + 1;
    }
    return h;
}


enum ForkIdCheck {
    Ok,
    Stale,
    Incompat,
}

var fi_hs: [ForkHash; 129];
var fi_fs: [u64; 129];
var fi_tm: [u64; 129];

// fi_hs[0..=k] = the hash after each fork (fi_hs[0] the genesis'),
// fi_fs[i] = fork i's activation (1-based), fi_tm[i] = 1 for a timestamp
// fork; returns k.
@span(genesis, 32) fn fi_all(genesis: u64, gtime: Timestamp) -> u64 {
    let h = fi_crc(genesis, 32, 0);
    fi_hs[0] = h;
    let nb = fi_nb;
    let nt = fi_nt;
    let k = 0;
    let i = 0;
    while i < nb fuel 64 {
        if k >= 128 {
            rt_fatal(70);
            return 0;
        }
        k = k + 1;
        h = fi_upd(h, fi_blocks[i]);
        fi_hs[k] = h;
        fi_fs[k] = fi_blocks[i];
        fi_tm[k] = 0;
        i = i + 1;
    }
    i = 0;
    while i < nt fuel 64 {
        if fi_times[i] > gtime {
            if k >= 128 {
                rt_fatal(70);
                return 0;
            }
            k = k + 1;
            h = fi_upd(h, fi_times[i]);
            fi_hs[k] = h;
            fi_fs[k] = fi_times[i];
            fi_tm[k] = 1;
        }
        i = i + 1;
    }
    return k;
}

fn fi_passed(i: u64, head: BlockNum, htime: Timestamp) -> u64 {
    if i >= 129 {
        // the array index trapped
        rt_fatal(70);
        return 0;
    }
    if fi_tm[i] == 1 {
        return fi_fs[i] <= htime;
    }
    return fi_fs[i] <= head;
}

@span(genesis, 32) fn fi_validate(genesis: u64, gtime: Timestamp, head: BlockNum, htime: Timestamp, rhash: ForkHash, rnext: u64) -> ForkIdCheck {
    let k = fi_all(genesis, gtime);
    if k > 128 {
        rt_fatal(70);
        return ForkIdCheck(0);
    }
    let c = 0;
    while c < k && fi_passed(c + 1, head, htime) == 1 fuel 128 {
        c = c + 1;
    }
    if c > 128 {
        rt_fatal(70);
        return ForkIdCheck(0);
    }
    if rhash == fi_hs[c] {
        if rnext == 0 {
            return ForkIdCheck.Ok;
        }
        // the remote's next fork already passed here: a value at or past
        // mainnet's genesis timestamp is a time, as geth reads it
        let past = rnext <= head;
        if rnext >= 1438269973 {
            past = rnext <= htime;
        }
        if past == 1 {
            return ForkIdCheck.Incompat;
        }
        return ForkIdCheck.Ok;
    }
    let i = 0;
    while i < c fuel 128 {
        if rhash == fi_hs[i] {
            if rnext == fi_fs[i + 1] {
                return ForkIdCheck.Ok;
            }
            return ForkIdCheck.Stale;
        }
        i = i + 1;
    }
    i = c + 1;
    // k - c <= 128 turns
    while i <= k fuel 129 {
        if rhash == fi_hs[i] {
            return ForkIdCheck.Ok;
        }
        i = i + 1;
    }
    return ForkIdCheck.Incompat;
}

unitless fi_add_time "returns a status (0), not a time; its parameter v is the fork's activation Timestamp";
unitless fi_compute.htime "seconds that callers derive inline from a Millis clock (tests/net_dpeers.tl passes sk_now_ms() / 1000), a conversion a unit cannot follow; fi_validate and fi_passed take it as a Timestamp";
@deterministic;
