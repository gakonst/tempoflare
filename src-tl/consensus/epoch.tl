// Epochs of the tl validator (tl0): Tempo's fixed epochs, the DKG outcome
// that starts each one, block header fields the transition reads, and the
// state file a restart resumes from. Build after rlp.tl, crypto/sha256.tl,
// consensus/codec.tl (cw_uint, cw_take) and sys.tl. Names ep_.
//
// Epochs (commonware FixedEpocher, tempo genesis config.epochLength): epoch
// e holds heights e L .. (e + 1) L - 1, so genesis is in epoch 0. The last
// block of epoch e - 1 (the boundary) carries epoch e's OnchainDkgOutcome in
// its extra data (genesis carries epoch 0's); the epoch's Simplex instance
// starts from it (its genesis digest is the boundary block's hash, view 1's
// parent view 0). The other blocks of an epoch may carry one dealer's signed
// DKG log (consensus/dkg.tl).
//
// OnchainDkgOutcome (tempo crates/dkg-onchain-artifacts):
//   epoch UInt; Output = summary 32, Sharing (mode u8 = 0, total u32 BE,
//   polynomial: UInt t then t compressed G2 coefficients), dealers, players,
//   revealed (sets: UInt n then n strictly increasing 32-byte keys);
//   next_players (set); is_next_full_dkg (bool byte).
// Epoch e's participants (in commonware's order, sorted keys) are its
// Output's players, its polynomial checks partial signatures and its
// constant term (the identity) certificates; a reshare keeps the identity.
// The DKG round run during epoch e has dealers = those players, players =
// next_players and previous = the Output (none when is_next_full_dkg).
//
//   ep_outcome(a, n)          1 when a..a+n is an outcome: ep_o_* below
//                             (addresses into a)
//   ep_hdr(b, n)              1 when b is an RLP block: ep_h_num, ep_h_ts
//                             (seconds), ep_h_parent, ep_h_x / ep_h_xn
//                             (extra data)
//   ep_of(h), ep_first(e), ep_last(e), ep_phase(h) (0 early, 1 midpoint,
//                             2 late: commonware EpochPhase)
//   ep_save(path, pn, epoch, boundary, hs, share, outcome, n) / ep_load(path)
//                             the state file: epoch, the boundary digest,
//                             the share for the epoch (or none) and the
//                             outcome bytes, written to path.tmp,
//                             fsynced, renamed over path and the
//                             directory fsynced (ep_publish); 0 when a
//                             step failed; ep_load fills ep_s_*
//   ep_path(b, bn, t, tn, e) "base.<tag><e>" in the arena

const EP_MAXSET = 64;
const EP_SCAP = 32768;
const EP_AMAX = 0x800000000000;    // addresses (user space) are below 2^47

var ep_len: Len;

var ep_o_epoch: Epoch;
var ep_o_out: u64;      // the Output encoding (summary .. revealed)
var ep_o_outn: u64;
var ep_o_total: u64;
var ep_o_t: u64;
var ep_o_coef: u64;
var ep_o_cn: u64;
var ep_o_dealers: u64;  // a set's encoding (UInt n, keys), count, length
var ep_o_ndealers: u64;
var ep_o_dealersn: u64;
var ep_o_players: u64;
var ep_o_nplayers: u64;
var ep_o_playersn: u64;
var ep_o_nrev: u64;
var ep_o_next: u64;
var ep_o_nnext: u64;
var ep_o_nextn: u64;
var ep_o_full: u64;

var ep_h_num: BlockNum;
var ep_h_ts: Timestamp;
var ep_h_parent: u64;
var ep_h_x: u64;
var ep_h_xn: u64;
var ep_h_b: u64;
var ep_h_n: u64;

var ep_s_epoch: Epoch;
var ep_s_bound: u64;
var ep_s_hasshare: u64;
var ep_s_share: u64;
var ep_s_out: u64;
var ep_s_outn: u64;
// The state file image (EP_SCAP + 256 bytes), a global so sys_write_file
// and ep_readall see its span.
var ep_sbuf: [u8; 33024];
var ep_magic: [u8; 8] = "TLEPOCH";
@range(9) var ep_dig: [u64; 24];
var ep_pathn: u64;          // the byte length of the last ep_path string

@total fn ep_of(h: u64) -> u64 {
    let l = ep_len;
    if l != 0 {
        return h / l;
    }
    return 0;
}

// A height past 2^64 halts (rt_fatal 70), as its overflow trapped.
@halts("unreviewed") fn ep_first(e: u64) -> u64 {
    let l = ep_len;
    if l == 0 {
        return 0;
    }
    if l <= 0xffffffff && e <= 0xffffffff {
        return e * l;
    }
    // past 2^32: exact, halting where e * l overflows (it trapped)
    let x = wmul(e, l);
    if x / l != e {
        rt_fatal(70);
    }
    return x;
}

@halts("unreviewed") fn ep_last(e: u64) -> u64 {
    let l = ep_len;
    if l != 0 && l <= 0xffffffff && e < 0xffffffff {
        return (e + 1) * l - 1;
    }
    // ep_len 0 or (e + 1) * ep_len past 2^64 trapped: halt there
    if l != 0 && e < U64_ALL {
        let f = e + 1;
        let x = wmul(f, l);
        if x != 0 && x / l == f {
            return x - 1;
        }
    }
    rt_fatal(70);
    return U64_ALL;
}

@total fn ep_phase(h: u64) -> u64 {
    let l = ep_len;
    let rel = h;
    if l != 0 {
        rel = h % l;
    }
    let mid = l / 2;
    if rel < mid {
        return 0;
    }
    if rel == mid {
        return 1;
    }
    return 2;
}

// -1 / 0 / 1 as 0 / 1 / 2 for a < b, a == b, a > b over n bytes.
// ct-public-fn: compares public bytes: it returns at the first byte that differs
@halts("unreviewed") @span(a, n, b, n) fn ep_cmp(a: u64, b: u64, n: u64) -> u64 {
    // past 4096 bytes the loop ran out of fuel (trapped) unless the bytes
    // differ earlier: compare the first 4096 and halt where it trapped
    let i = 0;
    while i < 4096 && i < n fuel 4096 {
        let x = mem_ld8(a, n, i);
        let y = mem_ld8(b, n, i);
        if x < y {
            return 0;
        }
        if x > y {
            return 2;
        }
        i = i + 1;
    }
    if n > 4096 {
        rt_fatal(70);
    }
    return 1;
}

// ct-public-fn: compares public bytes: ep_cmp returns at the first byte that differs
@total @span(a, n, b, n) fn ep_eq(a: u64, b: u64, n: u64) -> u64 {
    if ep_cmp(a, b, n) == 1 {
        return 1;
    }
    return 0;
}

@halts("unreviewed") @span(d, n, s, n) fn ep_cpy(d: u64, s: u64, n: u64) -> u64 {
    if n > 1048576 {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < n fuel 1048576 {
        mem_st8(d, n, i, mem_ld8(s, n, i) & 255);
        i = i + 1;
    }
    return 0;
}

// A set at cw_pos of buf (UInt n in lo..EP_MAXSET, then n strictly
// increasing 32-byte keys); n, cw_err on a violation.
@halts("unreviewed") @pre(buf < EP_AMAX) @span(buf, bn)
fn ep_set(buf: u64, bn: Len, lo: u64) -> u64 {
    let n = cw_uint_s(buf, bn, 32);
    if cw_err != 0 || n < lo || n > EP_MAXSET {
        cw_err = 1;
        return 0;
    }
    let k = 0;
    while k < n fuel EP_MAXSET {
        let p = cw_pos;
        if cw_take(32) == 0 {
            return 0;
        }
        if k > 0 {
            if p < 32 {
                rt_fatal(70);
                cw_err = 1;
                return 0;
            }
            if p >= EP_AMAX {
                rt_fatal(70);
                cw_err = 1;
                return 0;
            }
            if ep_cmp(mem_sl(buf, bn, p - 32, 32), mem_sl(buf, bn, p, 32), 32) != 0 {
                cw_err = 1;
                return 0;
            }
        }
        k = k + 1;
    }
    return n;
}

// Address of key i of the set encoding at s (count n < 128: one length byte).
@span(s, sn, return, 32) fn ep_set_key(s: u64, sn: u64, i: u64) -> u64 {
    // the set encoding: one count byte (EP_MAXSET < 128), then the keys;
    // off stays U64_ALL (mem_sl halts) unless key i is in the set
    let off = U64_ALL;
    if i < 256 && ep_get8(s, sn, 0) > i {
        off = 1 + 32 * i;
    }
    return mem_sl(s, sn, off, 32);
}

// Address of keys k .. k + len / 32 of the set encoding at s.
@span(s, sn, return, len) fn ep_set_kn(s: u64, sn: u64, k: u64, len: Len) -> u64 {
    // off stays U64_ALL (mem_sl halts) unless keys k .. k + len / 32 are in the set
    let off = U64_ALL;
    if k <= EP_MAXSET && len <= 32 * EP_MAXSET {
        if 32 * k + len <= 32 * ep_get8(s, sn, 0) {
            off = 1 + 32 * k;
        }
    }
    return mem_sl(s, sn, off, len);
}

// Index of the 32-byte key k in the set encoding at s (count n), or U64_ALL.
@halts("unreviewed") @span(s, sn, k, 32) fn ep_set_find(s: u64, sn: u64, n: u64, k: u64) -> u64 {
    if n > EP_MAXSET {
        rt_fatal(70);
        return U64_ALL;
    }
    let i = 0;
    while i < n fuel EP_MAXSET {
        if ep_eq(ep_set_key(s, sn, i), k, 32) == 1 {
            return i;
        }
        i = i + 1;
    }
    return U64_ALL;
}

// The 5 bytes at g (m of them mapped): 0, then a big-endian u32, as that
// u32; U64_ALL when m < 5 or the first byte is not 0.
@total @span(g, m) fn ep_be5(g: u64, m: u64) -> u64 {
    if m < 5 {
        return U64_ALL;
    }
    if mem_ld8(g, m, 0) != 0 {
        return U64_ALL;
    }
    return ((mem_ld8(g, m, 1) & 255) << 24) | ((mem_ld8(g, m, 2) & 255) << 16)
        | ((mem_ld8(g, m, 3) & 255) << 8) | (mem_ld8(g, m, 4) & 255);
}

@halts("unreviewed") @span(a, n) fn ep_outcome(a: u64, n: u64) -> u64 {
    if a >= EP_AMAX || n >= EP_AMAX {
        rt_fatal(70);
        return 0;
    }
    ep_o_cn = 0;
    cw_pos = 0;
    cw_end = n;
    cw_err = 0;
    ep_o_epoch = cw_uint_s(a, n, 64);
    let p0 = cw_pos;
    if cw_err != 0 {
        return 0;
    }
    if p0 > n {
        rt_fatal(70);
        return 0;
    }
    ep_o_out = a + p0;
    if cw_take(32) == 0 {
        return 0;
    }
    let p = cw_pos;
    if p > n {
        rt_fatal(70);
        return 0;
    }
    if p + 5 > n {
        return 0;
    }
    let t = ep_be5(a + p, n - p);
    if t == U64_ALL {
        return 0;
    }
    cw_pos = p + 5;
    if t == 0 || t > EP_MAXSET {
        return 0;
    }
    ep_o_total = t;
    let c = cw_uint_s(a, n, 32);
    if cw_err != 0 || c == 0 || c > t || c > EP_MAXSET {
        return 0;
    }
    ep_o_t = c;
    let q = cw_pos;
    if q > n {
        rt_fatal(70);
        return 0;
    }
    ep_o_coef = a + q;
    if cw_take(96 * c) == 0 {
        return 0;
    }
    ep_o_cn = 96 * c;
    q = cw_pos;
    if q > n {
        rt_fatal(70);
        return 0;
    }
    ep_o_dealers = a + q;
    ep_o_ndealers = ep_set(a, n, 1);
    let r = cw_pos;
    if r < q || r > n {
        rt_fatal(70);
        return 0;
    }
    ep_o_dealersn = r - q;
    q = r;
    ep_o_players = a + q;
    ep_o_nplayers = ep_set(a, n, 1);
    r = cw_pos;
    if r < q || r > n {
        rt_fatal(70);
        return 0;
    }
    ep_o_playersn = r - q;
    ep_o_nrev = ep_set(a, n, 0);
    r = cw_pos;
    if r < p0 || r > n {
        rt_fatal(70);
        return 0;
    }
    ep_o_outn = r - p0;
    q = r;
    ep_o_next = a + q;
    ep_o_nnext = ep_set(a, n, 1);
    r = cw_pos;
    if r < q || r > n {
        rt_fatal(70);
        return 0;
    }
    ep_o_nextn = r - q;
    if cw_err != 0 || r + 1 != n || ep_o_nplayers != t {
        return 0;
    }
    let b = mem_ld8(a + r, 1, 0);
    if b > 1 {
        return 0;
    }
    ep_o_full = b;
    return 1;
}

// ep_o_coef as the n-byte span ep_outcome checked (cw_take(96 * ep_o_t)
// inside its @span(a, n) buffer).
@trusted("ep_o_coef / ep_o_cn are set by ep_outcome only (their only assignments), ep_o_cn = 96 * ep_o_t after cw_take checked those bytes inside its @span(a, n) outcome, which callers keep mapped while they use it; halts unless n is ep_o_cn and nonzero") @span(return, n) fn ep_coef(n: u64) -> u64 {
    if n != ep_o_cn || n == 0 {
        rt_fatal(70);
        return 0;
    }
    return ep_o_coef;
}

// The outcome's dealer / player / next-player set encodings as the n-byte
// spans ep_outcome checked inside its @span(a, n) buffer.
@trusted("ep_o_dealers / ep_o_dealersn are set by ep_outcome only (their only assignments), together, after ep_set read the set encoding at ep_o_dealers inside its @span(a, n) outcome (q <= r <= n checked), which callers keep mapped while they use it; halts unless n is ep_o_dealersn") @span(return, n) fn ep_odealersw(n: u64) -> u64 {
    if n != ep_o_dealersn {
        rt_fatal(70);
        return 0;
    }
    return ep_o_dealers;
}

@trusted("ep_o_players / ep_o_playersn are set by ep_outcome only (their only assignments), together, after ep_set read the set encoding at ep_o_players inside its @span(a, n) outcome (q <= r <= n checked), which callers keep mapped while they use it; halts unless n is ep_o_playersn") @span(return, n) fn ep_oplayersw(n: u64) -> u64 {
    if n != ep_o_playersn {
        rt_fatal(70);
        return 0;
    }
    return ep_o_players;
}

@trusted("ep_o_next / ep_o_nextn are set by ep_outcome only (their only assignments), together, after ep_set read the set encoding at ep_o_next inside its @span(a, n) outcome (q <= r <= n checked), which callers keep mapped while they use it; halts unless n is ep_o_nextn") @span(return, n) fn ep_onextw(n: u64) -> u64 {
    if n != ep_o_nextn {
        rt_fatal(70);
        return 0;
    }
    return ep_o_next;
}

// The RLP block at b: header fields (TempoHeader: three uints, the Ethereum
// header as a nested list, then the consensus context). ep_h_b / ep_h_n
// record b and n when it succeeds (ep_h_b is 0 otherwise), so ep_hx and
// ep_hpar can check the fields lie inside them.
@span(b, n) fn ep_hdr(b: u64, n: u64) -> u64 {
    if b >= EP_AMAX || n >= EP_AMAX {
        rt_fatal(70);
        return 0;
    }
    ep_h_b = 0;
    if rlp_list(b, b + n) != 0 {
        return 0;
    }
    let lim = rd_end;
    if rlp_list(rd_off, lim) != 0 {
        return 0;
    }
    let he = rd_end;
    let p = rd_off;
    let f = 0;
    while f < 3 fuel 3 {
        if rlp_uint(p, he, 32) != 0 {
            return 0;
        }
        p = rd_end;
        f = f + 1;
    }
    if rlp_list(p, he) != 0 {
        return 0;
    }
    let ee = rd_end;
    p = rd_off;
    // 0 parent hash .. 8 number, 11 timestamp, 12 extra data
    f = 0;
    while f < 13 fuel 13 {
        if rlp_hdr(p, ee) != 0 {
            return 0;
        }
        if f == 0 {
            if rd_list != 0 || rd_len != 32 {
                return 0;
            }
            ep_h_parent = rd_off;
        }
        if f == 12 {
            if rd_list != 0 {
                return 0;
            }
            ep_h_x = rd_off;
            ep_h_xn = rd_len;
        }
        if f == 8 || f == 11 {
            if rlp_u64(p, ee) != 0 {
                return 0;
            }
            if f == 8 {
                ep_h_num = rd_val;
            } else {
                ep_h_ts = rd_val;
            }
        }
        p = rd_end;
        f = f + 1;
    }
    ep_h_b = b;
    ep_h_n = n;
    return 1;
}

// The extra data ep_hdr last found, as a span of n bytes: ep_h_x / ep_h_xn
// are rlp_hdr's rd_off / rd_len of field 12 of the block ep_hdr last parsed
// with success, at ep_h_b / ep_h_n (its b / n); its callers keep b mapped
// while they use them (arena blocks, never freed).
@trusted("ep_h_b / ep_h_n are assigned only in ep_hdr: zeroed at its start, set to its b / n only at its successful end, after ep_h_x / ep_h_xn (field 12) were set by that same call; b maps n bytes by ep_hdr's @span(b, n) and stays mapped (the arena never frees); halts unless ep_h_b != 0, ep_h_x..+ep_h_xn lies inside ep_h_b..+ep_h_n and n is ep_h_xn") @span(return, n) fn ep_hx(n: u64) -> u64 {
    if n != ep_h_xn || ep_h_x == 0 || ep_h_b == 0 || ep_h_x < ep_h_b {
        rt_fatal(70);
        return 0;
    }
    if ep_h_x - ep_h_b > ep_h_n || ep_h_xn > ep_h_n - (ep_h_x - ep_h_b) {
        rt_fatal(70);
        return 0;
    }
    return ep_h_x;
}

// The parent hash ep_hdr last found (32 bytes), checked as ep_hx is.
@trusted("ep_h_b / ep_h_n are assigned only in ep_hdr: zeroed at its start, set to its b / n only at its successful end, after ep_h_parent (field 0, rd_len 32) was set by that same call; b maps n bytes by ep_hdr's @span(b, n) and stays mapped (the arena never frees); halts unless ep_h_b != 0 and ep_h_parent..+32 lies inside ep_h_b..+ep_h_n") @span(return, 32) fn ep_hpar() -> u64 {
    if ep_h_b == 0 || ep_h_parent < ep_h_b || ep_h_parent - ep_h_b > ep_h_n || 32 > ep_h_n - (ep_h_parent - ep_h_b) {
        rt_fatal(70);
        return 0;
    }
    return ep_h_parent;
}

// Byte i of the dn bytes at d; halts when i is out of range.
@halts("unreviewed") @span(d, dn) fn ep_get8(d: u64, dn: u64, i: u64) -> u64 {
    if i >= dn {
        rt_fatal(70);
        return 0;
    }
    return mem_ld8(d, dn, i);
}

// Byte i of the dn bytes at d set to v; halts when i or v is out of range.
@halts("unreviewed") @span(d, dn) fn ep_put8(d: u64, dn: u64, i: u64, v: u64) -> u64 {
    if i >= dn || v > 255 {
        rt_fatal(70);
        return 0;
    }
    mem_st8(d, dn, i, v);
    return 0;
}

// Index of the first 0 in the sn bytes at s; halts when none is within
// min(sn, 4096) bytes.
@halts("unreviewed") @span(s, sn) fn ep_strlen(s: u64, sn: u64) -> u64 {
    let n = 0;
    while n < 4096 && n < sn fuel 4096 {
        if mem_ld8(s, sn, n) == 0 {
            return n;
        }
        n = n + 1;
    }
    // no 0 within 4096 bytes: the old loop ran out of fuel (trapped)
    rt_fatal(70);
    return n;
}

// "base.<tag><e>" (base and tag 0-terminated strings in their bsn and tsn
// bytes; no <e> when e is U64_ALL) as a new arena string of ep_pathn bytes.
@halts("unreviewed") @span(base, bsn, tag, tsn) fn ep_path(base: u64, bsn: u64, tag: u64, tsn: u64, e: u64) -> u64 {
    let bn = ep_strlen(base, bsn);
    let tn = ep_strlen(tag, tsn);
    if bn > 4096 || tn > 4096 {
        return 0;
    }
    let pn = bn + tn + 32;
    ep_pathn = pn;
    let p = mem_alloc8(pn);
    if p >= EP_AMAX {
        rt_fatal(70);
        return 0;
    }
    let i = 0;
    while i < bn fuel 4096 {
        ep_put8(p, pn, i, ep_get8(base, bsn, i));
        i = i + 1;
    }
    ep_put8(p, pn, bn, 46);
    i = 0;
    while i < tn fuel 4096 {
        ep_put8(p, pn, bn + 1 + i, ep_get8(tag, tsn, i));
        i = i + 1;
    }
    let k = bn + 1 + tn;
    let m = 0;
    let v = e;
    while e != U64_ALL && m < 24 && (m == 0 || v > 0) fuel 24 {
        ep_dig[m] = v % 10;
        v = v / 10;
        m = m + 1;
    }
    if m > 24 {
        return 0;
    }
    if m > 0 {
        let mm = m - 1;
        let j = 0;
        while j <= mm fuel 24 {
            ep_put8(p, pn, k + j, 48 + ep_dig[mm - j]);
            j = j + 1;
        }
    }
    ep_put8(p, pn, k + m, 0);
    return p;
}

// rename(2) of a to b.
// The world seam of the epoch store (tl0c/det.tl).
world epoch_disk { disk: ep_rename, ep_readall, ep_fsync; }

@trusted("rename(2) syscall") fn ep_rename(a: u64, b: u64) -> u64 {
    return syscall6(82, a, b, 0, 0, 0, 0);
}

// The file at path read into s (up to cap bytes): its length, or U64_ALL
// when it does not open.
@trusted("open(2)/read(2) syscalls into the caller's buffer s..s+cap") @span(s, cap) fn ep_readall(path: u64, s: u64, cap: u64) -> u64 {
    let fd = syscall6(SYS_OPEN, path, 0, 0, 0, 0, 0);
    if slt(fd, 0) == 1 {
        return U64_ALL;
    }
    let n = 0;
    while n < cap fuel 1048576 {
        let r = syscall6(SYS_READ, fd, s + n, cap - n, 0, 0, 0);
        if slt(r, 0) == 1 || r == 0 {
            break;
        }
        n = n + r;
    }
    sys_close(fd);
    return n;
}

const EP_SBUF = 33024;    // EP_SCAP + 256: ep_sbuf's bytes

// fsync(2) of fd (a file or a directory): the raw result.
@total fn ep_fsync(fd: u64) -> u64 {
    return syscall6(74, fd, 0, 0, 0, 0, 0);
}

// Renames tmp, whose bytes ep_fsync made durable, over path, then fsyncs
// the directory dir that holds both, so the rename is durable too: after
// a crash at any point path holds the whole old state or the whole new
// one. 1 when every step succeeded.
@after(ep_fsync) fn ep_publish(tmp: u64, path: u64, dir: u64) -> u64 {
    if ep_rename(tmp, path) != 0 {
        return 0;
    }
    // O_RDONLY|O_DIRECTORY
    let dfd = sys_open(dir, 65536, 0);
    if sk_bad(dfd) {
        return 0;
    }
    let r = ep_fsync(dfd);
    sys_close(dfd);
    if sk_bad(r) {
        return 0;
    }
    return 1;
}

// State file: "TLEPOCH" 0, epoch, boundary 32, has share, share 32,
// outcome length, outcome, sha256 of everything before it (32).
@span(path, pn, bound, 32, share, 32, out, n) fn ep_save(path: u64, pn: u64, epoch: Epoch, bound: u64, hs: u64, share: u64, out: u64, n: u64) -> u64 {
    if n > EP_SCAP {
        return 0;
    }
    let s = bufaddr(ep_sbuf);
    if s >= EP_AMAX {
        rt_fatal(70);
        return 0;
    }
    ep_cpy(s, ep_magic, 8);
    mem_put_le64(s + 8, epoch);
    ep_cpy(s + 16, bound, 32);
    let k = 48;
    let i = 0;
    while i < 40 fuel 40 {
        mem_st8(s, EP_SBUF, k + i, 0);
        i = i + 1;
    }
    if hs != 0 {
        mem_put_le64(s + k, 1);
        ep_cpy(s + k + 8, share, 32);
    }
    k = k + 40;
    mem_put_le64(s + k, n);
    ep_cpy(s + k + 8, out, n);
    k = k + 8 + n;
    ep_sha256(s, k, s + k);
    k = k + 32;
    let tl = ep_strlen(path, pn);
    if tl > 4096 {
        return 0;
    }
    // PATH.tmp, and the directory part of PATH ("." when none)
    let tn = tl + 8;
    let tmp = mem_alloc8(tn);
    let dn = tl + 2;
    let dir = mem_alloc8(dn);
    if tmp >= EP_AMAX || dir >= EP_AMAX {
        rt_fatal(70);
        return 0;
    }
    let sl = U64_ALL;
    let j = 0;
    while j < tl fuel 4096 {
        let c = ep_get8(path, pn, j);
        ep_put8(tmp, tn, j, c);
        ep_put8(dir, dn, j, c);
        if c == 47 {
            sl = j;
        }
        j = j + 1;
    }
    ep_put8(tmp, tn, tl, 46);
    ep_put8(tmp, tn, tl + 1, 116);
    ep_put8(tmp, tn, tl + 2, 109);
    ep_put8(tmp, tn, tl + 3, 112);
    ep_put8(tmp, tn, tl + 4, 0);
    if sl == U64_ALL {
        ep_put8(dir, dn, 0, 46);
        ep_put8(dir, dn, 1, 0);
    } else if sl == 0 {
        ep_put8(dir, dn, 1, 0);
    } else {
        ep_put8(dir, dn, sl, 0);
    }
    // O_WRONLY|O_CREAT|O_TRUNC; the bytes durable before the rename
    let fd = sys_open(tmp, 577, 420);
    if sk_bad(fd) {
        return 0;
    }
    let w = 0;
    let it = 0;
    while w < k && it < EP_SBUF fuel EP_SBUF {
        it = it + 1;
        let r = sys_write_part(fd, s, w, k);
        if sk_bad(r) || r == 0 || r > k - w {
            sys_close(fd);
            return 0;
        }
        w = w + r;
    }
    if w < k {
        sys_close(fd);
        return 0;
    }
    if sk_bad(ep_fsync(fd)) {
        sys_close(fd);
        return 0;
    }
    sys_close(fd);
    return ep_publish(tmp, path, dir);
}

fn ep_load(path: u64) -> u64 {
    let s = bufaddr(ep_sbuf);
    if s >= EP_AMAX {
        rt_fatal(70);
        return 0;
    }
    let n = ep_readall(path, s, EP_SCAP + 256);
    if n == U64_ALL {
        return 0;
    }
    if n < 96 + 32 || ep_eq(s, ep_magic, 8) == 0 {
        return 0;
    }
    let on = mem_get_le64(s + 88);
    if on > EP_SCAP {
        return 0;
    }
    if 96 + on + 32 != n {
        return 0;
    }
    let h = mem_alloc8(32);
    ep_sha256(s, 96 + on, h);
    if ep_eq(h, s + 96 + on, 32) == 0 {
        return 0;
    }
    ep_s_epoch = mem_get_le64(s + 8);
    ep_s_bound = s + 16;
    ep_s_hasshare = mem_get_le64(s + 48);
    ep_s_share = s + 56;
    ep_s_out = s + 96;
    ep_s_outn = on;
    return 1;
}

// crypto/sha256.tl (legacy) over n bytes at src into dst.
@total @span(src, n, dst, 32) fn ep_sha256(src: u64, n: u64, dst: u64) -> u64 {
    return sha256_to(src, n, dst);
}

@deterministic;
