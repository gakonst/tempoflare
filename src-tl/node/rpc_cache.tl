// Encoded JSON of stored blocks (node/rpc.tl), kept so a repeated read
// copies bytes instead of decoding the raw block and writing it again:
// per stored block four parts, each the exact bytes the writer produced
// (so an answer from the cache is byte-for-byte the uncached one):
//   RJC_HASHES  eth_getBlockBy*(_, false)'s block object
//   RJC_FULL    eth_getBlockBy*(_, true)'s block object
//   RJC_RCPT    every receipt object joined by commas (eth_getBlockReceipts'
//               array without brackets), with each one's offset and length:
//               eth_getTransactionReceipt copies one
//   RJC_LOGS    every log object joined by commas, with each one's offset,
//               length, address and topics, and the block's logs bloom:
//               eth_getLogs copies the whole run for an unfiltered range,
//               skips a block whose bloom has none of the filter's
//               addresses, and otherwise matches the kept address and
//               topics, never decoding the block
// A part is written on its first read (rjc_get) and, when the read workers
// run (node/rpc_workers.tl), ahead of each generation's fork for the head
// and as many older blocks as RJC_WARM_NS allows (rjc_warm), so the
// workers' copy-on-write images start with them. Parts live in an mmap'd
// ring of RJC_CAP bytes, found per slot and part (rjc_at: the part's start
// in the ring's running count, + 1); a part is valid while its slot holds
// the block it was written for (node/rpc.tl calls rjc_drop when it stores
// another block in the slot) and the ring has not written over it. The H
// line's fifth number 1 turns the cache off (rjc_no; tests/node/rpc
// compares the answers with and without it byte for byte). Names rjc_.

@deterministic;

const RJC_CAP = 268435456;    // 256 MiB: the recent blocks' parts (a one-pass read of every block, as a load run's receipts sweep, would fill any size)
const RJC_PARTS = 4;
const RJC_HASHES = 0;
const RJC_FULL = 1;
const RJC_RCPT = 2;
const RJC_LOGS = 3;
const RJC_WARM_NS = 4000000;     // per generation, beyond the head's parts
const RJC_WARM_WIN = 4096;       // blocks below the head rjc_warm fills
const RJC_LHDR = 272;            // logs part's array: count, (unused), bloom @16
const RJC_LENT = 32;             // per log: json offset, json length, meta offset, topic count
const RJC_TABN = 1048576;        // receipts or logs per block held
const RJC_METAN = 67108864;
const RJC_IDXB = 2097152;        // RS_SLOTS * RJC_PARTS * 8: rjc_at, rjc_len and rjc_off
const RJC_TABB = 33554432;       // RJC_TABN * RJC_LENT
const RJC_FBB = 3584;            // 14 * 256

var rjc_mem: u64;
var rjc_w: u64;                  // bytes written in all (the ring's running count)
var rjc_at: u64;                 // RS_SLOTS * RJC_PARTS: running count + 1 of the part's start
var rjc_len: u64;                // RS_SLOTS * RJC_PARTS: JSON bytes
var rjc_off: u64;                // RS_SLOTS * RJC_PARTS: its array's offset (receipts, logs)
var rjc_no: u64;                 // 1: off
var rjc_ts: [u8; 16];
var rjc_fb: u64;                 // 14 x 256: the filter's addresses' bloom bits
var rjc_fb_ok: u64;
var rjc_tab: u64;                // scratch: RJC_TABN entries
var rjc_meta: u64;               // scratch: log addresses and topics
var rjc_meta_n: u64;
var rjc_fills: u64;

@total @once fn rjc_init() -> u64 {
    if rjc_mem != 0 {
        return 0;
    }
    rjc_mem = nd_mmap(RJC_CAP);
    nd_pool_note(rjc_mem, RJC_CAP, ND_P_RJC_MEM);
    rjc_at = nd_mmap(RJC_IDXB);
    rjc_len = nd_mmap(RJC_IDXB);
    rjc_off = nd_mmap(RJC_IDXB);
    rjc_fb = nd_mmap(RJC_FBB);
    rjc_tab = nd_mmap(RJC_TABB);
    rjc_meta = nd_mmap(RJC_METAN);
    nd_pool_note(rjc_meta, RJC_METAN, ND_P_RJC_META);
    return 0;
}

// the world seam: thin syscall wrappers a simulation world replaces
world rpc_cache_clock { clock: rjc_now; }

@total fn rjc_now() -> u64 {
    syscall6(228, 1, bufaddr(rjc_ts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(rjc_ts)), 1000000000), load64(bufaddr(rjc_ts) + 8));
}

// node/rpc.tl stores a block in slot s: its parts were another block's.
@total fn rjc_drop(s: u64) -> u64 {
    if rjc_at == 0 {
        return 0;
    }
    if s >= RS_SLOTS {
        return 0;
    }
    let p = 0;
    while p < RJC_PARTS fuel RJC_PARTS {
        store64(rjc_at + (s * RJC_PARTS + p) * 8, 0);
        p = p + 1;
    }
    return 0;
}

// The part's ring offset + 1 (0 when it is not held).
@total fn rjc_ptr(s: u64, part: u64) -> u64 {
    if rjc_at == 0 {
        return 0;
    }
    if s >= RS_SLOTS || part >= RJC_PARTS {
        return 0;
    }
    let i = (s * RJC_PARTS + part) * 8;
    let a = load64(rjc_at + i);
    if a == 0 {
        return 0;
    }
    a = a - 1;
    if rjc_w > RJC_CAP {
        if a < rjc_w - RJC_CAP {
            // written over
            store64(rjc_at + i, 0);
            return 0;
        }
    }
    return a % RJC_CAP + 1;
}

// n bytes of the ring from offset o of the part at b (rjc_ptr's value - 1).
@halts("unreviewed") @span(return, n) fn rjc_span(b: u64, o: u64, n: u64) -> u64 {
    if rjc_mem != 0 {
        if b < RJC_CAP {
            if o <= RJC_CAP - b {
                return mem_sl(rjc_mem, RJC_CAP, b + o, n);
            }
        }
    }
    rt_fatal(99);
    return mem_sl(bufaddr(rs_halt), 128, 0, n);
}

@total fn rjc_n(s: u64, part: u64) -> u64 {
    if rjc_len == 0 {
        return 0;
    }
    if s >= RS_SLOTS || part >= RJC_PARTS {
        return 0;
    }
    return load64(rjc_len + (s * RJC_PARTS + part) * 8);
}

@total fn rjc_arr(s: u64, part: u64) -> u64 {
    if rjc_off == 0 {
        return 0;
    }
    if s >= RS_SLOTS || part >= RJC_PARTS {
        return 0;
    }
    return load64(rjc_off + (s * RJC_PARTS + part) * 8);
}

// Room for n bytes in the ring: their running count (whole, never split
// across the ring's end).
@total fn rjc_alloc(n: u64) -> u64 {
    let ph = rjc_w % RJC_CAP;
    if n > RJC_CAP - ph {
        rjc_w = wadd(rjc_w, RJC_CAP - ph);
    }
    let a = rjc_w;
    rjc_w = wadd(rjc_w, wadd(n, 7) & 18446744073709551608);
    return a;
}

// Log number i's address and topics (the RLP log at p..lim) into the
// scratch meta (address 20 | topics 32 each), its offset and topic count
// into the table.
@total fn rjc_log_meta(p: u64, lim: u64, i: u64) -> u64 {
    if rjc_tab == 0 {
        return 0;
    }
    if rjc_meta == 0 || i >= RJC_TABN {
        return 0;
    }
    rlp_list(p, lim);
    let le = rd_end;
    rlp_fixed(rd_off, le, 20);
    let a = rd_off;
    let te0 = rd_end;
    store64(rjc_tab + i * RJC_LENT + 16, rjc_meta_n);
    let mo = rjc_meta_n;
    if mo <= RJC_METAN - 20 {
        mem_copy(rjc_meta + mo, a, 20);
    }
    rjc_meta_n = wadd(rjc_meta_n, 20);
    rlp_list(te0, le);
    let t = rd_off;
    let te = rd_end;
    let nt = 0;
    while t < te && nt < 1048576 fuel 1048576 {
        rlp_fixed(t, te, 32);
        let to = rjc_meta_n;
        if to <= RJC_METAN - 32 {
            mem_copy(rjc_meta + to, rd_off, 32);
        }
        rjc_meta_n = wadd(rjc_meta_n, 32);
        t = rd_end;
        nt = nt + 1;
    }
    store64(rjc_tab + i * RJC_LENT + 24, nt);
    return 0;
}

// n bytes from offset o of the scratch table (halts outside it).
@halts("unreviewed") @span(return, n) fn rjc_tabsl(o: u64, n: u64) -> u64 {
    if rjc_tab != 0 {
        return mem_sl(rjc_tab, RJC_TABB, o, n);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(rs_halt), 128, 0, n);
}

// Cell i (a byte offset) of rjc_at (w 0), rjc_len (1) or rjc_off (2).
@halts("unreviewed") @span(return, 8) fn rjc_ix(w: u64, i: u64) -> u64 {
    if w == 0 && rjc_at != 0 {
        return mem_sl(rjc_at, RJC_IDXB, i, 8);
    }
    if w == 1 && rjc_len != 0 {
        return mem_sl(rjc_len, RJC_IDXB, i, 8);
    }
    if w == 2 && rjc_off != 0 {
        return mem_sl(rjc_off, RJC_IDXB, i, 8);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(rs_halt), 128, 0, 8);
}

// The bloom bits of the filter's address i < 14.
@halts("unreviewed") @span(return, 256) fn rjc_fbits(i: u64) -> u64 {
    if rjc_fb != 0 && i < 14 {
        return mem_sl(rjc_fb, RJC_FBB, i * 256, 256);
    }
    rt_fatal(99);
    return mem_sl(bufaddr(rs_halt), 128, 0, 256);
}

// Writes part `part` of slot s with the response writer after its current
// output, copies it into the ring and takes the output back: 1 when held.
// The block is decoded here (the caller holds no pool mark).
fn rjc_fill(s: u64, part: u64) -> u64 {
    if rjc_tab == 0 || rjc_meta == 0 || rjc_at == 0 || rjc_len == 0 || rjc_off == 0 || rs_bloom == 0 || rj == 0 {
        return 0;
    }
    if s >= RS_SLOTS || part >= RJC_PARTS {
        return 0;
    }
    // the writer's output only grows from n0: tp_sub (exec/tempo.tl) halts
    // on a difference that would wrap
    let n0 = rj_n;
    let need0 = rj_need;
    let ak0 = rj_afterkey;
    let full0 = rj_full;
    rj_need = 0;
    rj_afterkey = 0;
    rs_pool_mark();
    if rpc_open(s) == 0 {
        rs_pool_release();
        rj_need = need0;
        rj_afterkey = ak0;
        return 0;
    }
    let cnt = 0;
    let over = 0;
    rjc_meta_n = 0;
    if part == RJC_HASHES || part == RJC_FULL {
        rpc_block_json(part);
    } else if part == RJC_RCPT {
        let ntx = load64(rpc_hdr() + 8);
        let li = 0;
        let k = 0;
        while k < ntx && k < IMP_MAX_TX fuel IMP_MAX_TX {
            let b = rj_n;
            rpc_receipt_json(k, li);
            if rj_full == 1 {
                // past RJ_CAP: the writer dropped the rest (comma included),
                // so nothing is kept and the uncached answer reports it
                over = 1;
                break;
            }
            if k > 0 {
                b = wadd(b, 1);
            }
            let ke = rjc_tabsl(k * 16, 16);
            store64(ke, tp_sub(b, n0));
            store64(ke + 8, tp_sub(rj_n, b));
            li = wadd(li, rpc_nlogs(k));
            k = k + 1;
        }
        if ntx > RJC_TABN {
            over = 1;
        }
        cnt = ntx;
    } else {
        if rs_bloom == 0 {
            rt_fatal(99);               // never: rjc_fill's first test
            return 0;
        }
        let i = 0;
        while i < 256 fuel 256 {
            store8(rs_bloom + i, 0);
            i = i + 1;
        }
        let ntx = load64(rpc_hdr() + 8);
        let k = 0;
        while k < ntx && k < IMP_MAX_TX && over == 0 fuel IMP_MAX_TX {
            let nl = rpc_logs_of(k);
            let q = rpc_lg;
            let qe = rpc_lg_end;
            let j = 0;
            while j < nl fuel 1048576 {
                if cnt >= RJC_TABN {
                    over = 1;
                    break;
                }
                rlp_list(q, qe);
                let next = rd_end;
                rjc_log_meta(q, qe, cnt);
                let b = rj_n;
                rpc_log_json(q, qe, k, cnt);
                if rj_full == 1 {
                    over = 1;
                    break;
                }
                if cnt > 0 {
                    b = wadd(b, 1);
                }
                let ce = rjc_tabsl(cnt * RJC_LENT, RJC_LENT);
                store64(ce, tp_sub(b, n0));
                store64(ce + 8, tp_sub(rj_n, b));
                q = next;
                j = j + 1;
                cnt = cnt + 1;
            }
            let e = rpc_txe(k);
            let ln = rs_logs_len(s, e);
            let lp = rs_logs_at(s, e, ln);
            if ln > 0 {
                if rs_bloom != 0 {
                    imp_logs_bloom(rs_bloom, lp, ln);
                }
            }
            k = k + 1;
        }
    }
    rs_pool_release();
    let jn = tp_sub(rj_n, n0);
    let r = 0;
    if rj_full == 0 && over == 0 && rjc_meta_n <= RJC_METAN && cnt <= RJC_TABN && jn <= RJ_CAP && n0 <= RJ_CAP - jn {
        let tabn = 0;
        if part == RJC_RCPT {
            tabn = cnt * 16;
        }
        if part == RJC_LOGS {
            tabn = RJC_LHDR + cnt * RJC_LENT + rjc_meta_n;
        }
        let ja = (jn + 7) & 18446744073709551608;
        let total = ja + tabn;
        if total < RJC_CAP / 4 {
            let a = rjc_alloc(total);
            let p = rjc_span(a % RJC_CAP, 0, total);
            mem_copy(p, mem_sl(rj_mem(), RJ_CAP, n0, jn), jn);
            if part == RJC_RCPT {
                mem_copy(mem_sl(p, total, ja, tabn), rjc_tab, cnt * 16);
            }
            if part == RJC_LOGS {
                let mb = RJC_LHDR + cnt * RJC_LENT;
                let h = mem_sl(p, total, ja, RJC_LHDR);
                store64(h, cnt);
                store64(h + 8, 0);
                mem_copy(h + 16, rs_bloom, 256);
                let i2 = 0;
                while i2 < cnt fuel RJC_TABN {
                    let en = rjc_tabsl(i2 * RJC_LENT, RJC_LENT);
                    store64(en + 16, wadd(load64(en + 16), mb));
                    i2 = i2 + 1;
                }
                mem_copy(mem_sl(p, total, ja + RJC_LHDR, cnt * RJC_LENT), rjc_tab, cnt * RJC_LENT);
                mem_copy(mem_sl(p, total, ja + mb, rjc_meta_n), rjc_meta, rjc_meta_n);
            }
            let i = (s * RJC_PARTS + part) * 8;
            store64(rjc_ix(0, i), wadd(a, 1));
            store64(rjc_ix(1, i), jn);
            store64(rjc_ix(2, i), ja);
            rjc_fills = wadd(rjc_fills, 1);
            r = 1;
        }
    }
    rj_n = n0;
    rj_need = need0;
    rj_afterkey = ak0;
    rj_full = full0;
    return r;
}

// The part's ring offset + 1, written first when missing; 0 when it is not
// held (the caller answers uncached).
fn rjc_get(s: u64, part: u64) -> u64 {
    if rjc_no == 1 || rpc_log_removed == 1 {
        return 0;
    }
    if (part == RJC_RCPT || part == RJC_LOGS) && (load64(rs_rec(s) + 24) & RS_F_RCPT) == 0 {
        return 0;
    }
    rjc_init();
    let p = rjc_ptr(s, part);
    if p != 0 {
        return p;
    }
    if rjc_fill(s, part) == 0 {
        return 0;
    }
    return rjc_ptr(s, part);
}

// Writes the n bytes at offset o of the part at ring offset b - 1 (rjc_ptr's
// value b) into the response: 1, or 0 when n is past a response.
fn rjc_emit(b: u64, o: u64, n: u64) -> u64 {
    if b == 0 || n > RJ_CAP {
        return 0;
    }
    rj_json(rjc_span(b - 1, o, n), n);
    return 1;
}

// eth_getBlockBy*'s object (full 0 or 1): 1 when answered.
fn rjc_block(s: u64, full: u64) -> u64 {
    let b = rjc_get(s, full);
    if b == 0 {
        return 0;
    }
    let n = rjc_n(s, full);
    if n > RJ_CAP {
        return 0;
    }
    rj_json(rjc_span(b - 1, 0, n), n);
    return 1;
}

// Receipt k of slot s: 1 when answered.
fn rjc_receipt(s: u64, k: u64) -> u64 {
    if k >= load64(rs_rec(s) + 8) {
        return 0;
    }
    let b = rjc_get(s, RJC_RCPT);
    if b == 0 {
        return 0;
    }
    let ao = rjc_arr(s, RJC_RCPT);
    if k >= RJC_TABN || ao > RJC_CAP {
        return 0;
    }
    let t = rjc_span(b - 1, ao + k * 16, 16);
    let n = load64(t + 8);
    if n > RJ_CAP {
        return 0;
    }
    rj_json(rjc_span(b - 1, load64(t), n), n);
    return 1;
}

// eth_getBlockReceipts' array: 1 when answered.
fn rjc_receipts(s: u64) -> u64 {
    let b = rjc_get(s, RJC_RCPT);
    if b == 0 {
        return 0;
    }
    let n = rjc_n(s, RJC_RCPT);
    if n > RJ_CAP {
        return 0;
    }
    rj_arr();
    if n > 0 {
        rj_json(rjc_span(b - 1, 0, n), n);
    }
    rj_end_arr();
    return 1;
}

// Whether every bit of bits (256 bytes) is set in bloom.
@total @span(bloom, 256, bits, 256) fn rjc_has(bloom: u64, bits: u64) -> u64 {
    let k = 0;
    while k < 32 fuel 32 {
        let i = k * 8;
        if (load64(bloom + i) & load64(bits + i)) != load64(bits + i) {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// Whether a block with this bloom may hold a log of the filter's
// addresses (any block when it names none or more than 14).
@span(bloom, 256) fn rjc_bloom_may(bloom: u64) -> u64 {
    let fan = rpc_fa_n;
    if fan == 0 || fan > 14 || rjc_fb == 0 || rpc_f_ok == 0 || rpc_fa == 0 {
        return 1;
    }
    if rjc_fb_ok == 0 {
        let i = 0;
        while i < fan fuel 14 {
            let d = rjc_fbits(i);
            let j = 0;
            while j < 256 fuel 256 {
                store8(d + j, 0);
                j = j + 1;
            }
            if rpc_fa != 0 {
                imp_bloom_add(d, mem_sl(rpc_fa, RPC_FAB, i * 20, 20), 20);
            }
            i = i + 1;
        }
        rjc_fb_ok = 1;
    }
    let i = 0;
    while i < fan fuel 14 {
        if rjc_has(bloom, rjc_fbits(i)) == 1 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// Whether log i of the logs array t (tn bytes) passes the filter (as
// node/rpc.tl rpc_log_match).
@total @span(t, tn) fn rjc_log_match(t: u64, tn: u64, i: u64) -> u64 {
    if i >= RJC_TABN || rpc_f_ok == 0 || rpc_fa == 0 || rpc_ft == 0 {
        return 0;
    }
    let ent = mem_sl(t, tn, RJC_LHDR + i * RJC_LENT, RJC_LENT);
    let nt = load64(ent + 24);
    if nt > 4 {
        nt = 4;
    }
    let mn = 20 + nt * 32;
    let m = mem_sl(t, tn, load64(ent + 16), mn);
    if rpc_fa_n > 0 {
        let hit = 0;
        let a = 0;
        while a < rpc_fa_n && a < RPC_FA fuel RPC_FA {
            if mem_eq(rpc_fa + a * 20, m, 20) == 1 {
                hit = 1;
                break;
            }
            a = a + 1;
        }
        if hit == 0 {
            return 0;
        }
    }
    let j = 0;
    while j < rpc_ft_k && j < 4 fuel 4 {
        if rpc_ft_n[j] > 0 {
            if j >= nt {
                return 0;
            }
            let tv = mem_sl(m, mn, 20 + j * 32, 32);
            let hit2 = 0;
            let fq = rpc_ft_n[j];
            let q = 0;
            while q < fq && q < 16 fuel 16 {
                if mem_eq(rpc_ft + (j * 16 + q) * 32, tv, 32) == 1 {
                    hit2 = 1;
                    break;
                }
                q = q + 1;
            }
            if hit2 == 0 {
                return 0;
            }
        }
        j = j + 1;
    }
    return 1;
}

// eth_getLogs starts (node/rpc.tl m_logs): the filter changed.
@total fn rjc_logs_begin() -> u64 {
    rjc_fb_ok = 0;
    return 0;
}

// The logs of slot s that pass the filter: 1 when answered.
fn rjc_logs(s: u64) -> u64 {
    let b = rjc_get(s, RJC_LOGS);
    if b == 0 {
        return 0;
    }
    let ao = rjc_arr(s, RJC_LOGS);
    if b > RJC_CAP {
        return 0;
    }
    let room = RJC_CAP - b;
    if ao > room {
        return 0;
    }
    // the array runs to the part's end, inside the ring's last tn bytes
    let tn = room - ao + 1;
    if tn < RJC_LHDR {
        return 0;
    }
    let t = rjc_span(b - 1, ao, tn);
    let cnt = load64(t);
    if cnt == 0 {
        return 1;
    }
    let any = 0;
    if rpc_fa_n == 0 {
        any = 1;
    }
    let j = 0;
    while j < rpc_ft_k fuel 4 {
        if rpc_ft_n[j] > 0 {
            any = 0;
        }
        j = j + 1;
    }
    if any == 1 {
        let n = rjc_n(s, RJC_LOGS);
        if n > RJ_CAP {
            return 0;
        }
        return rjc_emit(b, 0, n);
    }
    if cnt > RJC_TABN {
        return 0;
    }
    if rjc_bloom_may(mem_sl(t, tn, 16, 256)) == 0 {
        return 1;
    }
    let i = 0;
    while i < cnt fuel RJC_TABN {
        if rjc_log_match(t, tn, i) == 1 {
            let ent = mem_sl(t, tn, RJC_LHDR + i * RJC_LENT, RJC_LENT);
            let n = load64(ent + 8);
            if n > RJ_CAP {
                return 0;
            }
            rjc_emit(b, load64(ent), n);
        }
        i = i + 1;
    }
    return 1;
}

// The follower, before forking a generation of read workers: the head's
// parts, then older blocks' (newest first) while RJC_WARM_NS lasts.
fn rjc_warm() -> u64 {
    if rjc_no == 1 || rs_have == 0 || rpc_log_removed == 1 {
        return 0;
    }
    rjc_init();
    let t0 = rjc_now();
    let b = rs_head;
    let n = 0;
    while n < RJC_WARM_WIN fuel RJC_WARM_WIN {
        let s = rs_slot(b);
        if s == RS_NONE {
            break;
        }
        let did = 0;
        let part = 0;
        while part < RJC_PARTS fuel RJC_PARTS {
            if rjc_ptr(s, part) == 0 {
                rjc_get(s, part);
                did = 1;
            }
            part = part + 1;
        }
        if did == 1 && n > 0 && wsub(rjc_now(), t0) > RJC_WARM_NS {
            break;
        }
        if b == 0 {
            break;
        }
        b = b - 1;
        n = n + 1;
    }
    return 0;
}

unitless rjc_len "the address of the mapped table of per-part JSON lengths, not a length";
unitless rjc_off "the address of the mapped table of per-part array offsets, not an offset";
@kinds("compares RJC_ kinds as numbers: those families are not enums yet");
