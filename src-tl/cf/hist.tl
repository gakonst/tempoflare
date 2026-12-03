// cf/hist.tl: the Chain DO core's state history (prefix hs_), so every
// state method answers at any block since the node started recording, from
// the node's own execution and nothing else (no witness, no upstream
// state).
//
// Recording. cf/pg_defer.tl calls hs_note before each put or delete of an
// account (table 1) or slot (table 2) row, which only cs_commit makes, once
// per block, for what the block changed: the row's value before it (read
// through the write-back table, so it is the previous block's value even
// when that block is not flushed yet) is kept with the block number in a
// buffer in wasm memory, unless it equals the new one. At each pg_sync
// (hs_write, before the write-back table's own rows) the buffer goes to the
// pages packed per key, one row per key and window:
//
//   table 9 (accounts) key keccak(addr) | first block (8 B, big-endian)
//   table 10 (slots)   key keccak(addr) | incarnation (4 B) | keccak(slot) | first block
//   value              per change, ascending: block (8 B, big-endian), length (1 B),
//                      the value before that block (0 bytes: absent / zero)
//   table 9 key "lo"   the first block whose state the history answers (le64)
//
// so a key written by all 64 blocks of a commit window costs one row, not
// 64. A buffer that fills inside a window is written straight away and the
// step must sync (ov_wt), as the write-back table does with its own
// overflow; the ingest also commits early at half full (hs_due).
//
// Reading. While hs_view names a block B (cf/rpc_proof_cf.tl pf_goto, for
// node/rpc.tl's rh_goto), pg_get of an account or slot answers its value
// after block B: the first recorded change after B carries it (its value
// before that change), found with the host's ordered read (tf.pg_seek: the
// row at or before key|B, then the next one), then in the buffer (blocks
// after every flushed row); a key with no change after B has its current
// value. Rows of a destroyed incarnation stay (cf/store.tl), so its slots
// still answer at the blocks it existed. Codes are content-addressed and
// never deleted, so they need no history.

@kinds("table numbers, lengths, offsets and block numbers compared as the numbers they are");
@trusted("the history buffer's raw entries and packed rows: every entry offset is below HS_EB with its bytes checked before the copy, every hash cell is masked below HS_HN, every row copy is bounded by HS_ROWB");

const HS_TA = 9;                        // account history rows
const HS_TS = 10;                       // slot history rows
const HS_EN = 16384;                    // entries the buffer holds
const HS_EB = 1048576;                  // their bytes
const HS_HN = 32768;                    // hash cells (2 x HS_EN)
const HS_HM = 32767;
const HS_ROWB = 262144;                 // a packed row's value bytes at most
const HS_SB = 266240;                   // a row read back: 4 + key + value
const HS_KMAX = 68;                     // the store's keys: 32 (accounts), 68 (slots)
const HS_VMAX = 152;                    // the store's values: an account record (A_REC)
const HS_NONE = 18446744073709551615;
const HS_MISS = 18446744073709551614;   // hs_get: no change after the block (its current value)
const HS_LO_UNK = 18446744073709551613; // hs_lo before it is read

var hs_on: u64;                         // 1: record (cff_init)
var hs_view: u64;                       // the block pg_get answers at while hs_von is 1
var hs_von: u64;                        // 1: a historical view (hs_goto .. hs_home)
var hs_lo: u64;                         // first block with history; HS_NONE: none yet; HS_LO_UNK: unread
var hs_lo_pend: u64;                    // 1: hs_lo set by hs_mark, its row not written yet
var hs_n: u64;                          // entries
var hs_ebn: u64;                        // entry bytes used
var hs_eo: [u64; 16384];                // entry i's offset in hs_eb
var hs_nx: [u64; 16384];                // the next entry of its key, + 1 (0: none)
var hs_tl: [u64; 16384];                // for a key's first entry: its last entry
var hs_hd: [u64; 32768];                // cell: a key's first entry + 1 (0: empty)
var hs_eb: [u8; 1048576];               // entries: t, kl, vl, pad to 8, block (le64), key, value, pad to 8
var hs_ov: [u8; 256];                   // a value before the block
var hs_kb: [u8; 96];                    // a row key
var hs_lb: [u8; 16];
var hs_row: [u8; 262400];               // a packed row's value
var hs_sb: [u8; 266240];                // a row read back (tf.pg_seek)
var hs_st: [u64; 16];                   // counters (hs_stat)

@total fn hs_stat(i: u64) -> u64 {
    if i >= 16 {
        return 0;
    }
    return hs_st[i];
}

@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_inc(i: u64, n: u64) -> u64 {
    if i < 16 {
        hs_st[i] = wadd(hs_st[i], n);
    }
    return 0;
}

// At tf_init (a fresh instance): nothing buffered, the head's state.
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_reset() -> u64 {
    let i = 0;
    while i < HS_HN fuel HS_HN {
        hs_hd[i] = 0;
        i = i + 1;
    }
    hs_n = 0;
    hs_ebn = 0;
    hs_view = HS_NONE;
    hs_von = 0;
    hs_lo = HS_LO_UNK;
    hs_lo_pend = 0;
    return 0;
}

// 1 when the buffer is half full: the ingest commits before the next block.
@total fn hs_due() -> u64 {
    if hs_n >= HS_EN / 2 || hs_ebn >= HS_EB / 2 {
        return 1;
    }
    return 0;
}

@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_hash(t: u64, k: u64, kl: u64) -> u64 {
    let h = wmul(wadd(t, 0x9e3779b97f4a7c15) ^ kl, 0xbf58476d1ce4e5b9);
    let i = 0;
    while i < kl && i < HS_KMAX fuel HS_KMAX {
        h = wmul(h ^ load8(k + i), 0x100000001b3);
        i = i + 1;
    }
    h = h ^ (h >> 31);
    h = wmul(h, 0x94d049bb133111eb);
    return h ^ (h >> 29);
}

// 1 when entry e is (t, key).
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_is(e: u64, t: u64, k: u64, kl: u64) -> u64 {
    let p = bufaddr(hs_eb) + hs_eo[e];
    if load8(p) != t || load8(p + 1) != kl {
        return 0;
    }
    let j = 0;
    while j < kl && j < HS_KMAX fuel HS_KMAX {
        if load8(p + 16 + j) != load8(k + j) {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// The cell of (t, key): where its first entry is, or the empty cell it takes.
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_cell(t: u64, k: u64, kl: u64) -> u64 {
    let i = hs_hash(t, k, kl) & HS_HM;
    let n = 0;
    while n < HS_HN fuel HS_HN {
        let h = hs_hd[i];
        if h == 0 {
            return i;
        }
        if hs_is(h - 1, t, k, kl) == 1 {
            return i;
        }
        i = (i + 1) & HS_HM;
        n = n + 1;
    }
    tf_halt(86);
    return 0;
}

@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_be64(p: u64, v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        store8(p + i, (v >> ((7 - i) * 8)) & 255);
        i = i + 1;
    }
    return 0;
}

@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_rd_be64(p: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

// The first block with history: the "lo" row, read once.
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_lo_load() -> u64 {
    if hs_lo == HS_LO_UNK {
        hs_kb[0] = 'l';
        hs_kb[1] = 'o';
        if tfh_pg_get(HS_TA, bufaddr(hs_kb), 2, bufaddr(hs_lb), 8) == 8 {
            hs_lo = load64(bufaddr(hs_lb));
        } else {
            hs_lo = HS_NONE;
        }
    }
    return hs_lo;
}

// One packed row of the chain from entry e on (at most HS_ROWB bytes of
// value) to the host; the entry after it (+ 1), or 0 at the chain's end.
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_emit(e: u64) -> u64 {
    let p = bufaddr(hs_eb) + hs_eo[e];
    let t = load8(p);
    let kl = load8(p + 1);
    let j = 0;
    while j < kl && j < HS_KMAX fuel HS_KMAX {
        hs_kb[j] = load8(p + 16 + j);
        j = j + 1;
    }
    hs_be64(bufaddr(hs_kb) + kl, load64(p + 8));
    let n = 0;
    let x = e + 1;
    let c = 0;
    while x != 0 && c < HS_EN fuel HS_EN {
        let q = bufaddr(hs_eb) + hs_eo[x - 1];
        let vl = load8(q + 2);
        if n > 0 && n + 9 + vl > HS_ROWB {
            break;
        }
        let r = bufaddr(hs_row) + n;
        hs_be64(r, load64(q + 8));
        store8(r + 8, vl);
        let i = 0;
        while i < vl && i < HS_VMAX fuel HS_VMAX {
            store8(r + 9 + i, load8(q + 16 + kl + i));
            i = i + 1;
        }
        n = n + 9 + vl;
        x = hs_nx[x - 1];
        c = c + 1;
    }
    let ht = HS_TS;
    if t == CS_TA {
        ht = HS_TA;
    }
    tfh_pg_put(ht, bufaddr(hs_kb), kl + 8, bufaddr(hs_row), n);
    hs_inc(0, 1);
    hs_inc(1, n + kl + 8);
    return x;
}

// The first block the history answers: a store's head when recording
// starts on it (the snapshot's block, or the head of a store that ran
// without it); written with the next pg_sync.
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_mark(b: u64) -> u64 {
    if hs_on == 1 && hs_lo_load() == HS_NONE {
        hs_lo = b;
        hs_lo_pend = 1;
    }
    return 0;
}

// The buffer to the host, packed per key (pg_sync, or a full buffer).
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_write() -> u64 {
    if hs_lo_pend == 1 {
        hs_kb[0] = 'l';
        hs_kb[1] = 'o';
        store64(bufaddr(hs_lb), hs_lo);
        tfh_pg_put(HS_TA, bufaddr(hs_kb), 2, bufaddr(hs_lb), 8);
        hs_lo_pend = 0;
    }
    if hs_n == 0 {
        return 0;
    }
    let i = 0;
    while i < HS_HN fuel HS_HN {
        let h = hs_hd[i];
        if h != 0 {
            let x = h;
            let c = 0;
            while x != 0 && c < HS_EN fuel HS_EN {
                x = hs_emit(x - 1);
                c = c + 1;
            }
            hs_hd[i] = 0;
        }
        i = i + 1;
    }
    hs_inc(2, 1);
    hs_n = 0;
    hs_ebn = 0;
    return 0;
}

// One change: (t, key) held v (vl bytes, 0: absent) before block blk.
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_add(t: u64, k: u64, kl: u64, blk: u64, v: u64, vl: u64) -> u64 {
    let need = (16 + kl + vl + 7) / 8 * 8;
    if hs_n >= HS_EN || hs_ebn + need > HS_EB {
        hs_write();
        ov_wt = 1;                         // rows went to the host: this step syncs
        hs_inc(3, 1);
    }
    let o = hs_ebn;
    let p = bufaddr(hs_eb) + o;
    store8(p, t);
    store8(p + 1, kl);
    store8(p + 2, vl);
    store64(p + 8, blk);
    let j = 0;
    while j < kl && j < HS_KMAX fuel HS_KMAX {
        store8(p + 16 + j, load8(k + j));
        j = j + 1;
    }
    j = 0;
    while j < vl && j < HS_VMAX fuel HS_VMAX {
        store8(p + 16 + kl + j, load8(v + j));
        j = j + 1;
    }
    let e = hs_n;
    hs_eo[e] = o;
    hs_nx[e] = 0;
    hs_ebn = o + need;
    hs_n = e + 1;
    let c = hs_cell(t, k, kl);
    let h = hs_hd[c];
    if h == 0 {
        hs_hd[c] = e + 1;
        hs_tl[e] = e;
    } else {
        let last = hs_tl[h - 1];
        hs_nx[last] = e + 1;
        hs_tl[h - 1] = e;
    }
    hs_inc(4, 1);
    return 0;
}

// cf/pg_defer.tl, before a put (del 0) or delete (del 1) of (t, key):
// a block's account or slot row about to change, its value before kept.
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_note(t: u64, k: u64, kl: u64, v: u64, vl: u64, del: u64) -> u64 {
    if hs_on == 0 || ov_off == 1 || cs_inblk == 0 || hs_von == 1 {
        return 0;
    }
    if (t != CS_TA && t != CS_TS) || kl > HS_KMAX {
        return 0;
    }
    let ol = pg_get(t, k, kl, bufaddr(hs_ov), 256);
    if ol == TF_NONE {
        ol = 0;
    }
    if ol > HS_VMAX {
        tf_halt(87);
        return 0;
    }
    if del == 1 && ol == 0 {
        return 0;
    }
    if del == 0 && ol == vl {
        let same = 1;
        let i = 0;
        while i < vl && i < HS_VMAX fuel HS_VMAX {
            if load8(v + i) != hs_ov[i] {
                same = 0;
                break;
            }
            i = i + 1;
        }
        if same == 1 {
            return 0;
        }
    }
    return hs_add(t, k, kl, cs_num, bufaddr(hs_ov), ol);
}

// In the packed row read into hs_sb (r bytes: u32 key length, key, value),
// the first change after block b: its value into vp (at most vc bytes) and
// its length (TF_NONE when absent), or HS_MISS.
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_scan(r: u64, b: u64, vp: u64, vc: u64) -> u64 {
    if r < 4 || r > HS_SB {
        return HS_MISS;
    }
    let kl = load32(bufaddr(hs_sb));
    if kl > 96 || 4 + kl > r {
        return HS_MISS;
    }
    let p = bufaddr(hs_sb) + 4 + kl;
    let n = r - 4 - kl;
    let o = 0;
    let c = 0;
    while o + 9 <= n && c < HS_ROWB fuel HS_ROWB {
        let blk = hs_rd_be64(p + o);
        let vl = load8(p + o + 8);
        if o + 9 + vl > n {
            return HS_MISS;
        }
        if blk > b {
            hs_inc(6, 1);
            if vl == 0 {
                return TF_NONE;
            }
            let i = 0;
            while i < vl && i < vc && i < HS_VMAX fuel HS_VMAX {
                store8(vp + i, load8(p + o + 9 + i));
                i = i + 1;
            }
            return vl;
        }
        o = o + 9 + vl;
        c = c + 1;
    }
    return HS_MISS;
}

// pg_get of (t, key) at block hs_view: its value then (as pg_get answers)
// when a change after it is recorded, else HS_MISS (the current value).
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_get(t: u64, k: u64, kl: u64, vp: u64, vc: u64) -> u64 {
    if kl > HS_KMAX {
        return HS_MISS;
    }
    hs_inc(5, 1);
    let b = hs_view;
    let ht = HS_TS;
    if t == CS_TA {
        ht = HS_TA;
    }
    let j = 0;
    while j < kl && j < HS_KMAX fuel HS_KMAX {
        hs_kb[j] = load8(k + j);
        j = j + 1;
    }
    hs_be64(bufaddr(hs_kb) + kl, b);
    // the row at or before key|b, then the row after it
    let r = tfh_pg_seek(ht, bufaddr(hs_kb), kl + 8, kl, 0, bufaddr(hs_sb), HS_SB);
    if r != TF_NONE {
        let a = hs_scan(r, b, vp, vc);
        if a != HS_MISS {
            return a;
        }
    }
    r = tfh_pg_seek(ht, bufaddr(hs_kb), kl + 8, kl, 1, bufaddr(hs_sb), HS_SB);
    if r != TF_NONE {
        let a2 = hs_scan(r, b, vp, vc);
        if a2 != HS_MISS {
            return a2;
        }
    }
    // the buffer: every entry is after every row written
    if hs_n > 0 {
        let c = hs_cell(t, k, kl);
        let x = hs_hd[c];
        let n = 0;
        while x != 0 && n < HS_EN fuel HS_EN {
            let q = bufaddr(hs_eb) + hs_eo[x - 1];
            if load64(q + 8) > b {
                hs_inc(7, 1);
                let vl = load8(q + 2);
                if vl == 0 {
                    return TF_NONE;
                }
                let i = 0;
                while i < vl && i < vc && i < HS_VMAX fuel HS_VMAX {
                    store8(vp + i, load8(q + 16 + kl + i));
                    i = i + 1;
                }
                return vl;
            }
            x = hs_nx[x - 1];
            n = n + 1;
        }
    }
    hs_inc(8, 1);
    return HS_MISS;
}

// The store's account and slot caches emptied (their entries are clean
// between blocks): entering or leaving a historical view.
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_clear_as() -> u64 {
    let i = 0;
    while i < CS_AN fuel CS_AN {
        cs_atag[i] = 0;
        store64(cs_ae(i) + A_FL, 0);
        i = i + 1;
    }
    i = 0;
    while i < CS_SN fuel CS_SN {
        cs_stag[i] = 0;
        store32(cs_se(i) + S_FL, 0);
        i = i + 1;
    }
    return 0;
}

// The state answers at block b (1: it cannot: before the history, or a
// block is open).
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_goto(b: u64) -> u64 {
    if cs_inblk == 1 || cs_dan != 0 || cs_dsn != 0 {
        return 1;
    }
    let lo = hs_lo_load();
    if lo == HS_NONE || b < lo {
        return 1;
    }
    hs_view = b;
    hs_von = 1;
    hs_clear_as();
    hs_inc(9, 1);
    return 0;
}

@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_home() -> u64 {
    if hs_von == 1 {
        hs_von = 0;
        hs_view = HS_NONE;
        hs_clear_as();
    }
    return 0;
}

// tf_status's fields (src-tl/cf/ingest.tl, after br_status): the history's
// first block and its counters.
var hs_s_names: [u8; 116] = "hist_lo,hist_rows,hist_bytes,hist_flushes,hist_spills,hist_entries,hist_gets,hist_hits,hist_buf,hist_cur,hist_views,";
@trusted("the history buffer and rows: offsets checked against HS_EB, HS_ROWB and HS_SB") fn hs_status() -> u64 {
    let k = 0;
    let i = 0;
    while k < 11 fuel 11 {
        tf_rec_u8(',');
        tf_rec_u8(34);
        while i < 116 && hs_s_names[i] != 44 fuel 116 {
            tf_rec_u8(hs_s_names[i]);
            i = i + 1;
        }
        i = i + 1;
        tf_rec_u8(34);
        tf_rec_u8(':');
        if k == 0 {
            let lo = hs_lo_load();
            if lo == HS_NONE {
                tf_rec_u8('n');
                tf_rec_u8('u');
                tf_rec_u8('l');
                tf_rec_u8('l');
            } else {
                tf_rec_dec(lo);
            }
        } else {
            tf_rec_dec(hs_st[k - 1]);
        }
        k = k + 1;
    }
    return 0;
}

