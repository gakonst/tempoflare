// cf/pg_defer.tl: the full-state core's write-back layer over the host's
// pages (scripts/cf-full-core.sh, prefix ov_). The store, cf/full.tl and
// the ingest call pg_get / pg_put / pg_del / pg_sync as everywhere; here a
// put or delete lands in a table in wasm memory (the last value per key)
// and a get looks there first, so a step that only buffers makes no host
// write and needs no pg_sync. pg_sync writes every buffered key once
// (deduplicated: a trie row rewritten by 64 blocks costs one SQLite row)
// through the host's imports (tfh_pg_*, cf/full_wasm.tl), then the host's
// sync. The ingest decides when (commit_blocks=, commit_ms=, or
// cfp_flush_due()): blocks run between flushes are re-executed after a
// reboot, from the last flushed head (cs_head_num + 1), since nothing of
// them reached the pages.
//
// A write the table cannot take (a key over OV_KMAX, a value over
// OV_VMAX such as a large code, the table or its value bytes full, or
// ov_off during the snapshot import) goes straight to the host, after
// dropping that key from the table; then the step must sync, and
// cfp_flush_due() says so.

@kinds("table numbers, lengths and offsets compared as the numbers they are");
@trusted("the write-back table's raw slots and value bytes: every slot index is masked below OV_N, every key copy is at most OV_KMAX bytes into its slot, every value copy is checked against OV_VB before it is made");

world tfh { disk: tfh_pg_get, tfh_pg_put, tfh_pg_del, tfh_pg_sync; }

const OV_N = 8192;                     // slots (a power of two); at most OV_N / 2 used
const OV_M = 8191;
const OV_KMAX = 72;                    // a key's bytes (the store's are at most 69)
const OV_VB = 3145728;                 // value bytes (append-only until the flush)
const OV_VMAX = 65536;                 // a larger value goes straight to the host
const OV_DEL = 4294967295;             // a buffered delete's length
var ov_tab: [u64; 8192];               // 0 empty, else the table number
var ov_kl: [u64; 8192];
var ov_key: [u8; 589824];              // OV_N * OV_KMAX
var ov_vo: [u64; 8192];                // value offset in ov_vb
var ov_vl: [u64; 8192];                // value length, OV_DEL: deleted
var ov_vb: [u8; 3145728];
var ov_n: u64;                         // slots used
var ov_vn: u64;                        // value bytes used
var ov_wt: u64;                        // 1: a write went straight to the host this step
var ov_off: u64;                       // 1: every write straight to the host (the snapshot import)
var ov_flushes: u64;
var ov_rows: u64;                      // rows the flushes wrote
var ov_puts: u64;                      // puts and deletes buffered

@trusted("the write-back table: slot indexes masked below OV_N, copies bounded by OV_KMAX and OV_VB") fn ov_hash(t: u64, k: u64, kl: u64) -> u64 {
    let h = wmul(wadd(t, 0x9e3779b97f4a7c15) ^ kl, 0xbf58476d1ce4e5b9);
    let i = 0;
    while i < kl && i < OV_KMAX fuel OV_KMAX {
        h = wmul(h ^ load8(k + i), 0x100000001b3);
        i = i + 1;
    }
    h = h ^ (h >> 31);
    h = wmul(h, 0x94d049bb133111eb);
    return h ^ (h >> 29);
}

// The slot of (t, key): where it is, or the empty slot it would take.
@trusted("the write-back table: slot indexes masked below OV_N, copies bounded by OV_KMAX and OV_VB") fn ov_find(t: u64, k: u64, kl: u64) -> u64 {
    let i = ov_hash(t, k, kl) & OV_M;
    let n = 0;
    while n < OV_N fuel OV_N {
        if ov_tab[i] == 0 {
            return i;
        }
        if ov_tab[i] == t && ov_kl[i] == kl {
            let p = bufaddr(ov_key) + i * OV_KMAX;
            let j = 0;
            let eq = 1;
            while j < kl && j < OV_KMAX fuel OV_KMAX {
                if load8(p + j) != load8(k + j) {
                    eq = 0;
                    break;
                }
                j = j + 1;
            }
            if eq == 1 {
                return i;
            }
        }
        i = (i + 1) & OV_M;
        n = n + 1;
    }
    tf_halt(84);
    return 0;
}

// Drops (t, key) from the table (a write about to go straight to the
// host): the slot keeps its key with no value, so probing still passes it.
@trusted("the write-back table: slot indexes masked below OV_N, copies bounded by OV_KMAX and OV_VB") fn ov_forget(t: u64, k: u64, kl: u64) -> u64 {
    if kl > OV_KMAX || ov_n == 0 {
        return 0;
    }
    let i = ov_find(t, k, kl);
    if ov_tab[i] != 0 {
        ov_vl[i] = OV_DEL - 1;         // not buffered: a get goes to the host
    }
    return 0;
}

// 1 when the table can take a value of n bytes under (t, key).
@trusted("the write-back table: slot indexes masked below OV_N, copies bounded by OV_KMAX and OV_VB") fn ov_room(kl: u64, n: u64) -> u64 {
    if ov_off == 1 || kl > OV_KMAX || n > OV_VMAX {
        return 0;
    }
    if ov_n >= OV_N / 2 || ov_vn + n > OV_VB {
        return 0;
    }
    return 1;
}

@trusted("the write-back table: slot indexes masked below OV_N, copies bounded by OV_KMAX and OV_VB") fn pg_get(t: u64, k: u64, kl: u64, vp: u64, vc: u64) -> u64 {
    if hs_von == 1 && (t == CS_TA || t == CS_TS) {
        // a historical view (cf/hist.tl): the value after hs_view's block
        let hv = hs_get(t, k, kl, vp, vc);
        if hv != HS_MISS {
            return hv;
        }
    }
    if kl <= OV_KMAX && ov_n > 0 {
        let i = ov_find(t, k, kl);
        if ov_tab[i] != 0 && ov_vl[i] != OV_DEL - 1 {
            let l = ov_vl[i];
            if l == OV_DEL {
                return TF_NONE;
            }
            let c = l;
            if c > vc {
                c = vc;
            }
            let s = bufaddr(ov_vb) + ov_vo[i];
            let j = 0;
            while j < c && j < OV_VMAX fuel OV_VMAX {
                store8(vp + j, load8(s + j));
                j = j + 1;
            }
            return l;
        }
    }
    return tfh_pg_get(t, k, kl, vp, vc);
}

@trusted("the write-back table: slot indexes masked below OV_N, copies bounded by OV_KMAX and OV_VB") fn ov_put(t: u64, k: u64, kl: u64, v: u64, vl: u64, del: u64) -> u64 {
    let i = ov_find(t, k, kl);
    if ov_tab[i] == 0 {
        ov_tab[i] = t;
        ov_kl[i] = kl;
        let p = bufaddr(ov_key) + i * OV_KMAX;
        let j = 0;
        while j < kl && j < OV_KMAX fuel OV_KMAX {
            store8(p + j, load8(k + j));
            j = j + 1;
        }
        ov_n = ov_n + 1;
    }
    if del == 1 {
        ov_vl[i] = OV_DEL;
        ov_vo[i] = 0;
    } else {
        let o = ov_vn;
        let s = bufaddr(ov_vb) + o;
        let j = 0;
        while j < vl && j < OV_VMAX fuel OV_VMAX {
            store8(s + j, load8(v + j));
            j = j + 1;
        }
        ov_vn = (o + vl + 7) / 8 * 8;
        ov_vo[i] = o;
        ov_vl[i] = vl;
    }
    ov_puts = ov_puts + 1;
    return 0;
}

@trusted("the write-back table: slot indexes masked below OV_N, copies bounded by OV_KMAX and OV_VB") fn pg_put(t: u64, k: u64, kl: u64, v: u64, vl: u64) -> u64 {
    hs_note(t, k, kl, v, vl, 0);              // cf/hist.tl: the value before
    if ov_room(kl, vl + 8) == 1 {
        return ov_put(t, k, kl, v, vl, 0);
    }
    ov_forget(t, k, kl);
    ov_wt = 1;
    return tfh_pg_put(t, k, kl, v, vl);
}

@trusted("the write-back table: slot indexes masked below OV_N, copies bounded by OV_KMAX and OV_VB") fn pg_del(t: u64, k: u64, kl: u64) -> u64 {
    hs_note(t, k, kl, 0, 0, 1);
    if ov_room(kl, 0) == 1 {
        return ov_put(t, k, kl, 0, 0, 1);
    }
    ov_forget(t, k, kl);
    ov_wt = 1;
    return tfh_pg_del(t, k, kl);
}

// Every buffered key to the host once, then the host's sync.
@trusted("the write-back table: slot indexes masked below OV_N, copies bounded by OV_KMAX and OV_VB") fn pg_sync() -> u64 {
    hs_write();                                // cf/hist.tl's rows of the window
    let i = 0;
    let n = 0;
    while i < OV_N fuel OV_N {
        let t = ov_tab[i];
        if t != 0 {
            let l = ov_vl[i];
            let k = bufaddr(ov_key) + i * OV_KMAX;
            if l == OV_DEL {
                tfh_pg_del(t, k, ov_kl[i]);
                n = n + 1;
            } else if l != OV_DEL - 1 {
                tfh_pg_put(t, k, ov_kl[i], bufaddr(ov_vb) + ov_vo[i], l);
                n = n + 1;
            }
            ov_tab[i] = 0;
        }
        i = i + 1;
    }
    ov_n = 0;
    ov_vn = 0;
    ov_wt = 0;
    ov_rows = wadd(ov_rows, n);
    ov_flushes = ov_flushes + 1;
    return tfh_pg_sync();
}

// 1 when the next step must end with pg_sync (a write went straight to
// the host) or the table is half full (flush before the next block).
@total fn ov_due() -> u64 {
    if ov_wt == 1 || ov_n >= OV_N / 4 || ov_vn >= OV_VB / 2 || hs_due() == 1 {
        return 1;
    }
    return 0;
}

// At tf_init (a fresh instance): nothing buffered.
@trusted("the write-back table: slot indexes masked below OV_N, copies bounded by OV_KMAX and OV_VB") fn ov_reset() -> u64 {
    let i = 0;
    while i < OV_N fuel OV_N {
        ov_tab[i] = 0;
        i = i + 1;
    }
    ov_n = 0;
    ov_vn = 0;
    ov_wt = 0;
    hs_reset();
    return 0;
}

// 1 when n more keys and b more value bytes, none over OV_VMAX - 8, fit
// in the table without a flush (src-tl/cf/rpc.tl tfr_fetch's early write).
@total fn ov_fits(n: u64, b: u64) -> u64 {
    if ov_off == 1 || wadd(ov_n, n) >= OV_N / 2 || wadd(wadd(ov_vn, b), wmul(8, n)) > OV_VB {
        return 0;
    }
    return 1;
}
