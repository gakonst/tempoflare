// v2_wal.tl: datadir v2's logical write-ahead log and the finalize path
// (docs/DISK_NODE.md 5, M2), prefix v2w_ (the Blk session's steps v2b_).
// A finalized block is durable once its logical record is in wal.v2 (the
// sorted dirty list after its root, not pages): v2_finalize roots the
// staged batch, appends the record, fdatasyncs it, then keeps the batch as
// a delta layer (store/v2_delta.tl) that reads see over the pages. The
// merger (store/v2_merge.tl) writes the layers into pages copy-on-write
// every v2w_k blocks (or past v2w_budget layer bytes, or half the ring) and
// flips the superblock, which then names the WAL position after them.
//
// The ring: wal.v2 (store/v2_wal_file.tl) or the simulated device's tail
// (store/v2_wal_sim.tl) but its last page (v2w_hdr_write: the WAL id),
// records 512-byte aligned. A record:
//   header (V2W_HDR): 0 magic | 8 WAL id | 16 seq | 24 block | 32 bytes
//   (header and body, padded) | 40 na | 48 ns | 56 nc | 64 parent root |
//   96 root | 128 metan | 136 body bytes | 504 checksum of the header's
//   first 504 bytes and the body
//   body: na accounts (V2W_AE: the staged account's first 176 bytes:
//   address, haddr, op, nonce, balance, code hash, cc), ns slots (V2W_SE:
//   the owner's index among the accounts | hslot | value | raw), nc codes
//   (hash | len, then the bytes padded to 8), the meta (256 bytes).
// A record is written at the write position, or at 0 when it would pass
// the end of the ring's first half, and again at the same offset in the
// second half (as v1's mirrored log: a copy that rots after its
// acknowledgment is read from the other, so recovery never takes a
// damaged acknowledged record for the torn end of the log); records [low
// water, write position) are the live ones. A record that would reach
// them is refused (v2b_log); one that goes to 0 with nothing live starts
// the ring and the low water again there.
//
// Recovery (v2w_open after store/v2.tl's v2_open): from the superblock's
// low water (v2_wal_lw) and its seq (v2_wal_seq), every record whose id,
// seq (one more than the last), checksum and parent root are right is
// staged, rooted, checked against its root and kept as a layer; the first
// that is not ends the log (at its offset, then at 0 for a wrapped ring).
// It yields a prefix of the acknowledged blocks, and the block in flight
// when its record was whole.
//
// Canaries (tests/store/v2_dst.sh, each must be caught): v2w_canary 1 no
// fdatasync before the acknowledgment, 2 the replay drops wipes, 3 the
// merge leaves the low water where it was, 4 the merge skips the fsync of
// the pages before the superblock; 7 finalizing a kept layer keeps the
// segments above it too, 8 a batch with a wipe kept, 9 a WAL file that
// names another datadir accepted.

@deterministic;

const V2W_MAGIC = 0x314C41573256544C;
const V2W_HDR = 512;
const V2W_AE = 176;
const V2W_SE = 104;
const V2W_BUFB = 1073741824;      // one record (NORESERVE)
const V2W_MAPB = 1048576;         // V2_SACAP u32: a record's account -> staged id
const V2W_RING = 1073741824;      // a new wal.v2

session Blk {
    -> Built by v2b_built;
    Built -> Rooted by v2b_root;
    Rooted -> Logged by v2b_log;
    Rooted -> Durable by v2b_replayed;
    Rooted -> by v2b_drop;
    Logged -> Durable by v2b_sync;
    Durable -> Applied by v2b_apply;
    Logged -> WalSync by v2b_send;
    WalSync -> WalApplied by v2b_apply_fly;
    WalApplied -> Applied by v2b_land;
}

var v2w_ready: u64;
var v2w_on: u64;                  // 1: a WAL is open (v2w_open)
var v2w_buf: u64;                 // V2W_BUFB
var v2w_buf2: u64;                // V2W_BUFB: a record's second copy (v2w_read_mend)
var v2w_map: u64;                 // V2W_MAPB
var v2w_size: u64;                // ring bytes
var v2w_pos: u64;                 // the write position
var v2w_seq: u64;                 // the next record's seq
var v2w_k: u64;                   // merge every k blocks (0: 32)
var v2w_budget: u64;              // merge past these layer bytes (0: 2 GiB)
var v2w_ring: u64;                // bytes of a new ring (0: V2W_RING)
var v2w_rc: u64;
var v2w_block: u64;               // the block the open Blk steps are for
var v2w_canary: u64;
var v2w_root: [u8; 32];
var v2w_hdr: [u8; 512];
var v2w_path: [u8; 4096];

// counters
var v2w_fly: u64;                 // 1: the record's sync is with the syncer
var v2w_async: u64;               // syncs the syncer ran
var v2w_records: u64;
var v2w_bytes: u64;
var v2w_replayed: u64;
var v2w_prewrite: u64;            // 1: a fresh WAL's ring is written with zeros at open (store/v2_wal_file.tl v2wd_prewrite)
var v2w_syncs: u64;

@once fn v2w_init() -> u64 {
    if v2w_ready == 1 {
        return 0;
    }
    v2w_buf = mpt_block(V2W_BUFB, 1);
    v2w_buf2 = mpt_block(V2W_BUFB, 1);
    v2w_map = mpt_block(V2W_MAPB, 1);
    v2w_ready = 1;
    return 0;
}

// Merge every k blocks, past budget layer bytes; a new ring of ring bytes
// (0 keeps a default; before open).
@total fn v2w_config(k: u64, budget: u64, ring: u64) -> u64 {
    v2w_k = k;
    v2w_budget = budget;
    v2w_ring = ring / 512 * 512;
    return 0;
}

@total fn v2w_kk() -> u64 {
    if v2w_k == 0 {
        return 32;
    }
    return v2w_k;
}

@total fn v2w_bud() -> u64 {
    if v2w_budget == 0 {
        return 2147483648;
    }
    return v2w_budget;
}

@span(return, n) fn v2w_at(off: u64, n: u64) -> u64 {
    if v2w_buf == 0 || off > V2W_BUFB || n > V2W_BUFB - off {
        exit(V2_HALT);
    }
    return mpt_sl(v2w_buf, V2W_BUFB, off, n);
}

// A word checksum of n bytes (a multiple of 8) of the record buffer at
// off, chained from s.
fn v2w_sum(s: u64, off: Off, n: u64) -> u64 {
    let p = v2w_at(off, n);
    let x = s;
    let i = 0;
    while i + 8 <= n && i < V2W_BUFB fuel 134217728 {
        x = wmul(x ^ pf_r64(p, n, i), 0x9E3779B97F4A7C15);
        x = x ^ (x >> 29);
        i = i + 8;
    }
    return x;
}

// The live ring bytes: [low water, write position).
@total fn v2w_live() -> u64 {
    if v2w_pos >= v2_wal_lw {
        return v2w_pos - v2_wal_lw;
    }
    return wsub(wadd(v2w_size, v2w_pos), v2_wal_lw);
}

// --- the record -----------------------------------------------------------------

// The rooted staged batch as a record in v2w_buf for block (seq v2w_seq,
// parent root the committed one): its padded length, or 0 when it does
// not fit the buffer.
fn v2w_encode(block: u64) -> u64 {
    let na = v2_nsa;
    let ns = v2_nso;
    let nc = v2_ncs;
    let o = V2W_HDR;
    let q = 0;
    while q < na && q < V2_SACAP fuel V2_SACAP {
        if o > V2W_BUFB - V2W_AE {
            return 0;
        }
        let a = v2_sap(v2_u32(0, V2_SSCAP + q));
        rlp_copy_from(v2w_at(o, V2W_AE), V2W_AE, 0, a, V2_SAE, 0, V2W_AE);
        o = wadd(o, V2W_AE);
        q = q + 1;
    }
    // slots, with their owner's position among the sorted accounts
    let cur = 0;
    let i = 0;
    while i < ns && i < V2_SSCAP fuel V2_SSCAP {
        if o > V2W_BUFB - V2W_SE {
            return 0;
        }
        let r = v2_ssp(v2_u32(0, i));
        let it = 0;
        while cur < na && it < V2_SACAP fuel V2_SACAP {
            it = it + 1;
            let ha = mpt_sl(v2_sap(v2_u32(0, V2_SSCAP + cur)), V2_SAE, 32, 32);
            if pf_cmp(ha, r) != 0 {
                break;
            }
            cur = cur + 1;
        }
        if cur >= na {
            return v2_halt(V2_HALT + 20);
        }
        let e = v2w_at(o, V2W_SE);
        pf_w64(e, V2W_SE, 0, cur);
        rlp_copy_from(e, V2W_SE, 8, r, V2_SSE, 32, 96);
        o = wadd(o, V2W_SE);
        i = i + 1;
    }
    let c = 0;
    while c < nc && c < V2_CSCAP fuel V2_CSCAP {
        let cs = v2_csp(c);
        let len = pf_r64(cs, 48, 40);
        if len > V2_CBUF || v2_cbuf == 0 {
            return 0;
        }
        let pl = (len + 7) / 8 * 8;
        if o > V2W_BUFB - 40 - pl {
            return 0;
        }
        let e2 = v2w_at(o, 40);
        v2_cp32(e2, cs);
        pf_w64(e2, 40, 32, len);
        o = wadd(o, 40);
        pf_zero(v2w_at(o, pl), pl);
        rlp_copy_from(v2w_at(o, pl), pl, 0, v2_cbuf, V2_CBUF, pf_r64(cs, 48, 32), len);
        o = wadd(o, pl);
        c = c + 1;
    }
    if o > V2W_BUFB - 256 - 512 {
        return 0;
    }
    rlp_copy_from(v2w_at(o, 256), 256, 0, bufaddr(v2_metab), 256, 0, 256);
    o = wadd(o, 256);
    let body = wsub(o, V2W_HDR);
    let tot = wadd(o, 511) / 512 * 512;
    let pad = wsub(tot, o);
    pf_zero(v2w_at(o, pad), pad);
    let h = v2w_at(0, V2W_HDR);
    pf_zero(h, V2W_HDR);
    pf_w64(h, V2W_HDR, 0, V2W_MAGIC);
    pf_w64(h, V2W_HDR, 8, v2_wal_id);
    pf_w64(h, V2W_HDR, 16, v2w_seq);
    pf_w64(h, V2W_HDR, 24, block);
    pf_w64(h, V2W_HDR, 32, tot);
    pf_w64(h, V2W_HDR, 40, na);
    pf_w64(h, V2W_HDR, 48, ns);
    pf_w64(h, V2W_HDR, 56, nc);
    rlp_copy_from(h, V2W_HDR, 64, bufaddr(v2_root_c), 32, 0, 32);
    rlp_copy_from(h, V2W_HDR, 96, bufaddr(v2_pend_root), 32, 0, 32);
    pf_w64(h, V2W_HDR, 128, v2_metan);
    pf_w64(h, V2W_HDR, 136, body);
    let s = v2w_sum(0x6A09E667F3BCC909, 0, 504);
    s = v2w_sum(s, V2W_HDR, wadd(body, 7) / 8 * 8);
    pf_w64(h, V2W_HDR, 504, s);
    return tot;
}

// The record in v2w_buf staged over the committed state: 0, or 2.
fn v2w_stage() -> u64 {
    let h = v2w_at(0, V2W_HDR);
    let na = pf_r64(h, V2W_HDR, 40);
    let ns = pf_r64(h, V2W_HDR, 48);
    let nc = pf_r64(h, V2W_HDR, 56);
    if na > V2_SACAP || ns > V2_SSCAP || nc > V2_CSCAP {
        return 2;
    }
    v2_abort();
    let o = V2W_HDR;
    let q = 0;
    while q < na && q < V2_SACAP fuel V2_SACAP {
        let a = v2w_at(o, V2W_AE);
        let op = pf_r64(a, V2W_AE, 64);
        let addr = mpt_sl(a, V2W_AE, 0, 20);
        if (op & V2_OP_WIPE) != 0 && v2w_canary != 2 {
            if v2_del_account(addr) != 0 {
                return 2;
            }
        }
        if (op & V2_OP_PUT) != 0 {
            if v2_put_account(addr, pf_r64(a, V2W_AE, 72), mpt_sl(a, V2W_AE, 80, 32), mpt_sl(a, V2W_AE, 112, 32), mpt_sl(a, V2W_AE, 144, 32)) != 0 {
                return 2;
            }
        }
        let ai = v2_sa_get(addr);
        if ai == V2_NONE || v2w_map == 0 {
            return 2;
        }
        pf_w32(v2w_map, V2W_MAPB, 4 * q, ai & 0xFFFFFFFF);
        o = o + V2W_AE;
        q = q + 1;
    }
    let i = 0;
    while i < ns && i < V2_SSCAP fuel V2_SSCAP {
        let e = v2w_at(o, V2W_SE);
        let ix = pf_r64(e, V2W_SE, 0);
        if ix >= na || ix >= V2_SACAP || v2w_map == 0 {
            return 2;
        }
        let ai2 = pf_r32(v2w_map, V2W_MAPB, 4 * ix);
        if v2_put_slot_h(ai2, mpt_sl(e, V2W_SE, 8, 32), mpt_sl(e, V2W_SE, 72, 32), mpt_sl(e, V2W_SE, 40, 32)) != 0 {
            return 2;
        }
        o = o + V2W_SE;
        i = i + 1;
    }
    let c = 0;
    while c < nc && c < V2_CSCAP fuel V2_CSCAP {
        let e2 = v2w_at(o, 40);
        let len = pf_r64(e2, 40, 32);
        if len > V2_CBUF {
            return 2;
        }
        let pl = (len + 7) / 8 * 8;
        if v2_put_code(e2, v2w_at(wadd(o, 40), len), len) != 0 {
            return 2;
        }
        o = wadd(o, wadd(40, pl));
        c = c + 1;
    }
    let mn = pf_r64(h, V2W_HDR, 128);
    if mn > 256 {
        return 2;
    }
    v2_set_meta(v2w_at(o, 256), mn);
    return 0;
}

// --- the Blk session -------------------------------------------------------------

// The staged batch is block's writes.
fn v2b_built(block: u64) -> Built {
    if v2_isopen == 0 || v2w_on == 0 {
        v2w_rc = 12;
        return 0;
    }
    v2w_block = block;
    return 1;
}

// Its root (the pending one when nothing was staged since).
fn v2b_root(b: Built) -> Rooted {
    if v2_pending == 0 || v2_root_ver != v2_stage_ver {
        let rc = v2_root_pending(bufaddr(v2w_root));
        if rc != 0 {
            v2w_rc = rc;
            return 0;
        }
    }
    v2_cp32(bufaddr(v2w_root), bufaddr(v2_pend_root));
    return 1;
}

// Dropped before it was logged (a replayed record whose root differs).
fn v2b_drop(r: Rooted) -> u64 {
    v2_abort();
    return 0;
}

// Its record in the ring (not yet synced).
// The record for block: from the bottom kept layer, or from staging.
fn v2w_encode_any(block: u64) -> u64 {
    if v2w_kept == 1 {
        return v2w_encode_layer(block);
    }
    return v2w_encode(block);
}

fn v2b_log(r: Rooted) -> Logged {
    let n = v2w_encode_any(v2w_block);
    if n == 0 || n > v2w_size || n > V2W_BUFB {
        v2w_rc = 9;
        return 0;
    }
    let at = v2w_pos;
    let skip = 0;
    if n > wsub(v2w_size, at) || at > v2w_size {
        at = 0;
        if v2w_live() == 0 {
            // nothing live (every record merged): the ring starts again at
            // 0 and the low water with it, so a record of over half the
            // ring still fits. The superblock names the old low water
            // until the next merge; recovery reads there, then at 0, and
            // takes 0 as the low water when the first record is there.
            v2_wal_lw = 0;
            v2w_pos = 0;
        } else {
            // the tail [pos, size) is skipped (all of the ring when pos is
            // past it)
            skip = v2w_size;
            if v2w_pos <= v2w_size {
                skip = v2w_size - v2w_pos;
            }
        }
    }
    // it must not reach the live records [low water, pos) (v2_finalize
    // merges first): the live bytes, the skipped tail and the record stay
    // below the ring's size, so the record ends before the low water and
    // never at it (pos == low water reads as an empty ring), wrapped or
    // not, at low water 0 too (tests/store/v2_ring.sh)
    if wadd(wadd(v2w_live(), skip), n) >= v2w_size {
        v2w_rc = 9;
        return 0;
    }
    if v2wd_write(at, v2w_at(0, n), n) != 0 || v2wd_write(wadd(at, v2w_size), v2w_at(0, n), n) != 0 {
        return v2_halt(78);
    }
    v2w_pos = wadd(at, n);
    v2w_seq = wadd(v2w_seq, 1);
    v2w_records = wadd(v2w_records, 1);
    v2w_bytes = wadd(v2w_bytes, n);
    return 1;
}

// The record durable: the block is acknowledged after this.
fn v2b_sync(l: Logged) -> Durable {
    if v2w_canary != 1 {
        if v2wd_sync() != 0 {
            return v2_halt(78);
        }
        v2w_syncs = wadd(v2w_syncs, 1);
    }
    return 1;
}

// The record's fdatasync handed to the WAL's syncer (store/v2_wal_file.tl;
// in place when there is none): it runs while the finalization applies the
// layer and starts a merge, and the block is acknowledged only once it
// landed (v2b_land).
fn v2b_send(l: Logged) -> WalSync {
    v2w_fly = 0;
    if v2w_canary != 1 {
        if v2wd_sync_send() == 1 {
            v2w_fly = 1;
            v2w_async = wadd(v2w_async, 1);
        } else if v2wd_sync() != 0 {
            return v2_halt(78);
        }
        v2w_syncs = wadd(v2w_syncs, 1);
    }
    return 1;
}

// The applied block's record durable: the block is acknowledged after this.
fn v2b_land(s: WalApplied) -> Applied {
    if v2w_fly == 1 {
        v2w_fly = 0;
        if v2wd_sync_wait() != 0 {
            return v2_halt(78);
        }
    }
    return 1;
}

// A record recovery read back: durable already.
fn v2b_replayed(r: Rooted) -> Durable {
    v2w_replayed = wadd(v2w_replayed, 1);
    return 1;
}

// The batch kept as the newest delta layer; the summaries kept, tries
// promoted, deepened or dropped; the block and root committed in RAM.
fn v2b_apply(d: Durable) -> Applied {
    return v2b_apply_do();
}

// The same while its record's sync is in flight (all in RAM: a crash
// before it lands loses the block, which was not acknowledged).
fn v2b_apply_fly(f: WalSync) -> WalApplied {
    return v2b_apply_do();
}

fn v2b_apply_do() -> u64 {
    if v2_unfin() != 0 {
        return v2_halt(V2_HALT + 25);
    }
    if v2l_append(v2w_block, bufaddr(v2w_root)) != 0 {
        // durable in the WAL but not kept: recovery replays it
        flush();
        return v2_halt(V2_HALT + 21);
    }
    v2l_promote();
    // the summaries kept: what the tries' changes write is not undone
    v2_undo_on = 0;
    v2_undo_keep();
    v2_commit_tries();
    v2_blk = v2w_block;
    v2_cp32(bufaddr(v2_root_c), bufaddr(v2w_root));
    v2_nbkt = 0;
    v2_pending = 0;
    v2_abort();
    return 1;
}

// The staged writes final as block's state (docs/DISK_NODE.md 5): its
// record durable in the WAL, then a delta layer; the merger runs when the
// layers reach v2w_k blocks, v2w_budget bytes or half the ring. 0, or 8,
// 9 (a record or a layer that does not fit), 12, 17 (this process
// finalized with a given root since the open: v2_finalize_given), or the
// merger's code.
fn v2_finalize(block: u64) -> u64 {
    if v2g_on == 1 {
        // given roots since the open: the summaries are the superblock's
        return 17;
    }
    if v2_unfin() != 0 {
        // kept layers above the finalized ones: v2_finalize_kept, or drop them
        return 15;
    }
    let b = v2b_built(block);
    if b == 0 {
        return v2w_rc;
    }
    let r = v2b_root(b);
    if r == 0 {
        return v2w_rc;
    }
    let l = v2b_log(r);
    if l == 0 {
        return v2w_rc;
    }
    let f = v2b_send(l);
    if f == 0 {
        return 2;
    }
    let s = v2b_apply_fly(f);
    if s == 0 {
        return 2;
    }
    // a merge may start while the record lands: what it makes durable
    // already holds the block
    let rc = v2m_after();
    let ap = v2b_land(s);
    if ap == 0 {
        return 2;
    }
    return rc;
}

// --- a finalization that takes its root (TL_D3_R3=1, docs/engine/disk3.md) ------
// disk3 with r3 roots every block in r3 (store/r3.tl) and finalizes it with
// that root: v2_finalize_given logs the staged batch and keeps it as a
// delta layer under the given root without v2_root_pending, so no bucket
// is rebuilt and no summary changes on the validator thread. The
// invariant from then on: the RAM summaries and the TT pages describe the
// superblock's block M (the newest merged one), and the finalized layers
// M+1..F carry no summary changes; v2_root_c is F's given root. The
// merger (store/v2_merge.tl) roots every layer it merges over the pages
// with its own v2_root_pending and halts (V2_HALT + 23) unless that is
// v2_root_c, so each merge checks the given root of its newest block; a
// forked merger exports the summaries its root changed (v2g_export) and
// the node takes them at the adoption (v2g_adopt), so its summaries
// describe the new superblock. Recovery replays each WAL record with a
// full root and checks it against the record's (given) root, as for
// v2_finalize. A wrong given root of a block that is neither the newest
// of a merge nor replayed by a recovery is not checked (tests merge every
// block: v2w_config(1, ...)).
//
// What a given finalization leaves unknown: a staged account's storage
// root, when the batch stages slots for it and the caller passes none for
// it (srs below); such a layer record holds 32 zero bytes with the
// storage flag set (no real root is zero), which v2_account returns as
// the storage root at 72. Reads that use it: disk3's srne (a zero root is
// not the empty root, so the account's committed slots are read from the
// store: correct, a cost only) and has_storage (node/state_disk3.tl
// bk_state_has_storage takes a root other than the empty one for
// non-empty storage: wrong for an owner whose staged slots deleted every
// stored one, so its caller must pass that owner's root or answer from
// v2_slots_iter). Every other root is exact: an account with no staged
// slot keeps its stored record's root (itself unknown when that record
// is a given layer's unknown one), a wiped or new account with no
// nonzero staged slot has the empty root. Leaf counts (V2_SAE 232) are
// not set, so tries are neither made nor deepened at a given
// finalization (nor at its merge: v2_commit_data(0)); a wiped owner's
// trie is still dropped, as v2_commit_tries does. While given layers are
// unmerged nothing in this process may root (v2_root_pending), keep
// (v2_keep_root) or load summaries lazily with the overlay on: they would
// mix the summaries of M with the leaves of F. v2_finalize refuses (17)
// once this process finalized with a given root; a reopen (v2w_open)
// clears that, and recovery leaves the summaries at the newest replayed
// block, so v2_given_settle merges every layer first where the summaries
// must describe the pages (an r3 provider reading pages only).

session Blk {
    Built -> Rooted by v2b_given;
    WalSync -> WalApplied by v2b_apply_given;
}

const V2G_MAGIC = 0x7632676976656E;   // "v2given"
const V2G_HDR = 128;
const V2G_SRE = 72;                   // a storage-root record: hashed owner 32 | root 32 | exists u64 (r3's R3_SRE)
const V2G_SRCAP = 1048576;            // records read (r3: R3_SRCAP a worker, 16 workers)
const V2G_XB = 1241518080;            // V2G_HDR + V2_UCAP * (V2K_SE + V2_VE), rounded up to a page
var v2g_on: u64;                  // 1: this process finalized with a given root (or settled) since the open
var v2g_jx: u64;                  // v2g_on at the newest merge's fork: its child exports, its adoption imports
var v2g_xb: u64;                  // 0, or the merger's export (shared, mapped before the first fork)
var v2g_xk: u64;                  // 1 (tests): an in-line merge exports, undoes and imports its changes
var v2g_canary: u64;              // tests: 1 the adoption (or the in-line import) skips the summaries, 3 a wiped owner's trie kept, 5 the merge makes and deepens no trie, 6 the adoption loads no trie the merge made, 7 the adoption keeps a trie the merge made again at its depth
var v2g_mk: u64;                  // 1 while a given-roots merge writes: its commit makes and deepens tries (v2_commit_tries)
var v2g_loads: u64;               // tries an adoption loaded from the new superblock's TT pages
var v2g_newo: [u64; 4096];        // the meta stream offsets of the superblock's tries this process lacks (v2m_parse)
@range(4096) var v2g_nnew: u64;
var v2g_s: [u8; 80];              // a summary being imported
// counters
var v2g_fins: u64;
var v2g_srgiven: u64;             // storage roots the caller passed
var v2g_srunk: u64;               // storage roots left unknown
var v2g_drops: u64;
var v2g_exports: u64;
var v2g_imports: u64;
var v2g_isums: u64;               // summaries imported
var v2g_iskip: u64;               // summaries of tries dropped since the fork, skipped

// The merger's export buffer, shared with the processes forked after it.
fn v2g_init() -> u64 {
    if v2g_xb == 0 {
        v2g_xb = v2wd_shm(V2G_XB);
    }
    return 0;
}

// The staged accounts' fields as a root sets them, without one: the
// stored fields of an account the batch does not PUT, existence, and the
// storage roots (see above; srs: srn / V2G_SRE records, as r3_sroot_get
// gives them: hashed owner 32 | storage root 32 | exists u64, whose roots
// override). 0, or 8 (a nonzero slot staged for an account that does not
// exist after the batch), 19 (a record's exists is not the batch's).
@span(srs, srn) fn v2g_fill(srs: u64, srn: u64) -> u64 {
    v2_undo();
    v2_undo_on = 0;
    v2_pending = 0;
    v2_sort_staged();
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        let a = v2_sap(q);
        let hk = mpt_sl(a, V2_SAE, 32, 32);
        let op = pf_r64(a, V2_SAE, 64);
        let st = v2_acct_rec(hk);
        pf_w64(a, V2_SAE, 224, st);
        pf_w64(a, V2_SAE, 208, 0);
        pf_w64(a, V2_SAE, 232, 0);
        pf_w64(a, V2_SAE, 240, 0);
        if st == 1 && (op & V2_OP_PUT) == 0 && (op & V2_OP_WIPE) == 0 {
            let o = mpt_sl(bufaddr(v2_tmp), 1024, 0, 136);
            v2_ar_out(mpt_sl(bufaddr(v2_rec), 256, 0, PF_AR), o);
            pf_w64(a, V2_SAE, 72, pf_r64(o, 136, 0));
            rlp_copy_from(a, V2_SAE, 80, o, 136, 8, 32);
            rlp_copy_from(a, V2_SAE, 112, o, 136, 40, 32);
            rlp_copy_from(a, V2_SAE, 144, o, 136, 104, 32);
        }
        if st == 1 && (op & V2_OP_WIPE) == 0 {
            rlp_copy_from(a, V2_SAE, 176, bufaddr(v2_rec), 256, 112, 32);
            if (pf_r8(bufaddr(v2_rec), 256, 72) & 2) == 0 {
                v2_cp32(mpt_sl(a, V2_SAE, 176, 32), bufaddr(v2_eroot));
            }
        } else {
            v2_cp32(mpt_sl(a, V2_SAE, 176, 32), bufaddr(v2_eroot));
        }
        let ex = 0;
        if (op & V2_OP_PUT) != 0 || ((op & V2_OP_WIPE) == 0 && st == 1) {
            ex = 1;
        }
        pf_w64(a, V2_SAE, 216, ex);
        if (op & V2_OP_WIPE) != 0 {
            pf_w64(a, V2_SAE, 208, 1);
        }
        q = q + 1;
    }
    // owners with staged slots: unknown, unless no slot of theirs stays
    // (a wiped or new owner whose staged slots are all zero)
    let i = 0;
    let it = 0;
    while i < v2_nso && it < V2_SSCAP fuel V2_SSCAP {
        it = it + 1;
        let r = v2_ssp(v2_u32(0, i));
        let live = 0;
        let j = i;
        let it2 = 0;
        while j < v2_nso && it2 < V2_SSCAP fuel V2_SSCAP {
            it2 = it2 + 1;
            let r2 = v2_ssp(v2_u32(0, j));
            if v2_eq32(r2, r) == 0 {
                break;
            }
            if v2_z32(mpt_sl(r2, V2_SSE, 64, 32)) == 0 {
                live = 1;
            }
            j = j + 1;
        }
        let ai = v2_sa_find(r);
        if ai == V2_NONE {
            return v2_halt(V2_HALT + 12);
        }
        let a2 = v2_sap(ai);
        if pf_r64(a2, V2_SAE, 216) == 0 && live == 1 {
            return 8;
        }
        pf_w64(a2, V2_SAE, 208, 1);
        let fresh = 0;
        if (pf_r64(a2, V2_SAE, 64) & V2_OP_WIPE) != 0 || pf_r64(a2, V2_SAE, 224) == 0 {
            fresh = 1;
        }
        if fresh == 1 && live == 0 {
            v2_cp32(mpt_sl(a2, V2_SAE, 176, 32), bufaddr(v2_eroot));
        } else {
            pf_zero(mpt_sl(a2, V2_SAE, 176, 32), 32);
        }
        if j <= i {
            return v2_halt(V2_HALT + 12);
        }
        i = j;
    }
    // the caller's roots
    let np = srn / V2G_SRE;
    if np > V2G_SRCAP {
        return 9;
    }
    let p = 0;
    while p < np && p < V2G_SRCAP fuel V2G_SRCAP {
        let e = mpt_sl(srs, srn, wmul(p, V2G_SRE), V2G_SRE);
        let ai2 = v2_sa_find(mpt_sl(e, V2G_SRE, 0, 32));
        if ai2 != V2_NONE {
            let a3 = v2_sap(ai2);
            let gx = pf_r64(e, V2G_SRE, 64);
            if gx != pf_r64(a3, V2_SAE, 216) {
                return 19;
            }
            if gx == 1 {
                rlp_copy_from(a3, V2_SAE, 176, e, V2G_SRE, 32, 32);
                pf_w64(a3, V2_SAE, 208, 1);
                v2g_srgiven = wadd(v2g_srgiven, 1);
            }
        }
        p = p + 1;
    }
    v2g_same();
    let q2 = 0;
    while q2 < v2_nsa && q2 < V2_SACAP fuel V2_SACAP {
        let a4 = v2_sap(q2);
        if pf_r64(a4, V2_SAE, 216) == 1 && v2_z32(mpt_sl(a4, V2_SAE, 176, 32)) == 1 {
            v2g_srunk = wadd(v2g_srunk, 1);
        }
        q2 = q2 + 1;
    }
    return 0;
}

// Owners still unknown after the caller's records whose staged slots all
// hold their stored values already (not wiped): their storage did not
// change, so the stored root is exact (r3 exports no account whose storage
// its writes left as it was, such as a delete of an absent slot).
fn v2g_same() -> u64 {
    let v = bufaddr(v2g_v);
    let i = 0;
    let it = 0;
    while i < v2_nso && it < V2_SSCAP fuel V2_SSCAP {
        it = it + 1;
        let r = v2_ssp(v2_u32(0, i));
        let j = i;
        let same = 1;
        let it2 = 0;
        while j < v2_nso && it2 < V2_SSCAP fuel V2_SSCAP {
            it2 = it2 + 1;
            let r2 = v2_ssp(v2_u32(0, j));
            if v2_eq32(r2, r) == 0 {
                break;
            }
            if same == 1 {
                v2g_slot_hh(r, mpt_sl(r2, V2_SSE, 32, 32), v);
                if v2_eq32(v, mpt_sl(r2, V2_SSE, 64, 32)) == 0 {
                    same = 0;
                }
            }
            j = j + 1;
        }
        if j <= i {
            return v2_halt(V2_HALT + 12);
        }
        let ai = v2_sa_find(r);
        if ai == V2_NONE {
            return v2_halt(V2_HALT + 12);
        }
        let a = v2_sap(ai);
        if same == 1 && pf_r64(a, V2_SAE, 216) == 1 && pf_r64(a, V2_SAE, 224) == 1 && (pf_r64(a, V2_SAE, 64) & V2_OP_WIPE) == 0 && v2_z32(mpt_sl(a, V2_SAE, 176, 32)) == 1 {
            if v2_acct_rec(mpt_sl(a, V2_SAE, 32, 32)) == 1 {
                rlp_copy_from(a, V2_SAE, 176, bufaddr(v2_rec), 256, 112, 32);
                if (pf_r8(bufaddr(v2_rec), 256, 72) & 2) == 0 {
                    v2_cp32(mpt_sl(a, V2_SAE, 176, 32), bufaddr(v2_eroot));
                }
                v2g_srsame = wadd(v2g_srsame, 1);
            }
        }
        i = j;
    }
    return 0;
}

var v2g_v: [u8; 32];
var v2g_srsame: u64;              // storage roots kept: staged slots that change nothing
var v2g_keeps: u64;
var v2g_krefused: u64;            // keeps refused: a storage root unknown

// The committed value (through the layers, kept ones too) of the slot of
// hashed owner hk and hashed slot hs into out (zero when absent).
@span(hk, 32, hs, 32, out, 32) fn v2g_slot_hh(hk: u64, hs: u64, out: u64) -> u64 {
    v2_zero32(out);
    if v2l_on() == 1 && v2l_slot(hk, hs, out) == 1 {
        return 0;
    }
    let k1 = v2_k8(hk);
    let pos = v2x_find(V2Idx.Fs, k1, v2_k8(hs));
    if pos == V2X_NONE {
        return 0;
    }
    let e = v2x_at(V2Idx.Fs, pos);
    if v2x_k1(e) != k1 {
        return 0;
    }
    let pg = v2_pgb(0);
    if v2_pget(v2x_pid(e), v2x_cs(e), PageKind.Fs, pg) == 0 {
        return 0;
    }
    if pf_cmp(mpt_sl(pg, 4096, 16, 32), hk) != 1 {
        v2_corrupt(2);
        return 0;
    }
    if pf_fs_find(pg, 4096, hs, out) == PF_BAD {
        v2_corrupt(2);
        v2_zero32(out);
    }
    return 0;
}

// The staged batch kept as block's newest unfinalized layer with the
// caller's root (as v2_finalize_given takes it, srs its storage roots) and
// no v2_root_pending: disk3 with r3 keeps each sealed block this way
// (node/state_disk3_r3.tl d3s_keep), and v2_finalize_kept then finalizes
// the bottom kept layer with no root at all. Under given roots only (after
// v2_given_settle or a given finalization: no kept segment holds summary
// changes then, so pops and finalizations move no summary). A kept layer
// must be exact: every storage root known (else 9, nothing kept), no wipe
// (9, as v2_keep_root1). 0, or 8, 19 (as v2g_fill), 9, 12, 17 (not under
// given roots).
@span(root, 32, srs, srn) fn v2_keep_given(block: u64, root: StateRoot, srs: u64, srn: u64) -> u64 {
    if v2_isopen == 0 || v2w_on == 0 {
        return 12;
    }
    if v2g_on == 0 {
        return 17;
    }
    let k = v2_unfin();
    if k >= V2U_MAX || v2_nbkt != 0 {
        return 9;
    }
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        if (pf_r64(v2_sap(q), V2_SAE, 64) & V2_OP_WIPE) != 0 && v2w_canary != 8 {
            return 9;
        }
        q = q + 1;
    }
    let rc = v2g_fill(srs, srn);
    if rc != 0 {
        return rc;
    }
    let q2 = 0;
    while q2 < v2_nsa && q2 < V2_SACAP fuel V2_SACAP {
        let a = v2_sap(q2);
        if pf_r64(a, V2_SAE, 216) == 1 && v2_z32(mpt_sl(a, V2_SAE, 176, 32)) == 1 {
            v2g_krefused = wadd(v2g_krefused, 1);
            return 9;
        }
        q2 = q2 + 1;
    }
    let n0 = v2_ubn;
    let a0 = v2_uba;
    let f0 = v2_ubf;
    if v2l_append(block, root) != 0 {
        return 9;
    }
    v2u_marks[3 * k] = n0;
    v2u_marks[3 * k + 1] = a0;
    v2u_marks[3 * k + 2] = f0;
    v2_undo_on = 0;
    v2_seg_base();
    v2_pending = 0;
    v2_abort();
    v2u_keeps = wadd(v2u_keeps, 1);
    v2g_keeps = wadd(v2g_keeps, 1);
    return 0;
}

// The batch takes the given root: its accounts' fields set without a root.
@span(root, 32, srs, srn) fn v2b_given(b: Built, root: StateRoot, srs: u64, srn: u64) -> Rooted {
    let rc = v2g_fill(srs, srn);
    if rc != 0 {
        v2w_rc = rc;
        return 0;
    }
    v2_cp32(bufaddr(v2w_root), root);
    v2_cp32(bufaddr(v2_pend_root), root);
    return 1;
}

// Wiped owners' tries dropped (as v2_commit_tries drops them).
fn v2g_drop_wiped() -> u64 {
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        let a = v2_sap(q);
        if (pf_r64(a, V2_SAE, 64) & V2_OP_WIPE) != 0 && v2g_canary != 3 {
            let t = v2_trie_find(mpt_sl(a, V2_SAE, 32, 32));
            if t != V2_NONE {
                v2_trie_drop(t);
                v2g_drops = wadd(v2g_drops, 1);
            }
        }
        q = q + 1;
    }
    return 0;
}

// The batch kept as the newest delta layer with the given root; no
// summary kept, no trie made or deepened; the block and root committed in
// RAM. (Its record's sync may be in flight, as v2b_apply_fly.)
fn v2b_apply_given(f: WalSync) -> WalApplied {
    if v2_unfin() != 0 {
        return v2_halt(V2_HALT + 25);
    }
    if v2l_append(v2w_block, bufaddr(v2w_root)) != 0 {
        flush();
        return v2_halt(V2_HALT + 21);
    }
    v2l_promote();
    v2_undo_on = 0;
    v2g_bk_final(v2w_block);
    v2g_drop_wiped();
    v2_blk = v2w_block;
    v2_cp32(bufaddr(v2_root_c), bufaddr(v2w_root));
    v2_pending = 0;
    v2_abort();
    v2g_fins = wadd(v2g_fins, 1);
    return 1;
}

// After a given finalization: the in-line merge (one process: the
// simulated device) exports and imports in tests; forked merges as
// v2m_after.
fn v2g_after() -> u64 {
    if v2wd_can_fork() == 0 {
        if v2l_count() == v2l_fcount() && (v2l_fcount() >= v2w_kk() || v2l_bytes() > v2w_bud() || v2w_live() > v2w_size / 2) {
            return v2m_merge_g(0);
        }
        return 0;
    }
    return v2m_after();
}

// The staged writes final as block's state with root (32 bytes) as its
// state root, which the caller computed (r3's root of the block): its
// record durable in the WAL, then a delta layer, as v2_finalize, without
// v2_root_pending (see the section's header). srs: srn bytes of
// V2G_SRE-byte records (hashed owner 32 | storage root 32 | exists u64,
// the layout of r3's storage-root records: r3_sroot_get), the storage
// roots the caller knows for accounts the block changed (owners the batch
// does not stage are ignored; srn 0: none). 0, or 8 (as
// v2_root_pending), 9 (a record or a layer that does not fit, or the bulk
// table of an import is not empty), 12, 15 (kept layers), 19 (a record's
// exists is not the batch's: the caller's state and the batch disagree),
// or the merger's code.
@span(root, 32, srs, srn) fn v2_finalize_given(block: u64, root: StateRoot, srs: u64, srn: u64) -> u64 {
    if v2_unfin() != 0 {
        return 15;
    }
    if v2_nbkt != 0 {
        return 9;
    }
    v2g_init();
    let b = v2b_built(block);
    if b == 0 {
        return v2w_rc;
    }
    v2g_on = 1;
    let r = v2b_given(b, root, srs, srn);
    if r == 0 {
        return v2w_rc;
    }
    let l = v2b_log(r);
    if l == 0 {
        return v2w_rc;
    }
    let f = v2b_send(l);
    if f == 0 {
        return 2;
    }
    let s = v2b_apply_given(f);
    if s == 0 {
        return 2;
    }
    let rc = v2g_after();
    let ap = v2b_land(s);
    if ap == 0 {
        return 2;
    }
    return rc;
}

// Every finalized layer merged into pages and adopted now (a merge in
// flight waited for first), with nothing staged: then the pages, the TT
// pages and the RAM summaries all describe the newest finalized block,
// and no layer is left. For given finalizations after a reopen (recovery
// leaves the summaries at the newest replayed block over unmerged
// layers); it turns given mode on. 0, or 6 (writes staged), 12, 15, or a
// merge's code.
fn v2_given_settle() -> u64 {
    if v2_isopen == 0 || v2w_on == 0 {
        return 12;
    }
    if v2_unfin() != 0 {
        return 15;
    }
    if v2_nsa != 0 || v2_nss != 0 || v2_ncs != 0 {
        return 6;
    }
    v2g_init();
    v2g_on = 1;
    v2f_clear();
    let rc = v2m_poll(1);
    if rc != 0 {
        return rc;
    }
    if v2l_fcount() == 0 {
        return 0;
    }
    if v2wd_can_fork() == 0 {
        return v2m_merge_g(0);
    }
    let rc2 = v2m_start();
    if rc2 != 0 {
        return rc2;
    }
    return v2m_poll(1);
}

// Counters: 0 given finalizations, 1 storage roots passed, 2 left
// unknown, 3 tries dropped, 4 exports, 5 imports, 6 summaries imported,
// 7 skipped, 8 kept with a given root, 9 keeps refused (a storage root
// unknown), 10 storage roots kept for slots that change nothing.
@total fn v2g_stat(i: u64) -> u64 {
    if i == 11 {
        return v2g_loads;
    }
    if i == 8 {
        return v2g_keeps;
    }
    if i == 9 {
        return v2g_krefused;
    }
    if i == 10 {
        return v2g_srsame;
    }
    if i == 0 {
        return v2g_fins;
    }
    if i == 1 {
        return v2g_srgiven;
    }
    if i == 2 {
        return v2g_srunk;
    }
    if i == 3 {
        return v2g_drops;
    }
    if i == 4 {
        return v2g_exports;
    }
    if i == 5 {
        return v2g_imports;
    }
    if i == 6 {
        return v2g_isums;
    }
    return v2g_iskip;
}

// --- open, recovery, close ------------------------------------------------------

// The WAL file of the datadir at path (NUL-terminated within 4096) into
// v2w_path: wal.v2 beside a state.v2 (a node's datadir directory), else the
// state file's own name with .wal after it, so datadirs that share a
// directory never share a WAL. 0, or 7.
@span(path, 4096) fn v2w_walpath(path: u64) -> u64 {
    let n = 0;
    let slash = 0;
    let has = 0;
    while n < 4095 && load8(path + n) != 0 fuel 4095 {
        if load8(path + n) == '/' {
            slash = n;
            has = 1;
        }
        n = n + 1;
    }
    let base = 0;
    if has == 1 {
        base = slash + 1;
    }
    if n > 4080 || base > n {
        return 7;
    }
    let i = 0;
    while i < n && i < 4080 fuel 4080 {
        v2w_path[i] = load8(path + i);
        i = i + 1;
    }
    let st = 0;
    if n - base == 8 && v2w_path[base] == 's' && v2w_path[base + 1] == 't' && v2w_path[base + 2] == 'a' && v2w_path[base + 3] == 't' && v2w_path[base + 4] == 'e' && v2w_path[base + 5] == '.' && v2w_path[base + 6] == 'v' && v2w_path[base + 7] == '2' {
        st = 1;
    }
    if st == 1 {
        v2w_path[base] = 'w';
        v2w_path[base + 1] = 'a';
        v2w_path[base + 2] = 'l';
        v2w_path[base + 3] = '.';
        v2w_path[base + 4] = 'v';
        v2w_path[base + 5] = '2';
        v2w_path[base + 6] = 0;
        return 0;
    }
    v2w_path[n] = '.';
    v2w_path[n + 1] = 'w';
    v2w_path[n + 2] = 'a';
    v2w_path[n + 3] = 'l';
    v2w_path[n + 4] = 0;
    return 0;
}

// The WAL file's header (its last 512 bytes, in the 4096 after the ring):
// magic | the WAL id | a check word. It names the datadir whose records the ring holds, so a datadir
// never replays (or silently misses) another one's.
const V2W_HMAGIC = 0x4844524C41573256;

fn v2w_hdr_off() -> Off {
    if v2wd_size() < 512 {
        return 0;
    }
    return wsub(v2wd_size(), 512) / 512 * 512;
}

// 0 no header, 1 ours (id), 2 another datadir's.
fn v2w_hdr_check(id: u64) -> u64 {
    let h = bufaddr(v2w_hdr);
    if v2wd_read(v2w_hdr_off(), h, 512) != 0 {
        return 0;
    }
    if pf_r64(h, 512, 0) != V2W_HMAGIC || pf_r64(h, 512, 16) != wmul(pf_r64(h, 512, 8), 0x9E3779B97F4A7C15) {
        return 0;
    }
    if pf_r64(h, 512, 8) == id {
        return 1;
    }
    return 2;
}

// The header names id, durable.
fn v2w_hdr_write(id: u64) -> u64 {
    let h = bufaddr(v2w_hdr);
    pf_zero(h, 512);
    pf_w64(h, 512, 0, V2W_HMAGIC);
    pf_w64(h, 512, 8, id);
    pf_w64(h, 512, 16, wmul(id, 0x9E3779B97F4A7C15));
    if v2wd_write(v2w_hdr_off(), h, 512) != 0 || v2wd_sync() != 0 {
        return v2_halt(78);
    }
    return 0;
}

// The record at ring offset at with seq, from either copy: its length
// when whole and ours (read into v2w_buf), else 0.
fn v2w_read_rec(at: u64, seq: u64) -> u64 {
    let n = v2w_read_copy(at, seq);
    if n == 0 {
        n = v2w_read_copy(wadd(at, v2w_size), seq);
    }
    v2w_mfail = 0;
    if n == 0 {
        n = v2w_read_mend(at, seq);
    }
    if n == 0 {
        v2w_damaged = v2w_followed(at, seq);
    }
    return n;
}

// 1 when the record seq at at, unreadable from either copy, is followed by
// a whole record seq + 1 (at its end, or at 0 when the ring wrapped): it
// was not the torn end of the log but a record acknowledged before that
// one was written, damaged since in both copies. Recovery reports it.
var v2w_damaged: u64;
// 1: the last recovery ended at a record some copy's header names, whose
// copies the mend could not reconcile and that nothing after shows was
// acknowledged (v2w_followed): a torn record in flight, or (what two copies
// cannot tell from it) the last acknowledged record damaged in the same
// sectors of both (docs/DISK_NODE.md 5)
var v2w_tail: u64;
var v2w_mfail: u64;                // 1: v2w_read_mend compared the copies and no choice matched

@total fn v2w_tail_named() -> u64 {
    return v2w_tail;
}

fn v2w_followed(at: u64, seq: u64) -> u64 {
    let tot = v2w_pick(v2w_hdr_tot(at, seq), v2w_hdr_tot(wadd(at, v2w_size), seq));
    if tot == 0 {
        // no copy's header names it: maybe a record seq + 1 was misdirected
        // over the header (sector 0 of either copy)
        if v2w_hdr_tot(at, wadd(seq, 1)) != 0 || v2w_hdr_tot(wadd(at, v2w_size), wadd(seq, 1)) != 0 {
            return 1;
        }
        return 0;
    }
    // a record seq + 1 inside its own extent, in either copy: the next
    // record's write landed over it (a misdirected write), so it had been
    // acknowledged
    let lim = wmul(v2w_size, 2);
    let s = 512;
    while s < tot && s < 1073741824 fuel 2097152 {
        if wadd(at, s) <= lim && v2w_hdr_tot(wadd(at, s), wadd(seq, 1)) != 0 {
            return 1;
        }
        if wadd(wadd(at, v2w_size), s) <= lim && v2w_hdr_tot(wadd(wadd(at, v2w_size), s), wadd(seq, 1)) != 0 {
            return 1;
        }
        s = s + 512;
    }
    let nx = wadd(at, tot);
    if v2w_read_copy(nx, wadd(seq, 1)) != 0 || v2w_read_copy(wadd(nx, v2w_size), wadd(seq, 1)) != 0 {
        return 1;
    }
    if at != 0 && (v2w_read_copy(0, wadd(seq, 1)) != 0 || v2w_read_copy(v2w_size, wadd(seq, 1)) != 0) {
        return 1;
    }
    if v2w_mfail == 1 {
        v2w_tail = 1;
    }
    return 0;
}

// Both copies of the record at at failed (store/v2_wal.tl's mirrored ring):
// a durable record whose two copies were each damaged after it was
// acknowledged (bit rot, a misdirected write) in different sectors is
// mended from the two, sector by sector: every choice of copy for the
// sectors where they differ (at most V2W_MEND of them) is checked against
// the record's checksum, and the one that matches is the record as it
// was written. Without the mend, recovery took such a record for the torn
// end of the log and silently dropped an acknowledged block (v2_dst X
// 14883). Its length when mended (in v2w_buf), else 0.
const V2W_MEND = 8;
var v2w_mends: u64;
var v2w_mdiff: [u64; 8];           // a run's first sector
var v2w_mlen: [u64; 8];            // and its sectors

@span(return, n) fn v2w_at2(off: u64, n: u64) -> u64 {
    if v2w_buf2 == 0 || off > V2W_BUFB || n > V2W_BUFB - off {
        exit(V2_HALT);
    }
    return mpt_sl(v2w_buf2, V2W_BUFB, off, n);
}

// 1 when the header in v2w_buf names this WAL's record seq of tot bytes.
fn v2w_hdr_is(seq: u64, tot: u64) -> u64 {
    let h = v2w_at(0, V2W_HDR);
    if pf_r64(h, V2W_HDR, 0) != V2W_MAGIC || pf_r64(h, V2W_HDR, 8) != v2_wal_id || pf_r64(h, V2W_HDR, 16) != seq || pf_r64(h, V2W_HDR, 32) != tot {
        return 0;
    }
    return 1;
}

// The record's checksum (v2w_read_copy's) holds for v2w_buf as it stands.
fn v2w_sum_ok(tot: u64) -> u64 {
    let h = v2w_at(0, V2W_HDR);
    let body = pf_r64(h, V2W_HDR, 136);
    if tot < V2W_HDR || tot > V2W_BUFB || body > wsub(tot, V2W_HDR) {
        return 0;
    }
    let s = v2w_sum(0x6A09E667F3BCC909, 0, 504);
    s = v2w_sum(s, V2W_HDR, wadd(body, 7) / 8 * 8);
    if s != pf_r64(h, V2W_HDR, 504) {
        return 0;
    }
    return 1;
}

// The record's length from copy c's header (0 at, 1 at + v2w_size) when it
// names this WAL's record seq with a sane length, else 0.
fn v2w_hdr_tot(at: u64, seq: u64) -> u64 {
    let lim = wmul(v2w_size, 2);
    if at > lim || V2W_HDR > lim - at {
        return 0;
    }
    let h = v2w_at2(0, V2W_HDR);
    if v2wd_read(at, h, V2W_HDR) != 0 {
        return 0;
    }
    if pf_r64(h, V2W_HDR, 0) != V2W_MAGIC || pf_r64(h, V2W_HDR, 8) != v2_wal_id || pf_r64(h, V2W_HDR, 16) != seq {
        return 0;
    }
    let tot = pf_r64(h, V2W_HDR, 32);
    if tot < V2W_HDR || tot % 512 != 0 || tot > lim - at || tot > V2W_BUFB {
        return 0;
    }
    return tot;
}

@span(a, 512, b, 512) fn v2w_sec_eq(a: u64, b: u64) -> u64 {
    let w = 0;
    while w < 512 fuel 64 {
        if pf_r64(a, 512, w) != pf_r64(b, 512, w) {
            return 0;
        }
        w = w + 8;
    }
    return 1;
}

@total fn v2w_pick(a: u64, b: u64) -> u64 {
    if a != 0 {
        return a;
    }
    return b;
}

// Sectors [s0, s0 + n) swapped between the two copies (ns sectors each).
fn v2w_mswap(s0: u64, n: u64, ns: u64) -> u64 {
    let s = s0;
    while s < wadd(s0, n) && s < ns && s < 2097152 fuel 2097152 {
        let pa = v2w_at(s * 512, 512);
        let pb = v2w_at2(s * 512, 512);
        let w = 0;
        while w < 512 fuel 64 {
            let t = pf_r64(pa, 512, w);
            pf_w64(pa, 512, w, pf_r64(pb, 512, w));
            pf_w64(pb, 512, w, t);
            w = w + 8;
        }
        s = s + 1;
    }
    return 0;
}

fn v2w_read_mend(at: u64, seq: u64) -> u64 {
    let b = wadd(at, v2w_size);
    let ta = v2w_hdr_tot(at, seq);
    let tb = v2w_hdr_tot(b, seq);
    let tot = v2w_pick(ta, tb);
    if tot == 0 || (ta != 0 && tb != 0 && ta != tb) {
        return 0;
    }
    let lim = wmul(v2w_size, 2);
    if b > lim || tot > wsub(lim, b) || tot > V2W_BUFB {
        return 0;
    }
    if v2wd_read(at, v2w_at(0, tot), tot) != 0 || v2wd_read(b, v2w_at2(0, tot), tot) != 0 {
        return 0;
    }
    // the runs of sectors where the copies differ (a misdirected write
    // replaces a run of one copy, rot flips bits in a sector): each run is
    // taken whole from one copy or the other
    let nd = 0;
    let s = 0;
    let ns = tot / 512;
    let inrun = 0;
    while s < ns && s < 2097152 fuel 2097152 {
        if v2w_sec_eq(v2w_at(s * 512, 512), v2w_at2(s * 512, 512)) == 0 {
            if inrun == 0 {
                if nd >= V2W_MEND {
                    return 0;
                }
                v2w_mdiff[nd] = s;
                v2w_mlen[nd] = 1;
                nd = nd + 1;
                inrun = 1;
            } else if nd >= 1 && nd <= V2W_MEND {
                v2w_mlen[nd - 1] = wadd(v2w_mlen[nd - 1], 1);
            }
        } else {
            inrun = 0;
        }
        s = s + 1;
    }
    if nd == 0 {
        return 0;
    }
    // every choice in Gray code order: one run swapped between the copies
    // per step
    let k = 1;
    let lim2 = 1 << nd;
    while k < lim2 && k < 256 fuel 256 {
        let bit = 0;
        let x = k;
        while (x & 1) == 0 && bit < 8 fuel 8 {
            x = x >> 1;
            bit = bit + 1;
        }
        if bit >= nd {
            return 0;
        }
        v2w_mswap(v2w_mdiff[bit], v2w_mlen[bit], ns);
        if v2w_hdr_is(seq, tot) == 1 && v2w_sum_ok(tot) == 1 {
            v2w_mends = wadd(v2w_mends, 1);
            return tot;
        }
        k = k + 1;
    }
    v2w_mfail = 1;
    return 0;
}


fn v2w_read_copy(at: u64, seq: u64) -> u64 {
    let lim = wmul(v2w_size, 2);
    if at > lim || V2W_HDR > lim - at {
        return 0;
    }
    let h = v2w_at(0, V2W_HDR);
    if v2wd_read(at, h, V2W_HDR) != 0 {
        return 0;
    }
    if pf_r64(h, V2W_HDR, 0) != V2W_MAGIC || pf_r64(h, V2W_HDR, 8) != v2_wal_id || pf_r64(h, V2W_HDR, 16) != seq {
        return 0;
    }
    let tot = pf_r64(h, V2W_HDR, 32);
    let body = pf_r64(h, V2W_HDR, 136);
    if tot < V2W_HDR || tot % 512 != 0 || tot > lim - at || tot > V2W_BUFB || body > tot - V2W_HDR {
        return 0;
    }
    if tot > V2W_HDR {
        let rest = wsub(tot, V2W_HDR);
        if v2wd_read(wadd(at, V2W_HDR), v2w_at(V2W_HDR, rest), rest) != 0 {
            return 0;
        }
    }
    let s = v2w_sum(0x6A09E667F3BCC909, 0, 504);
    s = v2w_sum(s, V2W_HDR, wadd(body, 7) / 8 * 8);
    if s != pf_r64(h, V2W_HDR, 504) {
        return 0;
    }
    return tot;
}

// Every whole record after the superblock's block replayed as a layer:
// 0, or 4 (a whole record that does not follow: corrupt).
@after(v2_open) fn v2w_recover() -> u64 {
    v2w_tail = 0;
    let pos = v2_wal_lw;
    let seq = v2_wal_seq;
    if seq == 0 {
        seq = 1;
        pos = 0;
    }
    let it = 0;
    while it < 4294967296 fuel 4294967296 {
        it = it + 1;
        let at = pos;
        let n = v2w_read_rec(at, seq);
        let dam = 0;
        if n == 0 {
            dam = v2w_damaged;
        }
        if n == 0 && at != 0 {
            at = 0;
            n = v2w_read_rec(0, seq);
        }
        if n == 0 && (dam == 1 || v2w_damaged == 1) {
            // an acknowledged record damaged in both copies: never taken
            // for the end of the log
            v2_corrupt(2);
            return 4;
        }
        if n == 0 {
            break;
        }
        let h = v2w_at(0, V2W_HDR);
        if v2_eq32(mpt_sl(h, V2W_HDR, 64, 32), bufaddr(v2_root_c)) == 0 {
            v2_corrupt(2);
            return 4;
        }
        let blk = pf_r64(h, V2W_HDR, 24);
        if v2w_stage() != 0 {
            v2_abort();
            v2_corrupt(2);
            return 4;
        }
        let b = v2b_built(blk);
        if b == 0 {
            return 12;
        }
        let r = v2b_root(b);
        if r == 0 {
            v2_abort();
            return 4;
        }
        if v2_eq32(bufaddr(v2w_root), mpt_sl(v2w_at(0, V2W_HDR), V2W_HDR, 96, 32)) == 0 {
            v2b_drop(r);
            v2_corrupt(2);
            return 4;
        }
        let d = v2b_replayed(r);
        if d == 0 {
            return 4;
        }
        let ap = v2b_apply(d);
        if ap == 0 {
            return 4;
        }
        if it == 1 && at == 0 && v2_wal_lw != 0 {
            // the first record at 0: the ring started again there with
            // nothing live (v2b_log), and the low water with it
            v2_wal_lw = 0;
        }
        pos = wadd(at, n);
        seq = wadd(seq, 1);
        v2w_pos = pos;
        v2w_seq = seq;
        if v2l_fcount() >= v2w_kk() || v2l_bytes() > v2w_bud() || v2w_live() > v2w_size / 2 {
            let mrc = v2m_merge();
            if mrc != 0 {
                return mrc;
            }
        }
    }
    v2w_pos = pos;
    v2w_seq = seq;
    return 0;
}

// The datadir at path with its WAL (created when missing) and every
// record after the superblock replayed: 0, or v2_open's codes, 4, 7, 16
// (the WAL file holds another datadir's records).
@span(path, 4096) fn v2w_open(path: u64) -> u64 {
    v2w_init();
    let rc = v2_open(path);
    if rc != 0 {
        return rc;
    }
    if v2w_walpath(path) != 0 {
        v2_close();
        return 7;
    }
    if v2wd_open(bufaddr(v2w_path), 1) != 0 {
        v2_close();
        return 7;
    }
    let ring = v2w_ring;
    if ring == 0 {
        ring = V2W_RING;
    }
    let ringx = wadd(ring, 4096);
    if v2wd_size() < ringx && v2_wal_id == 0 {
        // a device of fixed size (the simulated one) keeps its own
        if v2wd_grow(ringx) != 0 {
            v2w_rc = 7;
        }
    }
    if v2wd_size() < 4096 {
        v2wd_close();
        v2_close();
        return 7;
    }
    if v2_wal_id != 0 {
        let hc = v2w_hdr_check(v2_wal_id);
        if hc == 2 && v2w_canary != 9 {
            // the WAL file holds another datadir's records: refuse
            v2wd_close();
            v2_close();
            return 16;
        }
        if hc == 0 {
            // a WAL from before the header (its rings were whole MiB): its
            // ring keeps its layout (halves of size / 2) and the header goes
            // in a page added after it. Growing to the same size again is a
            // no-op, so a crash before the header is written leaves the
            // layout as it was.
            let mib = v2wd_size() / 1048576 * 1048576;
            if wsub(v2wd_size(), mib) > 4096 || v2wd_grow(wadd(mib, 4096)) != 0 {
                v2wd_close();
                v2_close();
                return 7;
            }
            v2w_hdr_write(v2_wal_id);
        }
    }
    // two mirrored halves, then the header's page (the file's size is
    // read in whole pages)
    v2w_size = wsub(v2wd_size(), 4096) / 1024 * 512;
    if v2w_size < 1048576 {
        v2wd_close();
        v2_close();
        return 7;
    }
    v2w_on = 1;
    v2e_init();
    v2k_init();
    v2g_on = 0;
    v2f_clear();
    v2k_dfr = 0;
    if v2_wal_id == 0 {
        // a datadir without a WAL yet: with v2w_prewrite, both halves of
        // the ring written with zeros first (zeros are no record: recovery
        // stops at a header without V2W_MAGIC, as at unwritten blocks), so
        // every record's fdatasync overwrites written blocks; a crash
        // during it leaves the id unset and the next open writes it again
        if v2w_prewrite == 1 && v2wd_prewrite(wmul(v2w_size, 2)) != 0 {
            v2w_drop();
            return 7;
        }
        // its id durable (in the WAL's header, then the superblock) before
        // any record
        v2_wal_id = v2wd_nonce();
        v2w_hdr_write(v2_wal_id);
        v2_wal_lw = 0;
        v2_wal_seq = 1;
        let g = wadd(v2_gen, 1);
        v2_sb_write(g);
        if v2d_sync() != 0 {
            return v2_halt(78);
        }
        v2_gen = g;
    }
    v2w_pos = v2_wal_lw;
    v2w_seq = v2_wal_seq;
    let rc2 = v2w_recover();
    if rc2 != 0 {
        v2w_drop();
        return rc2;
    }
    // readers forked from here see this generation and the replayed layers
    v2l_publish();
    return 0;
}

// A fresh datadir at path (flags as v2_create) with an empty WAL.
@span(path, 4096) fn v2w_create(path: u64, flags: u64) -> u64 {
    let rc = v2_create(path, flags);
    if rc != 0 {
        return rc;
    }
    v2_close();
    return v2w_open(path);
}

// Closed without writing (after a crash, or to reopen from the WAL).
fn v2w_drop() -> u64 {
    v2m_stop();
    // the retired pages were the closed store's: a reopen computes its free
    // list from its superblock, and an entry kept from before would free a
    // page the reopened store names again once a later merge stops naming
    // it, under a reader pinning the generation that does (tests/store/v2g.sh)
    v2m_nrt = 0;
    v2l_reset();
    v2wd_close();
    v2w_on = 0;
    v2_close();
    return 0;
}

// A clean close: the layers merged into pages first (the WAL then holds
// nothing the superblock does not cover).
fn v2w_close() -> u64 {
    let rc = 0;
    if v2w_on == 1 && v2_isopen == 1 {
        v2_abort();
        v2_unfin_drop();
        rc = v2m_poll(1);
        if rc == 0 && v2l_fcount() > 0 {
            rc = v2m_start();
            if rc == 0 {
                rc = v2m_poll(1);
            }
        }
    }
    v2w_drop();
    return rc;
}

// Counters: 0 records, 1 bytes logged, 2 records replayed, 3 fdatasyncs,
// 4 merges, 5 live ring bytes.
@total fn v2w_stat(i: u64) -> u64 {
    if i == 0 {
        return v2w_records;
    }
    if i == 1 {
        return v2w_bytes;
    }
    if i == 2 {
        return v2w_replayed;
    }
    if i == 3 {
        return v2w_syncs;
    }
    if i == 4 {
        return v2m_merges;
    }
    return v2w_live();
}


// --- kept roots: one root per block (docs/DISK_NODE.md 4.1) -------------------
// A rooted batch can be kept instead of dropped: v2_keep_root makes it an
// unfinalized delta layer above the finalized ones, with its summary changes
// a kept segment of the undo log (store/v2.tl v2_seg_base), so the next
// block is staged and rooted over it. v2_finalize_kept then makes the
// bottom kept layer final without rooting it again: its logical record,
// encoded from the layer, appended and fdatasynced, its segment made
// permanent (v2_seg_keep), the layer counted finalized, under the number
// the finalization gives (a layer's own block is a hint). v2_unfin_pop drops
// the top kept layer and undoes its segment. Tries are promoted, deepened
// or dropped only when a block is finalized from staging with no kept
// layer (v2b_apply): their record ids are what the kept segments' undo
// entries name. The caller (node/state_disk2.tl) proves the state it
// finalizes is the bottom layer's before it calls v2_finalize_kept.

session Blk {
    Built -> Rooted by v2b_kept;
    Durable -> Applied by v2b_promote;
    WalSync -> WalApplied by v2b_promote_fly;
}

const V2U_MAX = 64;
var v2u_marks: [u64; 192];         // per kept layer: its segment's start (n, a, f)
var v2w_kept: u64;                 // 1: v2b_log encodes the bottom kept layer
// counters
var v2u_keeps: u64;
var v2u_finals: u64;
var v2u_pops: u64;

@total fn v2_unfin() -> u64 {
    if v2l_count() < v2l_fcount() {
        return 0;
    }
    return wsub(v2l_count(), v2l_fcount());
}

// The state's root with every kept layer applied (the top one's), or the
// committed root with none, to out.
@span(out, 32) fn v2_unfin_root(out: u64) -> u64 {
    if v2_unfin() == 0 {
        return v2_root(out);
    }
    return v2l_root(wsub(v2l_count(), 1), out);
}

// Kept layer i's block (0 the bottom one), or V2_NONE.
fn v2_unfin_block(i: u64) -> u64 {
    if i >= v2_unfin() {
        return V2_NONE;
    }
    return v2l_block(wadd(v2l_fcount(), i));
}

// The rooted staged batch kept as the newest unfinalized layer of block:
// 0, or 9 (no valid pending root, no room, or a wipe: such a batch is
// finalized from staging), 12.
fn v2_keep_root(block: u64) -> u64 {
    if v2k_xk != 0 && v2_pending == 1 && v2_root_ver == v2_stage_ver && v2_isopen == 1 && v2w_on == 1 {
        return v2_keep_xk(block);
    }
    return v2_keep_root1(block);
}

fn v2_keep_root1(block: u64) -> u64 {
    if v2_isopen == 0 || v2w_on == 0 {
        return 12;
    }
    let k = v2_unfin();
    if k >= V2U_MAX || v2_pending == 0 || v2_root_ver != v2_stage_ver {
        return 9;
    }
    // no wipe is kept: a wipe of an owner with a trie drops the trie only at
    // a commit from staging (v2_commit_tries), and a later batch that puts
    // the account back (an overlay switch) would not bring back the slots
    // the wipe hides
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        let sa = v2_sap(q);
        if (pf_r64(sa, V2_SAE, 64) & V2_OP_WIPE) != 0 && v2w_canary != 8 {
            return 9;
        }
        q = q + 1;
    }
    let n0 = v2_ubn;
    let a0 = v2_uba;
    let f0 = v2_ubf;
    if v2l_append(block, bufaddr(v2_pend_root)) != 0 {
        return 9;
    }
    v2u_marks[3 * k] = n0;
    v2u_marks[3 * k + 1] = a0;
    v2u_marks[3 * k + 2] = f0;
    v2_undo_on = 0;
    v2_seg_base();
    v2_pending = 0;
    v2_abort();
    v2u_keeps = wadd(v2u_keeps, 1);
    return 0;
}

// The top kept layer dropped, its summary changes undone: 0, or 9 when
// there is none.
fn v2_unfin_pop() -> u64 {
    let k = v2_unfin();
    if k == 0 || k > V2U_MAX {
        return 9;
    }
    v2_abort();
    let i = k - 1;
    v2_seg_pop(v2u_marks[3 * i], v2u_marks[3 * i + 1], v2u_marks[3 * i + 2]);
    v2l_pop_top();
    if v2k_dfr == k {
        v2k_dfr = 0;
    }
    v2u_pops = wadd(v2u_pops, 1);
    return 0;
}

// Every kept layer dropped.
fn v2_unfin_drop() -> u64 {
    let it = 0;
    while v2_unfin() > 0 && it < V2U_MAX fuel V2U_MAX {
        v2_unfin_pop();
        it = it + 1;
    }
    return 0;
}

// --- a root computed in another process (docs/DISK_NODE.md 4.1) ----------------
// A process forked from the node (node/sealer2.tl, TL_SEAL2) stages the
// same batch, roots it (v2_root_pending) and keeps it itself; before the
// keep, v2_seg_export writes what the root changed into one half of a
// buffer shared with the node (v2_seg_buf, mapped at open before anything
// forks): the root, every staged account's rooted fields (V2_SAE bytes
// 72..248: the stored fields of an account the batch does not PUT, its
// storage root and leaf count, the flags v2l_write and v2b_apply read) and
// the summaries its undo log recorded since the kept segments, each as it
// stands now (a LEAF with its value): all a root sets that a keep or a
// finalize reads. The node, with the same batch staged, applies them over
// its own tries with v2_keep_import, recording them in its undo log as
// v2_root_pending would (a pop undoes them; a finalize makes them
// permanent and marks their TT pages dirty), then keeps the batch as
// v2_keep_root does. Trie ids are positions in the trie table: both
// processes must create and drop tries alike (v2b_apply, at finalizes from
// staging); each summary carries its trie's owner, which the import checks
// before it changes anything, so a divergence refuses the import (root it
// on the node) rather than corrupt the tries. The merger and the WAL read
// nothing else a root sets.
//
// An export (half h): header V2K_HDR (0 magic, 8 summaries, 16 accounts,
// 24 v2_acct_n, 32 root, 64 the block it was exported for), then the
// accounts (V2K_AE: owner hash, the 176 rooted bytes), then the summaries
// (V2K_SE: trie, level, index, owner, summary; a LEAF adds its V2_VE value
// bytes).
const V2K_MAGIC = 0x7632736567;   // "v2seg"
const V2K_HDR = 128;
const V2K_AE = 208;
const V2K_SE = 136;
const V2K_HALF = 134217728;
const V2K_XB = 268435456;         // two halves: one export in flight while the next is written
var v2k_buf: u64;                 // 0, or the shared buffer (v2k_init, at open)
var v2k_exports: u64;
var v2k_imports: u64;
var v2k_refused: u64;
var v2k_xk: u64;                  // 1 (tests): every keep goes through an export and an import
var v2k_canary: u64;              // 1 (tests, v2_dst canary 40): the import drops the accounts' rooted fields;
                                  // 2 (canary 60): v2_root_waiting roots the waiting layer with it in view;
                                  // 4 (canary 61): attach rewrites the waiting layer's entries in place
var v2k_s: [u8; 80];              // a summary being imported
var v2k_why: [u64; 6];            // imports refused by reason (v2k_stat 3..8, v2k_refuse)

// An import refused: 1 not an export of this block (magic, block), 2 the
// staged accounts' or summaries' counts, 3 an account this staging lacks,
// 4 a summary's trie or its owner differs (or out of range), 5 cut short;
// 0 an attach with no room in the layer arena for the waiting layer's
// rooted account entries while a reader pins a view (v2_keep_attach).
@total fn v2k_refuse(r: u64) -> u64 {
    v2k_refused = wadd(v2k_refused, 1);
    if r < 6 {
        v2k_why[r] = wadd(v2k_why[r], 1);
    }
    return 0;
}

// The shared buffer, mapped before the store's processes fork (v2w_open).
fn v2k_init() -> u64 {
    if v2k_buf == 0 {
        v2k_buf = v2wd_shm(V2K_XB);
    }
    return 0;
}

// Half h (0 or 1) of the shared export buffer.
@span(return, V2K_HALF) fn v2_seg_buf(h: u64) -> u64 {
    v2k_init();
    if v2k_buf == 0 || h > 1 {
        exit(V2_HALT);
    }
    return mpt_sl(v2k_buf, V2K_XB, h * V2K_HALF, V2K_HALF);
}

// The pending root's changes (block's batch) into half h: their bytes, or 0
// when there is no valid pending root, they do not fit, or a changed LEAF's
// value is not loaded (the node roots it itself then).
fn v2_seg_export(block: u64, h: u64) -> u64 {
    if v2_isopen == 0 || v2_pending == 0 || v2_root_ver != v2_stage_ver {
        return 0;
    }
    let out = v2_seg_buf(h);
    let o = V2K_HDR;
    let na = 0;
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        if o > V2K_HALF - V2K_AE {
            return 0;
        }
        let a = v2_sap(q);
        let w = mpt_sl(out, V2K_HALF, o, V2K_AE);
        rlp_copy_from(w, V2K_AE, 0, a, V2_SAE, 32, 32);
        rlp_copy_from(w, V2K_AE, 32, a, V2_SAE, 72, 176);
        o = o + V2K_AE;
        na = na + 1;
        q = q + 1;
    }
    let ns = 0;
    let j = v2_ubn;
    while j < v2_nun && j < V2_UCAP fuel V2_UCAP {
        let u = v2_up(j);
        let t = pf_r64(u, V2_UE, 0);
        let s = v2_sp(t, pf_r64(u, V2_UE, 8), pf_r64(u, V2_UE, 16));
        let leaf = 0;
        if v2_s_kind(s) == V2Kind.Leaf {
            if ((pf_r64(s, V2_SE, 64) >> 16) & 255) != 1 {
                return 0;
            }
            leaf = 1;
        }
        if o > V2K_HALF - V2K_SE - V2_VE {
            return 0;
        }
        let w2 = mpt_sl(out, V2K_HALF, o, V2K_SE);
        rlp_copy_from(w2, V2K_SE, 0, u, V2_UE, 0, 24);
        rlp_copy_from(w2, V2K_SE, 24, v2_trp(t), V2_TRE, 0, 32);
        v2_s_cp(mpt_sl(w2, V2K_SE, 56, V2_SE), s);
        o = o + V2K_SE;
        if leaf == 1 {
            rlp_copy_from(mpt_sl(out, V2K_HALF, o, V2_VE), V2_VE, 0, v2_vp(pf_r64(s, V2_SE, 72)), V2_VE, 0, V2_VE);
            o = o + V2_VE;
        }
        ns = ns + 1;
        j = j + 1;
    }
    let hd = mpt_sl(out, V2K_HALF, 0, V2K_HDR);
    pf_zero(hd, V2K_HDR);
    pf_w64(hd, V2K_HDR, 0, V2K_MAGIC);
    pf_w64(hd, V2K_HDR, 8, ns);
    pf_w64(hd, V2K_HDR, 16, na);
    pf_w64(hd, V2K_HDR, 24, v2_acct_n);
    v2_cp32(mpt_sl(hd, V2K_HDR, 32, 32), bufaddr(v2_pend_root));
    pf_w64(hd, V2K_HDR, 64, block);
    v2k_exports = wadd(v2k_exports, 1);
    return o;
}

// The root an export in half h carries, to out: 0, or 9 when h holds none.
@span(out, 32) fn v2_seg_root(h: u64, out: u64) -> u64 {
    let b = v2_seg_buf(h);
    if pf_r64(b, V2K_HALF, 0) != V2K_MAGIC {
        return 9;
    }
    v2_cp32(out, mpt_sl(b, V2K_HALF, 32, 32));
    return 0;
}

// The staged batch kept as block's newest unfinalized layer with the root
// and changes another process exported for the same batch into half h
// (v2_seg_export): 0; 9 when the export is not of block or does not match
// this process's staging or tries (nothing changed then: root it here);
// else v2_keep_root's codes.
// Whether the export in half h fits this process's staging and tries for
// block's batch, changing nothing (v2_keep_import checks it first): 0, or
// the reason it would be refused (v2k_refuse: 1..5, counted).
fn v2_seg_check(block: u64, h: u64) -> u64 {
    let p = v2_seg_buf(h);
    if pf_r64(p, V2K_HALF, 0) != V2K_MAGIC || pf_r64(p, V2K_HALF, 64) != block {
        v2k_refuse(1);
        return 1;
    }
    let ns = pf_r64(p, V2K_HALF, 8);
    let na = pf_r64(p, V2K_HALF, 16);
    if na != v2_nsa || na > V2_SACAP || ns > V2_UCAP {
        v2k_refuse(2);
        return 2;
    }
    // checked before anything changes: every staged account is the
    // exporter's, every summary names a trie of the same owner here
    let o = V2K_HDR;
    let q = 0;
    while q < na && q < V2_SACAP fuel V2_SACAP {
        if o > V2K_HALF - V2K_AE || v2_sa_find(mpt_sl(p, V2K_HALF, o, 32)) == V2_NONE {
            v2k_refuse(3);
            return 3;
        }
        o = o + V2K_AE;
        q = q + 1;
    }
    let o2 = o;
    let j = 0;
    while j < ns && j < V2_UCAP fuel V2_UCAP {
        if o2 > V2K_HALF - V2K_SE - V2_VE {
            v2k_refuse(4);
            return 4;
        }
        let e = mpt_sl(p, V2K_HALF, o2, V2K_SE);
        let t = pf_r64(e, V2K_SE, 0);
        let k = pf_r64(e, V2K_SE, 8);
        if t >= v2_ntr || k > v2_tr_d(v2_trp(t)) || pf_r64(e, V2K_SE, 16) >= v2_p16(k) || v2_eq32(v2_trp(t), mpt_sl(e, V2K_SE, 24, 32)) == 0 {
            v2k_refuse(4);
            return 4;
        }
        o2 = o2 + V2K_SE;
        if v2_s_kind(mpt_sl(e, V2K_SE, 56, V2_SE)) == V2Kind.Leaf {
            o2 = o2 + V2_VE;
        }
        j = j + 1;
    }
    return 0;
}

fn v2_keep_import(block: u64, h: u64) -> u64 {
    if v2_isopen == 0 || v2w_on == 0 {
        return 12;
    }
    if v2_seg_check(block, h) != 0 {
        return 9;
    }
    let p = v2_seg_buf(h);
    let ns = pf_r64(p, V2K_HALF, 8);
    let na = pf_r64(p, V2K_HALF, 16);
    v2_undo();
    v2_pending = 0;
    v2_sort_staged();
    let o = V2K_HDR;
    let q = 0;
    // applied as v2_root_pending would: undo records, fresh value slots
    v2_undo_on = 1;
    while q < na && q < V2_SACAP fuel V2_SACAP {
        if o > V2K_HALF - V2K_AE {
            return v2_halt(V2_HALT + 30);
        }
        let w = mpt_sl(p, V2K_HALF, o, V2K_AE);
        let ai = v2_sa_find(mpt_sl(w, V2K_AE, 0, 32));
        if ai == V2_NONE {
            return v2_halt(V2_HALT + 30);
        }
        if v2k_canary != 1 {
            rlp_copy_from(v2_sap(ai), V2_SAE, 72, w, V2K_AE, 32, 176);
        }
        o = o + V2K_AE;
        q = q + 1;
    }
    let s = bufaddr(v2k_s);
    let j = 0;
    while j < ns && j < V2_UCAP fuel V2_UCAP {
        if o > V2K_HALF - V2K_SE - V2_VE {
            return v2_halt(V2_HALT + 30);
        }
        let e2 = mpt_sl(p, V2K_HALF, o, V2K_SE);
        v2_s_cp(s, mpt_sl(e2, V2K_SE, 56, V2_SE));
        o = o + V2K_SE;
        if v2_s_kind(s) == V2Kind.Leaf {
            let vi = v2_valloc();
            rlp_copy_from(v2_vp(vi), V2_VE, 0, mpt_sl(p, V2K_HALF, o, V2_VE), V2_VE, 0, V2_VE);
            pf_w64(s, V2_SE, 72, vi);
            o = o + V2_VE;
        }
        v2_lv_put(pf_r64(e2, V2K_SE, 0), pf_r64(e2, V2K_SE, 8), pf_r64(e2, V2K_SE, 16), s);
        j = j + 1;
    }
    v2_acct_n = pf_r64(p, V2K_HALF, 24);
    v2_cp32(bufaddr(v2_pend_root), mpt_sl(p, V2K_HALF, 32, 32));
    v2_pending = 1;
    v2_root_ver = v2_stage_ver;
    v2k_imports = wadd(v2k_imports, 1);
    return v2_keep_root1(block);
}

// --- a keep before its root (TL_V2_SEAL2=2) ----------------------------------------
// The node keeps block's staged batch as its newest unfinalized layer at
// the block's end, before any root (v2_keep_defer), so the next block
// executes over it while the sealer roots it; v2_keep_attach then applies
// the sealer's export as that layer's segment (nothing else changes the
// tries meanwhile: the node roots nothing while a layer waits) and gives
// the layer its root and its accounts' rooted fields. Until then the
// layer's accounts hold their stored fields (a non-PUT account's, as a
// root's first pass reads them) and an unknown storage root (zero: a reader
// takes it for an account with storage, which only costs it the store's
// answer). At most one layer waits (v2k_dfr); it is finalized only once
// attached, and a pop drops it as any kept layer.
var v2k_dfr: u64;                 // the waiting layer's kept index + 1 (0: none)
var v2k_dblk: u64;                // its block
var v2k_defers: u64;
var v2k_attaches: u64;
var v2k_selfroots: Len;            // waiting layers rooted here (v2_root_waiting)
var v2k_tsa: [u8; 256];           // a staged account rebuilt for a layer entry (v2_sa_ar)
var v2k_flips: u64;               // attaches that wrote the rooted entries to a new place

// 1 while a kept layer waits for its root.
@total fn v2_keep_waiting() -> u64 {
    if v2k_dfr != 0 {
        return 1;
    }
    return 0;
}

// The staged accounts' fields a root's first pass sets (v2_root_pending),
// storage roots left unknown (zero).
fn v2k_acct_pass() -> u64 {
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        let a = v2_sap(q);
        let hk = mpt_sl(a, V2_SAE, 32, 32);
        let op = pf_r64(a, V2_SAE, 64);
        let st = v2_acct_rec(hk);
        pf_w64(a, V2_SAE, 224, st);
        pf_w64(a, V2_SAE, 208, 0);
        if st == 1 && (op & V2_OP_PUT) == 0 && (op & V2_OP_WIPE) == 0 {
            let o = mpt_sl(bufaddr(v2_tmp), 1024, 0, 136);
            v2_ar_out(mpt_sl(bufaddr(v2_rec), 256, 0, PF_AR), o);
            pf_w64(a, V2_SAE, 72, load64(o));
            rlp_copy_from(a, V2_SAE, 80, o, 136, 8, 32);
            rlp_copy_from(a, V2_SAE, 112, o, 136, 40, 32);
            rlp_copy_from(a, V2_SAE, 144, o, 136, 104, 32);
        }
        pf_zero(mpt_sl(a, V2_SAE, 176, 32), 32);
        let ex = 0;
        if (op & V2_OP_PUT) != 0 || ((op & V2_OP_WIPE) == 0 && st == 1) {
            ex = 1;
        }
        pf_w64(a, V2_SAE, 216, ex);
        q = q + 1;
    }
    return 0;
}

// The staged batch kept as block's newest unfinalized layer before its
// root: 0, or 9 (a layer already waits, no room, a wipe: root it as
// before), 12.
fn v2_keep_defer(block: u64) -> u64 {
    if v2_isopen == 0 || v2w_on == 0 {
        return 12;
    }
    let k = v2_unfin();
    if k >= V2U_MAX || v2k_dfr != 0 {
        return 9;
    }
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        let sa = v2_sap(q);
        if (pf_r64(sa, V2_SAE, 64) & V2_OP_WIPE) != 0 {
            return 9;
        }
        q = q + 1;
    }
    v2_undo();
    v2_undo_on = 0;
    v2_pending = 0;
    v2_sort_staged();
    v2k_acct_pass();
    let n0 = v2_ubn;
    let a0 = v2_uba;
    let f0 = v2_ubf;
    if v2l_append(block, bufaddr(v2l_zero)) != 0 {
        return 9;
    }
    v2u_marks[3 * k] = n0;
    v2u_marks[3 * k + 1] = a0;
    v2u_marks[3 * k + 2] = f0;
    v2_seg_base();
    v2_abort();
    v2k_dfr = k + 1;
    v2k_dblk = block;
    v2u_keeps = wadd(v2u_keeps, 1);
    v2k_defers = wadd(v2k_defers, 1);
    return 0;
}

// Layer l's account entry of hk (its accounts are sorted by hk), or V2_NONE.
@span(hk, 32) fn v2k_lae(l: u64, hk: u64) -> u64 {
    let lo = 0;
    let hi = v2l_na(l);
    let it = 0;
    while lo < hi && it < 64 fuel 64 {
        it = it + 1;
        let mid = wadd(lo, wsub(hi, lo) / 2);
        let c = pf_cmp(mpt_sl(v2l_ae(l, mid), V2L_AE, 0, 32), hk);
        if c == 1 {
            return mid;
        }
        if c == 0 {
            lo = wadd(mid, 1);
        } else {
            hi = mid;
        }
    }
    return V2_NONE;
}

// The waiting layer, block's, given the root and changes another process
// exported for its batch into half h (v2_seg_export): 0, or 9 when the
// export does not fit it (nothing changed: root it here).
fn v2_keep_attach(block: u64, h: u64) -> u64 {
    let k = v2k_dfr;
    if k == 0 || k != v2_unfin() || v2k_dblk != block || v2_nun != v2_ubn || v2_isopen == 0 {
        return 9;
    }
    let l = wadd(v2l_fcount(), k - 1);
    let p = v2_seg_buf(h);
    if pf_r64(p, V2K_HALF, 0) != V2K_MAGIC || pf_r64(p, V2K_HALF, 64) != block {
        v2k_refuse(1);
        return 9;
    }
    let ns = pf_r64(p, V2K_HALF, 8);
    let na = pf_r64(p, V2K_HALF, 16);
    if na != v2l_na(l) || na > V2_SACAP || ns > V2_UCAP {
        v2k_refuse(2);
        return 9;
    }
    let o = V2K_HDR;
    let q = 0;
    while q < na && q < V2_SACAP fuel V2_SACAP {
        if o > V2K_HALF - V2K_AE || v2k_lae(l, mpt_sl(p, V2K_HALF, o, 32)) == V2_NONE {
            v2k_refuse(3);
            return 9;
        }
        o = o + V2K_AE;
        q = q + 1;
    }
    let o2 = o;
    let j = 0;
    while j < ns && j < V2_UCAP fuel V2_UCAP {
        if o2 > V2K_HALF - V2K_SE - V2_VE {
            v2k_refuse(5);
            return 9;
        }
        let e = mpt_sl(p, V2K_HALF, o2, V2K_SE);
        let t = pf_r64(e, V2K_SE, 0);
        let kk = pf_r64(e, V2K_SE, 8);
        if t >= v2_ntr || kk > v2_tr_d(v2_trp(t)) || pf_r64(e, V2K_SE, 16) >= v2_p16(kk) || v2_eq32(v2_trp(t), mpt_sl(e, V2K_SE, 24, 32)) == 0 {
            v2k_refuse(4);
            return 9;
        }
        o2 = o2 + V2K_SE;
        if v2_s_kind(mpt_sl(e, V2K_SE, 56, V2_SE)) == V2Kind.Leaf {
            o2 = o2 + V2_VE;
        }
        j = j + 1;
    }
    // the rooted account entries go to a new place in the layer arena
    // (after the layer's own bytes, so the ring keeps them as long as it
    // keeps the layer), the old ones copied there first; the layer then
    // names it with one aligned 8-byte store (below), after every byte of
    // the new entries (x86 keeps stores in order), so a forked reader
    // reading the layer meanwhile (node/state_disk2_rd.tl: the split
    // mempool process; store/v2_delta.tl's v2l_acct takes an entry's
    // address once and copies it whole) sees an old entry whole or a new
    // one whole, never a mix of the unrooted and rooted fields (in place,
    // store/v2.tl's v2_sa_ar zeroes the record before it writes it). With
    // no room and no reader pinning a view, in place; with readers,
    // refused (nothing changed: the caller halts rather than tear a read)
    let aold = pf_r64(v2l_tp(l), V2L_TE, 32);
    let anew = aold;
    if v2k_canary != 4 {
        let nb = v2l_bump(wmul(na, V2L_AE));
        if nb != V2_NONE {
            anew = nb;
        } else if v2l_minpin() != V2_NONE {
            v2k_refuse(0);
            return 9;
        }
    }
    if anew != aold {
        let c = 0;
        while c < na && c < V2_SACAP fuel V2_SACAP {
            rlp_copy_from(v2l_at(wadd(anew, wmul(c, V2L_AE)), V2L_AE), V2L_AE, 0, v2l_at(wadd(aold, wmul(c, V2L_AE)), V2L_AE), V2L_AE, 0, V2L_AE);
            c = c + 1;
        }
    }
    // the summaries, recorded above the layer's (empty) segment
    v2_undo_on = 1;
    let s = bufaddr(v2k_s);
    let o3 = o;
    j = 0;
    while j < ns && j < V2_UCAP fuel V2_UCAP {
        if o3 > V2K_HALF - V2K_SE - V2_VE {
            return v2_halt(V2_HALT + 30);
        }
        let e2 = mpt_sl(p, V2K_HALF, o3, V2K_SE);
        v2_s_cp(s, mpt_sl(e2, V2K_SE, 56, V2_SE));
        o3 = o3 + V2K_SE;
        if v2_s_kind(s) == V2Kind.Leaf {
            let vi = v2_valloc();
            rlp_copy_from(v2_vp(vi), V2_VE, 0, mpt_sl(p, V2K_HALF, o3, V2_VE), V2_VE, 0, V2_VE);
            pf_w64(s, V2_SE, 72, vi);
            o3 = o3 + V2_VE;
        }
        v2_lv_put(pf_r64(e2, V2K_SE, 0), pf_r64(e2, V2K_SE, 8), pf_r64(e2, V2K_SE, 16), s);
        j = j + 1;
    }
    v2_undo_on = 0;
    v2_seg_base();
    v2_acct_n = pf_r64(p, V2K_HALF, 24);
    // the layer's accounts with their rooted fields, then its root
    let ts = bufaddr(v2k_tsa);
    o = V2K_HDR;
    q = 0;
    while q < na && q < V2_SACAP fuel V2_SACAP {
        let w = mpt_sl(p, V2K_HALF, o, V2K_AE);
        let li = v2k_lae(l, mpt_sl(w, V2K_AE, 0, 32));
        if li == V2_NONE {
            return v2_halt(V2_HALT + 30);
        }
        let ae = v2l_at(wadd(anew, wmul(li, V2L_AE)), V2L_AE);
        pf_zero(ts, 256);
        rlp_copy_from(ts, 256, 0, ae, V2L_AE, 176, 20);
        rlp_copy_from(ts, 256, 32, w, V2K_AE, 0, 32);
        rlp_copy_from(ts, 256, 72, w, V2K_AE, 32, 176);
        v2_sa_ar(ts, mpt_sl(ae, V2L_AE, 0, PF_AR));
        o = o + V2K_AE;
        q = q + 1;
    }
    if anew != aold {
        pf_w64(v2l_tp(l), V2L_TE, 32, anew);
        pf_w64(v2l_tp(l), V2L_TE, 72, v2l_hw_now());
        v2k_flips = wadd(v2k_flips, 1);
    }
    rlp_copy_from(v2l_tp(l), V2L_TE, 96, p, V2K_HALF, 32, 32);
    v2k_dfr = 0;
    v2k_attaches = wadd(v2k_attaches, 1);
    return 0;
}

// The waiting layer's batch (block's, kept before its root) rooted in this
// process over the kept chain below it, as a sealer roots it
// (node/sealer2.tl): the layer hidden from reads (store/v2_delta.tl
// v2l_veil: a root reads every account it does not PUT, and its storage
// root, from the state below the batch, and the waiting layer holds them
// with no storage root), its batch staged from it (v2_stage_layer),
// rooted, the root's changes exported into half h (v2_seg_export), then
// undone and the staging dropped (whatever was staged before goes too),
// the layer shown again. v2_keep_attach then gives the layer that export.
// The root at out: 0, or 9 when no layer of block waits or its batch cannot
// be staged, rooted or exported here (nothing kept changed), 12.
@span(out, 32) fn v2_root_waiting(block: u64, h: u64, out: u64) -> u64 {
    if v2_isopen == 0 || v2w_on == 0 {
        return 12;
    }
    let k = v2k_dfr;
    if k == 0 || k != v2_unfin() || v2k_dblk != block || h > 1 {
        return 9;
    }
    let id = v2l_id(wadd(v2l_fcount(), k - 1));
    v2_abort();
    if v2k_canary != 2 {
        v2l_veil();
    }
    let rc = v2_stage_layer(id);
    if rc == 0 {
        rc = v2_root_pending(out);
    }
    let n = 0;
    if rc == 0 {
        n = v2_seg_export(block, h);
    }
    v2_abort();
    if v2k_canary != 2 {
        v2l_unveil();
    }
    v2k_selfroots = wadd(v2k_selfroots, 1);
    if n == 0 {
        return 9;
    }
    return 0;
}

// The waiting layer's block, or V2_NONE.
@total fn v2_keep_waiting_block() -> u64 {
    if v2k_dfr == 0 {
        return V2_NONE;
    }
    return v2k_dblk;
}

// v2k_xk (tests): a keep's root changes exported, undone, the staged
// accounts' rooted fields cleared, and imported again, as the node takes a
// root another process made.
fn v2_keep_xk(block: u64) -> u64 {
    if v2_seg_export(block, block & 1) == 0 {
        return v2_keep_root1(block);
    }
    if v2k_xk == 2 {
        // kept before its root, given it later (TL_V2_SEAL2=2's order: the
        // tests attach it before the next root or finalization, v2k_xattach)
        let rd = v2_keep_defer(block);
        if rd != 0 {
            return rd;
        }
        v2k_xpend = 1;
        v2k_xpb = block;
        return 0;
    }
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        pf_zero(mpt_sl(v2_sap(q), V2_SAE, 72, 176), 176);
        q = q + 1;
    }
    v2_acct_n = 0;
    let r0 = v2k_refused;
    let rc = v2_keep_import(block, block & 1);
    if v2k_refused != r0 {
        return v2_halt(V2_HALT + 30);
    }
    return rc;
}

// --- the sealer's side (node/sealer2.tl, TL_SEAL2) -------------------------------
// A process forked from the node that roots its blocks keeps the node's
// kept chain in its own tries without its layers (a non-owner cannot
// append one: v2l_write; its view shows the node's): v2_stage_pending
// stages the batch the node published, v2_keep_mirror keeps its segment
// after v2_seg_export, v2_pop_mirror and v2_final_kept_mirror follow the
// node's pops and finalizations of kept layers. It counts its kept
// segments itself (v2k_mk), so nothing waits on when its view shows a
// layer. An adoption (new TT pages) or a finalize from staging (new or
// dropped tries) is not mirrored: the node forks the sealer again then.
@range(65) var v2k_mk: u64;       // the sealer's kept segments

// The pending layer the view names (v2e_advance) staged here as the node
// staged it (store/v2_delta.tl v2l_write: every live slot, every PUT
// account's fields and op, the codes, the metadata), sorted: 0, or 9 when
// the view names none or the staging is full.
fn v2_stage_pending() -> u64 {
    if v2_isopen == 0 || v2e_pend == 0 {
        return 9;
    }
    return v2_stage_layer(v2e_pend - 1);
}

// Layer id's batch staged as the node staged it (a published pending
// layer, or a kept one: v2_keep_defer's layer, which a sealer roots over
// the layers below it), sorted: 0, or 9 when the table's slot holds another
// layer or the staging is full.
fn v2_stage_layer(id: u64) -> u64 {
    if v2_isopen == 0 {
        return 9;
    }
    v2_abort();
    let t = v2l_tpid(id);
    if pf_r64(t, V2L_TE, 80) != id {
        return 9;
    }
    let na = pf_r64(t, V2L_TE, 8);
    let ns = pf_r64(t, V2L_TE, 16);
    let nc = pf_r64(t, V2L_TE, 24);
    let aoff = pf_r64(t, V2L_TE, 32);
    let soff = pf_r64(t, V2L_TE, 40);
    let coff = pf_r64(t, V2L_TE, 48);
    let moff = pf_r64(t, V2L_TE, 56);
    if na > V2_SACAP || ns > V2_SSCAP || nc > V2_CSCAP {
        return 9;
    }
    let q = 0;
    while q < na && q < V2_SACAP fuel V2_SACAP {
        let e = v2l_at(wadd(aoff, wmul(q, V2L_AE)), V2L_AE);
        let ai = v2_sa_get(mpt_sl(e, V2L_AE, 176, 20));
        if ai == V2_NONE {
            return 9;
        }
        let a = v2_sap(ai);
        let op = pf_r64(e, V2L_AE, 208);
        pf_w64(a, V2_SAE, 64, op);
        if (op & V2_OP_PUT) != 0 {
            // v2_put_account's fields, back from the layer's record (v2_sa_ar)
            let fl = pf_r64(e, V2L_AE, 72) & 255;
            pf_w64(a, V2_SAE, 72, pf_r64(e, V2L_AE, 32));
            rlp_copy_from(a, V2_SAE, 80, e, V2L_AE, 40, 32);
            v2_cp32(mpt_sl(a, V2_SAE, 112, 32), bufaddr(v2_kempty));
            if (fl & 1) != 0 {
                rlp_copy_from(a, V2_SAE, 112, e, V2L_AE, 80, 32);
            }
            if (fl & 4) != 0 {
                rlp_copy_from(a, V2_SAE, 144, e, V2L_AE, 144, 32);
            }
        }
        q = q + 1;
    }
    let i = 0;
    while i < ns && i < V2_SSCAP fuel V2_SSCAP {
        let r = v2l_at(wadd(soff, wmul(i, V2_SSE)), V2_SSE);
        let ai2 = v2_sa_find(r);
        if ai2 == V2_NONE {
            return 9;
        }
        if v2_put_slot_h(ai2, mpt_sl(r, V2_SSE, 32, 32), mpt_sl(r, V2_SSE, 96, 32), mpt_sl(r, V2_SSE, 64, 32)) != 0 {
            return 9;
        }
        i = i + 1;
    }
    let c = 0;
    while c < nc && c < V2_CSCAP fuel V2_CSCAP {
        let ce = v2l_at(wadd(coff, wmul(c, V2L_CE)), V2L_CE);
        let len = pf_r64(ce, V2L_CE, 32);
        if len > V2_CBUF {
            return 9;
        }
        if v2_put_code(ce, v2l_at(pf_r64(ce, V2L_CE, 40), len), len) != 0 {
            return 9;
        }
        c = c + 1;
    }
    let mn = pf_r64(t, V2L_TE, 64);
    if mn > 256 {
        return 9;
    }
    v2_set_meta(v2l_at(moff, 256), mn);
    v2_sort_staged();
    v2_stage_ver = wadd(v2_stage_ver, 1);
    return 0;
}

// After v2_seg_export of block's batch: its changes kept as the sealer's
// newest segment, as the node's v2_keep_import keeps them: 0, or 9 when
// the node refuses the keep too (a wipe: v2_keep_root1), the staging
// dropped either way.
fn v2_keep_mirror(block: u64) -> u64 {
    let k = v2k_mk;
    if k >= V2U_MAX || v2_pending == 0 || v2_root_ver != v2_stage_ver {
        v2_abort();
        return 9;
    }
    let q = 0;
    while q < v2_nsa && q < V2_SACAP fuel V2_SACAP {
        let sa = v2_sap(q);
        if (pf_r64(sa, V2_SAE, 64) & V2_OP_WIPE) != 0 && v2w_canary != 8 {
            v2_abort();
            return 9;
        }
        q = q + 1;
    }
    v2u_marks[3 * k] = v2_ubn;
    v2u_marks[3 * k + 1] = v2_uba;
    v2u_marks[3 * k + 2] = v2_ubf;
    v2k_mk = k + 1;
    v2_undo_on = 0;
    v2_seg_base();
    v2_pending = 0;
    v2_abort();
    return 0;
}

// The node popped its top kept layer: the sealer's top segment undone. 0,
// or 9 when it keeps none.
fn v2_pop_mirror() -> u64 {
    let k = v2k_mk;
    if k == 0 || k > V2U_MAX {
        return 9;
    }
    v2_abort();
    let i = k - 1;
    v2_seg_pop(v2u_marks[3 * i], v2u_marks[3 * i + 1], v2u_marks[3 * i + 2]);
    v2k_mk = i;
    return 0;
}

// The node finalized its bottom kept layer (v2_finalize_kept): the
// sealer's bottom segment made permanent, the ones above it moved down, as
// v2b_promote_do does. 0, or 9 when it keeps none.
fn v2_final_kept_mirror() -> u64 {
    let k = v2k_mk;
    if k == 0 || k > V2U_MAX {
        return 9;
    }
    v2_abort();
    let n1 = v2_ubn;
    let a1 = v2_uba;
    let f1 = v2_ubf;
    if k >= 2 {
        n1 = v2u_marks[3];
        a1 = v2u_marks[4];
        f1 = v2u_marks[5];
    }
    v2_seg_keep(n1, a1, f1);
    let i = 1;
    while i < k && i < V2U_MAX fuel V2U_MAX {
        v2u_marks[3 * (i - 1)] = wsub(v2u_marks[3 * i], n1);
        v2u_marks[3 * (i - 1) + 1] = wsub(v2u_marks[3 * i + 1], a1);
        v2u_marks[3 * (i - 1) + 2] = wsub(v2u_marks[3 * i + 2], f1);
        i = i + 1;
    }
    v2k_mk = k - 1;
    return 0;
}

var v2k_xpend: u64;
var v2k_xpb: u64;

// Tests (v2k_xk 2): the waiting layer given its root, unless a pop or a
// reopen dropped it.
fn v2k_xattach() -> u64 {
    if v2k_xpend == 0 {
        return 0;
    }
    v2k_xpend = 0;
    if v2k_dfr == 0 {
        return 0;
    }
    if v2_keep_attach(v2k_xpb, v2k_xpb & 1) != 0 {
        return v2_halt(V2_HALT + 30);
    }
    return 0;
}

// Counters: 0 exports, 1 imports, 2 imports refused, 3 + r refused for
// reason r (v2k_refuse: 1..5), 9 roots attached to a waiting layer, 10
// waiting layers rooted in this process (v2_root_waiting).
@total fn v2k_stat(i: u64) -> u64 {
    if i == 9 {
        return v2k_attaches;
    }
    if i == 10 {
        return v2k_selfroots;
    }
    if i == 11 {
        return v2k_flips;
    }
    if i >= 3 && i < 9 {
        return v2k_why[i - 3];
    }
    if i == 0 {
        return v2k_exports;
    }
    if i == 1 {
        return v2k_imports;
    }
    return v2k_refused;
}

// The bottom kept layer's record into v2w_buf (as v2w_encode makes one from
// staging): its padded length, or 0 when it does not fit.
fn v2w_encode_layer(block: u64) -> u64 {
    let l = v2l_fcount();
    let na = v2l_na(l);
    let ns = v2l_ns(l);
    let nc = v2l_nc(l);
    if na > V2_SACAP || ns > V2_SSCAP || nc > V2_CSCAP {
        return 0;
    }
    let o = V2W_HDR;
    let q = 0;
    let rec = bufaddr(v2w_rec);
    while q < na && q < V2_SACAP fuel V2_SACAP {
        if o > V2W_BUFB - V2W_AE {
            return 0;
        }
        let e = v2l_ae(l, q);
        let w = v2w_at(o, V2W_AE);
        pf_zero(w, V2W_AE);
        rlp_copy_from(w, V2W_AE, 0, e, V2L_AE, 176, 20);
        rlp_copy_from(w, V2W_AE, 32, e, V2L_AE, 0, 32);
        pf_w64(w, V2W_AE, 64, pf_r64(e, V2L_AE, 208));
        v2_ar_out(mpt_sl(e, V2L_AE, 0, PF_AR), rec);
        pf_w64(w, V2W_AE, 72, load64(rec));
        rlp_copy_from(w, V2W_AE, 80, rec, 136, 8, 32);
        rlp_copy_from(w, V2W_AE, 112, rec, 136, 40, 32);
        rlp_copy_from(w, V2W_AE, 144, rec, 136, 104, 32);
        o = wadd(o, V2W_AE);
        q = q + 1;
    }
    let cur = 0;
    let i = 0;
    while i < ns && i < V2_SSCAP fuel V2_SSCAP {
        if o > V2W_BUFB - V2W_SE {
            return 0;
        }
        let r = v2l_se(l, i);
        let it = 0;
        while cur < na && it < V2_SACAP fuel V2_SACAP {
            it = it + 1;
            if pf_cmp(v2l_ae(l, cur), r) != 0 {
                break;
            }
            cur = cur + 1;
        }
        if cur >= na {
            return v2_halt(V2_HALT + 20);
        }
        let e2 = v2w_at(o, V2W_SE);
        pf_w64(e2, V2W_SE, 0, cur);
        rlp_copy_from(e2, V2W_SE, 8, r, V2_SSE, 32, 96);
        o = wadd(o, V2W_SE);
        i = i + 1;
    }
    let c = 0;
    while c < nc && c < V2_CSCAP fuel V2_CSCAP {
        let ce = v2l_ce(l, c);
        let len = pf_r64(ce, V2L_CE, 32);
        if len > V2_CBUF {
            return 0;
        }
        let pl = (len + 7) / 8 * 8;
        if o > V2W_BUFB - 40 - pl {
            return 0;
        }
        let e3 = v2w_at(o, 40);
        v2_cp32(e3, ce);
        pf_w64(e3, 40, 32, len);
        o = wadd(o, 40);
        pf_zero(v2w_at(o, pl), pl);
        rlp_copy_from(v2w_at(o, pl), pl, 0, v2l_at(pf_r64(ce, V2L_CE, 40), len), len, 0, len);
        o = wadd(o, pl);
        c = c + 1;
    }
    if o > V2W_BUFB - 256 - 512 {
        return 0;
    }
    let t = v2l_tp(l);
    rlp_copy_from(v2w_at(o, 256), 256, 0, v2l_at(pf_r64(t, V2L_TE, 56), 256), 256, 0, 256);
    o = wadd(o, 256);
    let body = wsub(o, V2W_HDR);
    let tot = wadd(o, 511) / 512 * 512;
    let pad = wsub(tot, o);
    pf_zero(v2w_at(o, pad), pad);
    let h = v2w_at(0, V2W_HDR);
    pf_zero(h, V2W_HDR);
    pf_w64(h, V2W_HDR, 0, V2W_MAGIC);
    pf_w64(h, V2W_HDR, 8, v2_wal_id);
    pf_w64(h, V2W_HDR, 16, v2w_seq);
    pf_w64(h, V2W_HDR, 24, block);
    pf_w64(h, V2W_HDR, 32, tot);
    pf_w64(h, V2W_HDR, 40, na);
    pf_w64(h, V2W_HDR, 48, ns);
    pf_w64(h, V2W_HDR, 56, nc);
    rlp_copy_from(h, V2W_HDR, 64, bufaddr(v2_root_c), 32, 0, 32);
    rlp_copy_from(h, V2W_HDR, 96, t, V2L_TE, 96, 32);
    pf_w64(h, V2W_HDR, 128, pf_r64(t, V2L_TE, 64));
    pf_w64(h, V2W_HDR, 136, body);
    let s = v2w_sum(0x6A09E667F3BCC909, 0, 504);
    s = v2w_sum(s, V2W_HDR, wadd(body, 7) / 8 * 8);
    pf_w64(h, V2W_HDR, 504, s);
    return tot;
}

var v2w_rec: [u8; 136];

// The bottom kept layer's root (rooted when it was kept).
fn v2b_kept(b: Built) -> Rooted {
    if v2_unfin() == 0 {
        v2w_rc = 15;
        return 0;
    }
    v2l_root(v2l_fcount(), bufaddr(v2w_root));
    v2w_kept = 1;
    return 1;
}

// The bottom kept layer final: its segment permanent, the layers above it
// one place down, the block and root committed in RAM.
fn v2b_promote(d: Durable) -> Applied {
    return v2b_promote_do();
}

fn v2b_promote_fly(f: WalSync) -> WalApplied {
    return v2b_promote_do();
}

fn v2b_promote_do() -> u64 {
    let k = v2_unfin();
    if k == 0 || k > V2U_MAX {
        return v2_halt(V2_HALT + 25);
    }
    let n1 = v2_ubn;
    let a1 = v2_uba;
    let f1 = v2_ubf;
    if k >= 2 && v2w_canary != 7 {
        n1 = v2u_marks[3];
        a1 = v2u_marks[4];
        f1 = v2u_marks[5];
    }
    v2_seg_keep(n1, a1, f1);
    let i = 1;
    while i < k && i < V2U_MAX fuel V2U_MAX {
        v2u_marks[3 * (i - 1)] = wsub(v2u_marks[3 * i], n1);
        v2u_marks[3 * (i - 1) + 1] = wsub(v2u_marks[3 * i + 1], a1);
        v2u_marks[3 * (i - 1) + 2] = wsub(v2u_marks[3 * i + 2], f1);
        i = i + 1;
    }
    if v2k_dfr > 1 {
        v2k_dfr = v2k_dfr - 1;   // the waiting layer one place down
    }
    v2l_promote();
    v2_blk = v2w_block;
    v2_cp32(bufaddr(v2_root_c), bufaddr(v2w_root));
    v2u_finals = wadd(v2u_finals, 1);
    return 1;
}

// The bottom kept layer final as block's state without another root (the
// caller proved the state is that layer's): 0, or 9, 12, 15 (none is
// kept), or the merger's code.
fn v2_finalize_kept(block: u64) -> u64 {
    if v2k_dfr == 1 {
        // the bottom layer still waits for its root (v2_keep_attach)
        return 9;
    }
    v2_abort();
    let b = v2b_built(block);
    if b == 0 {
        return v2w_rc;
    }
    let r = v2b_kept(b);
    if r == 0 {
        return v2w_rc;
    }
    let l = v2b_log(r);
    v2w_kept = 0;
    if l == 0 {
        return v2w_rc;
    }
    let f = v2b_send(l);
    if f == 0 {
        return 2;
    }
    let s = v2b_promote_fly(f);
    if s == 0 {
        return 2;
    }
    if v2g_on == 1 {
        v2g_bk_final(block);
    }
    let rc = v2m_after();
    let ap = v2b_land(s);
    if ap == 0 {
        return 2;
    }
    return rc;
}

// Kept-root counters: 0 kept, 1 finalized kept, 2 popped.
@total fn v2u_stat(i: u64) -> u64 {
    if i == 0 {
        return v2u_keeps;
    }
    if i == 1 {
        return v2u_finals;
    }
    return v2u_pops;
}
unitless v2w_at.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
unitless v2w_at2.off "an offset, kept u64: callers pass it constants, which the inliner binds only to a parameter spelled u64 (gen.tl il_pu64), so a unit would change the node code";
