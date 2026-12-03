// cf/full.tl: the full-state core's own part (scripts/cf-full-core.sh,
// prefix cfx_ / cfp_): the mainnet snapshot pushed into the cf store as
// admin events, the follower's parent kept across reboots, and the
// store's status. The ingest (CF_INGEST, lane B's src-tl/cf/ingest.tl, or
// cf/ingest_none.tl) feeds blocks to the follower once cfx_ready() is 1.
//
// Snapshot import ("#snap" RPC events, host/worker.js POST /_tf/snap):
// the event is "#snap", a little-endian u64 offset into the TLSNAP02
// stream, then any number of its bytes. Each event is one step and one
// transaction: the bytes go through cf/snap_import.tl (cfi_feed) into the
// store's write path, the open import block is committed (a partial
// root), the parser's state (and the bytes of a record cut by the event's
// end) is written to table CFX_T, and pg_sync commits it all. An event at
// an offset already imported is answered with the next offset and changes
// nothing; one past it is refused; so a client can resend any chunk. The
// trailer's event commits the last block and checks the root against the
// header's (cfi_end); then the header becomes the follower's parent
// (cf/snap_wasm.tl cfs_header) and the store is ready. A bad snapshot
// (magic, trailer, code hash, root) leaves the store failed: only
// /_tf/reset clears it.

@kinds("phases and record words compared as the numbers they are");

const CFX_T = 6;                       // this file's pg table (the store's are 1..5)
const CFX_RECN = 1320;                 // the import record
const CFX_P_NONE = 0;                  // no import began
const CFX_P_RUN = 1;
const CFX_P_READY = 2;
const CFX_P_BAD = 3;
const CFX_E_ORDER = 10;                // an event past the next offset
const CFX_E_NOTEMPTY = 11;             // an import into a store that holds state
const CFX_E_STAGE = 12;                // a cut record over a row

var cfx_rec: [u8; 1320];               // CFX_RECN
var cfx_phase: u64;
var cfx_steps: u64;
var cfx_us: u64;                       // core time of the import's steps (us, tf_now)
var cfx_last_err: u64;
var cfx_k_i: [u8; 1] = "i";
var cfx_k_g: [u8; 1] = "g";
var cfx_k_p: [u8; 1] = "p";
var cfx_s_snap: [u8; 5] = "#snap";

// The follower's import state set up (drivers/node_follow.tl does it at
// its first block line): before the snapshot's header or a saved parent
// goes into it.
fn cfx_fol_init() -> u64 {
    if fol_inited == 0 {
        imp_init(imp_sched_builtin(fol_chain));
        fol_inited = 1;
    }
    return 0;
}

// 1 when the ingest must flush (cfp_save, then pg_sync) before it runs
// another block: the write-back table is half full, or this step already
// wrote to the host (cf/pg_defer.tl).
@total fn cfp_flush_due() -> u64 {
    return ov_due();
}

@total fn cfx_ready() -> u64 {
    return cfx_phase == CFX_P_READY;
}

// ---- the import record ----

@trusted("the record's words at fixed offsets below CFX_RECN") fn cfx_save() -> u64 {
    let r = bufaddr(cfx_rec);
    store64(r, 1482179651);            // "CFX1"
    store64(r + 8, cfx_phase);
    store64(r + 16, cfi_state);
    store64(r + 24, cfi_need);
    store64(r + 32, cfi_sn);
    store64(r + 40, cfi_left_a);
    store64(r + 48, cfi_left_s);
    store64(r + 56, cfi_left_c);
    store64(r + 64, cfi_err);
    store64(r + 72, cfi_bytes);
    store64(r + 80, cfi_na);
    store64(r + 88, cfi_ns);
    store64(r + 96, cfi_nc);
    store64(r + 104, cfi_chunks);
    store64(r + 112, cfi_num);
    store64(r + 120, cfi_clen);
    store64(r + 128, cfx_steps);
    store64(r + 136, cfx_us);
    store64(r + 144, cfx_last_err);
    cs_cpy(r + 160, bufaddr(cfi_addr), 32);
    cs_cpy(r + 192, bufaddr(cfi_ch), 32);
    cs_cpy(r + 224, bufaddr(cfi_hdr), CFI_HDR);
    pg_put(CFX_T, bufaddr(cfx_k_i), 1, r, CFX_RECN);
    if cfx_phase == CFX_P_RUN && cfi_sn > 0 {
        if cfi_sn > TF_VAL_CAP {
            cfx_last_err = CFX_E_STAGE;
            cfx_phase = CFX_P_BAD;
            return 1;
        }
        pg_put(CFX_T, bufaddr(cfx_k_g), 1, bufaddr(cfi_stg), cfi_sn);
    }
    return 0;
}

// At tf_init: the import's state from its record (none: no import began).
@trusted("the record's words at fixed offsets below CFX_RECN") fn cfx_load() -> u64 {
    let r = bufaddr(cfx_rec);
    cfx_phase = CFX_P_NONE;
    cfx_steps = 0;
    cfx_us = 0;
    cfx_last_err = 0;
    let n = pg_get(CFX_T, bufaddr(cfx_k_i), 1, r, CFX_RECN);
    if n != CFX_RECN || load64(r) != 1482179651 {
        return 0;
    }
    cfx_phase = load64(r + 8);
    cfi_state = load64(r + 16);
    cfi_need = load64(r + 24);
    cfi_sn = load64(r + 32);
    cfi_left_a = load64(r + 40);
    cfi_left_s = load64(r + 48);
    cfi_left_c = load64(r + 56);
    cfi_err = load64(r + 64);
    cfi_bytes = load64(r + 72);
    cfi_na = load64(r + 80);
    cfi_ns = load64(r + 88);
    cfi_nc = load64(r + 96);
    cfi_chunks = load64(r + 104);
    cfi_num = load64(r + 112);
    cfi_clen = load64(r + 120);
    cfx_steps = load64(r + 128);
    cfx_us = load64(r + 136);
    cfx_last_err = load64(r + 144);
    cs_cpy(bufaddr(cfi_addr), r + 160, 32);
    cs_cpy(bufaddr(cfi_ch), r + 192, 32);
    cs_cpy(bufaddr(cfi_hdr), r + 224, CFI_HDR);
    if cfx_phase == CFX_P_RUN && cfi_sn > 0 {
        let g = pg_get(CFX_T, bufaddr(cfx_k_g), 1, bufaddr(cfi_stg), CFI_STG);
        if g != cfi_sn {
            tf_halt(81);
            return 1;
        }
    }
    return 0;
}

// ---- the import's events ----

var cfx_r_a: [u8; 8] = "{\"next\":";
var cfx_r_names: [u8; 88] = ",\"phase\":,\"block\":,\"accounts\":,\"slots\":,\"codes\":,\"err\":,\"steps\":,\"import_us\":,\"chunks\":}";

// The reply's field k (its name from cfx_r_names) and value v.
@total fn cfx_field(k: u64, v: u64) -> u64 {
    let i = 0;
    let n = 0;
    while i < 88 && n < k fuel 88 {
        if cfx_r_names[i] == ':' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 88 fuel 88 {
        let c = cfx_r_names[i];
        tf_rec_u8(c);
        i = i + 1;
        if c == ':' {
            break;
        }
    }
    return tf_rec_dec(v);
}

// The import's state as the REPLY: {"next":..,"phase":..,...}.
fn cfx_reply() -> u64 {
    if tf_rec_open(TF_ACT_REPLY) == 0 {
        return 0;
    }
    tf_rec_mem(bufaddr(cfx_r_a), 8);
    tf_rec_dec(cfi_bytes);
    cfx_field(0, cfx_phase);
    cfx_field(1, cfi_num);
    cfx_field(2, cfi_na);
    cfx_field(3, cfi_ns);
    cfx_field(4, cfi_nc);
    let e = cfi_err;
    if e == 0 {
        e = cfx_last_err;
    }
    cfx_field(5, e);
    cfx_field(6, cfx_steps);
    cfx_field(7, cfx_us);
    cfx_field(8, cfi_chunks);
    tf_rec_u8('}');
    return tf_rec_close();
}

// One "#snap" event of len bytes: "#snap", u64 offset, bytes.
@trusted("feeds the input buffer's bytes [13 + skip, len) to cfi_feed: cff_step checked len <= TF_IN_CAP, skip < len - 13") fn cfx_step(len: u64) -> u64 {
    if len < 13 {
        return cfx_reply();
    }
    let off = tf_in_le64(5);
    let n = len - 13;
    let t0 = tf_now();
    if cfx_phase == CFX_P_READY || cfx_phase == CFX_P_BAD {
        return cfx_reply();
    }
    if cfx_phase == CFX_P_NONE {
        if off != 0 {
            cfx_last_err = CFX_E_ORDER;
            return cfx_reply();
        }
        if cs_head_num != 0 {
            cfx_last_err = CFX_E_NOTEMPTY;
            return cfx_reply();
        }
        cfi_begin();
        cfx_phase = CFX_P_RUN;
    }
    if off > cfi_bytes {
        cfx_last_err = CFX_E_ORDER;
        return cfx_reply();
    }
    let skip = cfi_bytes - off;
    if skip >= n {
        return cfx_reply();                // a chunk already in
    }
    cfx_last_err = 0;
    cs_diff_on = 0;
    ov_off = 1;                        // the import's rows go straight to the host
    if cfi_state >= 1 && cs_inblk == 0 {
        cs_begin(cfi_num);
    }
    let bad = cfi_feed(tf_in() + 13 + skip, n - skip);
    if bad == 0 && cfi_state == 6 {
        cfx_fol_init();
        if cfi_end() == 0 && cfs_header(bufaddr(cfi_hdr)) == 1 {
            cfx_phase = CFX_P_READY;
            cfp_save();
            hs_mark(cfi_num);          // the state history starts at the snapshot (cf/hist.tl)
        } else {
            cfx_phase = CFX_P_BAD;
        }
    } else if bad != 0 {
        if cs_inblk == 1 {
            cs_abort();
        }
        cfx_phase = CFX_P_BAD;
    } else if cs_inblk == 1 {
        cs_commit();
        cfi_chunks = cfi_chunks + 1;
    }
    cfx_steps = cfx_steps + 1;
    let t1 = tf_now();
    if t1 > t0 {
        cfx_us = wadd(cfx_us, (t1 - t0) / 1000);
    }
    cfx_save();
    pg_sync();
    ov_off = 0;
    return cfx_reply();
}

// ---- the follower's parent across reboots ----

const CFP_RECN = 128;
var cfp_rec: [u8; 128];
var cfp_have: u64;                     // the record read at tf_init holds a parent

// The follower's parent (the last block it imported) into table CFX_T,
// in the step's transaction (no sync: the caller's pg_sync commits it).
@trusted("the record's words at fixed offsets below CFP_RECN; the follower's parent buffers are 32 bytes") fn cfp_save() -> u64 {
    if imp_have_parent == 0 || imp_p_state_root == 0 || imp_p_hash == 0 {
        return 0;
    }
    let r = bufaddr(cfp_rec);
    cs_cpy(r, imp_p_sroot_m(), 32);
    cs_cpy(r + 32, imp_p_hash_m(), 32);
    store64(r + 64, imp_p_number);
    store64(r + 72, imp_p_ms);
    store64(r + 80, imp_p_gas_limit);
    store64(r + 88, imp_p_gas_used);
    store64(r + 96, imp_p_base_fee);
    store64(r + 104, imp_p_excess);
    store64(r + 112, imp_p_blob_used);
    store64(r + 120, 1);
    pg_put(CFX_T, bufaddr(cfx_k_p), 1, r, CFP_RECN);
    return 0;
}

@trusted("the record's words at fixed offsets below CFP_RECN") fn cfp_load() -> u64 {
    cfp_have = 0;
    let n = pg_get(CFX_T, bufaddr(cfx_k_p), 1, bufaddr(cfp_rec), CFP_RECN);
    if n == CFP_RECN && load64(bufaddr(cfp_rec) + 120) == 1 {
        cfp_have = 1;
    }
    return 0;
}

// Before the first block after a boot (number num): the saved parent back
// when num is its child. 1 when restored.
// num TF_NONE: whatever block comes next (the "#lines" test feed, which
// does not know it; the follower's link check still holds it to pn + 1).
@trusted("the record's words at fixed offsets below CFP_RECN; the follower's parent buffers are 32 bytes") fn cfp_restore(num: u64) -> u64 {
    if cfp_have == 0 || imp_have_parent == 1 {
        return 0;
    }
    let r = bufaddr(cfp_rec);
    let pn = load64(r + 64);
    if num != TF_NONE && num != wadd(pn, 1) {
        return 0;
    }
    cfp_have = 0;
    cfx_fol_init();
    imp_p_hash_buf();
    cs_cpy(imp_p_hash_m(), r + 32, 32);
    cs_cpy(imp_p_sroot_m(), r, 32);
    imp_p_number = pn;
    imp_p_ms = load64(r + 72);
    imp_p_gas_limit = load64(r + 80);
    imp_p_gas_used = load64(r + 88);
    imp_p_base_fee = load64(r + 96);
    imp_p_excess = load64(r + 104);
    imp_p_blob_used = load64(r + 112);
    if_bh_put(pn, r + 32);
    imp_have_parent = 1;
    return 1;
}

// ---- tf_state (JSON-RPC): the store and the import ----

var cfx_m_state: [u8; 8] = "tf_state";
var cfx_k_method: [u8; 6] = "method";
var cfx_r_head: [u8; 22] = "{\"jsonrpc\":\"2.0\",\"id\":";
var cfx_r_res: [u8; 10] = ",\"result\":";
var cfx_r_h2: [u8; 8] = ",\"head\":";
var cfx_r_root: [u8; 9] = ",\"root\":\"";
var cfx_hexd: [u8; 16] = "0123456789abcdef";

// A JSON-RPC body asking tf_state: answered (1), else 0.
fn cfx_rpc(len: u64) -> u64 {
    cj_set(len);
    let root = cj_ws(0);
    let m = cj_get(root, bufaddr(cfx_k_method), 6);
    if cj_is(m, bufaddr(cfx_m_state), 8) == 0 {
        return 0;
    }
    let id = cj_get(root, bufaddr(cj_k_id), 2);
    if tf_rec_open(TF_ACT_REPLY) == 0 {
        return 1;
    }
    tf_rec_mem(bufaddr(cfx_r_head), 22);
    if id == TF_NONE {
        tf_rec_dec(0);
    } else {
        let e = cj_skip(id);
        if e > id {
            tf_rec_in(id, e - id);
        }
    }
    tf_rec_mem(bufaddr(cfx_r_res), 10);
    tf_rec_mem(bufaddr(cfx_r_a), 8);
    tf_rec_dec(cfi_bytes);
    cfx_field(0, cfx_phase);
    cfx_field(1, cfi_num);
    cfx_field(2, cfi_na);
    cfx_field(3, cfi_ns);
    cfx_field(4, cfi_nc);
    cfx_field(5, cfi_err);
    cfx_field(6, cfx_steps);
    cfx_field(7, cfx_us);
    cfx_field(8, cfi_chunks);
    tf_rec_mem(bufaddr(cfx_r_h2), 8);
    tf_rec_dec(cs_head_num);
    tf_rec_mem(bufaddr(cfx_r_root), 9);
    let i = 0;
    while i < 32 fuel 32 {
        let b = cs_head_root[i];
        tf_rec_u8(cfx_hexd[(b >> 4) & 15]);
        tf_rec_u8(cfx_hexd[b & 15]);
        i = i + 1;
    }
    tf_rec_u8(34);
    tf_rec_u8('}');
    tf_rec_u8('}');
    tf_rec_close();
    return 1;
}
