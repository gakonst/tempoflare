// The toy follower: the reference core of the host DST (tests/cf/run.sh,
// src-tl/cf/dst.tl) and the same follower as tests/cf/toycore.mjs's
// hand-written wasm. It follows numbered blocks from an upstream and keeps
// everything it knows in pages, so an isolate restart (fresh memory) loses
// nothing that committed:
//
//   meta "h"  height: the last block applied (0: none)
//   meta "x"  the running hash: FNV-1a 64 over blocks 1..h in order, from
//             the offset basis (the same chain as toycore.mjs)
//   meta "a"  archived: blocks 1..a are known to be in R2 (a BLOB_GET found
//             them with the bytes the pages hold)
//   block n   block n's bytes (table TF_T_BLOCK, key le64 n)
//   stash n   a block that came before its parent (table TF_T_STASH)
//
// On TICK it re-derives its pending work from the pages (actions are at
// most once): FETCH <up>/block/<n> for the window h+1 .. h+W not yet
// stashed, BLOB_GET of block a+1 when a < h, and ALARM period_ms ahead.
// FETCHED applies block n only when n is exactly h+1 (then any stashed
// children), stashes h+1 < n <= h+W, and ignores the rest, so duplicate,
// late and reordered answers are idempotent; it commits (pg_sync) and only
// then emits BLOB_PUT rpc/tf_getBlock/[n] for each applied block. BLOB
// advances a on found 1 with the right bytes and re-puts the block on
// found 0 (the put may have been lost, or R2 not show it yet). RPC answers
// tf_status from the pages.
//
// Config (key=value lines): target (stop at this height, 0: none), window
// (W, 1..16), period_ms, up (the upstream's url prefix; none: no fetches),
// role (replica: read only), canary (a seeded bug for the DST, 0: none):
//
//   1  apply any FETCHED of n >= h as the next block (no n == h+1 check)
//   2  keep the height in memory only (init starts it at 0, like fresh
//      wasm memory), writing it to the pages but never reading it back
//   3  apply blocks without pg_sync (every FETCHED step rolls back)
//   4  rely on R2 read-after-write: a BLOB_GET that finds nothing halts
//   5  assume actions ran: mark a block archived in the step that emits
//      its BLOB_PUT

const TY_WMAX = 16;
const TY_BCAP = 4096;                   // the largest block the toy takes
const TY_UPCAP = 256;
const TY_FNV_OFF = 0xcbf29ce484222325;
const TY_FNV_PRIME = 0x100000001b3;
const TY_MS = 1000000;                  // ns per ms

var ty_target: u64;
var ty_window: u64;
var ty_period: u64;                     // ns
var ty_canary: u64;
var ty_replica: u64;
var ty_up: [u8; 256];                   // TY_UPCAP
@range(TY_UPCAP) var ty_upn: u64;
var ty_dead: u64;                       // this step halted
var ty_hmem: u64;                       // canary 2's height
var ty_k: [u8; 64];                     // a key
var ty_v: [u8; 8];                      // a meta value
var ty_blk: [u8; 4096];                 // TY_BCAP: a block
@range(TY_BCAP) var ty_bn: u64;
var ty_blk2: [u8; 4096];                // a block read back

var ty_s_target: [u8; 6] = "target";
var ty_s_window: [u8; 6] = "window";
var ty_s_period: [u8; 9] = "period_ms";
var ty_s_canary: [u8; 6] = "canary";
var ty_s_up: [u8; 2] = "up";
var ty_s_role: [u8; 12] = "role=replica";
var ty_s_block: [u8; 7] = "/block/";
var ty_s_rpcb: [u8; 17] = "rpc/tf_getBlock/[";
var ty_s_status: [u8; 9] = "tf_status";
var ty_s_id: [u8; 5] = "\"id\":";
var ty_s_null: [u8; 4] = "null";
var ty_s_rhead: [u8; 22] = "{\"jsonrpc\":\"2.0\",\"id\":";
var ty_s_res: [u8; 21] = ",\"result\":{\"height\":\"";
var ty_s_hash: [u8; 10] = "\",\"hash\":\"";
var ty_s_arch: [u8; 14] = "\",\"archived\":\"";
var ty_s_end: [u8; 3] = "\"}}";
var ty_s_err: [u8; 54] = ",\"error\":{\"code\":-32601,\"message\":\"method not found\"}}";

// ---- the hash ----

// FNV-1a 64 of the n bytes at a, continuing from h.
@total @span(a, n) fn ty_fnv(h: u64, a: u64, n: u64) -> u64 {
    let x = h;
    let i = 0;
    while i < n && i < TF_VAL_CAP fuel TF_VAL_CAP {
        x = wmul(x ^ load8(a + i), TY_FNV_PRIME);
        i = i + 1;
    }
    return x;
}

// ---- pages ----

@total fn ty_halt(code: u64) -> u64 {
    if ty_dead == 0 {
        ty_dead = 1;
        tf_halt(code);
    }
    return 0;
}

// The u64 under the first n bytes of ty_k in table t: 0 when absent; a
// value that is not 8 bytes is corruption (halt).
@total fn ty_getu(t: u64, n: u64) -> u64 {
    if n > 64 {
        ty_halt(10);
        return 0;
    }
    let r = pg_get(t, bufaddr(ty_k), n, bufaddr(ty_v), 8);
    if r == TF_NONE {
        return 0;
    }
    if r != 8 {
        ty_halt(11);
        return 0;
    }
    return tf_le64(bufaddr(ty_v));
}

@total fn ty_putu(t: u64, n: u64, v: u64) -> u64 {
    if n > 64 {
        ty_halt(10);
        return 0;
    }
    tf_put_le64(bufaddr(ty_v), v);
    pg_put(t, bufaddr(ty_k), n, bufaddr(ty_v), 8);
    return 0;
}

@total fn ty_meta(c: u64) -> u64 {
    ty_k[0] = c & 255;
    return ty_getu(TF_T_META, 1);
}

@total fn ty_set_meta(c: u64, v: u64) -> u64 {
    ty_k[0] = c & 255;
    return ty_putu(TF_T_META, 1, v);
}

// ty_k = le64 n (a block or stash key, 8 bytes).
@total fn ty_key_n(n: u64) -> u64 {
    tf_put_le64(bufaddr(ty_k), n);
    return 8;
}

@total fn ty_height() -> u64 {
    if ty_canary == 2 {
        return ty_hmem;
    }
    return ty_meta('h');
}

// Block n of table t (TF_T_BLOCK or TF_T_STASH) into ty_blk2: its length,
// TF_NONE when absent; a block over TY_BCAP is corruption (halt).
@total fn ty_read_block(t: u64, n: u64) -> u64 {
    ty_key_n(n);
    let r = pg_get(t, bufaddr(ty_k), 8, bufaddr(ty_blk2), TY_BCAP);
    if r == TF_NONE {
        return TF_NONE;
    }
    if r > TY_BCAP {
        ty_halt(12);
        return TF_NONE;
    }
    return r;
}

// ---- actions ----

@total fn ty_emit_fetch(n: u64) -> u64 {
    if ty_upn == 0 || ty_upn > TY_UPCAP {
        return 0;
    }
    if tf_rec_open(TF_ACT_FETCH) == 0 {
        return 0;
    }
    tf_rec_mem(bufaddr(ty_up), ty_upn);
    tf_rec_mem(bufaddr(ty_s_block), 7);
    tf_rec_dec(n);
    tf_rec_u8(0);
    return tf_rec_close();
}

// The R2 key of block n, rpc/tf_getBlock/[n], as the record's bytes.
@total fn ty_rec_bkey(n: u64) -> u64 {
    tf_rec_mem(bufaddr(ty_s_rpcb), 17);
    tf_rec_dec(n);
    return tf_rec_u8(']');
}

// BLOB_PUT of block n with the first len bytes of ty_blk (from = 0) or
// ty_blk2 (from = 1).
@total fn ty_emit_put(n: u64, from: u64, len: u64) -> u64 {
    if len > TY_BCAP {
        return 0;
    }
    if tf_rec_open(TF_ACT_BLOB_PUT) == 0 {
        return 0;
    }
    ty_rec_bkey(n);
    tf_rec_u8(0);
    if from == 0 {
        tf_rec_mem(bufaddr(ty_blk), len);
    } else {
        tf_rec_mem(bufaddr(ty_blk2), len);
    }
    return tf_rec_close();
}

@total fn ty_emit_get(n: u64) -> u64 {
    if tf_rec_open(TF_ACT_BLOB_GET) == 0 {
        return 0;
    }
    ty_rec_bkey(n);
    return tf_rec_close();
}

// FETCH for the window's blocks lo..hi (inclusive) that are not stashed,
// at most TY_WMAX of them, none past the target.
@total fn ty_fetch_range(lo: u64, hi: u64) -> u64 {
    let n = lo;
    let k = 0;
    while n <= hi && k < TY_WMAX fuel TY_WMAX {
        if ty_target != 0 && n > ty_target {
            return 0;
        }
        if ty_read_block(TF_T_STASH, n) == TF_NONE {
            ty_emit_fetch(n);
        }
        n = wadd(n, 1);
        k = k + 1;
    }
    return 0;
}

// ---- events ----

@total fn ty_on_tick(len: u64) -> u64 {
    let now = tf_ev_tick_ns(len);
    if now == TF_NONE {
        now = tf_now();
    }
    if ty_replica == 0 {
        let h = ty_height();
        let a = ty_meta('a');
        ty_fetch_range(wadd(h, 1), wadd(h, ty_window));
        if a < h {
            ty_emit_get(wadd(a, 1));
        }
    }
    tf_emit_alarm(wadd(now, ty_period));
    pg_sync();
    return 0;
}

// Copies the FETCHED body (len bytes of event) into ty_blk: 1, or 0 when it
// is over TY_BCAP.
@total fn ty_take_body(len: u64) -> u64 {
    let b = tf_ev_body_off(len);
    let n = tf_ev_body_len(len);
    if n > TY_BCAP {
        return 0;
    }
    let i = 0;
    while i < n && i < TY_BCAP fuel TY_BCAP {
        ty_blk[i] = tf_in8(wadd(b, i));
        i = i + 1;
    }
    ty_bn = n;
    return 1;
}

// Applies the block in ty_blk as block n on top of height n - 1 with hash
// x: its page, then the new hash.
@total fn ty_apply(n: u64, x: u64) -> u64 {
    let bn = ty_bn;
    if bn > TY_BCAP {
        return x;
    }
    ty_key_n(n);
    pg_put(TF_T_BLOCK, bufaddr(ty_k), 8, bufaddr(ty_blk), bn);
    return ty_fnv(x, bufaddr(ty_blk), bn);
}

// The block number a FETCHED url names (<up>/block/<n>), TF_NONE when it
// names none.
@total fn ty_url_n(len: u64) -> u64 {
    let ul = tf_ev_nlen(len);
    let up = ty_upn;
    if up == 0 || up > TY_UPCAP || ul < up + 8 || ul > TF_URL_CAP {
        return TF_NONE;
    }
    if tf_in_eq(8, bufaddr(ty_up), up) == 0 || tf_in_eq(8 + up, bufaddr(ty_s_block), 7) == 0 {
        return TF_NONE;
    }
    return tf_in_dec(8 + up + 7, 8 + ul);
}

@total fn ty_on_fetched(len: u64) -> u64 {
    if tf_ev_fetched_ok(len) == 0 {
        ty_halt(13);
        return 0;
    }
    if ty_replica == 1 || tf_ev_word(len) != 200 {
        pg_sync();
        return 0;
    }
    let n = ty_url_n(len);
    if n == TF_NONE || n == 0 || (ty_target != 0 && n > ty_target) || ty_take_body(len) == 0 {
        pg_sync();
        return 0;
    }
    let h = ty_height();
    let next = wadd(h, 1);
    if ty_canary == 1 && n >= h && n <= wadd(h, ty_window) {
        // the bug: any answer at or past the height is taken as the next
        n = next;
    }
    if n != next {
        if n > next && n <= wadd(h, ty_window) && ty_read_block(TF_T_STASH, n) == TF_NONE {
            ty_key_n(n);
            pg_put(TF_T_STASH, bufaddr(ty_k), 8, bufaddr(ty_blk), ty_bn);
        }
        pg_sync();
        return 0;
    }
    // apply n, then the stashed children that follow it
    let x = TY_FNV_OFF;
    if h != 0 {
        x = ty_meta('x');
    }
    let lo = next;
    let top = next;
    x = ty_apply(top, x);
    let k = 0;
    while k < TY_WMAX && ty_dead == 0 fuel TY_WMAX {
        k = k + 1;
        let c = wadd(top, 1);
        if ty_target != 0 && c > ty_target {
            break;
        }
        let r = ty_read_block(TF_T_STASH, c);
        if r == TF_NONE || r > TY_BCAP {
            break;
        }
        // the stashed block moves to ty_blk
        let i = 0;
        while i < r && i < TY_BCAP fuel TY_BCAP {
            ty_blk[i] = ty_blk2[i];
            i = i + 1;
        }
        ty_bn = r;
        ty_key_n(c);
        pg_del(TF_T_STASH, bufaddr(ty_k), 8);
        x = ty_apply(c, x);
        top = c;
    }
    if ty_dead == 1 {
        return 0;
    }
    ty_set_meta('h', top);
    ty_set_meta('x', x);
    ty_hmem = top;
    if ty_canary == 5 {
        // the bug: the puts below are taken as done
        ty_set_meta('a', top);
    }
    if ty_canary != 3 {
        pg_sync();
    }
    // after the commit: the applied blocks to R2, and the window's new edge
    let b = lo;
    let j = 0;
    while b <= top && j < 17 fuel 17 {
        let r = ty_read_block(TF_T_BLOCK, b);
        if r != TF_NONE {
            ty_emit_put(b, 1, r);
        }
        b = wadd(b, 1);
        j = j + 1;
    }
    ty_fetch_range(wadd(h, wadd(ty_window, 1)), wadd(top, ty_window));
    return 0;
}

@total fn ty_on_blob(len: u64) -> u64 {
    if tf_ev_blob_ok(len) == 0 {
        ty_halt(14);
        return 0;
    }
    if ty_replica == 1 {
        return 0;
    }
    // the key: rpc/tf_getBlock/[<n>]
    let kl = tf_ev_nlen(len);
    if kl < 19 || kl > 40 || tf_in_eq(8, bufaddr(ty_s_rpcb), 17) == 0 || tf_in8(8 + kl - 1) != ']' {
        pg_sync();
        return 0;
    }
    let n = tf_in_dec(8 + 17, 8 + kl - 1);
    let h = ty_height();
    let a = ty_meta('a');
    if n == TF_NONE || n != wadd(a, 1) || n > h {
        pg_sync();
        return 0;
    }
    let r = ty_read_block(TF_T_BLOCK, n);
    if r == TF_NONE || r > TY_BCAP {
        // the pages lost a block below the height
        ty_halt(15);
        return 0;
    }
    let found = tf_ev_word(len);
    if found == TF_BLOB_FOUND {
        let bo = tf_ev_body_off(len);
        let bl = tf_ev_body_len(len);
        if bl == r && tf_in_eq(bo, bufaddr(ty_blk2), r) == 1 {
            ty_set_meta('a', n);
            pg_sync();
            if n < h {
                ty_emit_get(wadd(n, 1));
            }
            return 0;
        }
        // other bytes under the key: put ours again
    } else if ty_canary == 4 {
        // the bug: a put is taken to be visible at once
        ty_halt(16);
        return 0;
    }
    pg_sync();
    ty_emit_put(n, 1, r);
    return 0;
}

@total fn ty_on_rpc(len: u64) -> u64 {
    if tf_rec_open(TF_ACT_REPLY) == 0 {
        return 0;
    }
    tf_rec_mem(bufaddr(ty_s_rhead), 22);
    // the request's id, verbatim (up to 64 bytes), else null
    let i = tf_in_find(len, bufaddr(ty_s_id), 5);
    let ok = 0;
    if i != TF_NONE && i < TF_IN_CAP - 5 {
        let s = i + 5;
        let m = 0;
        while m < 65 && wadd(s, m) < len fuel 65 {
            let c = tf_in8(wadd(s, m));
            if c == ',' || c == '}' {
                break;
            }
            m = m + 1;
        }
        if m > 0 && m <= 64 && wadd(s, m) < len {
            tf_rec_in(s, m);
            ok = 1;
        }
    }
    if ok == 0 {
        tf_rec_mem(bufaddr(ty_s_null), 4);
    }
    if tf_in_find(len, bufaddr(ty_s_status), 9) == TF_NONE {
        tf_rec_mem(bufaddr(ty_s_err), 54);
        tf_rec_close();
        pg_sync();
        return 0;
    }
    tf_rec_mem(bufaddr(ty_s_res), 21);
    tf_rec_hex(ty_height());
    tf_rec_mem(bufaddr(ty_s_hash), 10);
    tf_rec_hex(ty_meta('x'));
    tf_rec_mem(bufaddr(ty_s_arch), 14);
    tf_rec_hex(ty_meta('a'));
    tf_rec_mem(bufaddr(ty_s_end), 3);
    tf_rec_close();
    pg_sync();
    return 0;
}

// ---- exports ----

// Once per isolate, after the host wrote the config (len bytes) at tf_in():
// 0, or 1 for a config it cannot run. Every global is set here, so a
// restart starts from the pages alone (on x86 the sim calls it again on
// the same memory; on wasm the memory is fresh).
@total fn tf_init(cfg: u64, len: u64) -> u64 {
    tf_out_reset();
    ty_dead = 0;
    ty_hmem = 0;
    ty_bn = 0;
    ty_upn = 0;
    ty_replica = 0;
    if cfg != tf_in() || len > TF_IN_CAP {
        return 1;
    }
    ty_target = tf_cfg_num(len, bufaddr(ty_s_target), 6, 0);
    ty_window = tf_cfg_num(len, bufaddr(ty_s_window), 6, 4);
    let p = tf_cfg_num(len, bufaddr(ty_s_period), 9, 250);
    ty_canary = tf_cfg_num(len, bufaddr(ty_s_canary), 6, 0);
    if ty_target == TF_NONE || ty_window == 0 || ty_window > TY_WMAX || p == 0 || p > 86400000 || ty_canary > 5 {
        return 1;
    }
    ty_period = p * TY_MS;
    if tf_in_find(len, bufaddr(ty_s_role), 12) != TF_NONE {
        ty_replica = 1;
    }
    let u = tf_cfg_find(len, bufaddr(ty_s_up), 2);
    if u != TF_NONE {
        let e = tf_cfg_end(u, len);
        if e < u {
            return 1;
        }
        let m = e - u;
        if m > TY_UPCAP {
            return 1;
        }
        let i = 0;
        while i < m && i < TY_UPCAP fuel TY_UPCAP {
            ty_up[i] = tf_in8(wadd(u, i));
            i = i + 1;
        }
        ty_upn = m;
    }
    return 0;
}

// One event of len bytes at tf_in(): the length of the actions at tf_out().
@total fn tf_step(kind: u64, len: u64) -> u64 {
    tf_out_reset();
    ty_dead = 0;
    if len > TF_IN_CAP {
        ty_halt(1);
        return 0;
    }
    if kind == TF_EV_TICK {
        ty_on_tick(len);
    } else if kind == TF_EV_FETCHED {
        ty_on_fetched(len);
    } else if kind == TF_EV_BLOB {
        ty_on_blob(len);
    } else if kind == TF_EV_RPC {
        ty_on_rpc(len);
    } else {
        ty_halt(2);
    }
    if ty_dead == 1 {
        return 0;
    }
    return tf_out_len();
}

@deterministic;
