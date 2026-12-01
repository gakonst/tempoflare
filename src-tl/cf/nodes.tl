// The Chain DO core's state store (prefix pn_): the trie nodes of mainnet's
// state in the Durable Object's SQLite, so the witness follower
// (node/witness.tl over node/state_store.tl, src-tl/cf/plan.tl) needs
// eth_getProof only for keys it has not seen yet. The lazy path: no
// snapshot; the store starts empty and fills with what the follower
// touches.
//
//   pg table PN_T   key trie (32 B: zeros for the account trie, keccak of
//                   the address for a storage trie), path length (1 B),
//                   path (packed nibbles, up to 32 B)
//                   value the RLP of the node at that path
//
// A row is the node at its path, overwritten in place when the path's node
// changes, so the store holds about one row per node of the state the
// follower has touched, not every version of it. A row is trusted only by
// its hash: a node is read for the hash its parent names, and wt_add keys
// what it reads by its own keccak, so a row that holds another node (the
// path was rewritten, or the account was destroyed and created again) is
// a miss, never a wrong node.
//
// - Proofs only for misses. Before phase 2 (pn_proofs, plan.tl's hook),
//   every proof request at a block's parent is walked from the window's
//   parent state root through node/witness.tl's table (the cache in wasm
//   memory) and the rows: an account whose path, and slots whose storage
//   paths, end at a leaf or an absence need no eth_getProof, and every
//   node the walk reads stays in the table for the window's dry runs and
//   import. At a branch of two children the walk also reads the other
//   child, the node a deletion would collapse onto. A later block of the
//   window reads its keys from nodes the earlier blocks' dry runs hashed
//   (wt_fresh keeps every node the trie hashes), so the window's parent
//   state is enough. A request with nothing left is dropped; one with
//   some slots left asks only those.
// - Writes once per window. pn_flush (before dq_save's pg_sync) walks the
//   window's last state root through the table and writes every node it
//   reaches that did not come from SQLite this window: the post-state's
//   new nodes and the proof nodes still in use, each at its path. Nodes
//   the window replaced are not written.
// - Losing writes is safe. A node missing from the store only means a
//   proof (the stateless path) for the keys under it, so the table being
//   full, a dropped flush or an eviction cost fetches, never a wrong root:
//   the state root check of every block stays the follower's own.

@kinds("RLP bytes and nibbles compared as the numbers they are");

const PN_T = 6;                        // the pg table (plan.tl's counters are table 1)
const PN_NB = 4096;                    // a node's bytes (witness.tl WT_ENCN is 1,300)
const PN_SMAX = 1024;                  // the flush walk's stack
const PN_BAD = 18446744073709551615;
const PN_TROOM = 512;                  // table entries left to the planner's proofs
const PN_DROOM = 524288;               // and table bytes

var pn_nb: [u8; 4096];                 // the node being read (PN_NB)
var pn_vb: [u8; 4096];                 // a row read from SQLite
var pn_h: [u8; 32];                    // the hash being looked up
var pn_root: [u8; 32];                 // the walk's state root
var pn_sr: [u8; 32];                   // an account's storage root
var pn_key: [u8; 64];                  // the walk's key, 64 nibbles
var pn_tid: [u8; 32];                  // the trie of the walk or the row (zeros: accounts)
var pn_path: [u8; 64];                 // the row's path, a nibble a byte
var pn_rk: [u8; 72];                   // a row key
var pn_t8: [u8; 8];
var pn_ck: [u64; 16384];               // per table slot: its hash's tag when SQLite holds it (WT_TCAP)
var pn_vis: [u64; 16384];              // per table slot: the flush that visited it
var pn_fgen: u64;                      // flushes so far

// counters, per window (pn_flush logs and clears them)
var pn_c_req: u64;                     // phase 2 requests seen
var pn_c_reqk: u64;                    // and kept
var pn_c_acct: u64;                    // accounts walked
var pn_c_accth: u64;                   // and resolved from the store
var pn_c_slot: u64;                    // slots walked
var pn_c_sloth: u64;                   // and resolved
var pn_c_get: u64;                     // pg_get of a row
var pn_c_geth: u64;                    // found with the hash asked for
var pn_c_getb: u64;                    // their bytes
var pn_c_stale: u64;                   // found holding another node
var pn_c_fresh: u64;                   // nodes the trie hashed, new to the table
var pn_c_full: u64;                    // a read or fresh node refused (table near full)
var pn_c_put: u64;                     // rows written
var pn_c_putb: u64;                    // their bytes (keys and values)
var pn_c_sover: u64;                   // flush stack overflows
var pn_c_tn: u64;                      // the table's entries before the flush
var pn_c_tdo: u64;                     // and bytes

// ---- RLP over pn_nb ----

var pn_ip: u64;                        // the item's payload offset
var pn_il: u64;                        // its length
var pn_ilist: u64;                     // 1 for a list

// The RLP item at pn_nb[o..e): its end, PN_BAD when it is malformed or
// runs past e (pn_ip, pn_il, pn_ilist set).
fn pn_item(o: u64, e: u64) -> u64 {
    if o >= e || e > PN_NB || o >= PN_NB {
        return PN_BAD;
    }
    let b = pn_nb[o];
    let ip = wadd(o, 1);
    let l = 0;
    let list = 0;
    if b < 0x80 {
        pn_ip = o;
        pn_il = 1;
        pn_ilist = 0;
        return ip;
    }
    let s = 0;
    if b >= 0xc0 {
        list = 1;
        s = b - 0xc0;
    } else {
        s = b - 0x80;
    }
    if s <= 55 {
        l = s;
    } else {
        let ll = s - 55;
        if ll > 3 {
            return PN_BAD;
        }
        let k = 0;
        while k < ll fuel 3 {
            let q = wadd(ip, k);
            if q >= e || q >= PN_NB {
                return PN_BAD;
            }
            l = wadd(wmul(l, 256), pn_nb[q]);
            k = k + 1;
        }
        ip = wadd(ip, ll);
    }
    if ip > e {
        return PN_BAD;
    }
    if l > e - ip {
        return PN_BAD;
    }
    pn_ip = ip;
    pn_il = l;
    pn_ilist = list;
    return wadd(ip, l);
}

// ---- the table and the store ----

// The tag of table slot s's hash (its first 8 bytes, never 0).
fn pn_tag(s: u64) -> u64 {
    if s >= WT_TCAP || wt_tkey[s] == 0 {
        return 0;
    }
    mem_copy(bufaddr(pn_t8), wt_mem(wt_tkey[s], 32), 8);
    return tf_le64(bufaddr(pn_t8)) | 1;
}

// Room in the table for one more node the store adds (the planner's
// proofs keep PN_TROOM entries and PN_DROOM bytes: wt_add halts when full).
@total fn pn_room() -> u64 {
    if wt_tn >= WT_THALF - PN_TROOM || wt_tdo >= WT_TDMAX - PN_DROOM {
        pn_c_full = wadd(pn_c_full, 1);
        return 0;
    }
    return 1;
}

// node/witness.tl's backing store asks by hash alone; rows are keyed by
// path, so the walks below read them ahead (pn_proofs) and this finds none.
@total @span(h32, 32) fn wt_fault(h32: u64) -> u64 {
    return 0;
}

// Every node the trie hashes (node/witness.tl wt_ref_d, wt_root): into the
// table, so the window's later blocks and the flush find it.
@span(p, cap, h32, 32) fn wt_fresh(p: u64, cap: u64, n: u64, h32: u64) -> u64 {
    if n == 0 || n > cap || n > PN_NB {
        return 0;
    }
    let s = wt_slot(h32);
    if s < WT_TCAP && wt_tkey[s] != 0 {
        return 0;
    }
    if pn_room() == 0 {
        return 0;
    }
    pn_c_fresh = wadd(pn_c_fresh, 1);
    wt_add(p, n);
    return 0;
}

// The row key of trie pn_tid's path pn_path[0..pl) into pn_rk: its length.
fn pn_rkey(pl: u64) -> u64 {
    mem_copy(bufaddr(pn_rk), bufaddr(pn_tid), 32);
    let l = pl;
    if l > 64 {
        l = 64;
    }
    pn_rk[32] = l;
    let nb = (l + 1) / 2;
    let i = 0;
    while i < nb && i < 32 fuel 32 {
        let a = pn_path[2 * i] & 15;
        let b = 0;
        if 2 * i + 1 < l {
            b = pn_path[2 * i + 1] & 15;
        }
        pn_rk[33 + i] = (a << 4) | b;
        i = i + 1;
    }
    return 33 + nb;
}

// The node of hash pn_h at trie pn_tid's path pn_path[0..pl) in the table
// (from its row when the table lacks it): its slot, or WT_TCAP.
fn pn_have(pl: u64) -> u64 {
    let s = wt_slot(bufaddr(pn_h));
    if s >= WT_TCAP {
        return WT_TCAP;
    }
    if wt_tkey[s] != 0 {
        return s;
    }
    if pn_room() == 0 {
        return WT_TCAP;
    }
    let kl = pn_rkey(pl);
    if kl > 72 {
        return WT_TCAP;
    }
    pn_c_get = wadd(pn_c_get, 1);
    let n = pg_get(PN_T, bufaddr(pn_rk), kl, bufaddr(pn_vb), PN_NB);
    if n == TF_NONE || n == 0 || n > PN_NB {
        return WT_TCAP;
    }
    wt_add(bufaddr(pn_vb), n);
    s = wt_slot(bufaddr(pn_h));
    if s >= WT_TCAP || wt_tkey[s] == 0 {
        // the row holds another node now
        pn_c_stale = wadd(pn_c_stale, 1);
        return WT_TCAP;
    }
    pn_c_geth = wadd(pn_c_geth, 1);
    pn_c_getb = wadd(pn_c_getb, n);
    pn_ck[s] = pn_tag(s);
    return s;
}

// pn_have, and the node's bytes into pn_nb: their length, or TF_NONE.
fn pn_load(pl: u64) -> u64 {
    let s = pn_have(pl);
    if s >= WT_TCAP {
        return TF_NONE;
    }
    let n = wt_tlen[s];
    if n == 0 || n > PN_NB {
        return TF_NONE;
    }
    mem_copy(bufaddr(pn_nb), wt_mem(wt_tval[s], n), n);
    return n;
}

// ---- the walk ----

var pn_vo: u64;                        // a found leaf's value in pn_nb
var pn_vl: u64;

// Nibble k of the HP-encoded path at pn_nb[i0..i0 + l0) (flag f).
@pre(k < 64 && f < 4) fn pn_hpnib(i0: u64, f: u64, k: u64) -> u64 {
    let j = k + 2 - (f & 1);
    let q = wadd(i0, j / 2);
    if q >= PN_NB {
        return 16;
    }
    let b = pn_nb[q];
    if j % 2 == 0 {
        return b >> 4;
    }
    return b & 15;
}

// The branch in pn_nb whose children run from p to pe: when it has two,
// the one other than nib into the table (at path pn_path[0..pos) and its
// nibble), the node deleting under nib would collapse onto.
fn pn_sib(p: u64, pe: u64, nib: u64, pos: u64) -> u64 {
    if pos >= 64 {
        return 0;
    }
    let q = p;
    let c = 0;
    let kids = 0;
    let other = 16;
    let oo = 0;
    while c < 16 fuel 16 {
        let qe = pn_item(q, pe);
        if qe == PN_BAD {
            return 0;
        }
        if pn_ilist == 1 || pn_il > 0 {
            kids = kids + 1;
            if c != nib {
                other = c;
                oo = q;
            }
        }
        q = qe;
        c = c + 1;
    }
    if kids != 2 || other >= 16 {
        return 0;
    }
    if pn_item(oo, pe) == PN_BAD || pn_ilist == 1 || pn_il != 32 || pn_ip > PN_NB - 32 {
        return 0;
    }
    mem_copy(bufaddr(pn_h), wadd(bufaddr(pn_nb), pn_ip), 32);
    let keep = pn_path[pos];
    pn_path[pos] = other;
    pn_have(pos + 1);
    pn_path[pos] = keep;
    return 0;
}

// The key pn_key from trie pn_tid of root r32: 1 a leaf (its value at
// pn_vo, pn_vl in pn_nb), 2 absent, 0 a node on the path neither in the
// table nor in the store.
@span(r32, 32) fn pn_walk(r32: u64) -> u64 {
    if mem_eq(r32, wt_emptyp(), 32) == 1 {
        return 2;
    }
    mem_copy(bufaddr(pn_path), bufaddr(pn_key), 64);
    mem_copy(bufaddr(pn_h), r32, 32);
    let n = pn_load(0);
    if n == TF_NONE {
        return 0;
    }
    let o = 0;
    let e = n;
    let pos = 0;
    let it = 0;
    while it < 160 fuel 160 {
        it = it + 1;
        let le = pn_item(o, e);
        if le == PN_BAD || pn_ilist == 0 {
            return 0;
        }
        let p = pn_ip;
        let pe = wadd(pn_ip, pn_il);
        let e1 = pn_item(p, pe);
        if e1 == PN_BAD {
            return 0;
        }
        let i0 = pn_ip;
        let l0 = pn_il;
        let s0 = pn_ilist;
        let e2 = pn_item(e1, pe);
        if e2 == PN_BAD {
            return 0;
        }
        // the child: [co, ce) with its payload (pn_ip, pn_il, pn_ilist)
        let co = e1;
        let ce = e2;
        if e2 == pe {
            // a leaf or an extension: its path is item 0
            if s0 == 1 || l0 == 0 || l0 > 33 || i0 >= PN_NB {
                return 0;
            }
            let f = pn_nb[i0] >> 4;
            if f > 3 {
                return 0;
            }
            let pl = wadd(wmul(2, wsub(l0, 1)), f & 1);
            if pl > 64 {
                return 0;
            }
            let k = 0;
            while k < pl && k < 64 fuel 64 {
                let q = wadd(pos, k);
                if q >= 64 {
                    return 2;
                }
                if pn_key[q] != pn_hpnib(i0, f, k) {
                    return 2;
                }
                k = k + 1;
            }
            pos = wadd(pos, pl);
            if f >= 2 {
                if pos != 64 {
                    return 2;
                }
                pn_vo = pn_ip;
                pn_vl = pn_il;
                return 1;
            }
        } else {
            // a branch: the child at the key's next nibble
            if pos >= 64 {
                return 0;
            }
            let nib = pn_key[pos];
            let q = p;
            let c = 0;
            while c < nib && c < 16 fuel 16 {
                q = pn_item(q, pe);
                if q == PN_BAD {
                    return 0;
                }
                c = c + 1;
            }
            co = q;
            ce = pn_item(q, pe);
            if ce == PN_BAD {
                return 0;
            }
            let cl = pn_il;
            let clist = pn_ilist;
            let cip = pn_ip;
            if clist == 1 || cl > 0 {
                pn_sib(p, pe, nib, pos);
            }
            pn_il = cl;
            pn_ilist = clist;
            pn_ip = cip;
            pos = wadd(pos, 1);
        }
        if pn_ilist == 1 {
            // an embedded node
            o = co;
            e = ce;
            continue;
        }
        if pn_il == 0 {
            return 2;
        }
        if pn_il != 32 || pn_ip > PN_NB - 32 || pos > 64 {
            return 0;
        }
        mem_copy(bufaddr(pn_h), wadd(bufaddr(pn_nb), pn_ip), 32);
        n = pn_load(pos);
        if n == TF_NONE {
            return 0;
        }
        o = 0;
        e = n;
    }
    return 0;
}

// The storage root of the account leaf value pn_nb[pn_vo .. + pn_vl) into
// pn_sr: 1, or 0 when it does not decode.
fn pn_sroot() -> u64 {
    let e = wadd(pn_vo, pn_vl);
    if e > PN_NB {
        return 0;
    }
    if pn_item(pn_vo, e) == PN_BAD || pn_ilist == 0 {
        return 0;
    }
    let pe = wadd(pn_ip, pn_il);
    let q = pn_item(pn_ip, pe);
    if q == PN_BAD {
        return 0;
    }
    q = pn_item(q, pe);
    if q == PN_BAD {
        return 0;
    }
    if pn_item(q, pe) == PN_BAD || pn_ilist == 1 || pn_il != 32 || pn_ip > PN_NB - 32 {
        return 0;
    }
    mem_copy(bufaddr(pn_sr), wadd(bufaddr(pn_nb), pn_ip), 32);
    return 1;
}

// ---- phase 2: proofs only for what the store lacks ----

var pn_z32: [u8; 32];

// Request i (at its block's parent): 1 when it still needs a proof (its
// slots cut to those the store lacks), 0 when the store holds it all.
fn pn_req(i: u64) -> u64 {
    if i >= DQ_QMAX {
        return 1;
    }
    pn_c_acct = wadd(pn_c_acct, 1);
    mem_copy(bufaddr(pn_tid), bufaddr(pn_z32), 32);
    wt_hkey(dq_qap(i), 20, bufaddr(pn_key));
    let r = pn_walk(bufaddr(pn_root));
    if r == 0 {
        return 1;
    }
    pn_c_accth = wadd(pn_c_accth, 1);
    let n = dq_qsn[i];
    pn_c_slot = wadd(pn_c_slot, n);
    if r == 2 {
        // absent: no storage either
        pn_c_sloth = wadd(pn_c_sloth, n);
        return 0;
    }
    if pn_sroot() == 0 {
        return 1;
    }
    keccak256(dq_qap(i), 20, bufaddr(pn_tid));
    let s0 = dq_qs0[i];
    let k = 0;
    let t = 0;
    while t < n && t < DQ_QSMAX fuel DQ_QSMAX {
        let q = wadd(s0, t);
        if q >= DQ_QSMAX {
            break;
        }
        wt_hkey(dq_qsp(q), 32, bufaddr(pn_key));
        let r2 = pn_walk(bufaddr(pn_sr));
        if r2 == 0 {
            let w = wadd(s0, k);
            if w < DQ_QSMAX && w != q {
                mem_copy(dq_qsp(w), dq_qsp(q), 32);
            }
            k = wadd(k, 1);
        } else {
            pn_c_sloth = wadd(pn_c_sloth, 1);
        }
        t = t + 1;
    }
    dq_qsn[i] = k;
    if k == 0 {
        return 0;
    }
    return 1;
}

@pre(w < DQ_QMAX && i < DQ_QMAX) fn pn_move(w: u64, i: u64) -> u64 {
    dq_qb[w] = dq_qb[i];
    dq_qat[w] = dq_qat[i];
    mem_copy(dq_qap(w), dq_qap(i), 20);
    dq_qs0[w] = dq_qs0[i];
    dq_qsn[w] = dq_qsn[i];
    dq_qneed[w] = dq_qneed[i];
    return 0;
}

// plan.tl's hook: phase 2's requests [lo, dq_qn), walked from the
// window's parent state root; those the store answers dropped. The root's
// node goes into the table first, for the dry run of a block with none.
fn pn_proofs(lo: u64) -> u64 {
    if dq_wn == 0 {
        return 0;
    }
    ws_init();
    mem_copy(bufaddr(pn_root), dq_hp(0, 2), 32);
    mem_copy(bufaddr(pn_tid), bufaddr(pn_z32), 32);
    mem_copy(bufaddr(pn_h), bufaddr(pn_root), 32);
    pn_have(0);
    let w = lo;
    let i = lo;
    while i < dq_qn && i < DQ_QMAX fuel DQ_QMAX {
        pn_c_req = wadd(pn_c_req, 1);
        let keep = 1;
        if dq_qat[i] == 0 && dq_qneed[i] == 0 {
            keep = pn_req(i);
        }
        if keep == 1 {
            if w < i && w < DQ_QMAX {
                pn_move(w, i);
            }
            w = wadd(w, 1);
        }
        i = i + 1;
    }
    if w < dq_qn {
        dq_qn = w;
    }
    pn_c_reqk = wadd(pn_c_reqk, wsub(w, lo));
    return 0;
}

// ---- the window's writes ----

@capacity(PN_SMAX, drop) var pn_sp: u64;   // the stack's height (a push past it is dropped: a lost write)
var pn_st: [u8; 32768];                // per entry: the node's hash (PN_SMAX x 32)
var pn_stt: [u8; 32768];               // its trie
var pn_stp: [u8; 65536];               // its path, a nibble a byte (PN_SMAX x 64)
var pn_stl: [u64; 1024];               // the path's length
var pn_sa: [u8; 1024];                 // 1: the account trie's (its leaves name storage roots)
var pn_cp: [u8; 64];                   // a child's path being built
var pn_ct: [u8; 32];                   // a storage trie's id being built

// A node to visit: hash h32, trie t32, path pn_cp[0..pl).
@span(h32, 32, t32, 32) fn pn_push(h32: u64, t32: u64, pl: u64, acct: u64) -> u64 {
    if pn_sp >= PN_SMAX || pl > 64 {
        pn_c_sover = wadd(pn_c_sover, 1);
        return 0;
    }
    let k = pn_sp;
    mem_copy(wadd(bufaddr(pn_st), 32 * k), h32, 32);
    mem_copy(wadd(bufaddr(pn_stt), 32 * k), t32, 32);
    mem_copy(wadd(bufaddr(pn_stp), 64 * k), bufaddr(pn_cp), 64);
    pn_stl[k] = pl;
    pn_sa[k] = acct & 1;
    pn_sp = k + 1;
    return 0;
}

// The children of the node in pn_nb[0..n), at trie pn_tid's path
// pn_path[0..pl), onto the stack (acct: the account trie's, whose leaves
// name storage roots).
fn pn_kids(n: u64, pl: u64, acct: u64) -> u64 {
    if pl > 64 || pn_item(0, n) == PN_BAD || pn_ilist == 0 {
        return 0;
    }
    let p = pn_ip;
    let pe = wadd(pn_ip, pn_il);
    let e1 = pn_item(p, pe);
    if e1 == PN_BAD {
        return 0;
    }
    let i0 = pn_ip;
    let l0 = pn_il;
    let e2 = pn_item(e1, pe);
    if e2 == PN_BAD {
        return 0;
    }
    mem_copy(bufaddr(pn_cp), bufaddr(pn_path), 64);
    if e2 == pe {
        if l0 == 0 || l0 > 33 || i0 >= PN_NB {
            return 0;
        }
        let f = pn_nb[i0] >> 4;
        if f > 3 {
            return 0;
        }
        let xl = wadd(wmul(2, wsub(l0, 1)), f & 1);
        if xl > 64 - pl {
            return 0;
        }
        let k = 0;
        while k < xl && k < 64 fuel 64 {
            let q = pl + k;
            if q < 64 {
                pn_cp[q] = pn_hpnib(i0, f, k);
            }
            k = k + 1;
        }
        if f >= 2 {
            // a leaf: an account's storage root, a trie keyed by the leaf's path
            if acct == 1 && pl + xl == 64 {
                pn_vo = pn_ip;
                pn_vl = pn_il;
                if pn_sroot() == 1 && mem_eq(bufaddr(pn_sr), wt_emptyp(), 32) == 0 {
                    let b = 0;
                    while b < 32 fuel 32 {
                        pn_ct[b] = ((pn_cp[2 * b] & 15) << 4) | (pn_cp[2 * b + 1] & 15);
                        b = b + 1;
                    }
                    pn_push(bufaddr(pn_sr), bufaddr(pn_ct), 0, 0);
                }
            }
            return 0;
        }
        if pn_ilist == 0 && pn_il == 32 && pn_ip <= PN_NB - 32 {
            mem_copy(bufaddr(pn_h), wadd(bufaddr(pn_nb), pn_ip), 32);
            pn_push(bufaddr(pn_h), bufaddr(pn_tid), pl + xl, acct);
        }
        return 0;
    }
    // a branch's 16 children (embedded ones are under 32 bytes: no hashed child)
    if pl >= 64 {
        return 0;
    }
    let q = p;
    let c = 0;
    while c < 16 fuel 16 {
        let qe = pn_item(q, pe);
        if qe == PN_BAD {
            return 0;
        }
        if pn_ilist == 0 && pn_il == 32 && pn_ip <= PN_NB - 32 {
            mem_copy(bufaddr(pn_h), wadd(bufaddr(pn_nb), pn_ip), 32);
            pn_cp[pl] = c;
            pn_push(bufaddr(pn_h), bufaddr(pn_tid), pl + 1, acct);
        }
        q = qe;
        c = c + 1;
    }
    return 0;
}

// plan.tl's hook, before dq_save's pg_sync: every node of the window's
// last state root that the table holds, walked; those SQLite does not
// hold yet written at their paths (one row each).
fn pn_flush() -> u64 {
    pn_c_tn = wt_tn;
    pn_c_tdo = wt_tdo;
    if dq_wn > 0 && dq_wn <= DQ_WMAX {
        pn_fgen = wadd(pn_fgen, 1);
        pn_sp = 0;
        pn_push(dq_hp(dq_wn - 1, 1), bufaddr(pn_z32), 0, 1);
        let it = 0;
        while pn_sp > 0 && it < 1048576 fuel 1048576 {
            it = it + 1;
            let k = pn_sp - 1;
            pn_sp = k;
            let acct = pn_sa[k];
            let pl = pn_stl[k];
            mem_copy(bufaddr(pn_h), wadd(bufaddr(pn_st), 32 * k), 32);
            mem_copy(bufaddr(pn_tid), wadd(bufaddr(pn_stt), 32 * k), 32);
            mem_copy(bufaddr(pn_path), wadd(bufaddr(pn_stp), 64 * k), 64);
            let s = wt_slot(bufaddr(pn_h));
            if s >= WT_TCAP || wt_tkey[s] == 0 || pn_vis[s] == pn_fgen || pl > 64 {
                continue;
            }
            pn_vis[s] = pn_fgen;
            let n = wt_tlen[s];
            if n == 0 || n > PN_NB {
                continue;
            }
            mem_copy(bufaddr(pn_nb), wt_mem(wt_tval[s], n), n);
            let tg = pn_tag(s);
            if pn_ck[s] != tg {
                let kl = pn_rkey(pl);
                if kl <= 72 {
                    pg_put(PN_T, bufaddr(pn_rk), kl, bufaddr(pn_nb), n);
                    pn_ck[s] = tg;
                    pn_c_put = wadd(pn_c_put, 1);
                    pn_c_putb = wadd(pn_c_putb, wadd(n, kl));
                }
            }
            pn_kids(n, pl, acct);
        }
    }
    pn_log();
    return 0;
}

// ---- the window's counters as a log line ----

var pn_lb: [u8; 512];
@range(512) var pn_ln: u64;
var pn_dd: [u8; 20];

@total fn pn_lc(c: u64) -> u64 {
    if pn_ln < 512 {
        pn_lb[pn_ln] = c & 255;
        pn_ln = pn_ln + 1;
    }
    return 0;
}

@total fn pn_ld(v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        pn_dd[19 - n] = '0' + x % 10;
        n = n + 1;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    let j = 20 - n;
    while j < 20 fuel 20 {
        pn_lc(pn_dd[j]);
        j = j + 1;
    }
    return 0;
}

// "pn" then key=value pairs: w (blocks), req/reqk (phase 2 requests seen,
// kept), acct/accth, slot/sloth (walked, resolved from the store),
// get/geth/getb/stale (rows read, found with the hash asked for, their
// bytes, found holding another node), fresh, full, put/putb (rows written,
// their key and value bytes), sover, tn/tdo (the witness table's entries and bytes).
fn pn_log() -> u64 {
    pn_ln = 0;
    pn_lc('p');
    pn_lc('n');
    pn_kv('w', 0, dq_wn);
    pn_kv('r', 0, pn_c_req);
    pn_kv('k', 0, pn_c_reqk);
    pn_kv('a', 0, pn_c_acct);
    pn_kv('A', 0, pn_c_accth);
    pn_kv('s', 0, pn_c_slot);
    pn_kv('S', 0, pn_c_sloth);
    pn_kv('g', 0, pn_c_get);
    pn_kv('G', 0, pn_c_geth);
    pn_kv('b', 0, pn_c_getb);
    pn_kv('x', 0, pn_c_stale);
    pn_kv('f', 0, pn_c_fresh);
    pn_kv('F', 0, pn_c_full);
    pn_kv('p', 0, pn_c_put);
    pn_kv('P', 0, pn_c_putb);
    pn_kv('o', 0, pn_c_sover);
    pn_kv('t', 0, pn_c_tn);
    pn_kv('T', 0, pn_c_tdo);
    tf_log(bufaddr(pn_lb), pn_ln);
    pn_c_req = 0;
    pn_c_reqk = 0;
    pn_c_acct = 0;
    pn_c_accth = 0;
    pn_c_slot = 0;
    pn_c_sloth = 0;
    pn_c_get = 0;
    pn_c_geth = 0;
    pn_c_getb = 0;
    pn_c_stale = 0;
    pn_c_fresh = 0;
    pn_c_full = 0;
    pn_c_put = 0;
    pn_c_putb = 0;
    pn_c_sover = 0;
    return 0;
}

@total fn pn_kv(k: u64, unused: u64, v: u64) -> u64 {
    pn_lc(' ');
    pn_lc(k);
    pn_lc('=');
    return pn_ld(v);
}
