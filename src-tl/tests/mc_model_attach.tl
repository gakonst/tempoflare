// A MODEL, not the real code: disk2's attach of a waiting layer's rooted
// accounts (store/v2_wal.tl v2_keep_attach) and the split mempool process's
// read of an account (store/v2_delta.tl v2l_acct), retired with disk2 in
// ffafbadb, for the model checker (src-tl/tests/mc.tl; harness
// src-tl/tests/mc_attach.tl). Copied from git history as close to verbatim
// as a standalone file allows:
//
//   5581bb9b:src-tl/store/v2_wal.tl     v2_keep_attach 1661-1690 (the new
//       place: bump, copy) and 1716-1738 (the rooted fields, the flip);
//       v2k_canary 4 is the fix's own canary 42: in place, as before it
//   5581bb9b^:src-tl/store/v2_wal.tl    v2k_lae 1587-1604
//   5581bb9b^:src-tl/store/v2.tl        v2_sa_ar 2775-2797
//   5581bb9b^:src-tl/store/v2_delta.tl  v2l_ae 458-463, v2l_bump 616-645,
//       v2l_acct 858-870, v2lu_afind 1850-1868, v2lu_ae 1618-1620
//
// What the model changes, and why:
// - An account entry (V2L_AE = 224 bytes) keeps its real offsets but only
//   the words the attach writes or the reader needs: the hashed key @0 (its
//   first 8 bytes stand for the 32), nonce @32, balance @40, flags byte @72,
//   storage root @112, address @176 and the present word @216. pf_zero and
//   the 32-byte copies are word stores at those offsets; rlp_copy_from of a
//   whole entry copies those words (with @216).
// - One layer (l 0), its table entry's words 32 (the entries' offset) and
//   72 (the arena's high-water mark); the union (v2lu) is that layer's
//   entries, reference i for entry i.
// - The export a sealer made (w, V2K_AE entries) is the rooted fields per
//   account in the model's own array (mdl_x*); the summaries and the
//   layer's root (v2_lv_put, the copy @96) are left out.

const V2L_TE = 128;
const V2L_AE = 224;
const PF_AR = 208;
const V2_NONE = 18446744073709551615;
const V2_SACAP = 8;

var v2l_ar: u64;                   // the layer arena (shared with the reader)
var v2l_tab: u64;                  // the layer table (shared)
var v2l_hw: u64;                   // the arena's write position (the writer's)
var v2l_lo: u64;
var v2l_arb: u64;                  // the arena's size
var v2k_canary: u64;               // 4: in place (5581bb9b's canary 42, the old attach)
var v2k_refused: u64;
var v2k_flips: u64;
var v2k_tsa: [u8; 256];            // a staged account rebuilt for a layer entry (v2_sa_ar)
var v2_rec: [u8; 256];             // the reader's copy (store/v2.tl's v2_rec)
var mdl_na: u64;                   // the layer's accounts
var mdl_xn: [u64; 8];              // the export's nonce, balance, storage root per account
var mdl_xb: [u64; 8];
var mdl_xr: [u64; 8];
var mdl_xk: [u64; 8];              // and its hashed key

@trusted("model: the table entry of layer l (one layer)") fn v2l_tp(l: u64) -> u64 {
    return v2l_tab;
}

@trusted("model: n bytes at offset off of the arena, bounds checked") fn v2l_at(off: u64, n: u64) -> u64 {
    if v2l_ar == 0 || off > v2l_arb || n > v2l_arb - off {
        exit(89);
    }
    return v2l_ar + off;
}

@trusted("model: 5581bb9b^:src-tl/store/v2_delta.tl v2l_na") fn v2l_na(l: u64) -> u64 {
    return mdl_na;
}

// Account entry i of layer l.
@trusted("model: 5581bb9b^:src-tl/store/v2_delta.tl v2l_ae") fn v2l_ae(l: u64, i: u64) -> u64 {
    if i >= 268435456 {
        exit(89);
    }
    return v2l_at(wadd(load64(v2l_tp(l) + 32), wmul(i, V2L_AE)), V2L_AE);
}

// A bump of n bytes (8-aligned) in the arena: its offset, or V2_NONE when
// the arena is full.
@trusted("model: 5581bb9b^:src-tl/store/v2_delta.tl v2l_bump") fn v2l_bump(n: u64) -> u64 {
    if n > v2l_arb {
        return V2_NONE;
    }
    let m = (n + 7) / 8 * 8;
    if v2l_hw > v2l_arb || v2l_lo > v2l_arb {
        return V2_NONE;
    }
    if v2l_hw >= v2l_lo {
        if m <= v2l_arb - v2l_hw {
            let o = v2l_hw;
            v2l_hw = o + m;
            return o;
        }
        // wrap: the ring's start, below its oldest retained byte
        if m < v2l_lo {
            v2l_hw = m;
            return 0;
        }
        return V2_NONE;
    }
    if m < v2l_lo - v2l_hw {
        let o = v2l_hw;
        v2l_hw = o + m;
        return o;
    }
    return V2_NONE;
}

@trusted("model: 5581bb9b:src-tl/store/v2_delta.tl v2l_hw_now") fn v2l_hw_now() -> u64 {
    return v2l_hw;
}

// The oldest view a reader pins: the split mempool process pins one.
@trusted("model: store/v2_delta.tl v2l_minpin, a reader pinning layer 0") fn v2l_minpin() -> u64 {
    return 0;
}

@trusted("model") fn v2k_refuse(r: u64) -> u64 {
    v2k_refused = wadd(v2k_refused, 1);
    return 0;
}

// 0 if a < b, 1 equal, 2 greater (pf_cmp of 32-byte keys, here their word).
@trusted("model: pf_cmp over the key's word") fn mdl_cmp(a: u64, b: u64) -> u64 {
    if a < b {
        return 0;
    }
    if a == b {
        return 1;
    }
    return 2;
}

// The entry of hashed key hk in layer l, or V2_NONE.
@trusted("model: 5581bb9b^:src-tl/store/v2_wal.tl v2k_lae") fn v2k_lae(l: u64, hk: u64) -> u64 {
    let lo = 0;
    let hi = v2l_na(l);
    let it = 0;
    while lo < hi && it < 64 fuel 64 {
        it = it + 1;
        let mid = wadd(lo, wsub(hi, lo) / 2);
        let c = mdl_cmp(load64(v2l_ae(l, mid)), hk);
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

// Staged account a as a PF_AR record at ar (its fields, storage root and
// address; fl as v2 stores them).
@trusted("model: 5581bb9b^:src-tl/store/v2.tl v2_sa_ar, the modelled words") fn v2_sa_ar(a: u64, ar: u64) -> u64 {
    // pf_zero(ar, PF_AR)
    store64(ar, 0);
    store64(ar + 32, 0);
    store64(ar + 40, 0);
    store64(ar + 72, 0);
    store64(ar + 112, 0);
    store64(ar + 176, 0);
    store64(ar, load64(a + 32));
    store64(ar + 32, load64(a + 72));
    store64(ar + 40, load64(a + 80));
    let fl = 8;
    if load64(a + 176) != 0 {
        fl = fl | 2;
        store64(ar + 112, load64(a + 176));
    }
    store8(ar + 72, fl);
    store64(ar + 176, load64(a));
    return 0;
}

// The waiting layer l's accounts given their rooted fields (the attach of
// a sealer's export): 0, or 9 refused.
@trusted("model: 5581bb9b:src-tl/store/v2_wal.tl v2_keep_attach's entries") fn v2_keep_attach(l: u64) -> u64 {
    let na = mdl_na;
    // the rooted account entries go to a new place in the layer arena
    // (after the layer's own bytes, so the ring keeps them as long as it
    // keeps the layer), the old ones copied there first; the layer then
    // names it with one aligned 8-byte store (below), after every byte of
    // the new entries (x86 keeps stores in order), so a forked reader
    // reading the layer meanwhile sees an old entry whole or a new one
    // whole. With no room and no reader pinning a view, in place; with
    // readers, refused
    let aold = load64(v2l_tp(l) + 32);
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
            let d = v2l_at(wadd(anew, wmul(c, V2L_AE)), V2L_AE);
            let s = v2l_at(wadd(aold, wmul(c, V2L_AE)), V2L_AE);
            store64(d, load64(s));
            store64(d + 32, load64(s + 32));
            store64(d + 40, load64(s + 40));
            store64(d + 72, load64(s + 72));
            store64(d + 112, load64(s + 112));
            store64(d + 176, load64(s + 176));
            store64(d + 216, load64(s + 216));
            c = c + 1;
        }
    }
    // the layer's accounts with their rooted fields
    let ts = bufaddr(v2k_tsa);
    let q = 0;
    while q < na && q < V2_SACAP fuel V2_SACAP {
        let li = v2k_lae(l, mdl_xk[q]);
        if li == V2_NONE {
            exit(90);
        }
        let ae = v2l_at(wadd(anew, wmul(li, V2L_AE)), V2L_AE);
        // pf_zero(ts, 256); the address, the export's key and fields
        let z = 0;
        while z < 32 fuel 32 {
            store64(ts + 8 * z, 0);
            z = z + 1;
        }
        store64(ts, load64(ae + 176));
        store64(ts + 32, mdl_xk[q]);
        store64(ts + 72, mdl_xn[q]);
        store64(ts + 80, mdl_xb[q]);
        store64(ts + 176, mdl_xr[q]);
        v2_sa_ar(ts, ae);
        q = q + 1;
    }
    if anew != aold {
        store64(v2l_tp(l) + 32, anew);
        store64(v2l_tp(l) + 72, v2l_hw_now());
        v2k_flips = wadd(v2k_flips, 1);
    }
    return 0;
}

// The union's account position of haddr hk, or V2_NONE.
@trusted("model: 5581bb9b^:src-tl/store/v2_delta.tl v2lu_afind, one layer") fn v2lu_afind(hk: u64) -> u64 {
    let lo = 0;
    let hi = mdl_na;
    let it = 0;
    while lo < hi && it < 64 fuel 64 {
        it = it + 1;
        let mid = wadd(lo, wsub(hi, lo) / 2);
        let c = mdl_cmp(load64(v2l_ae(0, mid)), hk);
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

// Haddr hk in the layers: 0 not there (the pages answer), 1 it exists
// (its PF_AR record in v2_rec), 2 deleted.
@trusted("model: 5581bb9b^:src-tl/store/v2_delta.tl v2l_acct, the modelled words") fn v2l_acct(hk: u64) -> u64 {
    let p = v2lu_afind(hk);
    if p == V2_NONE {
        return 0;
    }
    let e = v2l_ae(0, p);
    if load64(e + 216) == 0 {
        return 2;
    }
    // rlp_copy_from(bufaddr(v2_rec), 256, 0, e, V2L_AE, 0, PF_AR)
    let r = bufaddr(v2_rec);
    store64(r, load64(e));
    store64(r + 32, load64(e + 32));
    store64(r + 40, load64(e + 40));
    store64(r + 72, load64(e + 72));
    store64(r + 112, load64(e + 112));
    store64(r + 176, load64(e + 176));
    return 1;
}
