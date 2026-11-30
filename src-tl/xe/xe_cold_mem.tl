// xe_cold_mem.tl: xe's cold tier over the node's state backend
// (bk_state_*: store/state.tl in memory, node/state_full.tl's tables, or
// any backend that defines the same names), prefix xc_. The cold/general
// tier's seam (docs/engine/xe_state_iface.md "The cold tier"): disk3's xe
// backend defines the same xc_ names over v3_rt and datadir v2; this stub
// keeps no versions and holds the tip only, which is enough for the
// differential tests and for a node that never switches forks.
//
//   xc_fill(o, kid, k, out32) the committed value of kid's key (owner only):
//                             a slot's word, or field k of an account (ABAL,
//                             ANONCE as a word, ACH, ACC; all zero, the code
//                             hash too, for an absent account); counted
//   xc_block(o, off, n)       apply block's range [off, off + n) of the
//                             write set to the backend (accounts as their
//                             ABAL, ANONCE, ACH group; DEL destroys)
//   xc_undo(o, off, n)        apply the range's old values, last entry
//                             first: the backend is back where it was
//                             before xc_block (a fork switch); a range
//                             with a DEL is refused (the removed storage
//                             is not in the write set)
//   xc_stat(i)                fills (0), entries applied (1), undone (2),
//                             refused (3: a malformed account group)
// Each returns IfRes.Ok, or the backend's IfRes.Unavailable / IfRes.Invalid.
// Roots and commits stay the caller's (state_root, the backend's commit).

@deterministic;

var xc_n: [u64; 4];
var xc_bal: [u8; 32];
var xc_ch: [u8; 32];

@total fn xc_count(i: u64, k: u64) -> u64 {
    if i < 4 {
        xc_n[i] = wadd(xc_n[i], k);
    }
    return 0;
}

@total fn xc_stat(i: u64) -> u64 {
    if i < 4 {
        return xc_n[i];
    }
    return 0;
}

// v as a big-endian word at p, and back (the low 8 bytes; the rest must be 0).
@total @span(p, 32) fn xc_word(p: u64, v: u64) -> u64 {
    xs_zero32(p);
    let k = 0;
    while k < 8 fuel 8 {
        store8(p + 31 - k, (v >> (8 * k)) & 255);
        k = k + 1;
    }
    return 0;
}

@total @span(p, 32) fn xc_unword(p: u64) -> u64 {
    let v = 0;
    let k = 0;
    while k < 8 fuel 8 {
        v = (v << 8) | load8(p + 24 + k);
        k = k + 1;
    }
    return v;
}

@total @span(out32, 32) fn xc_fill(o: XsOwn, kid: u64, k: XsKind, out32: u64) -> u64 {
    xc_count(0, 1);
    if (k == XsKind.Slot) != (xk_kind(kid) == XsKind.Slot) {
        xs_zero32(out32);
        return IfRes.Invalid;
    }
    let a = xk_addr(kid);
    if k == XsKind.Slot {
        return bk_state_sload(a, xk_slot(kid), out32);
    }
    if k == XsKind.Acc {
        return bk_state_config_commitment(a, out32);
    }
    xs_zero32(out32);
    if k == XsKind.Del || bk_state_exists(a) == 0 {
        // an absent account: every field zero, the code hash too (not
        // keccak of empty code), which is how xc_put knows to remove it
        return IfRes.Ok;
    }
    let r = bk_state_account(a, bufaddr(xc_bal), bufaddr(xc_ch));
    if k == XsKind.ABal {
        xs_cp32(out32, bufaddr(xc_bal));
    } else if k == XsKind.ANonce {
        xc_word(out32, if_nonce);
    } else {
        xs_cp32(out32, bufaddr(xc_ch));
    }
    return r;
}

@total @span(p, 32) fn xc_z32(p: u64) -> u64 {
    if (load64(p) | load64(p + 8) | load64(p + 16) | load64(p + 24)) == 0 {
        return 1;
    }
    return 0;
}

// Ring entry i's value (old 0) or old value (old 1).
@total @span(return, 32) fn xc_vp(i: u64, old: u64) -> u64 {
    if old == 1 {
        return xw_oldp(i);
    }
    return xw_val(i);
}

// Write the value (old: 0, the entry's value; 1, its old value) of ring
// entry i, or of the account group at i (ABAL, ANONCE, ACH of one kid),
// to the backend. The entries it took (3 for a group), 0 when refused.
@refines(xck_ref, xck_abs) @total fn xc_put(i: u64, old: u64) -> u64 {
    let kid = xw_kid(i);
    let k = xw_kind(i);
    let v = xc_vp(i, old);
    let a = xk_addr(kid);
    if k == XsKind.Slot {
        if bk_state_sstore(a, xk_slot(kid), v) != IfRes.Ok {
            return 0;
        }
        return 1;
    }
    if k == XsKind.Acc {
        // right after its group (docs/engine/state_iface.md section 3): when
        // the group leaves the account absent (ACH zero), the ACC carries
        // the old commitment for an undo and applies nothing (a commitment
        // write would re-create the account as an empty leaf)
        let p = wsub(i, 1);
        if xw_kind(p) == XsKind.ACh && xw_kid(p) == kid && xc_z32(xc_vp(p, old)) == 1 {
            return 1;
        }
        if bk_state_set_config_commitment(a, v) != IfRes.Ok {
            return 0;
        }
        return 1;
    }
    if k == XsKind.Del {
        if old == 1 {
            // a removed account's storage is not in the write set: only
            // the cold tier's own versions bring it back
            return 0;
        }
        if bk_state_destroy(a) != IfRes.Ok {
            return 0;
        }
        return 1;
    }
    if k != XsKind.ABal || xw_kid(wadd(i, 1)) != kid || xw_kind(wadd(i, 1)) != XsKind.ANonce || xw_kid(wadd(i, 2)) != kid || xw_kind(wadd(i, 2)) != XsKind.ACh {
        return 0;
    }
    let pn = xc_vp(wadd(i, 1), old);
    let pc = xc_vp(wadd(i, 2), old);
    if load64(pc) == 0 && load64(pc + 8) == 0 && load64(pc + 16) == 0 && load64(pc + 24) == 0 {
        // a zero code hash: the account is absent (an undone creation)
        if bk_state_destroy(a) != IfRes.Ok {
            return 0;
        }
        return 3;
    }
    if bk_state_set_account(a, xc_unword(pn), v, pc) != IfRes.Ok {
        return 0;
    }
    return 3;
}

@refines(xck_ref, xck_abs) @total fn xc_block(o: XsOwn, off: Off, n: Len) -> u64 {
    let i = 0;
    let g = 0;
    while i < n && g < 268435456 fuel 268435456 {
        g = g + 1;
        let t = xc_put(wadd(off, i), 0);
        if t == 0 {
            xc_count(3, 1);
            return IfRes.Invalid;
        }
        i = wadd(i, t);
    }
    xc_count(1, n);
    return IfRes.Ok;
}

// The range's old values, groups whole, from the last entry back.
@refines(xck_ref, xck_abs) @total fn xc_undo(o: XsOwn, off: Off, n: Len) -> u64 {
    let j = n;
    let g = 0;
    while j > 0 && g < 268435456 fuel 268435456 {
        g = g + 1;
        let i = j - 1;
        let t = 1;
        // an ACC right after its group: the group's old values first (they
        // bring the account back), then the old commitment on it
        if i >= 3 && xw_kind(wadd(off, i)) == XsKind.Acc && xw_kind(wadd(off, i - 1)) == XsKind.ACh && xw_kind(wadd(off, i - 2)) == XsKind.ANonce && xw_kind(wadd(off, i - 3)) == XsKind.ABal && xw_kid(wadd(off, i - 1)) == xw_kid(wadd(off, i)) {
            if xc_put(wadd(off, i - 3), 1) != 3 || xc_put(wadd(off, i), 1) != 1 {
                xc_count(3, 1);
                return IfRes.Invalid;
            }
            j = i - 3;
            continue;
        }
        // the last entry of an account group: undo the group from its ABAL
        if i >= 2 && xw_kind(wadd(off, i)) == XsKind.ACh && xw_kind(wadd(off, i - 1)) == XsKind.ANonce && xw_kind(wadd(off, i - 2)) == XsKind.ABal {
            i = i - 2;
            t = 3;
        }
        if xc_put(wadd(off, i), 1) != t {
            xc_count(3, 1);
            return IfRes.Invalid;
        }
        j = i;
    }
    xc_count(2, n);
    return IfRes.Ok;
}
