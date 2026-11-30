// xe_r3.tl: xe's leader feeds r3 from its write set, prefix xr3_
// (docs/engine/xe_state_iface.md "r3", docs/engine/r3.md "Write-set
// ranges"). Before r3_start, L attaches its write-set ring and key table to
// r3 (xr3_attach: r3_ws_attach of xe_st's shared regions, which xm_open
// mapped from xe_mem's plan before any fork, so r3's workers inherit them).
// Then each range of
// a block goes to r3 as
//   - its account kinds, in ring order, as r3's own records: XsKind.Del as
//     r3_delacct, an account group (ABAL, ANONCE, ACH of one kid, then ACC
//     when present) as r3_acct of its fields, or r3_delacct when ACH is zero
//     (the account is absent, as xe_cold_mem.tl's xc_put reads it);
//   - then one WSR record for the whole range (r3_wsr): every worker applies
//     the range's slot entries of its own nibbles in place, from the ring
//     and the key table (the nibble an entry carries at XS_W_NIB_SHIFT,
//     else the kid's low nibble: xe_st.tl's kid classes). No key is hashed
//     and no slot write is
//     copied on L.
// The account records go ahead of the WSR in every ring, so a DEL of an
// owner wipes its storage before any of the range's slot writes of that
// owner (xe's rule: an owner's DEL precedes its other entries in a block,
// and L's own entries open the block's range); the R3Err.NoAcct check (a
// storage write to an owner with no leaf and no r3_acct in the block)
// stays at r3's close. A block's slot entries may go out in pieces while
// it runs (xr3_part: the phase-A expiring-nonce slices), then the rest at
// its close (xr3_block); pieces go in ring order, none twice. L keeps a
// range, and the key-table rows its entries name, until r3_root of its
// block and xr3_done(range end) (every worker read past it), as well as
// the stager's commit, before xw_release and xk_reclaim.
//
// cc: an account group carries ACC only when its TIP-1108 commitment
// changed; r3_acct takes the whole account, so a group without ACC is
// posted with cc zero. That is right only for accounts whose commitment is
// zero: an emitter must send ACC with every group of an account whose
// commitment is not zero.

@deterministic;

var xr3_on: u64;           // 1 once a range went out (xr3_pos holds)
var xr3_pos: u64;          // the next write-set index not posted to r3
var xr3_z: [u8; 32];       // zero
var xr3_n: [u64; 4];       // accounts (r3_acct), removals (r3_delacct), ranges (WSR), refused

// r3's publishes from L, each priced (@cost) at its records' stores when the
// ring has room: r3_slot_at waits for room (back-pressure from the
// workers; an inline engine drains there), which no static count bounds.
// Estimates from the parts' static bounds (store/r3.tl: r3_publish 160,
// pf_w64 93, a 32-byte copy about 120, r3_slot_at's free path about 40).
@cost(1100, "r3_acct when its worker's ring has room: two ring records (three words, four 32-byte copies) and a publish") @span(addr, 32, bal, 32, code, 32, cc, 32) fn xr3_r3acct(p: R3Prod, addr: u64, nonce: Nonce, bal: u64, code: u64, cc: u64) -> u64 {
    return r3_acct(p, addr, nonce, bal, code, cc);
}

@cost(7000, "r3_delacct when the rings have room: a record (a word, a 32-byte copy) and a publish to each of up to R3_WMAX (16) workers") @span(addr, 32) fn xr3_r3del(p: R3Prod, addr: u64) -> u64 {
    return r3_delacct(p, addr);
}

@cost(11000, "r3_wsr when the rings have room: a record of four words, a publish and a wake to each of up to R3_WMAX (16) workers") fn xr3_r3wsr(p: R3Prod, off: Off, n: Len) -> u64 {
    return r3_wsr(p, off, n);
}

// Attach xe's write set (xs_open done) to r3, before r3_start. 0, or 1 when
// r3 refuses (it runs already) or xe_st is not open.
@total fn xr3_attach(o: XsOwn) -> u64 {
    if xs_ws == 0 || xs_kt == 0 {
        return 1;
    }
    return r3_ws_attach(xs_ws, xs_wcap, xs_kt, xs_kcap);
}

// The entries the record starting at entry i takes (i < b): 1 for a slot
// (the WSR's) or a DEL, 3 or 4 for an account group (4 with its ACC); 0
// when the entry at i opens no well-formed record inside [i, b) (a group
// split or broken, a standalone ANONCE, ACH or ACC).
// Budget: the static bound today; target 30 (est.): an entry's kind, and an
// account group's three or four kids and kinds.
@insns(303) @total fn xr3_span(i: u64, b: u64) -> u64 {
    // a slot entry may carry its nibble above the kind (XS_W_NIB_SHIFT)
    let k = XsKind(xw_kind(i) & 255);
    if k == XsKind.Slot || k == XsKind.Del {
        return 1;
    }
    if k != XsKind.ABal || wsub(b, i) < 3 {
        return 0;
    }
    let kid = xw_kid(i);
    if xw_kid(wadd(i, 1)) != kid || xw_kind(wadd(i, 1)) != XsKind.ANonce || xw_kid(wadd(i, 2)) != kid || xw_kind(wadd(i, 2)) != XsKind.ACh {
        return 0;
    }
    if wsub(b, i) > 3 && xw_kid(wadd(i, 3)) == kid && xw_kind(wadd(i, 3)) == XsKind.Acc {
        return 4;
    }
    return 3;
}

@total @span(p, 32) fn xr3_iszero(p: u64) -> u64 {
    if load64(p) == 0 && load64(p + 8) == 0 && load64(p + 16) == 0 && load64(p + 24) == 0 {
        return 1;
    }
    return 0;
}

// The account record at entry i (t entries, xr3_span), posted.
// Budget: the static bound today; target 300 (est.): one account record, or
// r3_delacct to every worker (rare: the general tier's accounts).
@insns(15445) @total fn xr3_acct(p: R3Prod, i: u64, t: u64) -> u64 {
    let kid = xw_kid(i);
    if xw_kind(i) == XsKind.Del {
        xr3_r3del(p, xk_hown(kid));
        xr3_n[1] = wadd(xr3_n[1], 1);
        return 0;
    }
    let ch = xw_val(wadd(i, 2));
    if xr3_iszero(ch) == 1 {
        // a zero code hash: the account is absent
        xr3_r3del(p, xk_hown(kid));
        xr3_n[1] = wadd(xr3_n[1], 1);
        return 0;
    }
    // ANONCE: the nonce in the value's low 8 bytes (big-endian)
    let nonce = bswap(load64(xw_val(wadd(i, 1)) + 24));
    if t == 4 {
        xr3_r3acct(p, xk_hown(kid), nonce, xw_val(i), ch, xw_val(wadd(i, 3)));
    } else {
        xr3_r3acct(p, xk_hown(kid), nonce, xw_val(i), ch, bufaddr(xr3_z));
    }
    xr3_n[0] = wadd(xr3_n[0], 1);
    return 0;
}

// Post write-set entries [a, b) to r3: the account records in ring order,
// then one WSR. Pieces go in ring order: once one went out, a must be where
// the last one ended (xr3_pos). 0, or 1 when refused, with nothing posted:
// a out of order, b before a or over the ring, or a malformed account
// record (xr3_span).
// Budget: the static bound today, its loops bounded at 2^28 records;
// target (est.) about 40 an entry and one WSR a range (the cost model's
// ~10 ns a write-set entry on L).
@refines(xck_ref, xck_r3) @insns(4330400787295) @total fn xr3_part(p: R3Prod, a: u64, b: u64) -> u64 {
    if b < a || wsub(b, a) > xs_wcap || (xr3_on == 1 && a != xr3_pos) {
        xr3_n[3] = wadd(xr3_n[3], 1);
        return 1;
    }
    // every record checked first: a refused range posts nothing
    let i = a;
    let g = 0;
    while i < b && g < 268435456 fuel 268435456 {
        let t = xr3_span(i, b);
        if t == 0 {
            xr3_n[3] = wadd(xr3_n[3], 1);
            return 1;
        }
        i = wadd(i, t);
        g = g + 1;
    }
    i = a;
    g = 0;
    while i < b && g < 268435456 fuel 268435456 {
        let t = xr3_span(i, b);
        if t == 0 {
            return 1;
        }
        if (xw_kind(i) & 255) != XsKind.Slot {
            xr3_acct(p, i, t);
        }
        i = wadd(i, t);
        g = g + 1;
    }
    if b > a {
        xr3_r3wsr(p, a, wsub(b, a));
        xr3_n[2] = wadd(xr3_n[2], 1);
    }
    xr3_on = 1;
    xr3_pos = b;
    return 0;
}

// Block range [off, off + n) closed: post what earlier pieces did not (from
// xr3_pos when it lies inside the range, else all of it: a range after a
// dropped one). The caller then closes the block (r3_close). 0, or 1 as
// xr3_part.
@refines(xck_ref, xck_r3) @total fn xr3_block(p: R3Prod, off: Off, n: Len) -> u64 {
    let end = wadd(off, n);
    let a = off;
    if xr3_on == 1 && xr3_pos >= off && xr3_pos <= end {
        a = xr3_pos;
    }
    xr3_on = 0;
    return xr3_part(p, a, end);
}

// 1 when every r3 worker read past write-set index end (r3_ws_done): the
// entries before it and the key-table rows they name may be reused.
@total fn xr3_done(end: u64) -> u64 {
    return r3_ws_done(end);
}

// Accounts posted (0), removals (1), ranges (2), refused (3).
@total fn xr3_stat(i: u64) -> u64 {
    return xr3_n[i & 3];
}
