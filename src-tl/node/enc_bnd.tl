// Static bounds on the recovery worker's classification (node/propose.tl
// rcw_cls), a transaction of at most RCW_PAY = 896 bytes: the work the
// general paths do with recursion (the codec's enc_field) or with loops
// bounded only by a pool's or a block's size, here with fixed depths and
// counts that tl0c's cost analysis bounds (docs/ARCHITECTURE.md, "Static
// instruction budgets"). Linked after node/pr_lane.tl in every build that
// links node/propose.tl. Names eb_.
//
// 1. The encoding check (eb_canon; rcw_cls encoded the transaction with
//    enc_tx_2718 and compared). The decoder puts every string's span at its
//    payload inside the bytes it decodes (codec.tl dec_field, dec_struct),
//    and tempo.tl keeps those bytes (dec_tx_keep, dec_tx_raw), so the
//    encoding is those bytes exactly when, walking the decoded tree in
//    order, each item's header is the one enc_field writes at the walk's
//    position and each string's span starts right after it: a list's
//    header from the length the bytes give, checked to be the canonical
//    header of that length and that its items end at its end; integers by
//    their header and span, booleans and absent options by their byte. No
//    byte is copied or compared but the headers. The walk is a loop over an
//    explicit stack of EB_DEP lists (a transaction's lists nest at most
//    eight deep: its body, a key authorization, its call scopes, their
//    selector rules and recipients). A list that is its list's last item
//    takes that list's place, so every step takes one item, of at least one
//    byte but an absent key authorization (none, and only after a 0x76
//    type byte): a transaction of n bytes takes at most n + 1 steps, a
//    bound linear in n.
// 2. The replay hash of an expiring nonce (eb_nonce; pr_cls_nonce encodes
//    the signing payload with tx_sigenc). Without a fee payer signature
//    (rcw_cls refuses those) the payload is 0x76, a list header and the
//    body's fields before its signature as they are encoded, which the walk
//    found (eb_fo, each body field's offset): a copy of at most RCW_PAY
//    bytes and a keccak of at most RCW_PAY + 24.
// 3. The fee check (eb_fee) and the payment check (eb_paym): pr_fee_class's
//    and import.tl imp_is_payment's work with at most EB_NC calls (a call
//    is at least four bytes), the key authorization's encoded length from
//    eb_fo (at most RCW_PAY, under KEY_AUTH_MAX_RLP). A call without a to
//    or a selector is no transfer and no payment, which a pass over the
//    calls finds first; then each call is at least 28 bytes, at most
//    EB_NPAY of them, which get the full check, a payment channel's settles
//    and closes (calldata of at least 292 bytes, at most EB_NDYN) last:
//    each call's check is a pure function of the call, and the answer is
//    their conjunction.
// A shape past these limits (none fits in RCW_PAY bytes) is refused:
// rcw_cls leaves the job unclassified and the validator classifies it
// itself. tests/node/enc_bnd checks each of these against main's general
// path, byte for byte, on random and adversarial transactions under every
// fork, and that its canaries (eb_fault) are caught.

@deterministic;

const EB_DEP = 12;                 // lists open at once
const EB_STEPS = 897;              // RCW_PAY + 1: eb_walk's steps (its fuel; its bound is bn + 1)
const EB_NF = 16;                  // body fields recorded (S_TEMPO has 15)
const EB_NC = 224;                 // calls: RCW_PAY / 4
const EB_NDYN = 4;                 // channel settles and closes (292 bytes each)
const EB_NPAY = 32;                // calls with a to and a selector (28 bytes each)
var eb_fs: [u64; 12];              // eb_walk's open lists but the innermost: the first item's slot,
var eb_fk: [u64; 12];              // the next item,
var eb_fn: [u64; 12];              // the items
var eb_fe: [u64; 12];              // and the offset the payload ends at
var eb_fo: [u64; 17];              // body field k is the bytes eb_fo[k] .. eb_fo[k + 1]
var eb_nf: u64;                    // the body's fields
var eb_t: u64;                     // the tx slot eb_fo is of (POOL: none)
var eb_dk: [u64; 4];               // eb_paym: the calls left to imp_chan_dynamic
var eb_dm: [u64; 4];               // and their uint96 counts (namt)
// The canary (tests/node/enc_bnd): 1 an integer's long header one more
// (eb_canon refuses), 2 the signing payload's header one more (another
// replay hash), 3 every call taken as a transfer to call 0's token (eb_fee).
var eb_fault: u64;

// 1 when the n bytes at a and b are equal, else 0.
@total @span(a, n, b, n) @pre(n <= RCW_PAY) fn eb_eqn(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    let d = 0;
    while i < n && n - i >= 8 fuel RCW_PAY {
        d = d | (load64(a + i) ^ load64(b + i));
        i = i + 8;
    }
    let k = 0;
    while k < 7 && i < n fuel 7 {
        d = d | (load8(a + i) ^ load8(b + i));
        i = i + 1;
        k = k + 1;
    }
    return d == 0;
}

// The n bytes at s to d (n at most RCW_PAY).
@total @span(d, n, s, n) @pre(n <= RCW_PAY) fn eb_cp(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && n - i >= 8 fuel RCW_PAY {
        store64(d + i, load64(s + i));
        i = i + 8;
    }
    let k = 0;
    while k < 7 && i < n fuel 7 {
        store8(d + i, load8(s + i));
        i = i + 1;
        k = k + 1;
    }
    return 0;
}

// The n bytes at s to d (n at most 32): a nonce key into its word.
@total @span(d, n, s, n) @pre(n <= 32) fn eb_cp32(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 32 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

// 1 when enc_tx_2718(t) writes exactly the n bytes at a (n at most
// RCW_PAY), else 0; on 1 the body's field offsets are in eb_fo (eb_t = t).
// @insns: its static bound (2026-11-29), a ratchet that only goes down,
// linear in n: n + 1 steps of eb_walk's longest step (191,940 at RCW_PAY
// as a constant, 220,665 by the form); target 60 * n (a shorter step).
@insns(2937 + 243 * n)
@span(a, n) fn eb_canon(t: u64, a: u64, n: u64) -> u64 {
    eb_t = POOL;
    if t >= POOL || n > RCW_PAY || pk[t] != FieldKind.Tx {
        return 0;
    }
    let r = dec_tx_raw(t);
    if r >= POOL || pool_l(r) != n {
        return 0;
    }
    let b = pool_span(r, n);
    // (compared at n's bound: a copy of n is no parameter, so eb_eqn's cost
    // here is a constant, and eb_canon's linear part is its walk's)
    let m = n;
    if b != a && eb_eqn(mem_sl(b, n, 0, m), mem_sl(a, n, 0, m), m) == 0 {
        return 0;                   // (the bytes it came as are the job's: pr_block copies them)
    }
    let pos = 0;
    let ty = po[t];
    if TxType(ty) != TxType.Legacy {
        if n == 0 || load8(b) != ty {
            return 0;
        }
        pos = 1;
    }
    if eb_walk(pv[t], b, n, pos) == 0 {
        return 0;
    }
    eb_t = t;
    return 1;
}

// What enc_field writes for an item of each kind (pk) and presence (pp),
// at kind * 2 + pp: 1 an integer (enc_u64), 2 0x80 (an absent option), 3 a
// boolean, 4 a string, 5 a list, 6 nothing (an absent key authorization),
// 7 a present option's field; 0 none in a transaction (FieldKind.Tree, FieldKind.Tx). As
// the digits' characters ('0' is 48).
var eb_kc: [u8; 40] = "00114444442455552565003300271111440000";

// eb_canon's walk of the tree at slot root against b[pos0..bn): 1 when
// what enc_field(root) writes is those bytes (root's fields' offsets into
// eb_fo, their count eb_nf). Each step takes one item: an integer of a byte
// or more is checked by its header and span (the decoder's value is its
// span's big-endian value, codec.tl dec_field and rlp_u64: the only one of
// that many bytes without a leading zero), a string by its header and that
// its span is at the walk's position, a list by its header, then its items.
// A list that is its list's last item takes that list's place on the stack
// (its end is the other's), so a list that ends leaves a list with an item
// to take: every step takes one, and an item that writes no byte (an absent
// key authorization) only follows the type byte at pos0, so bn bytes take
// at most bn + 1 steps (the last closes the outermost list).
@span(b, bn) @pre(bn <= RCW_PAY) fn eb_walk(root: u64, b: u64, bn: Len, pos0: u64) -> u64 {
    eb_nf = 0;
    let pos = pos0;
    let cur = root;                 // the item to take (POOL: the next one)
    let sp = 0;                     // lists open; the innermost one's
    let fk = 0;                     // next item,
    let fnn = 0;                    // items,
    let fe = 0;                     // where its payload ends
    let fs = 0;                     // and its first item's slot
    let rootf = 0;                  // 1 while the bottom list is root's
    let nz = 0;                     // items that wrote no byte
    let st = 0;
    while st <= bn fuel EB_STEPS {
        if cur >= POOL {
            if fk >= fnn {
                // the innermost list's end
                if sp == 0 {
                    return pos == bn;
                }
                if pos != fe || sp > EB_DEP {
                    return 0;
                }
                if sp == 1 && rootf == 1 {
                    if fk > EB_NF {
                        return 0;
                    }
                    eb_fo[fk] = pos;
                    eb_nf = fk;
                }
                sp = sp - 1;
                if sp == 0 {
                    return pos == bn;
                }
                let u = sp - 1;
                fk = eb_fk[u];
                fnn = eb_fn[u];
                fe = eb_fe[u];
                fs = eb_fs[u];
                if fk >= fnn {
                    return 0;       // never: a list with no item left is replaced
                }
            }
            // the innermost list's next item
            if sp == 1 && rootf == 1 {
                if fk >= EB_NF {
                    return 0;       // never: no schema has 16 fields
                }
                eb_fo[fk] = pos;
            }
            cur = wadd(fs, fk);
            fk = wadd(fk, 1);
            if cur >= POOL {
                return 0;
            }
        }
        let i = cur;
        cur = POOL;
        if pos >= bn {
            return 0;               // (every item but an absent key authorization, never last, writes a byte)
        }
        let h = load8(b + pos);
        let p1 = pos + 1;
        let p2 = pos + 2;
        let kd = pk[i];
        let pr = pp[i];
        if kd == FieldKind.TOpt && pr == 1 {
            i = pv[i];              // a present option: its field
            if i >= POOL {
                return 0;
            }
            kd = pk[i];
            pr = pp[i];
            if kd == FieldKind.TOpt {
                return 0;           // never: no option's field is an option
            }
        }
        let cl = 0;
        if kd < 19 && pr < 2 {
            cl = eb_kc[kd * 2 + pr];
        }
        let e = 0;                  // the item's bytes (0: they differ)
        if cl == '1' {
            let v = pv[i];
            if v < 0x80 {
                if (v == 0 && h == 0x80) || (v != 0 && h == v) {
                    e = 1;
                }
            } else {
                let nb = pl[i];
                if nb >= 1 && nb <= 8 {
                    let hb = 0x80 + nb;
                    if eb_fault == 1 {
                        hb = hb + 1;
                    }
                    let top = v >> (8 * nb - 8);    // its first byte
                    if h == hb && top != 0 && top < 256 && po[i] == wadd(b, p1) {
                        e = nb + 1;
                    }
                }
            }
        } else if cl == '2' {
            e = h == 0x80;
        } else if cl == '3' {
            if (pv[i] != 0 && h == 1) || (pv[i] == 0 && h == 0x80) {
                e = 1;
            }
        } else if cl == '4' {
            let ns = pl[i];
            let hs = 0;             // its header's size
            if ns <= 55 {
                if ns != 1 || h >= 0x80 || po[i] != wadd(b, pos) {
                    hs = 1;
                    if h != 0x80 + ns {
                        return 0;
                    }
                }
            } else if ns < 256 {
                hs = 2;
                if h != 0xb8 || p1 >= bn {
                    return 0;
                }
                if load8(b + p1) != ns {
                    return 0;
                }
            } else {
                hs = 3;
                if h != 0xb9 || ns >= 65536 || p1 >= bn || p2 >= bn {
                    return 0;
                }
                if load8(b + p1) != (ns >> 8) || load8(b + p2) != (ns & 255) {
                    return 0;
                }
            }
            e = wadd(hs, ns);
            if po[i] != wadd(b, wadd(pos, hs)) {
                return 0;
            }
        } else if cl == '5' {
            // its header: the canonical one of the length it gives
            let m = 0;
            if h >= 0xc0 && h <= 0xf7 {
                m = h - 0xc0;
                e = 1;
            } else if h == 0xf8 && p1 < bn {
                m = load8(b + p1);
                if m > 55 {
                    e = 2;
                }
            } else if h == 0xf9 && p1 < bn && p2 < bn {
                m = (load8(b + p1) << 8) | load8(b + p2);
                if m > 255 {
                    e = 3;
                }
            }
            if e == 0 || m > bn {
                return 0;
            }
            let pe = wadd(pos, e);  // the payload's offset
            if pe > bn - m {
                return 0;
            }
            let le = wadd(pe, m);
            let nc = pl[i];
            if nc == 0 {
                if m != 0 {
                    return 0;
                }
            } else if sp > 0 && fk >= fnn {
                // its list's last item: in that list's place
                if le != fe {
                    return 0;
                }
                if sp == 1 && rootf == 1 {
                    if fk > EB_NF {
                        return 0;
                    }
                    eb_fo[fk] = fe;
                    eb_nf = fk;
                    rootf = 0;
                }
                fk = 0;
                fnn = nc;
                fs = pv[i];
            } else {
                if sp >= EB_DEP {
                    return 0;       // never: a transaction's lists nest eight deep
                }
                if sp > 0 {
                    let u = sp - 1;
                    eb_fk[u] = fk;
                    eb_fn[u] = fnn;
                    eb_fe[u] = fe;
                    eb_fs[u] = fs;
                }
                if sp == 0 {
                    rootf = 1;
                }
                fk = 0;
                fnn = nc;
                fe = le;
                fs = pv[i];
                sp = sp + 1;
            }
        } else if cl == '6' {
            if nz >= pos0 {
                return 0;           // never: a transaction has one such item
            }
            nz = nz + 1;
            e = 0;
        } else {
            return 0;               // never in a transaction
        }
        if e == 0 && cl != '6' {
            return 0;
        }
        pos = wadd(pos, e);
        st = st + 1;
    }
    return 0;                       // never: at most bn + 1 steps
}

// The list header of an m-byte payload (m below 65536) at d: its size.
@total @span(d, 3) fn eb_puthdr(d: u64, m: u64) -> u64 {
    if m <= 55 {
        store8(d, 0xc0 + m);
        return 1;
    }
    if m < 256 {
        store8(d, 0xf8);
        store8(d + 1, m);
        return 2;
    }
    store8(d, 0xf9);
    store8(d + 1, (m >> 8) & 255);
    store8(d + 2, m & 255);
    return 3;
}

// pr_cls_nonce(t, 0, hf, snd, h32) after eb_canon(t) returned 1, for a
// transaction without a fee payer signature: 1, or 0 when it has one or
// eb_canon's offsets are not t's (nothing is classified then).
@span(snd, 20) fn eb_nonce(t: u64, hf: Hardfork, snd: u64, h32: u64) -> u64 {
    if eb_t != t || t >= POOL {
        return 0;
    }
    let c = pool_v(t);
    if TxType(pool_o(t)) == TxType.Tempo && pool_p(fld(c, T_FEE_PAYER)) != 0 {
        return 0;
    }
    if pr_cls_nhead(t, 0, hf, h32) == 0 {
        return 1;
    }
    // the replay hash: keccak256(0x76 || rlp(fields 0 .. T_SIG) || sender)
    sh_init();
    sh_chain = 0;
    if sh_r == 0 || sh_s == 0 {
        pr_nchk[0] = PrNonce.None;     // (tx_sigenc's 2)
        return 1;
    }
    let r = dec_tx_raw(t);
    if r >= POOL || eb_nf != 15 {
        return 0;                   // never: eb_canon walked t's 0x76 body
    }
    let bn = pool_l(r);
    let f0 = eb_fo[0];
    let fs = eb_fo[T_SIG];
    if bn > RCW_PAY || fs > bn || f0 > fs {
        return 0;
    }
    let b = pool_span(r, bn);
    let m = fs - f0;
    let hm = m;
    if eb_fault == 2 {
        hm = m + 1;
    }
    let x = pr_xbufm();
    store8(x, 0x76);
    let h = eb_puthdr(mem_sl(x, PR_XBUF, 1, 3), hm);
    let n = 1 + h + m;
    eb_cp(mem_sl(x, PR_XBUF, 1 + h, m), mem_sl(b, bn, f0, m), m);
    prl_cp20(mem_sl(x, PR_XBUF, n, 20), snd);
    let nh = n + 20;
    if nh > RCW_PAY + 24 {
        return 0;                   // never: m <= RCW_PAY, h <= 3
    }
    keccak256(x, nh, pr_xh_at(0));
    return 1;
}

// hd_calls_of(tx) for at most EB_NC calls: 1, else 0 (more).
fn eb_calls_of(tx: u64) -> u64 {
    let ty = TxType(pool_o(tx));
    let s = pool_v(tx);
    hd_ncalls = 0;
    if ty != TxType.Tempo {
        hd_call_one(ty, s);
        return 1;
    }
    let cs = fld(s, 4);
    let nc = pool_l(cs);
    if nc > EB_NC {
        return 0;
    }
    let k = 0;
    while k < nc && k < EB_NC fuel EB_NC {
        hd_call_at(cs, k);
        k = k + 1;
    }
    hd_ncalls = k;
    return 1;
}

// pr_fee_same(hf, to0) over at most EB_NC calls: 0 or 1, or 2 (more
// than EB_NPAY calls with a to and a selector, none in RCW_PAY bytes). A
// call without a to or a selector is no transfer: once none is, every call
// is at least 28 bytes.
@span(to0, 20) fn eb_fee_same(hf: Hardfork, to0: u64) -> u64 {
    let n = hd_ncalls;
    let j = 0;
    while j < n && j < EB_NC fuel EB_NC {
        if hd_cto[j] == 0 || hd_clen[j] < 4 {
            return eb_fault == 3;
        }
        j = j + 1;
    }
    if n > EB_NPAY {
        return 2;
    }
    let k = 0;
    while k < n && k < EB_NPAY fuel EB_NPAY {
        if pr_fee_same1(hf, to0, k) == 0 && eb_fault != 3 {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

// pr_fee_class(t, 0, hf) for a transaction without a fee payer signature
// (rcw_cls refuses those): 1, or 0 when it has one or more calls than
// EB_NC (nothing is classified then). @insns: its static bound
// (2026-11-29), a ratchet; target 25,000 (hd_spend's division is 21,127).
@insns(45116)
fn eb_fee(t: u64, hf: Hardfork) -> u64 {
    let c = pool_v(t);
    let aa = TxType(pool_o(t)) == TxType.Tempo;
    if aa && pool_p(fld(c, T_FEE_PAYER)) != 0 {
        return 0;
    }
    pr_fee_head(t, 0);
    if aa && pr_fee_named(t, 0) == 1 {
        return 1;
    }
    if eb_calls_of(t) == 0 {
        return 0;
    }
    let same = 0;                   // (only read for a TIP-20 call 0)
    if hd_ncalls != 0 && hd_cto[0] != 0 && imp_is_tip20(hd_cto_at(0)) == 1 {
        same = eb_fee_same(hf, hd_cto_at(0));
        if same > 1 {
            return 0;
        }
    }
    return pr_fee_calls(0, hf, aa, 1, same);
}

// imp_is_payment(t, hf) after eb_canon(t) returned 1: 0 or 1, or 2 when t
// has more calls than EB_NC, more channel settles and closes than EB_NDYN,
// or eb_canon's offsets are not t's (nothing is classified then).
// @insns: its static bound (2026-11-29), a ratchet; target 30,000.
@insns(31290)
fn eb_paym(t: u64, hf: Hardfork) -> u64 {
    if eb_t != t {
        return 2;
    }
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    // (to, input, access list, 7702 authorization list) field indexes
    let ito = 3;
    let iin = 5;
    let ial = 0;
    let iau = 0;
    if ty == TxType.Eip2930 {
        ito = 4; iin = 6; ial = 7;
    } else if ty == TxType.Eip1559 {
        ito = 5; iin = 7; ial = 8;
    } else if ty == TxType.Eip7702 {
        ito = 5; iin = 7; ial = 8; iau = 9;
    }
    if hf_before(hf, Hardfork.T5) {
        if ty == TxType.Tempo {
            let cs = fld(c, 4);
            let nc = pool_l(cs);
            if nc > EB_NC {
                return 2;
            }
            let k = 0;
            while k < nc && k < EB_NC fuel EB_NC {
                if imp_to_tip20(fld(wadd(pool_v(cs), k), 0)) == 0 {
                    return 0;
                }
                k = k + 1;
            }
            return 1;
        }
        return imp_to_tip20(fld(c, ito));
    }
    let maxtr = 0;
    if hf_at(hf, Hardfork.T15) {
        maxtr = MAX_PAYMENT_TRAILING;
    }
    if ty == TxType.Tempo {
        let cs = fld(c, 4);
        let nc = pool_l(cs);
        if nc == 0 || pool_l(fld(c, 5)) != 0 || pool_l(fld(c, T_AUTHS)) != 0 {
            return 0;
        }
        if nc > EB_NC || eb_nf != 15 {
            return 2;
        }
        // the key authorization's encoding is its field's bytes (eb_canon)
        if pool_p(fld(c, T_KEYAUTH)) == 1 && wsub(eb_fo[T_SIG], eb_fo[T_KEYAUTH]) > KEY_AUTH_MAX_RLP {
            return 0;
        }
        // a call without a to or a selector is no payment: once none is,
        // every call is at least 28 bytes
        let k0 = 0;
        while k0 < nc && k0 < EB_NC fuel EB_NC {
            let c0 = wadd(pool_v(cs), k0);
            if pool_p(fld(c0, 0)) == 0 || pool_l(fld(c0, 2)) < 4 {
                return 0;
            }
            k0 = k0 + 1;
        }
        if nc > EB_NPAY {
            return 2;
        }
        let nd = 0;
        let k = 0;
        while k < nc && k < EB_NPAY fuel EB_NPAY {
            let call = wadd(pool_v(cs), k);
            let q = imp_tip1045_pre(fld(call, 0), fld(call, 2), maxtr);
            if q == 0 {
                return 0;
            }
            if q >= 2 {
                if nd >= EB_NDYN {
                    return 2;
                }
                eb_dk[nd] = k;
                eb_dm[nd] = q - 2;
                nd = nd + 1;
            }
            k = k + 1;
        }
        let d = 0;
        while d < nd && d < EB_NDYN fuel EB_NDYN {
            let inp = fld(wadd(pool_v(cs), eb_dk[d]), 2);
            let ni = pool_l(inp);
            if imp_chan_dynamic(pool_span(inp, ni), ni, eb_dm[d]) == 0 {
                return 0;
            }
            d = d + 1;
        }
        return 1;
    }
    if ial != 0 && pool_l(fld(c, ial)) != 0 {
        return 0;
    }
    if iau != 0 && pool_l(fld(c, iau)) != 0 {
        return 0;
    }
    return imp_tip1045_call(fld(c, ito), fld(c, iin), maxtr);
}

unitless eb_walk.root "the codec pool slot of the transaction's outermost item, where the walk starts, not a trie root";
unitless eb_nonce "a 0/1 result (the transaction's nonce class was recorded or not), not a nonce";
