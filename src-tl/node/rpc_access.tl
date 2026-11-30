// eth_createAccessList for the follower's RPC (node/rpc.tl dispatches it),
// as reth's create_access_list_with (rpc-eth-api helpers/call.rs): the
// request is prepared as for eth_call (node/rpc_call.tl rc_prepare: the
// same gas limit, fee and value rules) and run once with exec/alist.tl's
// access-list inspector (evm2's AccessListInspector), seeded with the
// request's own list; the touched addresses and keys, sorted (addresses,
// then each address's keys), are the answer's accessList. A run that
// reverts or halts answers that list with its gasUsed and the error eth_call
// would give as "error"; otherwise the request runs again with the list as
// its access list and gasUsed is that run's (an error there is reported the
// same way). A request that cannot execute (nonce, fee, intrinsic gas) is
// the RPC error eth_call gives.
//
// Exclusions (addresses BALANCE / EXTCODE* / SELFDESTRUCT / CALL* do not
// add): the sender, the top-level frame's destination (the to or the
// created address) and the fork's built-in precompiles; Tempo's own
// precompiles (TIP-20 tokens, fee manager, ...) are not in that set, as
// tempo answers. SLOAD / SSTORE keys are kept for every address. The
// request's seeds are dropped for the sender, the destination and the
// precompiles (the inspector prunes them once, at the top-level frame). A
// 0x76 request excludes and prunes nothing: tempo runs its calls without
// the inspector's depth-0 frame hook, so its answers list the sender, the
// calls' destinations and precompiles like any other address.

@deterministic;

var rn_createAccessList: [u8; 24] = "eth_createAccessList";
var rk_ra_al: [u8; 16] = "accessList";
var rk_ra_addr: [u8; 8] = "address";
var rk_ra_keys: [u8; 16] = "storageKeys";
var rk_ra_gas: [u8; 8] = "gasUsed";
var rk_ra_err: [u8; 8] = "error";
var rm_ra_big: [u8; 32] = "access list too large";

var ra_first: [u8; 32];      // the top-level destination
var ra_has_first: u64;
const RA_AIB = 131072;       // 8 * AL_AMAX
const RA_KIB = 524288;       // 8 * AL_KMAX
var ra_ai: u64;              // AL_AMAX u64: address indices, sorted
var ra_ki: u64;              // AL_KMAX u64: key indices, sorted by (address, key)

@total @span(a, n, b, n) @pre(n <= 32) fn ra_cmp(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 32 {
        let x = load8(a + i);
        let y = load8(b + i);
        if x < y {
            return 0;
        }
        if x > y {
            return 2;
        }
        i = i + 1;
    }
    return 1;
}

// The address of key j (halts past the tables, never: al_add_key keeps its
// owner an address index).
@halts("unreviewed") @span(return, 20) fn ra_key_addr(j: u64) -> u64 {
    if j >= AL_KMAX {
        rt_fatal(99);
        return al_aat(0);
    }
    let a = al_key_acct(j);
    if a >= AL_AMAX {
        rt_fatal(99);
        return al_aat(0);
    }
    return al_aat(a);
}

// key j before key i: by owner address, then key bytes.
fn ra_key_lt(j: u64, i: u64) -> u64 {
    if j >= AL_KMAX || i >= AL_KMAX {
        return 0;               // never: key indices
    }
    let c = ra_cmp(ra_key_addr(j), ra_key_addr(i), 20);
    if c != 1 {
        return c == 0;
    }
    return ra_cmp(al_kat(j), al_kat(i), 32) == 0;
}

// x before y: kind 0 address indices, 1 key indices.
fn ra_lt(x: u64, y: u64, kind: u64) -> u64 {
    if kind == 0 {
        if x >= AL_AMAX || y >= AL_AMAX {
            return 0;           // never: address indices
        }
        return ra_cmp(al_aat(x), al_aat(y), 20) == 0;
    }
    return ra_key_lt(x, y);
}

// Shell sort of n u64 indices at v; kind 0 addresses, 1 keys.
@span(v, n * 8) @pre(n <= AL_KMAX) fn ra_sort(v: u64, n: u64, kind: u64) -> u64 {
    let gap = n / 2;
    let r = 0;
    while r < 64 && gap > 0 fuel 64 {
        r = r + 1;
        let i = gap;
        while i < n fuel 1048576 {
            let x = span_ld64(v, n, i);
            let j = i;
            let s = 0;
            while s < 1048576 && j >= gap && j < n fuel 1048576 {
                s = s + 1;
                let jg = j - gap;
                if jg >= n {
                    break;      // never: jg < j < n
                }
                let y = span_ld64(v, n, jg);
                if ra_lt(x, y, kind) == 0 {
                    break;
                }
                span_st64(v, n, j, y);
                j = jg;
            }
            if j < n {
                span_st64(v, n, j, x);
            }
            i = i + 1;
        }
        if gap == 2 {
            gap = 1;
        } else {
            gap = gap * 5 / 11;
        }
    }
    return 0;
}

@span(return, RA_AIB) fn ra_aip() -> u64 {
    if ra_ai == 0 {
        rt_fatal(99);
    }
    return ra_ai;
}

@span(return, RA_KIB) fn ra_kip() -> u64 {
    if ra_ki == 0 {
        rt_fatal(99);
    }
    return ra_ki;
}

// The k-th sorted key's index (halts past the table, never).
@halts("unreviewed") fn ra_kidx(k: u64) -> u64 {
    if k >= AL_KMAX {
        rt_fatal(99);
        return 0;
    }
    let x = span_ld64(ra_kip(), AL_KMAX, k);
    if x >= AL_KMAX {
        rt_fatal(99);
        return 0;
    }
    return x;
}

// The i-th sorted address's index (halts past the table, never).
@halts("unreviewed") fn ra_aidx(i: u64) -> u64 {
    if i >= AL_AMAX {
        rt_fatal(99);
        return 0;
    }
    let x = span_ld64(ra_aip(), AL_AMAX, i);
    if x >= AL_AMAX {
        rt_fatal(99);
        return 0;
    }
    return x;
}

// The owner (address index) of the k-th sorted key.
@total fn ra_kowner(k: u64) -> u64 {
    let x = ra_kidx(k);
    if x >= AL_KMAX {
        return AL_AMAX;         // never: ra_kidx
    }
    return al_key_acct(x);
}

// The 32 bytes of the k-th sorted key.
@halts("unreviewed") @span(return, 32) fn ra_kbytes(k: u64) -> u64 {
    let x = ra_kidx(k);
    if x >= AL_KMAX {
        rt_fatal(99);           // never: ra_kidx
        return al_kat(0);
    }
    return al_kat(x);
}

// The 20 bytes of the i-th sorted address.
@halts("unreviewed") @span(return, 20) fn ra_abytes(i: u64) -> u64 {
    let x = ra_aidx(i);
    if x >= AL_AMAX {
        rt_fatal(99);           // never: ra_aidx
        return al_aat(0);
    }
    return al_aat(x);
}

// ra_sorted's index arrays, mapped on first use (at startup by
// node/val_glue.tl nd_warm).
@total fn ra_bufs() -> u64 {
    if ra_ai == 0 {
        ra_ai = nd_mmap(RA_AIB);
        ra_ki = nd_mmap(RA_KIB);
    }
    return 0;
}

fn ra_sorted() -> u64 {
    ra_bufs();
    let na = al_an;
    let nk = al_kn;
    if na > AL_AMAX || nk > AL_KMAX {
        return 0;               // never: their capacities
    }
    let ai = ra_aip();
    let ki = ra_kip();
    let i = 0;
    while i < na fuel AL_AMAX {
        span_st64(ai, AL_AMAX, i, i);
        i = i + 1;
    }
    i = 0;
    while i < nk fuel AL_KMAX {
        span_st64(ki, AL_KMAX, i, i);
        i = i + 1;
    }
    ra_sort(ai, na, 0);
    ra_sort(ki, nk, 1);
    return 0;
}

// The sorted list as the request's access list (rc_al_*) for the second run.
fn ra_to_request() -> u64 {
    let na = al_an;
    let nk = al_kn;
    if na > RC_ALMAX || nk > RC_AKMAX {
        return 1;
    }
    rc_al_n = 0;
    rc_ak_n = 0;
    let k = 0;
    let i = 0;
    while i < na fuel RC_ALMAX {
        let a = ra_aidx(i);
        mem_copy(rc_al_at(i), al_aat(a), 20);
        rc_al_k0[i] = k;
        let c = 0;
        while k < nk && k < RC_AKMAX && ra_kowner(k) == a fuel RC_AKMAX {
            mem_copy(rc_ak_at(k), ra_kbytes(k), 32);
            k = k + 1;
            c = c + 1;
            rc_ak_n = k;
        }
        rc_al_kn[i] = c;
        i = i + 1;
    }
    rc_al_n = na;
    return 0;
}

fn ra_write(used: u64, err: u64) -> u64 {
    let na = al_an;
    let nk = al_kn;
    if na > AL_AMAX || nk > AL_KMAX {
        na = 0;                 // never: their capacities
        nk = 0;
    }
    rj_obj();
    rj_key(rk_ra_al);
    rj_arr();
    let k = 0;
    let i = 0;
    while i < na fuel AL_AMAX {
        let a = ra_aidx(i);
        rj_obj();
        rj_key(rk_ra_addr); rj_hex(ra_abytes(i), 20);
        rj_key(rk_ra_keys);
        rj_arr();
        while k < nk && ra_kowner(k) == a fuel AL_KMAX {
            rj_hex(ra_kbytes(k), 32);
            k = k + 1;
        }
        rj_end_arr();
        rj_end_obj();
        i = i + 1;
    }
    rj_end_arr();
    rj_key(rk_ra_gas); rj_qty(used);
    if err == 1 {
        let mn = rc_m_len();
        if mn > 65536 {
            mn = 65536;         // never: rc_m_len
        }
        rj_key(rk_ra_err); rj_str(rc_msgp(), mn);
    }
    rj_end_obj();
    return 0;
}

// Pruned seed: the sender, the destination or a precompile (none for 0x76).
@total @span(a20, 20) fn ra_pruned(a20: u64) -> u64 {
    if rc_aa == 1 {
        return 0;
    }
    if mem_eq(a20, bufaddr(rc_from), 20) == 1 {
        return 1;
    }
    if ra_has_first == 1 && mem_eq(a20, bufaddr(ra_first), 20) == 1 {
        return 1;
    }
    let x = al_xn;
    al_xn = 0;
    let p = al_excluded(a20);
    al_xn = x;
    return p;
}

// The error message of a failed run (k: RcOutcome.Revert / RcOutcome.Halt) into rc_msg;
// eth_call's own error path builds it (the error it sets is not sent). A
// Tempo precompile error prints as tempo's to_string of it: the Debug form
// of the jsonrpsee ErrorObject (code 3, the message, the data).
var ra_m1: [u8; 48] = "ErrorObject { code: ServerError(3), message: ";
var ra_m2: [u8; 32] = ", data: Some(RawValue(";
var ra_m3: [u8; 8] = ")) }";
var ra_bufb: [u8; 65536];
fn ra_err_msg(k: RcOutcome, gl: u64) -> u64 {
    if k != RcOutcome.Revert {
        rc_fail_halt(rc_halt, gl);
        return 0;
    }
    rc_fail_revert();
    if rc_rev_tempo == 0 {
        return 0;
    }
    let b = bufaddr(ra_bufb);
    let n = rc_m_len();
    if n > 32768 {
        n = 32768;
    }
    mem_copy(b, rc_msgp(), n);
    rc_m_reset();
    rc_m_lit(bufaddr(ra_m1), 48);
    rc_m_b('"');
    let i = 0;
    while i < n && i < 32768 fuel 32768 {
        let c = ra_bufb[i];
        if c == '"' || c == 92 {
            rc_m_b(92);
        }
        rc_m_b(c);
        i = i + 1;
    }
    rc_m_b('"');
    rc_m_lit(bufaddr(ra_m2), 32);
    rc_m_b('"');
    let on = rc_on;
    if on > 65536 {
        on = 65536;             // never: a Tempo precompile error's data is small
    }
    rc_m_hex(rc_outp(), on);
    rc_m_b('"');
    rc_m_lit(bufaddr(ra_m3), 8);
    return 0;
}

// The call's top-level destination: the to, else the created address.
@total @span(return, 32) fn ra_dest() -> u64 {
    if rc_has_to == 1 {
        return rc_p_to();
    }
    return rc_p_ka();
}

@span(o, n) fn rpc_create_access_list(o: u64, n: u64) -> u64 {
    if rc_prepare(o, n) != 0 {
        return 1;
    }
    let gl = rc_gl;
    al_reset();
    // the top-level destinations (a 0x76 request runs its calls, then to)
    tp_if_account(bufaddr(rc_from), rc_p_bal(), rc_p_ch());
    rc_create_addr(if_nonce);
    ra_has_first = 0;
    if rc_aa == 1 {
        al_pre = 0;
    } else {
        let d = ra_dest();
        al_exclude(bufaddr(rc_from));
        al_exclude(d);
        mem_copy(bufaddr(ra_first), d, 20);
        ra_has_first = 1;
    }
    rc_trace = 2;
    let k = rc_exec(gl);
    rc_trace = 0;
    if k == RcOutcome.Invalid {
        return rc_fail_invalid();
    }
    if k == RcOutcome.Na {
        return rpc_fail(1, 32603, rc_m_na, 40);
    }
    let used = rc_used;
    // the request's own list seeds the inspector
    let i = 0;
    while i < rc_al_n && i < RC_ALMAX fuel RC_ALMAX {
        let a = rc_al_at(i);
        if ra_pruned(a) == 0 {
            al_add_addr(a);
            let k0 = rc_al_k0[i];
            let kn = rc_al_kn[i];
            if k0 > RC_AKMAX {
                rt_fatal(99);   // never: rc_parse keeps k0 + kn <= RC_AKMAX
            }
            let j = 0;
            while j < kn && j < RC_AKMAX fuel RC_AKMAX {
                al_add_key(a, rc_ak_at(k0 + j));
                j = j + 1;
            }
        }
        i = i + 1;
    }
    if al_full == 1 {
        return rpc_fail(1, 32000, rm_ra_big, 32);
    }
    ra_sorted();
    if k != RcOutcome.Ok {
        ra_err_msg(k, gl);
        return ra_write(used, 1);
    }
    if ra_to_request() != 0 {
        return rpc_fail(1, 32000, rm_ra_big, 32);
    }
    let k2 = rc_exec(gl);
    if k2 == RcOutcome.Invalid {
        return rc_fail_invalid();
    }
    if k2 == RcOutcome.Na {
        return rpc_fail(1, 32603, rc_m_na, 40);
    }
    if k2 != RcOutcome.Ok {
        ra_err_msg(k2, gl);
        return ra_write(rc_used, 1);
    }
    return ra_write(rc_used, 0);
}

fn m_create_access_list() -> u64 {
    if rpc_np < 1 {
        return rpc_inv();
    }
    let n0 = rpc_pl[0];
    if n0 == 0 || load8(rq_param(0, 1)) != '{' {
        return rpc_inv();
    }
    // a state override (node/rpc_override.tl); reth takes no block overrides here
    if rpc_np > 2 {
        let n2 = rpc_pl[2];
        let a2 = rq_param(2, n2);
        if ro_parse_state(a2, n2, a2) != 0 {
            return 1;
        }
    }
    if rpc_head_state(1) != 0 {
        return 1;
    }
    return rpc_create_access_list(rq_param(0, n0), n0);
}
