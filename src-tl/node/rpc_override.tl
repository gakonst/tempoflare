// State and block overrides for the call methods (eth_call,
// eth_estimateGas, debug_traceCall, trace_call), as reth applies them
// (rpc-eth-types cache/db.rs apply_state_overrides / apply_block_overrides,
// alloy's AccountOverride / BlockOverrides):
//
//   ro_parse_state(p, n, b)  the StateOverride param at p..p+n (absent / null:
//                          none) into the ro_* tables; 1 with the error set
//                          (serde columns count from b, the param's start)
//   ro_parse_block(p, n, b)  the BlockOverrides param likewise
//   ro_check()             the overrides' apply-time errors (both state and
//                          stateDiff, invalid EIP-7702 code); 1 with the error
//   ro_env(base)           base with the block overrides applied (base itself
//                          when there are none)
//   ro_apply()             writes the state overrides into the open block
//                          (node/rpc_call.tl rc_open, after exec_block_begin),
//                          so state_abort drops them with the call's writes
//   ro_begin(num) / ro_end()  the block number, blob base fee and BLOCKHASH
//                          map overrides around a run (rc_open / rc_close)
//   ro_reset()             no overrides
//
// movePrecompileToAddress is parsed and ignored: reth moves precompiles for
// eth_simulateV1 only. difficulty and beaconRoot have no effect after the
// merge (the call env runs no beacon root call).
@deterministic;

const RO_AMAX = 256;            // overridden accounts
const RO_SMAX = 65536;          // overridden slots
const RO_SKB = 2097152;         // 32 * RO_SMAX: ro_sk's and ro_sv's bytes
const RO_HEAP = 33554432;       // override code bytes
const RO_BHMAX = 256;           // blockHash entries kept
const RO_NMAX = 268435456;      // the readers' span bound (a param is at most RQ_CAP)

const RO_BAL = 1;
const RO_NONCE = 2;
const RO_CODE = 4;
const RO_STATE = 8;
const RO_DIFF = 16;

var ro_inited: u64;
@capacity(RO_AMAX, full) var ro_n: u64;
var ro_addr: [u8; 8192];        // 32 per account (20 used)
var ro_fl: [u64; RO_AMAX];
var ro_bal: [u8; 8192];         // 32 per account
@cell(nonce) var ro_nonce: [Nonce; RO_AMAX];
var ro_co: [u64; RO_AMAX];      // code offset in ro_heap
var ro_cn: [u64; RO_AMAX];
var ro_s0: [u64; RO_AMAX];      // first slot
var ro_sn: [u64; RO_AMAX];
var ro_sk: u64;                 // 32 per slot (32 * RO_SMAX)
var ro_sv: u64;
@capacity(RO_SMAX, full) var ro_ns: u64;
var ro_heap: u64;               // RO_HEAP
var ro_hp: u64;
var ro_w: [u8; 256];            // scratch 32 x 8
var ro_eh: [u8; 32];            // keccak("") (imp_ehash)

// block overrides
var ro_b_on: u64;               // any block field (blockHash aside)
var ro_b_num: u64;
var ro_has_num: u64;
var ro_b_time: Timestamp;
var ro_has_time: u64;
var ro_b_gl: u64;
var ro_has_gl: u64;
var ro_b_cb: [u8; 32];          // 20 used
var ro_has_cb: u64;
var ro_b_rnd: [u8; 32];
var ro_has_rnd: u64;
var ro_b_bf: u64;
var ro_has_bf: u64;
var ro_b_blob: [u8; 32];        // BE
var ro_has_blob: u64;
@capacity(RO_BHMAX, full) var ro_bh_n: u64;
var ro_bh_num: [u64; RO_BHMAX];
var ro_bh_h: [u8; 8192];        // 32 per entry
var ro_benv: [u8; BE_SIZE];

// saved around a run
var ro_bh_save: [u8; 8192];     // 256 x 32
var ro_bhn_save: [u64; 256];
var ro_saved: u64;
var ro_blob_save: u64;
var ro_blobw_save: [u8; 32];    // ev_blobfee

@total @once fn ro_init() -> u64 {
    if ro_inited == 1 {
        return 0;
    }
    ro_inited = 1;
    ro_sk = nd_mmap(RO_SKB);
    ro_sv = nd_mmap(RO_SKB);
    ro_heap = nd_mmap(RO_HEAP);
    return 0;
}

@total fn ro_block_clear() -> u64 {
    ro_b_on = 0;
    ro_has_num = 0;
    ro_has_time = 0;
    ro_has_gl = 0;
    ro_has_cb = 0;
    ro_has_rnd = 0;
    ro_has_bf = 0;
    ro_has_blob = 0;
    ro_bh_n = 0;
    return 0;
}

@total fn ro_reset() -> u64 {
    ro_init();
    ro_n = 0;
    ro_ns = 0;
    ro_hp = 0;
    return ro_block_clear();
}

@total fn ro_any() -> u64 {
    return ro_n != 0 || ro_b_on != 0 || ro_bh_n != 0;
}

// ---- error messages ------------------------------------------------------------------
// Built in rom_mb, cut at 65536 bytes as rc_msg cut them (node/rpc_call.tl's
// rc_m_b), so these error paths (and node/rpc_trace_call.tl's) need neither
// rc_init's buffer nor the @legacy rc_m_* builders.
var rom_mb: [u8; 65536];
var rom_mn: u64;
@total fn rom_m_b(c: u64) -> u64 {
    let n = rom_mn;
    if n < 65536 {
        rom_mb[n] = c & 255;
        rom_mn = n + 1;
    }
    return 0;
}
// Literal lit (NUL-terminated within its cap bytes).
@total @span(lit, cap) fn rom_m_lit(lit: u64, cap: u64) -> u64 {
    let i = 0;
    while i < cap && i < 128 && load8(lit + i) != 0 fuel 128 {
        rom_m_b(load8(lit + i));
        i = i + 1;
    }
    return 0;
}
@total @span(p, n) @pre(n <= 16777216) fn rom_m_bytes(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && rom_mn < 65536 fuel 16777216 {
        rom_m_b(load8(p + i));
        i = i + 1;
    }
    return 0;
}
// p[1..n-1]: a JSON string's bytes without its quotes.
@total @span(p, n) @pre(n <= 16777216) fn rom_m_inner(p: u64, n: u64) -> u64 {
    let i = 1;
    while i < n && rom_mn < 65536 fuel 16777216 {
        if i + 1 == n {
            break;              // the closing quote
        }
        rom_m_b(load8(p + i));
        i = i + 1;
    }
    return 0;
}
// "0x" and p[0..n] in lowercase hex.
@total @span(p, n) @pre(n <= 65536) fn rom_m_hex(p: u64, n: u64) -> u64 {
    rom_m_b('0');
    rom_m_b('x');
    let i = 0;
    while i < n fuel 65536 {
        let c = load8(p + i);
        rom_m_b(hex_nib((c >> 4) & 15));
        rom_m_b(hex_nib(c & 15));
        i = i + 1;
    }
    return 0;
}
var rom_dd: [u8; 24];
@total fn rom_m_dec(v: u64) -> u64 {
    if v == 0 {
        return rom_m_b('0');
    }
    let k = 0;
    while v > 0 && k < 24 fuel 24 {
        rom_dd[k] = '0' + v % 10;
        v = v / 10;
        k = k + 1;
    }
    while k > 0 fuel 24 {
        k = k - 1;
        if k < 24 {
            rom_m_b(rom_dd[k]);
        }
    }
    return 0;
}
fn rom_m_fail(code: u64) -> u64 {
    let n = rom_mn;
    if n > 65536 {
        n = 65536;              // never: rom_m_b stops at 65536
    }
    return rpc_fail_buf(1, code, rom_mb, n);
}
// The message as the error's data string (after rpc_inv).
fn rom_m_data() -> u64 {
    let n = rom_mn;
    if n > 65536 {
        n = 65536;              // never: rom_m_b stops at 65536
    }
    rpc_set_data(rom_mb, n);
    rpc_edata_str = 1;
    return 1;
}

// ---- serde errors ------------------------------------------------------------------
// "Invalid params" with serde_json's message and the column (the byte
// offset past the offending token within the param's text).

var ro_m_len: [u8; 24] = "invalid string length";
var ro_m_at: [u8; 24] = " at line 1 column ";
var ro_m_unk1: [u8; 16] = "unknown field `";
var ro_m_unk2: [u8; 128] = "`, expected one of `balance`, `nonce`, `code`, `state`, `stateDiff`, `MovePrecompileToAddress`, `movePrecompileToAddress`";
var ro_m_seq: [u8; 40] = "invalid type: sequence, expected a map";
var ro_m_qte: [u8; 16] = "expected `\"`";
var ro_m_num: [u8; 16] = "invalid number";
var ro_pbase: u64;              // the param's first byte

// at: the address past the offending token (the column counts from ro_pbase).
fn ro_serde_end(at: u64) -> u64 {
    rom_m_lit(ro_m_at, 24);
    rom_m_dec(wsub(at, ro_pbase));
    rpc_inv();
    return rom_m_data();
}

fn ro_err_len(end: u64) -> u64 {
    rom_mn = 0;
    rom_m_lit(ro_m_len, 24);
    return ro_serde_end(end);
}

@total fn ro_bad() -> u64 {
    rpc_inv();
    return 1;
}

// ---- object members ------------------------------------------------------------------

// Indexes into the object's span:
var ro_kq: u64;                 // the key's opening quote
var ro_ko: u64;                 // key (quotes excluded)
var ro_kn: u64;
var ro_ke: u64;                 // past the key's closing quote
var ro_vo: u64;
var ro_vn: u64;
var ro_mend: u64;               // 1: the object ended

// The member at index i of the object a[0..n] (i past '{' or ','): sets
// the key and value indexes and returns the index past the member's ','
// or '}' (ro_mend 1 at '}'); 0 when malformed. An empty object answers
// past its '}' with ro_kn = 0xffffffff.
@span(a, n) @pre(n <= 268435456) fn ro_member(a: u64, n: u64, i: u64) -> u64 {
    ro_mend = 0;
    let p = rq_ws_i(a, n, i);
    if p < n && load8(a + p) == '}' {
        ro_mend = 1;
        ro_kn = 4294967295;
        return p + 1;
    }
    if p >= n || load8(a + p) != '"' {
        return 0;
    }
    let ke = rq_str_end_i(a, n, p);
    if ke == 0 || ke < p + 2 {
        return 0;               // ke < p + 2 never: past the closing quote
    }
    ro_kq = p;
    ro_ko = p + 1;
    ro_kn = wsub(ke, p + 2);     // no wrap: ke >= p + 2 above
    ro_ke = ke;
    p = rq_ws_i(a, n, ke);
    if p >= n || load8(a + p) != ':' {
        return 0;
    }
    let vs = rq_ws_i(a, n, p + 1);
    let ve = rq_skip_i(a, n, vs);
    if ve == 0 || ve < vs {
        return 0;               // ve < vs never: the value's end
    }
    ro_vo = vs;
    ro_vn = ve - vs;
    p = rq_ws_i(a, n, ve);
    if p >= n {
        return 0;
    }
    if load8(a + p) == '}' {
        ro_mend = 1;
        return p + 1;
    }
    if load8(a + p) != ',' {
        return 0;
    }
    return p + 1;
}

@total @span(p, n) fn ro_is_null(p: u64, n: u64) -> u64 {
    return n == 4 && load8(p) == 'n';
}

// Fixed bytes (an address, a B256) from the string a[0..n]: exactly nb
// bytes into dst; 1 with the error set.
@span(a, n, dst, nb) @pre(n <= 268435456) fn ro_fixed(a: u64, n: u64, dst: u64, nb: u64) -> u64 {
    if n < 2 || nb > 32 || load8(a) != '"' {
        return ro_bad();        // nb > 32 never: an address or a B256
    }
    if n != 2 * nb + 4 {
        return ro_err_len(wadd(a, n));
    }
    if rq_hex(a, n, dst, nb) != nb {
        return ro_bad();
    }
    return 0;
}

// A 32-byte big-endian word from a U256 quantity string; 1 with the error set.
@span(a, n, dst, 32) @pre(n <= 268435456) fn ro_u256(a: u64, n: u64, dst: u64) -> u64 {
    if rq_word(a, n, dst) != 0 {
        return ro_bad();
    }
    return 0;
}

// The low 64 bits of a 32-byte big-endian word; ro_big 1 when it is larger.
var ro_big: u64;
@total @span(w, 32) fn ro_low64(w: u64) -> u64 {
    ro_big = 0;
    let j = 0;
    while j < 24 fuel 24 {
        if load8(w + j) != 0 {
            ro_big = 1;
        }
        j = j + 1;
    }
    let v = 0;
    j = 24;
    while j < 32 fuel 32 {
        v = (v << 8) | load8(w + j);
        j = j + 1;
    }
    return v;
}

// ---- StateOverride -------------------------------------------------------------------

var ro_k_bal: [u8; 8] = "balance";
var ro_k_nonce: [u8; 8] = "nonce";
var ro_k_code: [u8; 8] = "code";
var ro_k_state: [u8; 8] = "state";
var ro_k_diff: [u8; 16] = "stateDiff";
var ro_k_mv1: [u8; 32] = "movePrecompileToAddress";
var ro_k_mv2: [u8; 32] = "MovePrecompileToAddress";

// The storage map (state or stateDiff) of account i at a[0..n]. A map
// past the loop's bound is invalid (RO_SMAX stops it first).
@must @span(a, n) @pre(i < RO_AMAX) fn ro_slots(i: u64, a: u64, n: u64) -> u64 {
    if n == 0 || n > RO_NMAX || load8(a) != '{' {
        return ro_bad();
    }
    let p = 1;
    let it = 0;
    while it < 1048576 fuel 1048576 {
        it = it + 1;
        p = ro_member(a, n, p);
        if p == 0 {
            return ro_bad();
        }
        if ro_kn == 4294967295 {
            return 0;
        }
        let s = ro_ns;
        if s >= RO_SMAX {
            return ro_bad();
        }
        let end = ro_mend;
        let vo = ro_vo;
        let vn = ro_vn;
        let kq = ro_kq;
        let kqn = wadd(ro_kn, 2);
        if vn > RO_NMAX || kqn > RO_NMAX {
            return ro_bad();    // never: within n
        }
        if ro_sk == 0 {
            return ro_bad();    // never: ro_init mapped it
        }
        if ro_fixed(mem_sl(a, n, kq, kqn), kqn, mem_sl(ro_sk, RO_SKB, 32 * s, 32), 32) != 0 {
            return 1;
        }
        if ro_sv == 0 {
            return ro_bad();    // never: ro_init mapped it
        }
        if ro_fixed(mem_sl(a, n, vo, vn), vn, mem_sl(ro_sv, RO_SKB, 32 * s, 32), 32) != 0 {
            return 1;
        }
        ro_ns = s + 1;
        ro_sn[i] = wadd(ro_sn[i], 1);
        if end == 1 {
            return 0;
        }
    }
    return ro_bad();
}

// Account i's override at a[0..n]. More members than the loop's bound
// (65 and up, so repeated fields) are invalid.
@unspecced("ro_nonce[i] is the nonce an eth_call override requests: no g[x] clause yet (its index or value is no parameter, or a call or loop ends the cell fact)") @span(a, n) @pre(i < RO_AMAX) fn ro_account(i: u64, a: u64, n: u64) -> u64 {
    if n == 0 || n > RO_NMAX || load8(a) != '{' {
        return ro_bad();
    }
    let p = 1;
    let it = 0;
    while it < 64 fuel 64 {
        it = it + 1;
        p = ro_member(a, n, p);
        if p == 0 {
            return ro_bad();
        }
        if ro_kn == 4294967295 {
            return 0;
        }
        let ko = ro_ko;
        let kn = ro_kn;
        let ke = ro_ke;
        let vn = ro_vn;
        let end = ro_mend;
        if vn > RO_NMAX {
            return ro_bad();    // never: within n
        }
        let v = mem_sl(a, n, ro_vo, vn);
        let null = ro_is_null(v, vn);
        if rq_eq_at(a, n, ko, kn, ro_k_bal) == 1 {
            if null == 0 {
                if ro_u256(v, vn, mem_sl(ro_bal, 8192, 32 * i, 32)) != 0 {
                    return 1;
                }
                ro_fl[i] = ro_fl[i] | RO_BAL;
            }
        } else if rq_eq_at(a, n, ko, kn, ro_k_nonce) == 1 {
            if null == 0 {
                ro_nonce[i] = rq_qty(v, vn);
                if rq_bad == 1 {
                    return ro_bad();
                }
                ro_fl[i] = ro_fl[i] | RO_NONCE;
            }
        } else if rq_eq_at(a, n, ko, kn, ro_k_code) == 1 {
            if null == 0 {
                if vn < 4 || load8(v) != '"' || (vn % 2) != 0 {
                    return ro_bad();
                }
                let nb = (vn - 4) / 2;
                let hp = ro_hp;
                if hp > RO_HEAP || nb > RO_HEAP - hp {
                    return ro_bad();
                }
                if ro_heap == 0 {
                    return ro_bad();    // never: ro_init mapped it
                }
                if nb > 0 && rq_hex(v, vn, mem_sl(ro_heap, RO_HEAP, hp, nb), nb) != nb {
                    return ro_bad();
                }
                ro_co[i] = hp;
                ro_cn[i] = nb;
                ro_hp = hp + nb;
                ro_fl[i] = ro_fl[i] | RO_CODE;
            }
        } else if rq_eq_at(a, n, ko, kn, ro_k_state) == 1 || rq_eq_at(a, n, ko, kn, ro_k_diff) == 1 {
            if null == 0 {
                let f = RO_STATE;
                if rq_eq_at(a, n, ko, kn, ro_k_diff) == 1 {
                    f = RO_DIFF;
                }
                if (ro_fl[i] & (RO_STATE | RO_DIFF)) == 0 {
                    ro_s0[i] = ro_ns;
                    ro_sn[i] = 0;
                }
                ro_fl[i] = ro_fl[i] | f;
                if ro_slots(i, v, vn) != 0 {
                    return 1;
                }
            }
        } else if rq_eq_at(a, n, ko, kn, ro_k_mv1) == 1 || rq_eq_at(a, n, ko, kn, ro_k_mv2) == 1 {
            if null == 0 {
                if ro_fixed(v, vn, ro_w, 20) != 0 {
                    return 1;
                }
            }
        } else {
            rom_mn = 0;
            rom_m_lit(ro_m_unk1, 16);
            if kn <= 65536 {
                rom_m_bytes(mem_sl(a, n, ko, kn), kn);
            } else {
                rom_m_bytes(mem_sl(a, n, ko, 65536), 65536);   // the message stops at 65536 bytes
            }
            rom_m_lit(ro_m_unk2, 128);
            return ro_serde_end(wadd(a, ke));
        }
        if end == 1 {
            return 0;
        }
    }
    return ro_bad();
}

// The stateOverrides param a[0..n]; base: the param's first byte (a lies
// within it). More accounts than the loop's bound are invalid (RO_AMAX
// stops them first).
@must @span(a, n) fn ro_parse_state(a: u64, n: u64, base: u64) -> u64 {
    ro_init();
    ro_n = 0;
    ro_ns = 0;
    ro_hp = 0;
    if n == 0 || ro_is_null(a, n) == 1 {
        return 0;
    }
    ro_pbase = base;
    if load8(a) == '[' {
        rom_mn = 0;
        rom_m_lit(ro_m_seq, 40);
        return ro_serde_end(a);
    }
    if load8(a) != '{' || n > RO_NMAX {
        return ro_bad();
    }
    let ad = mem_sl(ro_w, 256, 32, 20);
    let p = 1;
    let it = 0;
    while it < 1048576 fuel 1048576 {
        it = it + 1;
        p = ro_member(a, n, p);
        if p == 0 {
            return ro_bad();
        }
        if ro_kn == 4294967295 {
            return 0;
        }
        let vo = ro_vo;
        let vn = ro_vn;
        let end = ro_mend;
        let kq = ro_kq;
        let kqn = wadd(ro_kn, 2);
        if vn > RO_NMAX || kqn > RO_NMAX {
            return ro_bad();    // never: within n
        }
        if ro_fixed(mem_sl(a, n, kq, kqn), kqn, ad, 20) != 0 {
            return 1;
        }
        // a repeated address replaces the earlier entry (serde's map)
        let i = 0;
        while i < ro_n && i < RO_AMAX && mem_eq(mem_sl(ro_addr, 8192, 32 * i, 20), ad, 20) == 0 fuel RO_AMAX {
            i = i + 1;
        }
        if i == ro_n {
            if ro_n >= RO_AMAX {
                return ro_bad();
            }
            ro_n = ro_n + 1;
        }
        if i >= RO_AMAX {
            return ro_bad();    // never: i <= ro_n < RO_AMAX
        }
        mem_copy(mem_sl(ro_addr, 8192, 32 * i, 20), ad, 20);
        ro_fl[i] = 0;
        ro_sn[i] = 0;
        ro_s0[i] = ro_ns;
        if ro_account(i, mem_sl(a, n, vo, vn), vn) != 0 {
            return 1;
        }
        if end == 1 {
            return 0;
        }
    }
    return ro_bad();
}

// ---- apply-time errors -----------------------------------------------------------------

var ro_m_both1: [u8; 16] = "account ";
var ro_m_both2: [u8; 40] = " has both 'state' and 'stateDiff'";
var ro_m_7702a: [u8; 64] = "Invalid bytecode: Eip7702 is not 23 bytes long";
var ro_m_7702b: [u8; 64] = "Invalid bytecode: Unsupported Eip7702 version.";

fn ro_check() -> u64 {
    let i = 0;
    while i < ro_n && i < RO_AMAX fuel RO_AMAX {
        let f = ro_fl[i];
        let cn = ro_cn[i];
        if (f & RO_CODE) != 0 && cn >= 2 && ro_heap != 0 {
            let c = mem_sl(ro_heap, RO_HEAP, ro_co[i], cn);
            if load8(c) == 0xef && load8(c + 1) == 0x01 {
                if cn != 23 {
                    return rpc_fail(1, 32602, ro_m_7702a, 64);
                }
                if load8(c + 2) != 0 {
                    return rpc_fail(1, 32602, ro_m_7702b, 64);
                }
            }
        }
        if (f & RO_STATE) != 0 && (f & RO_DIFF) != 0 {
            rom_mn = 0;
            rom_m_lit(ro_m_both1, 16);
            rom_m_hex(mem_sl(ro_addr, 8192, 32 * i, 20), 20);
            rom_m_lit(ro_m_both2, 40);
            return rom_m_fail(32602);
        }
        i = i + 1;
    }
    return 0;
}

// ---- applying the state overrides ----------------------------------------------------------

// Into the open block: each account as overridden (an empty one given no
// storage is removed, as the override touches it under EIP-161; a full
// storage replacement wipes its slots first), then its slots.
fn ro_apply() -> u64 {
    if ro_n == 0 {
        return 0;
    }
    if ro_heap == 0 || ro_sk == 0 || ro_sv == 0 {
        return 0;               // never: parsing an account ran ro_init
    }
    mem_copy(ro_eh, imp_ehash, 32);
    let i = 0;
    let bal = mem_sl(ro_w, 256, 64, 32);
    let ch = mem_sl(ro_w, 256, 96, 32);
    while i < ro_n && i < RO_AMAX fuel RO_AMAX {
        let a = mem_sl(ro_addr, 8192, 32 * i, 20);
        let f = ro_fl[i];
        tp_if_account(a, bal, ch);
        let nonce = if_nonce;
        if (f & RO_NONCE) != 0 {
            nonce = ro_nonce[i];
        }
        if (f & RO_BAL) != 0 {
            mem_copy(bal, mem_sl(ro_bal, 8192, 32 * i, 32), 32);
        }
        let c = 0;
        let cn = 0;
        let kept = 0;           // 1: c is the iface's if_code (tp_ifcode)
        if (f & RO_CODE) != 0 {
            cn = ro_cn[i];
            if ro_heap == 0 {
                return 0;       // never: ro_init mapped it
            }
            c = mem_sl(ro_heap, RO_HEAP, ro_co[i], cn);
            if cn == 0 {
                mem_copy(ch, ro_eh, 32);
            } else {
                keccak256(c, cn, ch);
            }
        } else if (f & RO_STATE) != 0 && mem_eq(ch, ro_eh, 32) == 0 {
            // the destroy below drops the code: keep it
            @ignore("no code to keep: kept stays 0") if tp_if_code(ch) == IfRes.Ok {
                cn = if_code_len;
                if cn != 0 {
                    c = tp_ifcode(cn);
                    kept = 1;
                }
            }
        }
        let empty = 0;
        if nonce == 0 && hd_iszero(bal, 32) == 1 && mem_eq(ch, ro_eh, 32) == 1 {
            empty = 1;
        }
        let keep = 1;
        if empty == 1 && (f & RO_STATE) == 0 && ((f & RO_DIFF) == 0 || ro_sn[i] == 0) {
            keep = 0;
        }
        if (f & RO_STATE) != 0 || keep == 0 {
            tp_if_destroy(a);
        }
        if keep == 1 {
            let ln = cn;
            if ln >= TP_PTR_MAX {
                rt_fatal(99); return 0;   // never: no mapping is that long
            }
            if ln != 0 && (f & RO_CODE) != 0 && ro_heap != 0 {
                tp_if_set_code(a, mem_sl(ro_heap, RO_HEAP, ro_co[i], ln), ln);
            } else if ln != 0 && kept == 1 {
                // the code tp_if_code gave above: the destroy sets no if_code
                if tp_ifcode(ln) != c {
                    rt_fatal(99); return 0;
                }
                tp_if_set_code(a, tp_ifcode(ln), ln);
            }
            tp_if_set_account(a, nonce, bal, ch);
        }
        let k = 0;
        let s0 = ro_s0[i];
        let sn = ro_sn[i];
        while k < sn && k < RO_SMAX fuel RO_SMAX {
            if s0 >= RO_SMAX || k >= RO_SMAX - s0 {
                break;          // never: the slots lie below ro_ns <= RO_SMAX
            }
            let s = s0 + k;
            if ro_sk == 0 || ro_sv == 0 {
                return 0;       // never: ro_init mapped them
            }
            tp_if_sstore(a, mem_sl(ro_sk, RO_SKB, 32 * s, 32), mem_sl(ro_sv, RO_SKB, 32 * s, 32));
            k = k + 1;
        }
        i = i + 1;
    }
    return 0;
}

// ---- BlockOverrides --------------------------------------------------------------------

var ro_k_num: [u8; 8] = "number";
var ro_k_num2: [u8; 16] = "blockNumber";
var ro_k_diffy: [u8; 16] = "difficulty";
var ro_k_time: [u8; 8] = "time";
var ro_k_time2: [u8; 16] = "timestamp";
var ro_k_gl: [u8; 16] = "gasLimit";
var ro_k_cb: [u8; 16] = "coinbase";
var ro_k_cb2: [u8; 16] = "feeRecipient";
var ro_k_rnd: [u8; 8] = "random";
var ro_k_rnd2: [u8; 16] = "prevRandao";
var ro_k_bf: [u8; 8] = "baseFee";
var ro_k_bf2: [u8; 16] = "baseFeePerGas";
var ro_k_blob: [u8; 16] = "blobBaseFee";
var ro_k_br: [u8; 16] = "beaconRoot";
var ro_k_br2: [u8; 24] = "parentBeaconBlockRoot";
var ro_k_bh: [u8; 16] = "blockHash";

// The blockHash map at a[0..n]: u64 keys (decimal strings), B256 values. A
// key past u64 is invalid.
@must @span(a, n) fn ro_bhash(a: u64, n: u64) -> u64 {
    if n == 0 || n > RO_NMAX || load8(a) != '{' {
        return ro_bad();
    }
    let h = mem_sl(ro_w, 256, 128, 32);
    let p = 1;
    let it = 0;
    while it < 1048576 fuel 1048576 {
        it = it + 1;
        p = ro_member(a, n, p);
        if p == 0 {
            return ro_bad();
        }
        if ro_kn == 4294967295 {
            return 0;
        }
        let end = ro_mend;
        let ko = ro_ko;
        let kn = ro_kn;
        if kn == 0 || kn > RO_NMAX {
            return ro_bad();    // kn > RO_NMAX never: within n
        }
        let k = mem_sl(a, n, ko, kn);
        let v = 0;
        let j = 0;
        while j < kn && j < 32 fuel 32 {
            let d = load8(k + j);
            if d < '0' || d > '9' || (j == 1 && v == 0) {
                if j == 0 {
                    return ro_bad();
                }
                rom_mn = 0;
                if d >= '0' && d <= '9' {
                    rom_m_lit(ro_m_num, 16);    // a leading zero
                } else {
                    rom_m_lit(ro_m_qte, 16);
                }
                return ro_serde_end(wadd(wadd(a, ko), j + 1));
            }
            let dv = d - '0';
            if v > 1844674407370955161 || (v == 1844674407370955161 && dv > 5) {
                return ro_bad();
            }
            v = wadd(v * 10, dv);   // no wrap: the bound above
            j = j + 1;
        }
        if j < kn {
            return ro_bad();    // never: a 21st digit is past u64 first
        }
        let vn = ro_vn;
        if vn > RO_NMAX {
            return ro_bad();    // never: within n
        }
        if ro_fixed(mem_sl(a, n, ro_vo, vn), vn, h, 32) != 0 {
            return 1;
        }
        // a repeated number keeps the last hash (BTreeMap)
        let i = 0;
        while i < ro_bh_n && i < RO_BHMAX && ro_bh_num[i] != v fuel RO_BHMAX {
            i = i + 1;
        }
        if i == ro_bh_n {
            if ro_bh_n >= RO_BHMAX {
                return ro_bad();
            }
            ro_bh_n = ro_bh_n + 1;
        }
        if i >= RO_BHMAX {
            return ro_bad();    // never: i <= ro_bh_n < RO_BHMAX
        }
        ro_bh_num[i] = v;
        mem_copy(mem_sl(ro_bh_h, 8192, 32 * i, 32), h, 32);
        if end == 1 {
            return 0;
        }
    }
    return ro_bad();
}

// The blockOverrides param a[0..n]; base: the param's first byte (a lies
// within it). More members than the loop's bound (65 and up) are invalid.
@span(a, n) fn ro_parse_block(a: u64, n: u64, base: u64) -> u64 {
    ro_init();
    ro_block_clear();
    if n == 0 || ro_is_null(a, n) == 1 {
        return 0;
    }
    ro_pbase = base;
    if load8(a) != '{' || n > RO_NMAX {
        return ro_bad();
    }
    let p = 1;
    let w = mem_sl(ro_w, 256, 160, 32);
    let it = 0;
    let done = 0;
    while it < 64 && done == 0 fuel 64 {
        it = it + 1;
        p = ro_member(a, n, p);
        if p == 0 {
            return ro_bad();
        }
        if ro_kn == 4294967295 {
            done = 1;
            break;
        }
        let ko = ro_ko;
        let kn = ro_kn;
        let vn = ro_vn;
        let end = ro_mend;
        if vn > RO_NMAX {
            return ro_bad();    // never: within n
        }
        let v = mem_sl(a, n, ro_vo, vn);
        if ro_is_null(v, vn) == 0 {
            if rq_eq_at(a, n, ko, kn, ro_k_num) == 1 || rq_eq_at(a, n, ko, kn, ro_k_num2) == 1 {
                if ro_u256(v, vn, w) != 0 {
                    return 1;
                }
                ro_b_num = ro_low64(w);
                if ro_big == 1 {
                    ro_b_num = 18446744073709551615;
                }
                ro_has_num = 1;
            } else if rq_eq_at(a, n, ko, kn, ro_k_diffy) == 1 {
                if ro_u256(v, vn, w) != 0 {
                    return 1;
                }
            } else if rq_eq_at(a, n, ko, kn, ro_k_time) == 1 || rq_eq_at(a, n, ko, kn, ro_k_time2) == 1 {
                ro_b_time = rq_qty(v, vn);
                if rq_bad == 1 {
                    return ro_bad();
                }
                ro_has_time = 1;
            } else if rq_eq_at(a, n, ko, kn, ro_k_gl) == 1 {
                ro_b_gl = rq_qty(v, vn);
                if rq_bad == 1 {
                    return ro_bad();
                }
                ro_has_gl = 1;
            } else if rq_eq_at(a, n, ko, kn, ro_k_cb) == 1 || rq_eq_at(a, n, ko, kn, ro_k_cb2) == 1 {
                if ro_fixed(v, vn, ro_b_cb, 20) != 0 {
                    return 1;
                }
                ro_has_cb = 1;
            } else if rq_eq_at(a, n, ko, kn, ro_k_rnd) == 1 || rq_eq_at(a, n, ko, kn, ro_k_rnd2) == 1 {
                if ro_fixed(v, vn, ro_b_rnd, 32) != 0 {
                    return 1;
                }
                ro_has_rnd = 1;
            } else if rq_eq_at(a, n, ko, kn, ro_k_bf) == 1 || rq_eq_at(a, n, ko, kn, ro_k_bf2) == 1 {
                if ro_u256(v, vn, w) != 0 {
                    return 1;
                }
                ro_b_bf = ro_low64(w);       // saturating to u64
                if ro_big == 1 {
                    ro_b_bf = 18446744073709551615;
                }
                ro_has_bf = 1;
            } else if rq_eq_at(a, n, ko, kn, ro_k_blob) == 1 {
                if ro_u256(v, vn, ro_b_blob) != 0 {
                    return 1;
                }
                // saturating to u128
                let big = 0;
                let j = 0;
                while j < 16 fuel 16 {
                    if ro_b_blob[j] != 0 {
                        big = 1;
                    }
                    j = j + 1;
                }
                if big == 1 {
                    j = 0;
                    while j < 32 fuel 32 {
                        if j < 16 {
                            ro_b_blob[j] = 0;
                        } else {
                            ro_b_blob[j] = 255;
                        }
                        j = j + 1;
                    }
                }
                ro_has_blob = 1;
            } else if rq_eq_at(a, n, ko, kn, ro_k_br) == 1 || rq_eq_at(a, n, ko, kn, ro_k_br2) == 1 {
                if ro_fixed(v, vn, w, 32) != 0 {
                    return 1;
                }
            } else if rq_eq_at(a, n, ko, kn, ro_k_bh) == 1 {
                if ro_bhash(v, vn) != 0 {
                    return 1;
                }
            }
        }
        if end == 1 {
            done = 1;
        }
    }
    if done == 0 {
        return ro_bad();
    }
    ro_b_on = ro_has_num | ro_has_time | ro_has_gl | ro_has_cb | ro_has_rnd | ro_has_bf | ro_has_blob;
    return 0;
}

fn ro_env(base: u64) -> u64 {
    ro_init();
    if ro_b_on == 0 {
        return base;
    }
    mem_copy(ro_benv, base, BE_SIZE);
    if ro_has_num == 1 {
        span_st64(ro_benv, BE_SIZE / 8, BE_NUMBER / 8, ro_b_num);
    }
    if ro_has_time == 1 {
        span_st64(ro_benv, BE_SIZE / 8, BE_TIMESTAMP / 8, ro_b_time);
    }
    if ro_has_gl == 1 {
        span_st64(ro_benv, BE_SIZE / 8, BE_GAS_LIMIT / 8, ro_b_gl);
    }
    if ro_has_bf == 1 {
        span_st64(ro_benv, BE_SIZE / 8, BE_BASE_FEE / 8, ro_b_bf);
    }
    if ro_has_cb == 1 {
        let j = 0;
        while j < 32 fuel 32 {
            ro_benv[BE_COINBASE + j] = 0;
            j = j + 1;
        }
        mem_copy(mem_sl(ro_benv, BE_SIZE, BE_COINBASE, 20), ro_b_cb, 20);
    }
    if ro_has_rnd == 1 {
        mem_copy(mem_sl(ro_benv, BE_SIZE, BE_PREVRANDAO, 32), ro_b_rnd, 32);
    }
    return bufaddr(ro_benv);
}

// After exec_block_begin: the overridden number (num, the block's own
// when there is none), blob base fee and BLOCKHASH entries in place;
// ro_end puts the hash ring and the blob fee back.
fn ro_begin(num: u64) -> u64 {
    ro_saved = 0;
    ro_blob_save = tp_blobfee_fixed;
    if ro_any() == 0 {
        return 0;
    }
    if ro_has_num == 1 {
        let w = mem_sl(ro_w, 256, 192, 32);
        w_set64(w, ro_b_num);
        env_set(ENV_NUMBER, w);
    }
    if ro_has_blob == 1 {
        w_copy(ro_blobw_save, ev_blobfee);
        tp_blobfee_fixed = 1;
        w_from_be(ev_blobfee, ro_b_blob, 0, 32);
    }
    if ro_bh_n != 0 {
        if_bh_init();
        mem_copy(ro_bh_save, if_bh, 256 * 32);
        let i = 0;
        while i < 256 fuel 256 {
            ro_bhn_save[i] = if_bh_num[i];
            i = i + 1;
        }
        ro_saved = 1;
        i = 0;
        while i < ro_bh_n && i < RO_BHMAX fuel RO_BHMAX {
            let b = ro_bh_num[i];
            if b < num && num - b <= 256 {
                if_bh_put(b, mem_sl(ro_bh_h, 8192, 32 * i, 32));
            }
            i = i + 1;
        }
    }
    return 0;
}

fn ro_end() -> u64 {
    if ro_has_blob == 1 {
        w_copy(ev_blobfee, ro_blobw_save);
    }
    tp_blobfee_fixed = ro_blob_save;
    if ro_saved == 1 {
        mem_copy(if_bh, ro_bh_save, 256 * 32);
        let i = 0;
        while i < 256 fuel 256 {
            if_bh_num[i] = ro_bhn_save[i];
            i = i + 1;
        }
        ro_saved = 0;
    }
    return 0;
}

unitless ro_has_time "a 0/1 flag: the block override set a timestamp";
unitless ro_err_len "writes the serde 'invalid length' error and returns its status, not a length";
