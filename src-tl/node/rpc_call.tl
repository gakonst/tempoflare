// eth_call and eth_estimateGas (lane rpc-call) over the follower's latest
// state: the full state after the last imported block (node/state_full.tl)
// and that block's env (import.tl's imp_env), as reth answers "latest"
// (rpc-eth-api helpers/call.rs prepare_call_env, estimate.rs, with Tempo's
// overrides in tempo crates/node/src/rpc/mod.rs and error.rs).
//
//   rpc_eth_call(o, n) -> 0 / 1        o[0..n]: the call object
//   rpc_eth_estimate(o, n) -> 0 / 1
//
// On success the result value is written with the rj_* writer
// (node/rpc_json.tl); on failure the error goes through rpc_fail /
// rpc_fail_buf / rpc_set_data (node/rpc.tl, or node/rpc_err_stub.tl).
//
// Each execution is a synthetic transaction of the request (legacy when it
// names gasPrice or no fee at all, 1559 for maxFeePerGas /
// maxPriorityFeePerGas, 2930 for a legacy request with an access list)
// encoded and decoded through the node codec, run by handler.tl's exec_tx
// inside a block opened on the committed state and dropped afterwards
// (state_begin_block .. state_abort), so the state is left exactly as it
// was. Simulation mode (tx.tl tz_rpc, handler.tl hd_rpc): reth's call env
// removes the block gas limit, the EIP-7825 cap, the base fee and EIP-3607
// checks, and FEE_CHARGE (nothing collected, no balance check); the nonce is
// the sender's own. An eth_call with no fee (gas price 0) runs with base fee 0.

@deterministic;

const RC_GASCAP = 50000000;     // reth RPC_DEFAULT_GAS_CAP (--rpc.gascap)
const RC_DCAP = 16777216;       // call data bytes
const RC_OUTCAP = 16777216;     // return data bytes
const RC_ALB = 131072;          // 32 * RC_ALMAX: rc_al_a's bytes
const RC_ALMAX = 4096;          // access list addresses (a request's: 64; node/rpc_access.tl's answers more)
const RC_AKMAX = 16384;         // access list keys
const RC_STIPEND = 2300;        // CALL_STIPEND_GAS (estimate's optimistic limit)
const RC_MIN_GAS = 21000;       // MIN_TRANSACTION_GAS
const RC_CMAX = 64;             // calls of an AA request
const RC_AKB = 524288;          // 32 * RC_AKMAX: rc_ak's bytes
const RC_CB = 2048;             // 32 * RC_CMAX: rc_c_to's and rc_c_val's bytes
const RC_MSGB = 65792;          // rc_msg's bytes (65536 written, rc_m_b)
const RC_TXB = 17825792;        // RC_DCAP + 1048576: rc_txb's bytes

// rc_exec outcomes
enum RcOutcome {
    Ok,      // success: rc_out / rc_on
    Revert,  // revert: rc_out / rc_on the revert data
    Halt,    // exceptional halt (rc_halt)
    Invalid, // not executable: rc_txerr / rc_fee_err
    Na,      // the node cannot execute it (unavailable seam)
}

var rc_inited: u64;
var rc_w: u64;                  // scratch words rc_w + 32k, k < 16
var rc_from: [u8; 32];          // 20 used
var rc_to: u64;
var rc_has_to: u64;
var rc_data: u64;               // mmap RC_DCAP
var rc_dlen: u64;
var rc_has_gas: u64;
var rc_gas: Gas;
var rc_has_gp: u64;
var rc_gp: u64;                 // 32-byte BE words
var rc_has_mf: u64;
var rc_mf: u64;
var rc_has_mp: u64;
var rc_mp: u64;
var rc_value: u64;
var rc_al_n: u64;
var rc_al_a: u64;               // 32 per address (20 used)

// The nonce precompile's address (0x4e4f4e4345 00.., as handler.tl's
// hd_a_nonce) in a 32-byte buffer of its own.
var rc_na: [u8; 32];
@total @span(return, 32) fn rc_nonce_addr() -> u64 {
    rc_na[0] = 0x4e;
    rc_na[1] = 0x4f;
    rc_na[2] = 0x4e;
    rc_na[3] = 0x43;
    rc_na[4] = 0x45;
    return bufaddr(rc_na);
}

// A simulated block over the head state: state_begin_block with no parent
// root (0).
fn rcl_begin(number: BlockNum) -> u64 { return state_begin_block(number, 0); }

// Address i of the request's access list (its 20 bytes).
// (halts before rc_init and on i >= RC_ALMAX)

@halts("unreviewed") @span(return, 20) fn rc_al_at(i: u64) -> u64 {
    if rc_al_a == 0 {
        rt_fatal(99);
    }
    if i >= RC_ALMAX {
        rt_fatal(99);
    }
    return mem_sl(rc_al_a, RC_ALB, 32 * i, 20);
}
var rc_al_k0: [u64; RC_ALMAX];  // first key index of each address
var rc_al_kn: [u64; RC_ALMAX];
var rc_ak: u64;                 // 32 per key
var rc_ak_n: u64;
var rc_aeo: [u64; 64];          // outer access list elements (rq_elems reuses its arrays)
var rc_aen: [u64; 64];
var rc_env: u64;                // BE_SIZE: the env of the simulated block
var rc_zero_bf: u64;            // run with base fee 0
var rc_ty: TxType;                // synthetic tx type
var rc_txb: u64;                // its encoding (mmap)
var rc_out: u64;                // mmap RC_OUTCAP
var rc_on: u64;
var rc_used: u64;               // gas used (refund applied, floor)
var rc_refund: u64;
var rc_txerr: u64;              // TXERR_* of an RcOutcome.Invalid
var rc_fee_err: u64;            // handler.tl hd_fc_last of an RcOutcome.Invalid (1 not TIP-20, 2 not USD); 4: no fee token covers the fee
var rc_halt: RcHalt;            // an RcOutcome.Halt's reason
var rc_bal: u64;                // 32
var rc_ch: u64;                 // 32
var rc_msg: u64;                // message buffer
var rc_mn: u64;
var rc_ka: u64;                 // 20 bytes: created address
// Tempo AA requests (TempoTransactionRequest::has_aa_fields): a 0x76
// transaction of calls ++ [the to call], a mock secp256k1 signature
var rc_aa: u64;
var rc_ft: u64;                 // 32: feeToken (20 used)
var rc_has_ft: u64;
var rc_nk: u64;                 // 32: nonceKey
var rc_vb: u64;
var rc_va: u64;
var rc_nc: u64;                 // calls (the to call not counted)
var rc_c_to: u64;               // 32 per call (20 used)
var rc_c_hto: [u64; RC_CMAX];
var rc_c_val: u64;              // 32 per call
var rc_c_d: [u64; RC_CMAX];     // data offset in rc_data
var rc_c_n: [u64; RC_CMAX];
var rc_ceo: [u64; RC_CMAX];
var rc_cen: [u64; RC_CMAX];
var rc_inv: u64;                // handler.tl hd_inv_last of an invalid AA request
var rc_freq: u64;               // 32: InsufficientFeeTokenBalance fee
var rc_fhave: u64;              // 32: and balance

// (rc_et_init's error table is parsed on first use, by rc_fail_revert.)
@total @once fn rc_init() -> u64 {
    if rc_inited == 1 {
        return 0;
    }
    rc_inited = 1;
    rc_w = nd_alloc(512);
    rc_to = nd_alloc(32);
    rc_data = nd_mmap(RC_DCAP);
    rc_gp = nd_alloc(32);
    rc_mf = nd_alloc(32);
    rc_mp = nd_alloc(32);
    rc_value = nd_alloc(32);
    rc_al_a = nd_alloc(RC_ALB);
    rc_ak = nd_alloc(RC_AKB);
    rc_env = nd_alloc(BE_SIZE);
    rc_txb = nd_mmap(RC_TXB);
    rc_out = nd_mmap(RC_OUTCAP);
    rc_bal = nd_alloc(32);
    rc_ch = nd_alloc(32);
    rc_msg = nd_alloc(RC_MSGB);
    rc_ka = nd_alloc(32);
    rc_freq = nd_alloc(32);
    rc_ft = nd_alloc(32);
    rc_nk = nd_alloc(32);
    rc_c_to = nd_alloc(RC_CB);
    rc_c_val = nd_alloc(RC_CB);
    rc_fhave = nd_alloc(32);
    return 0;
}

@halts("unreviewed") @pre(k <= 15) @span(return, 32) fn rc_tw(k: u64) -> u64 {
    if rc_w == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_w, 512, 32 * k, 32);
}

@total fn rc_min(a: u64, b: u64) -> u64 {
    if a < b {
        return a;
    }
    return b;
}

// ---- messages ------------------------------------------------------------------

@total fn rc_m_reset() -> u64 {
    rc_mn = 0;
    return 0;
}

@halts("unreviewed") fn rc_m_b(c: u64) -> u64 {
    let n = rc_mn;
    if n < 65536 {
        if rc_msg == 0 {
            rt_fatal(99);
        }
        store8(rc_msg + n, c & 255);
        rc_mn = n + 1;
    }
    return 0;
}

@span(s, cap) @pre(cap <= 65536) fn rc_m_lit(s: u64, cap: u64) -> u64 {
    let i = 0;
    while i < cap && load8(s + i) != 0 fuel 65536 {
        rc_m_b(load8(s + i));
        i = i + 1;
    }
    return 0;
}

@span(p, n) @pre(n <= 16777216) fn rc_m_bytes(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 16777216 {
        rc_m_b(load8(p + i));
        i = i + 1;
    }
    return 0;
}

var rc_dd: [u8; 96];
fn rc_m_dec(v: u64) -> u64 {
    if v == 0 {
        return rc_m_b('0');
    }
    let k = 0;
    while v > 0 && k < 24 fuel 24 {
        rc_dd[k] = '0' + v % 10;
        v = v / 10;
        k = k + 1;
    }
    while k > 0 fuel 24 {
        k = k - 1;
        if k < 24 {
            rc_m_b(rc_dd[k]);
        }
    }
    return 0;
}

// Decimal of the 32-byte big-endian word at p (long division by 10 on a copy).
var rc_dw: [u8; 32];
@span(p, 32) fn rc_m_dec256(p: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        rc_dw[i] = load8(p + i);
        i = i + 1;
    }
    let k = 0;
    while k < 80 fuel 80 {
        let r = 0;
        let nz = 0;
        i = 0;
        while i < 32 fuel 32 {
            if r > 9 {
                r = 9;          // never: r is a remainder of a division by 10
            }
            let cur = r * 256 + rc_dw[i];
            rc_dw[i] = cur / 10;
            r = cur % 10;
            if rc_dw[i] != 0 {
                nz = 1;
            }
            i = i + 1;
        }
        rc_dd[k] = '0' + r;
        k = k + 1;
        if nz == 0 {
            break;
        }
    }
    if k > 80 {
        k = 80;
    }
    while k > 0 fuel 96 {
        k = k - 1;
        rc_m_b(rc_dd[k]);
    }
    return 0;
}

@pre(d <= 15) fn rc_m_nib(d: u64) -> u64 {
    return rc_m_b(hex_nib(d));
}

@span(p, n) @pre(n <= 65536) fn rc_m_hex(p: u64, n: u64) -> u64 {
    rc_m_b('0');
    rc_m_b('x');
    let i = 0;
    while i < n fuel 65536 {
        rc_m_nib(load8(p + i) >> 4);
        rc_m_nib(load8(p + i) & 15);
        i = i + 1;
    }
    return 0;
}

// A word as hex without leading zeros ({:x}).
@span(w, 32) fn rc_m_hexw(w: u64) -> u64 {
    let i = 0;
    while i < 31 && load8(w + i) == 0 fuel 32 {
        i = i + 1;
    }
    let b = load8(w + i);
    if b >= 16 {
        rc_m_nib(b >> 4);
    }
    rc_m_nib(b & 15);
    i = i + 1;
    while i < 32 fuel 32 {
        rc_m_nib(load8(w + i) >> 4);
        rc_m_nib(load8(w + i) & 15);
        i = i + 1;
    }
    return 0;
}

// EIP-55 checksummed address (alloy's Address Display).
var rc_cs: [u8; 48];
var rc_csh: [u8; 32];
@span(a20, 20) fn rc_m_addr_cs(a20: u64) -> u64 {
    let i = 0;
    while i < 20 fuel 20 {
        let b = load8(a20 + i);
        let h = b >> 4;
        let l = b & 15;
        if h < 10 {
            rc_cs[2 * i] = '0' + h;
        } else {
            rc_cs[2 * i] = 'a' + h - 10;
        }
        if l < 10 {
            rc_cs[2 * i + 1] = '0' + l;
        } else {
            rc_cs[2 * i + 1] = 'a' + l - 10;
        }
        i = i + 1;
    }
    keccak256(bufaddr(rc_cs), 40, bufaddr(rc_csh));
    rc_m_b('0');
    rc_m_b('x');
    i = 0;
    while i < 40 fuel 40 {
        let c = rc_cs[i];
        let hn = rc_csh[i / 2];
        if i % 2 == 0 {
            hn = hn >> 4;
        } else {
            hn = hn & 15;
        }
        if c >= 'a' && hn >= 8 {
            c = c - 32;
        }
        rc_m_b(c);
        i = i + 1;
    }
    return 0;
}

fn rc_fail_msg(neg: u64, code: u64) -> u64 {
    let n = rc_m_len();
    if n > 65536 {
        n = 65536;              // never: rc_m_len
    }
    return rpc_fail_buf(neg, code, rc_msgp(), n);
}

// ---- request -------------------------------------------------------------------

var rc_k_from: [u8; 8] = "from";
var rc_k_to: [u8; 8] = "to";
var rc_k_gas: [u8; 8] = "gas";
var rc_k_gp: [u8; 16] = "gasPrice";
var rc_k_mf: [u8; 16] = "maxFeePerGas";
var rc_k_mp: [u8; 24] = "maxPriorityFeePerGas";
var rc_k_value: [u8; 8] = "value";
var rc_k_data: [u8; 8] = "data";
var rc_k_input: [u8; 8] = "input";
var rc_k_al: [u8; 16] = "accessList";
var rc_k_addr: [u8; 8] = "address";
var rc_k_keys: [u8; 16] = "storageKeys";
var rc_lnull: [u8; 8] = "null";
var rc_m_badp: [u8; 32] = "invalid call object";
var rc_m_both: [u8; 72] = "both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified";
var rc_m_dboth: [u8; 64] = "both \"data\" and \"input\" are set and not equal";

// The value of key k in o[0..n] when present and not null (rq_voff / rq_vn).
@span(o, n) fn rc_get(o: u64, n: u64, k: u64) -> u64 {
    if rq_get(o, n, k) == 0 {
        return 0;
    }
    if rq_vn == 4 && rq_eq(rc_val(o, n, 4), 4, rc_lnull) == 1 {
        return 0;
    }
    return 1;
}

// A quantity at key k as a word at dst: 0 absent, 1 present, 2 malformed.
@span(o, n, dst, 32) fn rc_word_opt(o: u64, n: u64, k: u64, dst: u64) -> u64 {
    hd_zero(dst, 32);
    if rc_get(o, n, k) == 0 {
        return 0;
    }
    let vn = rq_vn;
    if vn > 268435456 {
        return 2;               // never, as rc_vhex
    }
    if rq_word(rc_val(o, n, vn), vn, dst) != 0 {
        return 2;
    }
    return 1;
}

@span(o, n) fn rc_parse(o: u64, n: u64) -> u64 {
    rc_init();
    hd_zero(bufaddr(rc_from), 32);
    hd_zero(rc_p_to(), 32);
    rc_has_to = 0;
    rc_dlen = 0;
    rc_has_gas = 0;
    rc_gas = 0;
    rc_al_n = 0;
    rc_ak_n = 0;
    let i = 0;
    if n == 0 || n > 268435456 {
        return rpc_fail(1, 32602, rc_m_badp, 32);
    }
    let p = rq_ws_i(o, n, 0);
    if p >= n || load8(o + p) != '{' {
        return rpc_fail(1, 32602, rc_m_badp, 32);
    }
    if rc_get(o, n, rc_k_from) == 1 {
        if rc_vhex(o, n, bufaddr(rc_from), 20) != 20 {
            return rpc_fail(1, 32602, rc_m_badp, 32);
        }
    }
    if rc_get(o, n, rc_k_to) == 1 {
        if rc_vhex(o, n, rc_p_to(), 20) != 20 {
            return rpc_fail(1, 32602, rc_m_badp, 32);
        }
        rc_has_to = 1;
    }
    if rc_get(o, n, rc_k_gas) == 1 {
        rc_gas = rc_vqty(o, n);
        if rq_bad == 1 {
            return rpc_fail(1, 32602, rc_m_badp, 32);
        }
        rc_has_gas = 1;
    }
    rc_has_gp = rc_word_opt(o, n, rc_k_gp, rc_p_gp());
    rc_has_mf = rc_word_opt(o, n, rc_k_mf, rc_p_mf());
    rc_has_mp = rc_word_opt(o, n, rc_k_mp, rc_p_mp());
    let hv = rc_word_opt(o, n, rc_k_value, rc_p_value());
    if rc_has_gp == 2 || rc_has_mf == 2 || rc_has_mp == 2 || hv == 2 {
        return rpc_fail(1, 32602, rc_m_badp, 32);
    }
    if rc_has_gp == 1 && (rc_has_mf == 1 || rc_has_mp == 1) {
        return rpc_fail(1, 32602, rc_m_both, 72);
    }
    // input wins over data; both set and different is an error
    let hi = rc_get(o, n, rc_k_input);
    let ioff = rq_voff;
    let inn = rq_vn;
    let hd = rc_get(o, n, rc_k_data);
    if hi == 1 {
        if inn > 268435456 {
            return rpc_fail(1, 32602, rc_m_badp, 32);   // never: inside the param
        }
        let iv = mem_sl(o, n, ioff, inn);
        let dn = rq_hex(iv, inn, rc_data_at(0, RC_DCAP), RC_DCAP);
        if dn == 4294967295 {
            return rpc_fail(1, 32602, rc_m_badp, 32);
        }
        rc_dlen = dn;
        if hd == 1 {
            if rq_vn != inn || mem_eq(rc_val(o, n, inn), iv, inn) == 0 {
                return rpc_fail(1, 32602, rc_m_dboth, 64);
            }
        }
    } else if hd == 1 {
        let dn = rc_vhex(o, n, rc_data_at(0, RC_DCAP), RC_DCAP);
        if dn == 4294967295 {
            return rpc_fail(1, 32602, rc_m_badp, 32);
        }
        rc_dlen = dn;
    }
    if rc_get(o, n, rc_k_al) == 1 {
        let na = rc_velems(o, n);
        if na == 4294967295 || na > 64 {
            return rpc_fail(1, 32602, rc_m_badp, 32);
        }
        i = 0;
        while i < na fuel 64 {
            rc_aeo[i] = rq_eo[i];
            rc_aen[i] = rq_en[i];
            i = i + 1;
        }
        i = 0;
        while i < na fuel 64 {
            let en = rc_aen[i];
            let e = rc_sub(o, n, rc_aeo[i], en);
            if rc_get(e, en, rc_k_addr) == 0 || rc_vhex(e, en, rc_al_at(i), 20) != 20 {
                return rpc_fail(1, 32602, rc_m_badp, 32);
            }
            let k0 = rc_ak_n;
            if k0 > RC_AKMAX {
                return rpc_fail(1, 32602, rc_m_badp, 32);   // never: kept below
            }
            rc_al_k0[i] = k0;
            rc_al_kn[i] = 0;
            if rc_get(e, en, rc_k_keys) == 1 {
                let nk = rc_velems(e, en);
                if nk == 4294967295 || nk > 64 || k0 > RC_AKMAX - nk {
                    return rpc_fail(1, 32602, rc_m_badp, 32);
                }
                let j = 0;
                while j < nk fuel 64 {
                    if rc_elhex(e, en, j, rc_ak_at(k0 + j), 32) != 32 {
                        return rpc_fail(1, 32602, rc_m_badp, 32);
                    }
                    rc_ak_n = k0 + j + 1;
                    j = j + 1;
                }
                rc_al_kn[i] = nk;
            }
            i = i + 1;
        }
        rc_al_n = na;
    }
    return rc_parse_aa(o, n);
}

var rc_k_ft: [u8; 16] = "feeToken";
var rc_k_nk: [u8; 16] = "nonceKey";
var rc_k_calls: [u8; 8] = "calls";
var rc_k_vb: [u8; 16] = "validBefore";
var rc_k_va: [u8; 16] = "validAfter";
var rc_k_un1: [u8; 8] = "keyType";
var rc_k_un2: [u8; 8] = "keyData";
var rc_k_un3: [u8; 8] = "keyId";
var rc_k_un4: [u8; 24] = "keyAuthorization";
var rc_k_un5: [u8; 24] = "aaAuthorizationList";
var rc_k_un6: [u8; 24] = "feePayerSignature";
var rc_m_unsup: [u8; 64] = "unsupported Tempo call field (keys, authorizations, sponsor)";
var rc_m_invp: [u8; 16] = "Invalid params";
var rc_m_noval: [u8; 56] = "\"missing field `value` at line 1 column ";
var rc_m_nocall: [u8; 56] = "Missing 'calls' or 'to' field for Tempo transaction.";

// The Tempo fields of the call object.
@span(o, n) fn rc_parse_aa(o: u64, n: u64) -> u64 {
    rc_aa = 0;
    rc_has_ft = 0;
    rc_nc = 0;
    rc_vb = 0;
    rc_va = 0;
    hd_zero(rc_p_nk(), 32);
    if rc_get(o, n, rc_k_un1) + rc_get(o, n, rc_k_un2) + rc_get(o, n, rc_k_un3) + rc_get(o, n, rc_k_un4) + rc_get(o, n, rc_k_un5) + rc_get(o, n, rc_k_un6) != 0 {
        return rpc_fail(1, 32603, rc_m_unsup, 64);
    }
    if rc_get(o, n, rc_k_ft) == 1 {
        hd_zero(rc_p_ft(), 32);
        if rc_vhex(o, n, rc_p_ft(), 20) != 20 {
            return rpc_fail(1, 32602, rc_m_badp, 32);
        }
        rc_has_ft = 1;
        rc_aa = 1;
    }
    let h = rc_word_opt(o, n, rc_k_nk, rc_p_nk());
    if h == 2 {
        return rpc_fail(1, 32602, rc_m_badp, 32);
    }
    if h == 1 {
        rc_aa = 1;
    }
    if rc_get(o, n, rc_k_vb) == 1 {
        rc_vb = rc_vqty(o, n);
        if rq_bad == 1 {
            return rpc_fail(1, 32602, rc_m_badp, 32);
        }
        rc_aa = 1;
    }
    if rc_get(o, n, rc_k_va) == 1 {
        rc_va = rc_vqty(o, n);
        if rq_bad == 1 {
            return rpc_fail(1, 32602, rc_m_badp, 32);
        }
        rc_aa = 1;
    }
    if rc_get(o, n, rc_k_calls) == 1 {
        let nc = rc_velems(o, n);
        if nc == 4294967295 || nc > RC_CMAX - 1 {
            return rpc_fail(1, 32602, rc_m_badp, 32);
        }
        let i = 0;
        while i < nc fuel RC_CMAX {
            rc_ceo[i] = rq_eo[i];
            rc_cen[i] = rq_en[i];
            i = i + 1;
        }
        let used = rc_dlen;
        i = 0;
        while i < nc fuel RC_CMAX {
            let cn = rc_cen[i];
            let co = rc_sub(o, n, rc_ceo[i], cn);
            rc_c_hto[i] = 0;
            hd_zero(rc_c_to_at(i), 32);
            if rc_get(co, cn, rc_k_to) == 1 {
                if rc_vhex(co, cn, rc_c_to_at(i), 20) != 20 {
                    return rpc_fail(1, 32602, rc_m_badp, 32);
                }
                rc_c_hto[i] = 1;
            }
            let hvv = rc_word_opt(co, cn, rc_k_value, rc_c_val_at(i));
            if hvv == 2 {
                return rpc_fail(1, 32602, rc_m_badp, 32);
            }
            if hvv == 0 && rq_get(co, cn, rc_k_value) == 0 {
                // Call { to, value, input }: value is required (serde)
                rpc_fail(1, 32602, rc_m_invp, 16);
                let ce = co + cn;
                if rpc_req_base != 0 && ce > rpc_req_base {
                    rc_m_reset();
                    rc_m_lit(rc_m_noval, 56);
                    rc_m_dec(wsub(ce, rpc_req_base));
                    rc_m_b('"');
                    rpc_set_data_json(rc_msgp(), rc_m_len());
                }
                return 1;
            }
            if used > RC_DCAP {
                return rpc_fail(1, 32602, rc_m_badp, 32);   // never: the data fits RC_DCAP
            }
            rc_c_d[i] = used;
            rc_c_n[i] = 0;
            let hd = rc_get(co, cn, rc_k_input);
            if hd == 0 {
                hd = rc_get(co, cn, rc_k_data);
            }
            if hd == 1 {
                let room = RC_DCAP - used;
                let dn = rc_vhex(co, cn, rc_data_at(used, room), room);
                if dn == 4294967295 || dn > room {
                    return rpc_fail(1, 32602, rc_m_badp, 32);
                }
                rc_c_n[i] = dn;
                used = used + dn;
            }
            i = i + 1;
        }
        rc_nc = nc;
        if nc > 0 {
            rc_aa = 1;
        }
    }
    if rc_aa == 1 && rc_nc == 0 && rc_has_to == 0 {
        return rpc_fail(1, 32602, rc_m_nocall, 56);
    }
    return 0;
}

// ---- fees ----------------------------------------------------------------------

// reth request_gas_price: gasPrice, else min(maxFee or MAX, base fee +
// priority) when either is given, else 0; as a word in d.
@span(d, 32) fn rc_req_price(d: u64) -> u64 {
    if rc_has_gp == 1 {
        w_from_be(d, rc_p_gp(), 0, 32);
        return 0;
    }
    if rc_has_mf == 0 && rc_has_mp == 0 {
        w_zero(d);
        return 0;
    }
    let t = rc_tw(14);
    w_set64(t, rc_be64(BE_BASE_FEE));
    let p = rc_tw(15);
    w_from_be(p, rc_p_mp(), 0, 32);
    w_add(t, t, p);
    if rc_has_mf == 1 {
        w_from_be(d, rc_p_mf(), 0, 32);
        if w_lt(t, d) {
            w_copy(d, t);
        }
    } else {
        w_copy(d, t);
    }
    return 0;
}

// The max fee per gas of the request as a word in d (gasPrice for legacy;
// base fee + priority when maxFeePerGas is absent).
@span(d, 32) fn rc_max_fee(d: u64) -> u64 {
    if rc_has_gp == 1 {
        w_from_be(d, rc_p_gp(), 0, 32);
    } else if rc_has_mf == 1 {
        w_from_be(d, rc_p_mf(), 0, 32);
    } else if rc_has_mp == 1 {
        let p = rc_tw(15);
        w_set64(d, rc_be64(BE_BASE_FEE));
        w_from_be(p, rc_p_mp(), 0, 32);
        w_add(d, d, p);
    } else {
        w_zero(d);
    }
    return 0;
}

var rc_m_feecap: [u8; 48] = "max fee per gas less than block base fee";
var rc_m_tip: [u8; 64] = "max priority fee per gas higher than max fee per gas";

// reth CallFees::ensure_fees checks for a 1559 request.
fn rc_fee_checks() -> u64 {
    if rc_has_gp == 1 || rc_has_mf == 0 {
        return 0;
    }
    let mf = rc_tw(12);
    let mp = rc_tw(13);
    w_from_be(mf, rc_p_mf(), 0, 32);
    w_from_be(mp, rc_p_mp(), 0, 32);
    let bf = rc_tw(14);
    w_set64(bf, rc_be64(BE_BASE_FEE));
    if (w_is_zero(mf) == 0 || w_is_zero(mp) == 0) && w_lt(mf, bf) {
        return rpc_fail(1, 32000, rc_m_feecap, 48);
    }
    if w_lt(mf, mp) {
        return rpc_fail(1, 32003, rc_m_tip, 64);
    }
    return 0;
}

// ---- the synthetic transaction -------------------------------------------------

// The minimal big-endian bytes of the 32-byte word at p as an RLP string.
@span(p, 32) fn rc_enc_w(p: u64) -> u64 {
    let i = 0;
    while i < 32 && load8(p + i) == 0 fuel 32 {
        i = i + 1;
    }
    return enc_str(p + i, 32 - i);
}

fn rc_enc_al() -> u64 {
    let b = enc_list_begin();
    let i = 0;
    while i < rc_al_n && i < RC_ALMAX fuel RC_ALMAX {
        let it = enc_list_begin();
        enc_str(rc_al_at(i), 20);
        let kb = enc_list_begin();
        let k0 = rc_al_k0[i];
        let kn = rc_al_kn[i];
        if k0 > RC_AKMAX {
            rt_fatal(99);       // never: rc_parse and ra_to_request keep k0 + kn <= RC_AKMAX
        }
        let j = 0;
        while j < kn && j < RC_AKMAX fuel RC_AKMAX {
            enc_str(rc_ak_at(k0 + j), 32);
            j = j + 1;
        }
        enc_list_end(kb);
        enc_list_end(it);
        i = i + 1;
    }
    return enc_list_end(b);
}

// Encodes the request as a transaction (nonce, gas limit gl) and decodes it
// into a codec pool slot; returns the slot, or POOL when it does not decode.
// The bytes live in rc_txb (the pool's spans point there), not in the
// shared encoder buffer the handler reuses.
fn rc_build_tx(nonce: Nonce, gl: u64) -> u64 {
    if rc_aa == 1 {
        return rc_build_aa(nonce, gl);
    }
    enc_init();
    let ty = TxType.Legacy;
    if rc_has_gp == 0 && (rc_has_mf == 1 || rc_has_mp == 1) {
        ty = TxType.Eip1559;
    } else if rc_al_n > 0 {
        ty = TxType.Eip2930;
    }
    rc_ty = ty;
    let b = enc_list_begin();
    if ty != TxType.Legacy {
        enc_u64(rc_imp64(BE_CHAIN_ID));
    }
    enc_u64(nonce);
    if ty == TxType.Eip1559 {
        let mf = rc_tw(10);
        rc_max_fee(mf);
        let mb = rc_tw(9);
        w_to_be(mb, 0, mf);
        rc_enc_w(rc_p_mp());
        rc_enc_w(mb);
    } else {
        rc_enc_w(rc_p_gp());
    }
    enc_u64(gl);
    if rc_has_to == 1 {
        enc_str(rc_p_to(), 20);
    } else {
        enc_byte(0x80);
    }
    rc_enc_w(rc_p_value());
    rc_enc_data();
    if ty != TxType.Legacy {
        rc_enc_al();
        enc_bool(0);
    } else {
        enc_u64(27);
    }
    enc_byte(0x80);
    enc_byte(0x80);
    enc_list_end(b);
    return rc_dec(ty, wp);
}

// Decodes the typed (ty != 0: wb holds the list after the type byte) or
// legacy transaction of n bytes in wb into a pool slot (POOL on failure):
// rc_txb holds [string header][type][list] for a typed tx (a block body's
// form), the bare list for legacy.
fn rc_dec(ty: TxType, n: u64) -> u64 {
    if n > RC_TXB - 32 {
        return POOL;            // never: a request encodes within RC_TXB
    }
    let x = rc_txbp();
    let s = 16;
    if ty == TxType.Legacy {
        mem_copy(x + 16, wb, n);
    } else {
        store8(x + 16, ty);
        mem_copy(x + 17, wb, n);
        n = n + 1;
        if n <= 55 {
            store8(x + 15, 0x80 + n);
            s = 15;
        } else {
            let nl = be_len(n);
            if nl > 8 {
                return POOL;    // never: n is below 2^64
            }
            store8(x + 15 - nl, 0x80 + 55 + nl);
            let k = 0;
            while k < nl fuel 8 {
                let sh = wsub(wsub(nl, 1), k) & 7;
                store8(x + (16 - nl + k), (n >> (8 * sh)) & 255);
                k = k + 1;
            }
            s = 15 - nl;
        }
        n = n + 16 - s;
    }
    let t = pool_alloc(1);
    if t >= POOL {
        return POOL;
    }
    codec_err = 0;
    if s > 16 || n > RC_TXB - s {
        return POOL;            // never: n <= RC_TXB - 15 bytes from s <= 16
    }
    let tl = n;
    let tp = mem_sl(x, RC_TXB, s, tl);
    if dec_tx(DEC_DEP, t, tp, tl) != 0 {
        return POOL;
    }
    return t;
}

var rc_sig65: [u8; 72];         // the mock signature: r = s = 0, v = 27

// The AA request as a 0x76 transaction (S_TEMPO): gasPrice sets both fee
// caps (reth_compat.rs try_into_tx_env), calls ++ [to call], no sponsor.
fn rc_build_aa(nonce: Nonce, gl: u64) -> u64 {
    enc_init();
    rc_ty = TxType.Tempo;
    let b = enc_list_begin();
    enc_u64(rc_imp64(BE_CHAIN_ID));
    let mf = rc_tw(10);
    rc_max_fee(mf);
    let mb = rc_tw(9);
    w_to_be(mb, 0, mf);
    if rc_has_gp == 1 {
        rc_enc_w(mb);
    } else {
        rc_enc_w(rc_p_mp());
    }
    rc_enc_w(mb);
    enc_u64(gl);
    let cb = enc_list_begin();
    let i = 0;
    while i < rc_nc && i < RC_CMAX fuel RC_CMAX {
        let c = enc_list_begin();
        if rc_c_hto[i] == 1 {
            enc_str(rc_c_to_at(i), 20);
        } else {
            enc_byte(0x80);
        }
        rc_enc_w(rc_c_val_at(i));
        let dn = rc_c_n[i];
        enc_str(rc_data_at(rc_c_d[i], dn), dn);
        enc_list_end(c);
        i = i + 1;
    }
    if rc_has_to == 1 {
        let c = enc_list_begin();
        enc_str(rc_p_to(), 20);
        rc_enc_w(rc_p_value());
        rc_enc_data();
        enc_list_end(c);
    }
    enc_list_end(cb);
    rc_enc_al();
    rc_enc_w(rc_p_nk());
    enc_u64(nonce);
    enc_u64(rc_vb);
    enc_u64(rc_va);
    if rc_has_ft == 1 {
        enc_str(rc_p_ft(), 20);
    } else {
        enc_byte(0x80);
    }
    enc_byte(0x80);
    enc_byte(0xc0);
    rc_sig65[64] = 27;
    enc_str(bufaddr(rc_sig65), 65);
    enc_list_end(b);
    return rc_dec(TxType.Tempo, wp);
}

// The nonce an AA request runs with (create_txn_env): 0 for the expiring
// key, the 2D key's stored nonce, else the account's (an open block).
var rc_ns: [u8; 32];
var rc_nv: [u8; 32];
fn rc_aa_nonce(acct_nonce: Nonce) -> Nonce {
    let nk = rc_p_nk();
    if rc_aa == 0 || hd_iszero(nk, 32) {
        return acct_nonce;
    }
    let i = 0;
    let max = 1;
    while i < 32 fuel 32 {
        if load8(nk + i) != 255 {
            max = 0;
        }
        i = i + 1;
    }
    if max == 1 {
        return 0;
    }
    hd_aa_init();
    hd_nonce_slot(bufaddr(rc_ns), bufaddr(rc_from), nk);
    tp_if_sload(rc_nonce_addr(), bufaddr(rc_ns), bufaddr(rc_nv));
    return hd_be64(bufaddr(rc_nv));
}

// ---- execution -----------------------------------------------------------------

enum RcHalt {
    Oog,
    Fe,
    NotFound,
    Under,
    Over,
    Jump,
    PcOog,    // PrecompileOOG
    CSize,    // CreateContractSizeLimit (evm.tl ev_halt_create 1)
    Cef,      // CreateContractStartingWithEF (2)
    CDep,     // code deposit out of gas (3): OutOfGas
}

// Why a top-level frame halted, from evm.tl's ev_halt_* (the op it stopped
// at): ev_run checks an op's static gas before its stack bounds.
@total fn rc_halt_reason() -> RcHalt {
    if ev_halt_set == 0 {
        return RcHalt.Oog;
    }
    let op = ev_halt_op;
    if op == 0xfe {
        return RcHalt.Fe;
    }
    if op_valid[op] == 0 {
        return RcHalt.NotFound;
    }
    let t = ev_tab[op];
    if t >= EV_TBAD {
        return RcHalt.NotFound;
    }
    if ev_halt_gas < (t & EV_M32) {
        return RcHalt.Oog;
    }
    let sp = ev_halt_sp;
    if sp < ((t >> 32) & 255) {
        return RcHalt.Under;
    }
    if sp > (t >> 40) {
        return RcHalt.Over;
    }
    if op == 0x56 || op == 0x57 {
        return RcHalt.Jump;
    }
    return RcHalt.Oog;
}

// The address from creates at nonce, into rc_ka.
var rc_cb: [u8; 64];
var rc_ch2: [u8; 32];
fn rc_create_addr(nonce: Nonce) -> u64 {
    let nl = 1;
    if nonce >= 0x80 {
        let bl = be_len(nonce);
        if bl > 8 {
            rt_fatal(99);       // never: a u64 has at most 8 bytes
        }
        nl = 1 + bl;
    }
    rc_cb[0] = 0xc0 + 21 + nl;
    rc_cb[1] = 0x94;
    let i = 0;
    while i < 20 fuel 20 {
        rc_cb[2 + i] = rc_from[i];
        i = i + 1;
    }
    if nonce == 0 {
        rc_cb[22] = 0x80;
    } else if nonce < 0x80 {
        rc_cb[22] = nonce;
    } else {
        let bl = nl - 1;
        rc_cb[22] = 0x80 + bl;
        let k = 0;
        while k < bl && k < 8 fuel 8 {
            rc_cb[23 + k] = (nonce >> (8 * (wsub(wsub(bl, 1), k) & 7))) & 255;
            k = k + 1;
        }
    }
    keccak256(bufaddr(rc_cb), 22 + nl, bufaddr(rc_ch2));
    mem_copy(rc_p_ka(), bufaddr(rc_ch2) + 12, 20);
    return 0;
}

// Opens the simulated block on the committed state with the latest block's
// env (base fee 0 when rc_zero_bf); 0 ok. rc_close drops it.
// The env of the call: rc_base (imp_env, the head's, unless 0 or set by
// a caller) with the request's block overrides (node/rpc_override.tl
// ro_env), copied into rc_benvb by rc_set_env before the request is
// checked; the state overrides are written into the opened block after
// exec_block_begin.
var rc_save_pn: u64;
var rc_save_q: u64;
var rc_base: u64;
var rc_benvb: [u8; BE_SIZE];     // rc_base with the block overrides (ro_env), copied
var rc_basev: [u8; BE_SIZE];     // rc_base, copied
@total fn rc_set_env() -> u64 {
    if rc_base == 0 {
        rc_base = imp_env;
    }
    mem_copy(bufaddr(rc_benvb), ro_env(rc_base), BE_SIZE);
    mem_copy(bufaddr(rc_basev), rc_base, BE_SIZE);
    return 0;
}

// rc_many 1 (node/rpc_trace_call.tl trace_callMany): the block stays open
// across the request's calls; each run opens at a checkpoint, and rc_close
// keeps its writes when rc_keep is 1 (the calls after see them) or reverts
// to the checkpoint.
var rc_many: u64;
var rc_keep: u64;
var rc_cp: u64;
fn rc_open() -> u64 {
    rc_save_pn = pn;
    if rc_many == 1 {
        rc_cp = state_checkpoint();
    } else if rcl_begin(wadd(rc_imp64(BE_NUMBER), 1)) != IfRes.Ok {
        return 1;
    }
    let env = rc_envp();
    mem_copy(env, bufaddr(rc_benvb), BE_SIZE);
    if rc_zero_bf == 1 {
        store64(env + BE_BASE_FEE, 0);
    }
    // the block's own number for exec_block_begin's EIP-2935 write and
    // BLOCKHASH note; an overridden one goes in after (ro_begin)
    let nb = load64(env + BE_NUMBER);
    store64(env + BE_NUMBER, rc_base64(BE_NUMBER));
    if exec_block_begin(env) != IfRes.Ok {
        if rc_many == 1 {
            state_revert(rc_cp);
        } else {
            state_abort();
        }
        return 1;
    }
    store64(env + BE_NUMBER, nb);
    ro_begin(nb);
    ro_apply();
    gas_set_fork(FORK_OSAKA, na_tempo(hf_load(env + BE_HARDFORK)));
    return 0;
}

// InsufficientFeeTokenBalance: required max_fee, have the larger fallback
// balance (fee_manager.rs resolve_fee_token's richest candidate).
@grant(rawstate) @effect(txstate) fn rc_fee_numbers() -> u64 {
    w_to_be(rc_p_freq(), 0, hd_rpc_mw);
    let b2 = rc_tw(9);
    let fh = rc_p_fhave();
    hd_balance(hd_apath(), bufaddr(rc_from), fh);
    hd_balance(hd_aousd(), bufaddr(rc_from), b2);
    let x = rc_tw(10);
    let y = rc_tw(11);
    w_from_be(x, fh, 0, 32);
    w_from_be(y, b2, 0, 32);
    if w_lt(x, y) {
        mem_copy(fh, b2, 32);
    }
    return 0;
}

fn rc_close() -> u64 {
    hd_rpc = 0;
    tz_rpc = 0;
    ro_end();
    if rc_many == 1 {
        if rc_keep == 0 {
            state_revert(rc_cp);
        }
    } else {
        state_abort();
    }
    pn = rc_save_pn;
    return 0;
}

// The request's (last) call is a CREATE: no to, or an AA batch of one call
// without one.
@total fn rc_is_create() -> u64 {
    if rc_aa == 0 {
        return rc_has_to == 0;
    }
    return rc_has_to == 0 && rc_nc == 1 && rc_c_hto[0] == 0;
}

@total fn rc_take_out(p: u64, n: u64) -> u64 {
    if n > RC_OUTCAP {
        n = RC_OUTCAP;
    }
    mem_copy(rc_outp(), p, n);
    rc_on = n;
    return 0;
}

// Runs the request with gas limit gl on the latest state, which is left as
// it was; returns RC_*. rc_trace 2: with exec/alist.tl's access-list step
// hook (node/rpc_access.tl). rc_tr 1: traced (node/rpc_trace_call.tl
// rc_tr_begin before the run, rc_tr_done with the tx once it ran, before
// the block is dropped).
var rc_trace: u64;
var rc_tr: u64;
@grant(txstate) fn rc_exec(gl: u64) -> RcOutcome {
    rc_on = 0;
    rc_used = 0;
    rc_refund = 0;
    rc_txerr = TxErr.None;
    rc_fee_err = 0;
    if rc_open() != 0 {
        return RcOutcome.Na;
    }
    tp_if_account(bufaddr(rc_from), rc_p_bal(), rc_p_ch());
    let nonce = if_nonce;
    let t = rc_build_tx(rc_aa_nonce(nonce), gl);
    if t >= POOL {
        rc_close();
        return RcOutcome.Na;
    }
    hd_rpc = 1;
    hd_inv_last = 0;
    tz_rpc = 1;
    rc_save_q = if_txquiet;
    if_txquiet = 1;
    ev_halt_set = 0;
    ev_halt_create = 0;
    ev_r_out = 0;
    ev_r_len = 0;
    na_txerr = TxErr.None;
    hd_fc_last = 0;
    let et = ev_trace;
    if rc_trace != 0 {
        ev_trace = rc_trace;
    }
    if rc_tr == 1 {
        rc_tr_begin();
    }
    let r = exec_tx(t, bufaddr(rc_from), rc_envp());
    if r == IfRes.Ok && rpc_sim_missed() == 1 {
        // a read the build does not hold (witness build): no answer
        r = IfRes.Unavailable;
    }
    tr_on = 0;
    ev_trace = et;
    if rc_tr == 1 && r == IfRes.Ok {
        rc_tr_done(t);
    }
    if_txquiet = rc_save_q;
    let k = RcOutcome.Na;
    if r == IfRes.Ok {
        rc_used = if_gas_used;
        rc_refund = tz_refund;
        if tz_status == EvStatus.Ok {
            k = RcOutcome.Ok;
            if rc_is_create() {
                // a create answers the deployed code
                rc_create_addr(nonce);
                @ignore("no deployed code to answer: the output stays empty") if tp_if_account(rc_p_ka(), rc_p_bal(), rc_p_ch()) == IfRes.Ok && tp_if_code(rc_p_ch()) == IfRes.Ok {
                    rc_take_out(if_code, if_code_len);
                }
            } else if rc_aa == 1 {
                rc_take_out(hd_aa_out, hd_aa_outn);
            } else {
                rc_take_out(ev_r_out, ev_r_len);
            }
        } else if tz_status == EvStatus.Revert {
            k = RcOutcome.Revert;
            if rc_aa == 1 {
                rc_take_out(hd_aa_out, hd_aa_outn);
            } else {
                rc_take_out(ev_r_out, ev_r_len);
            }
        } else {
            k = RcOutcome.Halt;
            rc_halt = rc_halt_reason();
            if ev_halt_set == 0 {
                if ev_halt_create != 0 && ev_halt_create <= 3 {
                    rc_halt = RcHalt(RcHalt.CSize + ev_halt_create - 1);
                } else {
                    // no frame halted: a top-level precompile ran out of gas
                    rc_halt = RcHalt.PcOog;
                }
            }
        }
    } else if r == IfRes.Invalid && rc_aa == 1 {
        k = RcOutcome.Invalid;
        rc_inv = hd_inv_last;
        rc_txerr = TxErr.None;
        rc_fee_err = 0;
        if rc_inv == 10 {
            rc_txerr = TxErr.IntrinsicGas;
        } else if rc_inv == 25 {
            rc_txerr = TxErr.Nonce;
        } else if rc_inv == 31 {
            rc_fee_err = hd_fc_last;
        } else if rc_inv == 13 {
            rc_fee_err = 4;
            rc_fee_numbers();
        }
    } else if r == IfRes.Invalid {
        k = RcOutcome.Invalid;
        rc_txerr = na_txerr;
        if rc_txerr == TxErr.Funds && hd_rpc_ferr != 0 {
            rc_txerr = TxErr.None;
            rc_fee_err = hd_rpc_ferr;
            if rc_fee_err == 4 {
                rc_fee_numbers();
            }
        }
    }
    rc_close();
    return k;
}

// ---- errors --------------------------------------------------------------------

var rc_m_rev: [u8; 24] = "execution reverted";
var rc_m_colon: [u8; 4] = ": ";
var rc_m_intr: [u8; 24] = "intrinsic gas too low";
var rc_m_value: [u8; 32] = "value transfer not allowed";
var rc_m_oog: [u8; 40] = "out of gas: gas required exceeds: ";
var rc_m_evm: [u8; 16] = "EVM error: ";
var rc_m_allow: [u8; 40] = "gas required exceeds allowance (";
var rc_m_na: [u8; 40] = "the node cannot execute this call";
var rc_m_nonce: [u8; 24] = "nonce has max value";
var rc_m_invtok: [u8; 48] = "TIP20 token error: InvalidToken(InvalidToken)";
var rc_m_initcode: [u8; 32] = "max initcode size exceeded";
var rc_m_eoa: [u8; 24] = "sender is not an EOA";
var rc_m_type: [u8; 32] = "transaction type not supported";
var rc_m_notip20a: [u8; 16] = "fee token ";
var rc_m_notip20b: [u8; 64] = " is not a TIP-20 token; fee tokens must be TIP-20 tokens";
var rc_m_feebal: [u8; 32] = "insufficient fee token balance";
var rc_m_rejected: [u8; 24] = "transaction rejected";
var rc_h_fe: [u8; 24] = "InvalidFEOpcode";
var rc_h_nf: [u8; 24] = "OpcodeNotFound";
var rc_h_under: [u8; 24] = "StackUnderflow";
var rc_h_over: [u8; 24] = "StackOverflow";
var rc_h_jump: [u8; 16] = "InvalidJump";
var rc_h_csize: [u8; 32] = "CreateContractSizeLimit";
var rc_h_cef: [u8; 32] = "CreateContractStartingWithEF";
var rc_m_pcoog: [u8; 80] = "out of gas: gas exhausted during precompiled contract execution: ";
var rc_m_feebal2: [u8; 24] = ", but only have ";
var rc_m_feebal1: [u8; 48] = "insufficient fee token balance: required ";

// reth from_evm_halt(reason, gas_limit).
fn rc_fail_halt(reason: RcHalt, gl: u64) -> u64 {
    rc_m_reset();
    if reason == RcHalt.Oog || reason == RcHalt.CDep {
        rc_m_lit(rc_m_oog, 40);
        rc_m_dec(gl);
        return rc_fail_msg(1, 32003);
    }
    if reason == RcHalt.PcOog {
        rc_m_lit(rc_m_pcoog, 80);
        rc_m_dec(gl);
        return rc_fail_msg(1, 32003);
    }
    rc_m_lit(rc_m_evm, 16);
    if reason == RcHalt.CSize {
        rc_m_lit(rc_h_csize, 32);
    } else if reason == RcHalt.Cef {
        rc_m_lit(rc_h_cef, 32);
    } else if reason == RcHalt.Fe {
        rc_m_lit(rc_h_fe, 24);
    } else if reason == RcHalt.NotFound {
        rc_m_lit(rc_h_nf, 24);
    } else if reason == RcHalt.Under {
        rc_m_lit(rc_h_under, 24);
    } else if reason == RcHalt.Over {
        rc_m_lit(rc_h_over, 24);
    } else {
        rc_m_lit(rc_h_jump, 16);
    }
    return rc_fail_msg(1, 32003);
}

var rc_j1: [u8; 48] = "{\"name\":\"FeeTokenNotTip20Error\",\"token\":\"";
var rc_j2: [u8; 4] = "\"}";
@span(a20, 20) fn rc_fee_json(a20: u64) -> u64 {
    let m0 = rc_m_len();
    rc_m_lit(rc_j1, 48);
    rc_m_addr_cs(a20);
    rc_m_lit(rc_j2, 4);
    rc_m_json(m0);
    rc_mn = m0;
    return 0;
}

var rc_m_aavalue: [u8; 56] = "value transfer in Tempo Transaction not allowed";
var rc_m_vb0: [u8; 64] = "expiring nonce transaction requires valid_before to be set";
var rc_m_va1: [u8; 64] = "transaction not valid yet: current block timestamp ";
var rc_m_va2: [u8; 16] = " < validAfter ";
var rc_m_vb1: [u8; 56] = "transaction expired: current block timestamp ";
var rc_m_vb2: [u8; 24] = " >= validBefore ";

var rc_m_nm: [u8; 24] = "nonce manager error: ";
var rc_m_ex1: [u8; 56] = "expiring nonce transaction expired: valid_before (";
var rc_m_ex2: [u8; 32] = ") <= block timestamp (";
var rc_m_ex3: [u8; 32] = "expiring nonce valid_before (";
var rc_m_ex4: [u8; 48] = ") too far in the future: must be within ";
var rc_m_ex5: [u8; 32] = "s of block timestamp (";
var rc_m_ex6: [u8; 24] = "), max allowed is ";
var rc_m_replay: [u8; 48] = "expiring nonce transaction already included";

// handler.rs check_and_mark_expiring_nonce errors (the window is 30 s
// before T11, 300 s from it).
fn rc_fail_expiring() -> u64 {
    let now = rc_be64(BE_TIMESTAMP);
    let maxs = 30;
    if tempo_at(Fork.T11) {
        maxs = 300;
    }
    rc_m_reset();
    if rc_vb <= now {
        rc_m_lit(rc_m_nm, 24);
        rc_m_lit(rc_m_ex1, 56);
        rc_m_dec(rc_vb);
        rc_m_lit(rc_m_ex2, 32);
        rc_m_dec(now);
        rc_m_b(')');
    } else if rc_vb - now > maxs {
        rc_m_lit(rc_m_nm, 24);
        rc_m_lit(rc_m_ex3, 32);
        rc_m_dec(rc_vb);
        rc_m_lit(rc_m_ex4, 48);
        rc_m_dec(maxs);
        rc_m_lit(rc_m_ex5, 32);
        rc_m_dec(now);
        rc_m_lit(rc_m_ex6, 24);
        rc_m_dec(wadd(now, maxs));
    } else {
        rc_m_lit(rc_m_replay, 48);
    }
    return rc_fail_msg(1, 32003);
}

// The error of an RcOutcome.Invalid outcome.
fn rc_fail_invalid() -> u64 {
    if rc_aa == 1 && rc_txerr == TxErr.None && rc_fee_err == 0 {
        if rc_inv == 7 {
            return rpc_fail(1, 32003, rc_m_aavalue, 56);
        }
        if rc_inv == 16 {
            return rpc_fail(1, 32003, rc_m_vb0, 64);
        }
        if rc_inv == 3 || rc_inv == 4 {
            rc_m_reset();
            if rc_inv == 3 {
                rc_m_lit(rc_m_va1, 64);
                rc_m_dec(rc_be64(BE_TIMESTAMP));
                rc_m_lit(rc_m_va2, 16);
                rc_m_dec(rc_va);
            } else {
                rc_m_lit(rc_m_vb1, 56);
                rc_m_dec(rc_be64(BE_TIMESTAMP));
                rc_m_lit(rc_m_vb2, 24);
                rc_m_dec(rc_vb);
            }
            return rc_fail_msg(1, 32003);
        }
        if rc_inv == 1 {
            return rpc_fail(1, 32003, rc_m_tip, 64);
        }
        if rc_inv == 17 {
            return rc_fail_expiring();
        }
        return rpc_fail(1, 32003, rc_m_rejected, 24);
    }
    if rc_txerr == TxErr.IntrinsicGas {
        return rpc_fail(1, 32000, rc_m_intr, 24);
    }
    if rc_txerr == TxErr.Nonce {
        return rpc_fail(1, 32003, rc_m_nonce, 24);
    }
    if rc_txerr == TxErr.Initcode {
        return rpc_fail(1, 32003, rc_m_initcode, 32);
    }
    if rc_txerr == TxErr.SenderCode {
        return rpc_fail(1, 32003, rc_m_eoa, 24);
    }
    if rc_txerr == TxErr.Type {
        return rpc_fail(1, 32003, rc_m_type, 32);
    }
    if rc_txerr == TxErr.Fee {
        return rpc_fail(1, 32003, rc_m_tip, 64);
    }
    if rc_txerr != TxErr.None {
        // root-key retirement, an empty 7702 list (value is checked first)
        return rpc_fail(1, 32003, rc_m_rejected, 24);
    }
    if rc_fee_err == 1 {
        let ft = hd_ftok();
        rc_m_reset();
        rc_m_lit(rc_m_notip20a, 16);
        rc_m_addr_cs(ft);
        rc_m_lit(rc_m_notip20b, 64);
        rc_fail_msg(1, 32003);
        rc_fee_json(ft);
        return 1;
    }
    if rc_fee_err == 4 {
        rc_m_reset();
        rc_m_lit(rc_m_feebal1, 48);
        rc_m_dec256(rc_p_freq());
        rc_m_lit(rc_m_feebal2, 24);
        rc_m_dec256(rc_p_fhave());
        return rc_fail_msg(1, 32003);
    }
    return rpc_fail(1, 32003, rc_m_feebal, 32);
}

// Tempo rejects native value before any state access
// (handler/config.rs validate_no_native_value).
fn rc_value_check() -> u64 {
    if rc_aa == 1 {
        return 0;
    }
    let v = rc_p_value();
    let i = 0;
    while i < 32 fuel 32 {
        if load8(v + i) != 0 {
            return rpc_fail(1, 32003, rc_m_value, 32);
        }
        i = i + 1;
    }
    return 0;
}

// ---- revert reasons ------------------------------------------------------------
// TempoEthApiError::from_revert: a Tempo precompile error (tempo_precompiles
// error::decode_error over ERROR_REGISTRY) reads "execution reverted:
// <category>: <Name>(<Name> { field: value, .. })" (the Rust Debug form);
// otherwise reth's RevertError: Error(string), Panic(uint256) or UTF-8 text.

// "<category>|<Name>|<type name>,..;" per error in ERROR_REGISTRY order (a
// later interface's selector replaces an earlier one), from tempoxyz/tempo
// crates/contracts/src/precompiles/*.rs.
var rc_errtab: [u8; 4096] = "0|Unauthorized|;0|PairDoesNotExist|;0|PairAlreadyExists|;0|OrderDoesNotExist|;0|IdenticalTokens|;0|InvalidToken|;0|TickOutOfBounds|int16 tick;0|InvalidTick|;0|InvalidFlipTick|;0|InsufficientBalance|;0|InsufficientLiquidity|;0|InsufficientOutput|;0|MaxInputExceeded|;0|BelowMinimumOrderSize|uint128 amount;0|InvalidBaseToken|;0|OrderNotStale|;0|IndexAlreadySet|;1|InsufficientBalance|uint256 available,uint256 required,address token;1|InsufficientAllowance|;1|SupplyCapExceeded|;1|InvalidSupplyCap|;1|InvalidPayload|;1|PolicyForbids|;1|InvalidRecipient|;1|ContractPaused|;1|InvalidCurrency|;1|InvalidQuoteToken|;1|InvalidAmount|;1|NoOptedInSupply|;1|Unauthorized|;1|ProtectedAddress|;1|InvalidToken|;1|Uninitialized|;1|InvalidTransferPolicyId|;1|PermitExpired|;1|InvalidSignature|;1|LogoURITooLong|;1|InvalidLogoURI|;1|RootKeyRetired|address account;1|UnsupportedAddressVersion|uint8 version;1|ZoneUnregistered|uint32 zoneId;2|AddressReserved|;2|AddressNotReserved|;2|InvalidQuoteToken|;2|TokenAlreadyExists|address token;3|ChannelAlreadyExists|;3|ChannelNotFound|;3|NotPayer|;3|NotPayeeOrOperator|;3|InvalidPayee|;3|ZeroDeposit|;3|ExpiringNonceHashNotSet|;3|InvalidSignature|;3|AmountExceedsDeposit|;3|AmountNotIncreasing|;3|CaptureAmountInvalid|;3|CloseNotReady|;3|DepositOverflow|;3|RootKeyRetired|address account;4|Unauthorized|;5|MasterIdCollision|address master;5|InvalidMasterAddress|;5|ProofOfWorkFailed|;5|VirtualAddressUnregistered|;6|Unauthorized|;6|PolicyNotFound|;6|PolicyNotSimple|;6|InvalidPolicyType|;6|IncompatiblePolicyType|;6|VirtualAddressNotAllowed|;6|InvalidReceivePolicyType|;6|InvalidRecoveryAuthority|;7|InvalidToken|;7|InsufficientFeeTokenBalance|;7|CannotChangeWithinBlock|;8|IdenticalAddresses|;8|InvalidToken|;8|InsufficientLiquidity|;8|InsufficientReserves|;8|InvalidAmount|;8|DivisionByZero|;8|InvalidSwapCalculation|;9|ProtocolNonceNotSupported|;9|InvalidNonceKey|;9|NonceOverflow|;9|ExpiringNonceReplay|;9|ExpiringNonceSetFull|;9|InvalidExpiringNonceExpiry|;10|Unauthorized|;10|ValidatorAlreadyExists|;10|ValidatorNotFound|;10|InvalidPublicKey|;10|NotHostPort|string field,string input,string backtrace;10|NotIpPort|string field,string input,string backtrace;11|AlreadyInitialized|;11|IngressAlreadyExists|string ingress;11|EmptyV1ValidatorSet|;11|InvalidMigrationIndex|;11|InvalidIp|string input,string reason;11|InvalidOwner|;11|InvalidPublicKey|;11|InvalidSignature|;11|InvalidSignatureFormat|;11|InvalidValidatorAddress|;11|MigrationNotComplete|;11|NotInitialized|;11|NotIp|string input,string backtrace;11|NotIpPort|string input,string backtrace;11|PublicKeyAlreadyExists|;11|Unauthorized|;11|AddressAlreadyHasValidator|;11|ValidatorAlreadyDeactivated|;11|ValidatorNotFound|;12|UnauthorizedCaller|;12|KeyAlreadyExists|;12|KeyNotFound|;12|KeyExpired|;12|SpendingLimitExceeded|;12|InvalidSpendingLimit|;12|InvalidSignatureType|;12|ZeroPublicKey|;12|ExpiryInPast|;12|KeyAlreadyRevoked|;12|SignatureTypeMismatch|uint8 expected,uint8 actual;12|CallNotAllowed|;12|InvalidCallScope|;12|InvalidKeyId|;12|InvalidKeyAuthorizationWitness|;12|KeyAuthorizationWitnessAlreadyBurned|;12|LegacyAuthorizeKeySelectorChanged|bytes4 newSelector;13|InvalidFormat|;13|InvalidSignature|;14|InvalidReceipt|;14|InvalidClaimAddress|;14|UnauthorizedClaimer|;14|AddressReserved|;15|InvalidMode|;15|OnlyDirectCall|;16|Unauthorized|;17|InvalidToken|;17|TokenTransferPolicyNotSet|;17|InvalidClosedLoopConfig|;17|NotOwner|;17|InvalidAdmin|;17|InvalidSequencerSet|;17|AlreadyInitialized|;17|TokenMetadataTooLong|;18|InvalidAccount|;18|InvalidConfig|;18|InvalidThreshold|;18|InvalidConfigurableAccountOwner|;18|InvalidWeight|;18|TooManyOwners|;18|DuplicateOwner|;18|InvalidOwnerOrder|;18|UnauthorizedConfigurableAccountCaller|;18|PrimitiveRootRequired|;18|UpgradeMustBeDirectCall|;18|AccountAlreadyConfigurable|;18|AccountHasCode|;18|UnsupportedOnZone|;";
var rc_pfx: [u8; 640] = "Stablecoin DEX error: |TIP20 token error: |TIP20 factory error: |TIP20 channel reserve error: |Roles auth error: |TIP20 registry error: |TIP403 registry error: |TIP fee manager error: |TIP fee AMM error: |Tempo Transaction nonce error: |Validator config error: |Validator config v2 error: |Account keychain error: |Signature verifier error: |TIP1028 blocked transfers error: |TIP1060 storage credits error: |Current committee error: |ZoneFactory error: |configurable account error: |";

const RC_ETMAX = 256;
var rc_et_n: u64;
var rc_et_sel: [u64; RC_ETMAX];
var rc_et_cat: [u64; RC_ETMAX];
var rc_et_name: [u64; RC_ETMAX];      // offset in rc_errtab
var rc_et_nlen: [u64; RC_ETMAX];
var rc_et_args: [u64; RC_ETMAX];
var rc_et_alen: [u64; RC_ETMAX];
var rc_sig: [u8; 512];

fn rc_et_init() -> u64 {
    let p = 0;
    rc_et_n = 0;
    let e = 0;
    while e < RC_ETMAX && p < 4096 && rc_ec(p) != 0 fuel 256 {
        let cat = 0;
        let q = 0;
        while q < 8 && p < 4096 && rc_ec(p) != '|' fuel 8 {
            let c = rc_ec(p);
            if c >= '0' && c <= '9' && cat < 100000 {
                cat = cat * 10 + (c - '0');
            }
            p = p + 1;
            q = q + 1;
        }
        p = p + 1;
        let ns = p;
        q = 0;
        while q < 128 && p < 4096 && rc_ec(p) != '|' fuel 128 {
            p = p + 1;
            q = q + 1;
        }
        let nl = q;
        p = p + 1;
        let as = p;
        q = 0;
        while q < 512 && p < 4096 && rc_ec(p) != ';' fuel 512 {
            p = p + 1;
            q = q + 1;
        }
        let al = q;
        p = p + 1;
        // its signature Name(type,..)
        let k = 0;
        let i = 0;
        while i < nl fuel 128 {
            k = rc_sig_put(k, rc_ec(ns + i));
            i = i + 1;
        }
        k = rc_sig_put(k, '(');
        i = 0;
        let intype = 1;
        while i < al fuel 512 {
            let c = rc_ec(as + i);
            if c == ',' {
                k = rc_sig_put(k, ',');
                intype = 1;
            } else if c == ' ' {
                intype = 0;
            } else if intype == 1 {
                k = rc_sig_put(k, c);
            }
            i = i + 1;
        }
        k = rc_sig_put(k, ')');
        if k > 512 {
            k = 512;            // never: rc_sig_put
        }
        keccak256(bufaddr(rc_sig), k, bufaddr(rc_csh));
        rc_et_sel[e] = (rc_csh[0] << 24) | (rc_csh[1] << 16) | (rc_csh[2] << 8) | rc_csh[3];
        rc_et_cat[e] = cat;
        rc_et_name[e] = ns;
        rc_et_nlen[e] = nl;
        rc_et_args[e] = as;
        rc_et_alen[e] = al;
        e = e + 1;
        rc_et_n = e;
    }
    return 0;
}

// The k-th '|'-separated item of the literal list at p.
@span(p, cap) @pre(cap <= 1024) fn rc_m_item(p: u64, cap: u64, k: u64) -> u64 {
    let i = 0;
    let c = 0;
    while c < k && i < cap fuel 1024 {
        if load8(p + i) == '|' {
            c = c + 1;
        }
        i = i + 1;
    }
    let j = 0;
    while j < 128 && i < cap && load8(p + i) != '|' fuel 128 {
        rc_m_b(load8(p + i));
        i = i + 1;
        j = j + 1;
    }
    return 0;
}

// Rust Debug of a str.
@span(p, n) @pre(n <= 65536) fn rc_m_dbg_str(p: u64, n: u64) -> u64 {
    rc_m_b('"');
    let i = 0;
    while i < n fuel 65536 {
        let c = load8(p + i);
        if c == '"' || c == 92 {
            rc_m_b(92);
            rc_m_b(c);
        } else if c == 10 {
            rc_m_b(92);
            rc_m_b('n');
        } else if c == 13 {
            rc_m_b(92);
            rc_m_b('r');
        } else if c == 9 {
            rc_m_b(92);
            rc_m_b('t');
        } else if c == 0 {
            rc_m_b(92);
            rc_m_b('0');
        } else if c < 32 || c == 127 {
            rc_m_b(92);
            rc_m_b('u');
            rc_m_b('{');
            if c >= 16 {
                rc_m_nib(c >> 4);
            }
            rc_m_nib(c & 15);
            rc_m_b('}');
        } else {
            rc_m_b(c);
        }
        i = i + 1;
    }
    rc_m_b('"');
    return 0;
}

// The word at w as a u64 when it is at most lim, else lim.
@total @span(w, 32) fn rc_w_small(w: u64, lim: u64) -> u64 {
    let i = 0;
    while i < 24 fuel 24 {
        if load8(w + i) != 0 {
            return lim;
        }
        i = i + 1;
    }
    let v = 0;
    i = 24;
    while i < 32 fuel 32 {
        v = (v << 8) | load8(w + i);
        i = i + 1;
    }
    if v > lim {
        return lim;
    }
    return v;
}

// Formats Tempo precompile error e of the revert data d..d+n; 1 when the
// data decodes.
@span(d, n) @pre(n <= RC_OUTCAP) fn rc_m_tempo_err(e: u64, d: u64, n: u64) -> u64 {
    if e >= RC_ETMAX {
        return 0;
    }
    let as = rc_et_args[e];
    let al = rc_et_alen[e];
    let nm = rc_et_name[e];
    let nl = rc_et_nlen[e];
    if as > 4096 || al > 512 || nl > 128 {
        return 0;               // never: rc_et_init's bounds
    }
    let nf = 0;
    if al > 0 {
        nf = 1;
        let i = 0;
        while i < al fuel 512 {
            if rc_ec(as + i) == ',' {
                nf = wadd(nf, 1);
            }
            i = i + 1;
        }
    }
    if nf > 1024 || 4 + 32 * nf > n {
        return 0;               // (nf <= 513: al < 512)
    }
    rc_m_item(bufaddr(rc_pfx), 640, rc_et_cat[e]);
    rc_m_bytes(rc_et_bytes(nm, nl), nl);
    rc_m_b('(');
    rc_m_bytes(rc_et_bytes(nm, nl), nl);
    if nf > 0 {
        rc_m_b(' ');
        rc_m_b('{');
        rc_m_b(' ');
    }
    let i = 0;
    let f = 0;
    while f < nf && f < 16 fuel 16 {
        if i > al {
            return 0;           // never: the fields lie in the argument list
        }
        let ts = i;
        let q = 0;
        while q < 64 && i < 1024 && rc_ec(as + i) != ' ' fuel 64 {
            i = i + 1;
            q = q + 1;
        }
        i = i + 1;
        let ns = i;
        q = 0;
        while q < 64 && i < al && rc_ec(as + i) != ',' fuel 64 {
            i = i + 1;
            q = q + 1;
        }
        let fl = q;
        i = i + 1;
        if f > 0 {
            rc_m_b(',');
            rc_m_b(' ');
        }
        rc_m_bytes(rc_et_bytes(as + ns, fl), fl);
        rc_m_b(':');
        rc_m_b(' ');
        let w = mem_sl(d, n, 4 + 32 * f, 32);
        let c0 = rc_ec(as + ts);
        if c0 == 'a' {
            rc_m_hex(w + 12, 20);
        } else if c0 == 'b' {
            rc_m_hex(w, 4);
        } else if c0 == 's' {
            if n < 36 {
                return 0;       // never: 4 + 32 * nf <= n
            }
            let off = rc_w_small(w, n);
            if off > n || off + 32 > n - 4 {
                return 0;
            }
            let ln = rc_w_small(mem_sl(d, n, 4 + off, 32), n);
            if ln > n || off + 32 + ln > n - 4 {
                return 0;
            }
            if ln > 65536 {
                return 0;
            }
            rc_m_dbg_str(mem_sl(d, n, 36 + off, ln), ln);
        } else if c0 == 'i' {
            // int16: the low 16 bits, two's complement
            let v = (load8(w + 30) << 8) | load8(w + 31);
            if v >= 32768 {
                rc_m_b('-');
                rc_m_dec(65536 - v);
            } else {
                rc_m_dec(v);
            }
        } else {
            rc_m_dec256(w);
        }
        f = f + 1;
    }
    if nf > 0 {
        rc_m_b(' ');
        rc_m_b('}');
    }
    rc_m_b(')');
    return 1;
}

// 1 when the n bytes at p are valid UTF-8.
@span(p, n) @pre(n <= 16777216) fn rc_utf8(p: u64, n: u64) -> u64 {
    let i = 0;
    let it = 0;
    while it < 16777216 && i < n fuel 16777216 {
        it = it + 1;
        let c = load8(p + i);
        if c < 0x80 {
            i = i + 1;
        } else {
            let k = 0;
            let min = 0;
            if c >= 0xc2 && c < 0xe0 {
                k = 1;
                min = 0x80;
            } else if c >= 0xe0 && c < 0xf0 {
                k = 2;
                min = 0x800;
            } else if c >= 0xf0 && c < 0xf5 {
                k = 3;
                min = 0x10000;
            } else {
                return 0;
            }
            if i + k >= n {
                return 0;
            }
            let v = c & (0x7f >> (k + 1));
            let j = 1;
            while j <= k fuel 3 {
                let q = i + j;
                if q >= n {
                    return 0;   // never: i + k < n
                }
                let cc = load8(p + q);
                if (cc & 0xc0) != 0x80 {
                    return 0;
                }
                v = ((v & 0x3ffff) << 6) | (cc & 0x3f);
                j = j + 1;
            }
            if v < min || v > 0x10ffff || (v >= 0xd800 && v <= 0xdfff) {
                return 0;
            }
            i = i + k + 1;
        }
    }
    return 1;
}

var rc_pk: [u8; 400] = "generic/unspecified error|assertion failed|arithmetic underflow or overflow|division or modulo by zero|failed to convert value into enum type|storage byte array incorrectly encoded|called `.pop()` on an empty array|array out-of-bounds access|memory allocation error|called an invalid internal function|";
// Solidity panic codes, in rc_pk's order.
@total fn rc_pcode(i: u64) -> u64 {
    if i < 2 {
        return i;
    }
    // 0x11 0x12 0x21 0x22 0x31 0x32 0x41 0x51
    if i < 8 {
        return 16 * (i / 2) + 1 + i % 2;
    }
    if i == 8 {
        return 0x41;
    }
    return 0x51;
}
var rc_m_panic: [u8; 8] = "panic: ";
var rc_m_unk: [u8; 16] = "unknown code";

// The revert error (code 3, data the revert bytes) of rc_out / rc_on.
var rc_rev_tempo: u64;          // the last revert read as a Tempo precompile error
fn rc_fail_revert() -> u64 {
    if rc_et_n == 0 && rc_inited == 1 {
        rc_et_init(); // the Tempo error table, once (rc_init leaves it to its first use)
    }
    let d = rc_outp();
    let n = rc_on;
    if n > RC_OUTCAP {
        n = RC_OUTCAP;          // never: rc_take_out caps it
    }
    rc_rev_tempo = 0;
    rc_m_reset();
    rc_m_lit(rc_m_rev, 24);
    let done = 0;
    if n >= 4 {
        let sel = (load8(d) << 24) | (load8(d + 1) << 16) | (load8(d + 2) << 8) | load8(d + 3);
        let e = rc_et_n;
        if e > RC_ETMAX {
            e = RC_ETMAX;       // never: rc_et_init stops at RC_ETMAX
        }
        while e > 0 && done == 0 fuel 256 {
            e = e - 1;
            if rc_et_sel[e] == sel {
                let m0 = rc_m_len();
                rc_m_lit(rc_m_colon, 4);
                if rc_m_tempo_err(e, d, n) == 1 {
                    done = 1;
                    rc_rev_tempo = 1;
                } else {
                    rc_mn = m0;
                    done = 2;
                }
            }
        }
        if done == 0 && sel == 0x08c379a0 && n >= 4 + 64 {
            let off = rc_w_small(d + 4, n);
            if off <= n && off + 32 <= n - 4 {
                let ln = rc_w_small(mem_sl(d, n, 4 + off, 32), n);
                if ln <= n && off + 32 + ln <= n - 4 {
                    rc_m_lit(rc_m_colon, 4);
                    rc_m_bytes(mem_sl(d, n, 36 + off, ln), ln);
                    done = 1;
                }
            }
        }
        if done == 0 && sel == 0x4e487b71 && n >= 4 + 32 {
            rc_m_lit(rc_m_colon, 4);
            rc_m_lit(rc_m_panic, 8);
            let w = d + 4;
            let code = rc_w_small(w, 4294967296);
            let kind = 99;
            let i = 0;
            while i < 10 fuel 10 {
                if rc_pcode(i) == code {
                    kind = i;
                }
                i = i + 1;
            }
            if kind == 99 {
                rc_m_lit(rc_m_unk, 16);
                rc_m_b(' ');
                rc_m_b('(');
                rc_m_b('0');
                rc_m_b('x');
                rc_m_hexw(w);
                rc_m_b(')');
            } else {
                rc_m_item(bufaddr(rc_pk), 400, kind);
                rc_m_b(' ');
                rc_m_b('(');
                rc_m_b('0');
                rc_m_b('x');
                rc_m_nib((code >> 4) & 15);
                rc_m_nib(code & 15);
                rc_m_b(')');
            }
            done = 1;
        }
    }
    if done != 1 && n > 0 && rc_utf8(d, n) == 1 {
        rc_m_lit(rc_m_colon, 4);
        rc_m_bytes(d, n);
    }
    rc_fail_msg(0, 3);
    rpc_set_data(d, n);
    return 1;
}

// ---- caller allowance ----------------------------------------------------------
// Tempo caller_gas_allowance: the balance of the fee token the request
// resolves to (or, when no fallback token covers the fee, the larger
// candidate balance) times 1e12 over the max fee per gas, saturated to u64.
var rc_allow: u64;
@grant(rawstate) @effect(txstate) fn rc_allowance(gl: u64) -> u64 {
    rc_allow = 0;
    if rc_open() != 0 {
        return 1;
    }
    tp_if_account(bufaddr(rc_from), rc_p_bal(), rc_p_ch());
    let t = rc_build_tx(if_nonce, gl);
    if t >= POOL {
        rc_close();
        return 1;
    }
    hd_rpc = 1;
    let mf = rc_tw(4);
    rc_max_fee(mf);
    let maxw = rc_tw(6);
    hd_spend(maxw, gl, mf);
    hd_copy(hd_fpay(), bufaddr(rc_from), 20);
    let v = rc_tw(7);
    let bw = rc_tw(8);
    if hd_resolve_token(t, bufaddr(rc_from), maxw) == IfRes.Ok {
        let ft = hd_ftok();
        if hd_is_tip20(ft) == 0 {
            // get_token_balance: TIP20Token::from_address fails (a provider error)
            rc_close();
            return 2;
        }
        hd_balance(ft, bufaddr(rc_from), v);
        w_from_be(bw, v, 0, 32);
    } else {
        hd_balance(hd_apath(), bufaddr(rc_from), v);
        w_from_be(bw, v, 0, 32);
        hd_balance(hd_aousd(), bufaddr(rc_from), v);
        let b2 = rc_tw(9);
        w_from_be(b2, v, 0, 32);
        if w_lt(bw, b2) {
            w_copy(bw, b2);
        }
    }
    // balance * 1e12, saturating, over the max fee
    let s = rc_tw(10);
    w_set64(s, HD_SCALE);
    let hi = rc_tw(11);
    w_mul(hi, bw, s);
    let back = rc_tw(12);
    w_div(back, hi, s);
    if w_eq(back, bw) == 0 {
        let i = 0;
        while i < 4 fuel 4 {
            store64(hi + 8 * i, 18446744073709551615);
            i = i + 1;
        }
    }
    if w_is_zero(mf) == 0 {
        w_div(hi, hi, mf);
        if w_fits64(hi) {
            rc_allow = w_low64(hi);
        } else {
            rc_allow = 18446744073709551615;
        }
    }
    rc_close();
    return 0;
}

// ---- eth_call ------------------------------------------------------------------

// The request at o[0..n] parsed and checked, and its gas limit (rc_gl) set as
// reth's prepare_call_env sets it for eth_call and eth_createAccessList
// (node/rpc_access.tl); 1 when an error was set.
var rc_gl: u64;
@grant(txstate) @span(o, n) fn rc_prepare(o: u64, n: u64) -> u64 {
    rc_set_env();
    if rc_parse(o, n) != 0 {
        return 1;
    }
    if ro_check() != 0 {
        return 1;
    }
    if rc_fee_checks() != 0 {
        return 1;
    }
    let pw = rc_tw(3);
    rc_req_price(pw);
    rc_zero_bf = w_is_zero(pw);
    // gas: the request's under the RPC gas cap; else the cap (calls lift the
    // EIP-7825 cap), and with a gas price the caller's allowance, under the
    // block gas limit
    let gl = RC_GASCAP;
    if rc_has_gas == 1 {
        gl = rc_min(rc_gas, RC_GASCAP);
    } else if rc_zero_bf == 0 {
        let ra = rc_allowance(gl);
        if ra == 2 {
            return rpc_fail(1, 32603, rc_m_invtok, 48);
        }
        if ra != 0 {
            return rpc_fail(1, 32603, rc_m_na, 40);
        }
        gl = rc_min(rc_min(rc_allow, gl), rc_be64(BE_GAS_LIMIT));
    }
    if rc_value_check() != 0 {
        return 1;
    }
    rc_gl = gl;
    return 0;
}

@span(o, n) fn rpc_eth_call(o: u64, n: u64) -> u64 {
    if rc_prepare(o, n) != 0 {
        return 1;
    }
    let gl = rc_gl;
    let k = rc_exec(gl);
    if k == RcOutcome.Ok {
        let on = rc_on;
        if on > RC_OUTCAP {
            on = RC_OUTCAP;     // never: rc_take_out caps it
        }
        rj_hex(rc_outp(), on);
        return 0;
    }
    if k == RcOutcome.Revert {
        return rc_fail_revert();
    }
    if k == RcOutcome.Halt {
        return rc_fail_halt(rc_halt, gl);
    }
    if k == RcOutcome.Invalid {
        return rc_fail_invalid();
    }
    return rpc_fail(1, 32603, rc_m_na, 40);
}

// ---- eth_estimateGas -----------------------------------------------------------
// reth estimate_gas_with: the highest limit (the request's gas, else the
// smaller of the transaction gas cap and the block gas limit, under the RPC
// gas cap, and with a gas price the caller's allowance), a 21000 try for a
// plain transfer, the 64/63 optimistic limit, then a binary search that
// stops once the range is within 1.5% of the highest limit.

@total fn rc_gas_low(k: RcOutcome) -> u64 {
    return k == RcOutcome.Invalid && rc_txerr == TxErr.IntrinsicGas;
}

// map_out_of_gas_result of a retry at the max limit.
fn rc_map_oog(k: RcOutcome, req: u64) -> u64 {
    if k == RcOutcome.Ok {
        return rc_fail_halt(RcHalt.Oog, req);
    }
    if k == RcOutcome.Revert {
        return rc_fail_revert();
    }
    if k == RcOutcome.Halt {
        return rc_fail_halt(rc_halt, req);
    }
    if k == RcOutcome.Invalid {
        return rc_fail_invalid();
    }
    return rpc_fail(1, 32603, rc_m_na, 40);
}

fn rc_fail_allow(gl: u64) -> u64 {
    rc_m_reset();
    rc_m_lit(rc_m_allow, 40);
    rc_m_dec(gl);
    rc_m_b(')');
    return rc_fail_msg(1, 32000);
}

var rc_runs: u64;               // executions of the last estimate (stats)

@grant(txstate) @span(o, n) fn rpc_eth_estimate(o: u64, n: u64) -> u64 {
    rc_set_env();
    if rc_parse(o, n) != 0 {
        return 1;
    }
    if ro_check() != 0 {
        return 1;
    }
    if rc_fee_checks() != 0 {
        return 1;
    }
    let pw = rc_tw(3);
    rc_req_price(pw);
    // the block's base fee stays (eth_call zeroes it); BASE_FEE_CHECK is off
    rc_zero_bf = 0;
    let bgl = rc_be64(BE_GAS_LIMIT);
    gas_set_fork(FORK_OSAKA, na_tempo(rc_be_hf()));
    let cap = gp(GP_TX_GAS_CAP);
    let maxgl = bgl;
    if cap != 0 && cap < maxgl {
        maxgl = cap;
    }
    maxgl = rc_min(maxgl, RC_GASCAP);
    if maxgl > RC_GASCAP {
        maxgl = RC_GASCAP;      // never: rc_min
    }
    let hi = maxgl;
    if rc_has_gas == 1 {
        hi = rc_min(rc_gas, maxgl);
    }
    // a plain transfer: no data, to an account without code
    let basic = 0;
    if rc_dlen == 0 && rc_has_to == 1 {
        // through the overrides, as reth reads it from the overridden db
        if ro_n != 0 && rc_open() == 0 {
            tp_if_account(rc_p_to(), rc_p_bal(), rc_p_ch());
            rc_close();
        } else {
            tp_if_account(rc_p_to(), rc_p_bal(), rc_p_ch());
        }
        basic = 1;
        let ch = rc_p_ch();
        let i = 0;
        while i < 32 fuel 32 {
            if load8(ch + i) != tp_empty_hash_byte(i) {
                basic = 0;
            }
            i = i + 1;
        }
    }
    if w_is_zero(pw) == 0 {
        let ra = rc_allowance(hi);
        if ra == 2 {
            return rpc_fail(1, 32603, rc_m_invtok, 48);
        }
        if ra != 0 {
            return rpc_fail(1, 32603, rc_m_na, 40);
        }
        hi = rc_min(hi, rc_allow);
    }
    if hi > RC_GASCAP {
        hi = RC_GASCAP;         // never: hi <= maxgl <= RC_GASCAP
    }
    if rc_value_check() != 0 {
        return 1;
    }
    rc_runs = 0;
    if basic == 1 {
        let kb = rc_exec(rc_min(RC_MIN_GAS, maxgl));
        rc_runs = wadd(rc_runs, 1);
        if kb == RcOutcome.Ok {
            rj_qty(rc_used);
            return 0;
        }
    }
    let retry = rc_has_gas == 1 || rc_has_gp == 1;
    let k = rc_exec(hi);
    rc_runs = wadd(rc_runs, 1);
    if rc_gas_low(k) {
        return rc_fail_allow(hi);
    }
    if k == RcOutcome.Invalid {
        return rc_fail_invalid();
    }
    if k == RcOutcome.Na {
        return rpc_fail(1, 32603, rc_m_na, 40);
    }
    if k == RcOutcome.Revert {
        if retry {
            return rc_map_oog(rc_exec(maxgl), hi);
        }
        return rc_fail_revert();
    }
    if k == RcOutcome.Halt {
        return rc_fail_halt(rc_halt, hi);
    }
    let used = rc_used;
    if used > RC_GASCAP {
        used = RC_GASCAP;       // never: gas used is at most the limit hi
    }
    let lo = 0;
    if used > 0 {
        lo = used - 1;
    }
    let rf = rc_refund;
    if rf > RC_GASCAP {
        rf = RC_GASCAP;         // never: the refund is at most the gas used
    }
    let opt = (used + rf + RC_STIPEND) * 64 / 63;
    if opt < hi {
        let ko = rc_exec(opt);
        rc_runs = wadd(rc_runs, 1);
        if ko == RcOutcome.Invalid {
            return rc_fail_invalid();
        }
        if ko == RcOutcome.Na {
            return rpc_fail(1, 32603, rc_m_na, 40);
        }
        used = rc_used;
        if used > RC_GASCAP {
            used = RC_GASCAP;   // never, as above
        }
        if ko == RcOutcome.Ok {
            hi = opt;
        } else {
            lo = opt;
        }
    }
    let mid = rc_min(used * 3, (hi + lo) / 2);
    let it = 0;
    while it < 256 && lo < hi && hi - lo > 1 fuel 256 {
        it = it + 1;
        if hi > RC_GASCAP || mid > RC_GASCAP {
            break;              // never: every limit tried is at most hi
        }
        if (hi - lo) * 1000 < 15 * hi {
            break;
        }
        let km = rc_exec(mid);
        rc_runs = wadd(rc_runs, 1);
        if rc_gas_low(km) {
            lo = mid;
        } else if km == RcOutcome.Invalid {
            return rc_fail_invalid();
        } else if km == RcOutcome.Na {
            return rpc_fail(1, 32603, rc_m_na, 40);
        } else if km == RcOutcome.Ok {
            hi = mid;
        } else {
            lo = mid;
        }
        mid = (hi + lo) / 2;
    }
    rj_qty(hi);
    return 0;
}

// Key k of the request's access list (32 bytes).
@halts("unreviewed") @span(return, 32) fn rc_ak_at(k: u64) -> u64 {
    if rc_ak == 0 {
        rt_fatal(99);
    }
    if k >= RC_AKMAX {
        rt_fatal(99);
    }
    return mem_sl(rc_ak, RC_AKB, 32 * k, 32);
}

// The to word of call i of an AA request (20 bytes used).
@halts("unreviewed") @span(return, 32) fn rc_c_to_at(i: u64) -> u64 {
    if rc_c_to == 0 {
        rt_fatal(99);
    }
    if i >= RC_CMAX {
        rt_fatal(99);
    }
    return mem_sl(rc_c_to, RC_CB, 32 * i, 32);
}

// The value word of call i of an AA request.
@halts("unreviewed") @span(return, 32) fn rc_c_val_at(i: u64) -> u64 {
    if rc_c_val == 0 {
        rt_fatal(99);
    }
    if i >= RC_CMAX {
        rt_fatal(99);
    }
    return mem_sl(rc_c_val, RC_CB, 32 * i, 32);
}

// m bytes of the call data buffer at offset off.
@halts("unreviewed") @span(return, m) fn rc_data_at(off: u64, m: u64) -> u64 {
    if rc_data == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_data, RC_DCAP, off, m);
}

// The message buffer (rc_m_b writes its first 65536 bytes).
@halts("unreviewed") @span(return, RC_MSGB) fn rc_msgp() -> u64 {
    if rc_msg == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_msg, RC_MSGB, 0, RC_MSGB);
}

// The return data buffer.
@halts("unreviewed") @span(return, RC_OUTCAP) fn rc_outp() -> u64 {
    if rc_out == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_out, RC_OUTCAP, 0, RC_OUTCAP);
}

// The synthetic transaction's encoding buffer.
@halts("unreviewed") @span(return, RC_TXB) fn rc_txbp() -> u64 {
    if rc_txb == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_txb, RC_TXB, 0, RC_TXB);
}

// The env of the simulated block.
@halts("unreviewed") @span(return, BE_SIZE) fn rc_envp() -> u64 {
    if rc_env == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_env, BE_SIZE, 0, BE_SIZE);
}

@halts("unreviewed") @span(return, 32) fn rc_p_to() -> u64 {
    if rc_to == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_to, 32, 0, 32);
}

@halts("unreviewed") @span(return, 32) fn rc_p_gp() -> u64 {
    if rc_gp == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_gp, 32, 0, 32);
}

@halts("unreviewed") @span(return, 32) fn rc_p_mf() -> u64 {
    if rc_mf == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_mf, 32, 0, 32);
}

@halts("unreviewed") @span(return, 32) fn rc_p_mp() -> u64 {
    if rc_mp == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_mp, 32, 0, 32);
}

@halts("unreviewed") @span(return, 32) fn rc_p_value() -> u64 {
    if rc_value == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_value, 32, 0, 32);
}

@halts("unreviewed") @span(return, 32) fn rc_p_bal() -> u64 {
    if rc_bal == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_bal, 32, 0, 32);
}

@halts("unreviewed") @span(return, 32) fn rc_p_ch() -> u64 {
    if rc_ch == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_ch, 32, 0, 32);
}

@halts("unreviewed") @span(return, 32) fn rc_p_ka() -> u64 {
    if rc_ka == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_ka, 32, 0, 32);
}

@halts("unreviewed") @span(return, 32) fn rc_p_freq() -> u64 {
    if rc_freq == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_freq, 32, 0, 32);
}

@halts("unreviewed") @span(return, 32) fn rc_p_fhave() -> u64 {
    if rc_fhave == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_fhave, 32, 0, 32);
}

@halts("unreviewed") @span(return, 32) fn rc_p_ft() -> u64 {
    if rc_ft == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_ft, 32, 0, 32);
}

@halts("unreviewed") @span(return, 32) fn rc_p_nk() -> u64 {
    if rc_nk == 0 {
        rt_fatal(99);
    }
    return mem_sl(rc_nk, 32, 0, 32);
}

// A u64 field of the call's env (rc_set_env's copy).
@total @pre(off <= 192) fn rc_be64(off: Off) -> u64 {
    return load64(bufaddr(rc_benvb) + off);
}

// The head env's hardfork ordinal (imp_hf_at's, stored by import.tl); on
// Hardfork's gate list.
@expand fn rc_be_hf() -> Hardfork { return Hardfork(rc_be64(BE_HARDFORK)); }

// A u64 field of the head's env (import.tl imp_env; halts before the first import).
@halts("unreviewed") @pre(off <= 192) fn rc_imp64(off: Off) -> u64 {
    if imp_env == 0 {
        rt_fatal(99);
    }
    return load64(imp_env + off);
}

// The message's length (rc_m_b stops at 65536 bytes).
@total fn rc_m_len() -> Len {
    let n = rc_mn;
    if n > 65536 {
        n = 65536;              // never
    }
    return n;
}

// The bytes of the value rc_get found in o[0..n] (at rq_voff, m of them);
// halts when they are not inside (never: rq_get found them there).
@span(o, n, return, m) fn rc_val(o: u64, n: u64, m: u64) -> u64 {
    return mem_sl(o, n, rq_voff, m);
}

// The m bytes at e, inside o[0..n] (an element rq_elems found there; halts
// otherwise, never).
@span(o, n, return, m) fn rc_sub(o: u64, n: u64, e: u64, m: u64) -> u64 {
    if e < o {
        rt_fatal(99);
    }
    return mem_sl(o, n, e - o, m);
}

// rq_hex of the value rc_get found in o[0..n] into dst[0..max].
@span(o, n, dst, max) fn rc_vhex(o: u64, n: u64, dst: u64, max: u64) -> u64 {
    let vn = rq_vn;
    if vn > 268435456 {
        return 4294967295;      // never: the value lies in a param (RQ_CAP)
    }
    return rq_hex(rc_val(o, n, vn), vn, dst, max);
}

// rq_qty of the value rc_get found in o[0..n].
@span(o, n) fn rc_vqty(o: u64, n: u64) -> u64 {
    let vn = rq_vn;
    if vn > 268435456 {
        rq_bad = 1;             // never, as rc_vhex
        return 0;
    }
    return rq_qty(rc_val(o, n, vn), vn);
}

// rq_elems of the value rc_get found in o[0..n] (its elements lie in o[0..n]).
@span(o, n) fn rc_velems(o: u64, n: u64) -> u64 {
    let vn = rq_vn;
    return rq_elems(rc_val(o, n, vn), vn);
}

// rq_hex of element j of the last rq_elems over a value in o[0..n].
@span(o, n, dst, max) fn rc_elhex(o: u64, n: u64, j: u64, dst: u64, max: u64) -> u64 {
    if j >= 64 {
        return 4294967295;
    }
    let m = rq_en[j];
    if m > 268435456 {
        return 4294967295;      // never, as rc_vhex
    }
    return rq_hex(rc_sub(o, n, rq_eo[j], m), m, dst, max);
}

// rc_msg[m0..rc_mn] as the error's JSON data.
fn rc_m_json(m0: u64) -> u64 {
    let n = rc_m_len();
    if m0 > n || n > 65536 {
        return 0;               // never: m0 is an earlier rc_mn
    }
    let ln = n - m0;
    return rpc_set_data_json(mem_sl(rc_msgp(), RC_MSGB, m0, ln), ln);
}

// The request's call data (rc_dlen bytes of rc_data) as an RLP string.
fn rc_enc_data() -> u64 {
    let dl = rc_dlen;
    if dl > RC_DCAP {
        rt_fatal(99);           // never: rq_hex keeps it within RC_DCAP
    }
    return enc_str(rc_data_at(0, dl), dl);
}

// A u64 field of rc_base (rc_set_env's copy).
@total @pre(off <= 192) fn rc_base64(off: Off) -> u64 {
    return load64(bufaddr(rc_basev) + off);
}

// Byte i of rc_errtab (0 past it).
@total fn rc_ec(i: u64) -> u64 {
    if i >= 4096 {
        return 0;
    }
    return rc_errtab[i];
}

// Appends c to the signature being built in rc_sig at k; the next k.
@total fn rc_sig_put(k: u64, c: u64) -> u64 {
    if k >= 512 {
        return 512;             // never: a signature is at most 128 + 512 + 2 bytes... within rc_sig
    }
    rc_sig[k] = c & 255;
    return k + 1;
}

// The m bytes of rc_errtab at off (halts past it, never: rc_et_init's offsets).
@span(return, m) fn rc_et_bytes(off: Off, m: u64) -> u64 {
    return mem_sl(bufaddr(rc_errtab), 4096, off, m);
}

unitless rc_has_gas "a 0/1 flag: the request named a gas limit";
unitless rc_data_at.off "a byte offset, kept u64: this small accessor is inlined, and tl0c binds a literal or lone-local argument only to a parameter spelled u64 (a unit here changes the ELF)";
