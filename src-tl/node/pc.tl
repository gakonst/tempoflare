// node pc.tl: Tempo precompiles at the node level (lane node2, child "pc").
// Defines tempo_precompile_call / tempo_account_call (node/iface.tl seam,
// called by tl-exec's tempo.tl tp_precompile for a CALL into a Tempo
// precompile address). Reference: tempoxyz/tempo 123d4f7
// crates/precompiles: lib.rs (dispatch, input_cost), storage/evm.rs
// (EvmPrecompileStorageProvider: metered sload/sstore/tload/emit_event,
// with_account_info), tip20/, tip403_registry/, account_keychain/,
// address_registry/, signature_verifier/.
//
// Gas: the call's gas runs through tl-exec's own counter (cf_gas is swapped
// for the call), so ev_use and tp_sstore_credits meter exactly as the
// opcode path does:
//   SLOAD   100 (WarmStorageReadCost, T4+ precharged) + 2000 when cold
//   SSTORE  the opcode's cost (cold 2100, SSTORE_SET/RESET/warm per gas.tl's
//           fork table) + TIP-1060 credits (T7+); EIP-2200 stipend sentry
//           (T12+); refunds recorded from T4 (sx_refund_add, journaled)
//   TLOAD   100
//   LOG     375 + 375 * topics + 8 * data bytes
//   account info (is_initialized) 100 + 2500 when cold
//   input   ceil(len / 32) * (6 before T11, 30 from T11)
// Storage is state.tl's (sx_*): reads see the block's writes, writes are
// journaled, so a revert or halt of the call (EvStatus.Revert / EvStatus.Err in
// tp_precompile) undoes them, and logs go through the journaled log list
// (hd_lg_add, the same record as logs.tl's lg_add).
//
// Status of every np_* step, the enum PcStatus: Ok, Rev (revert, np_out
// holds the revert data), Oog (out of gas: exceptional halt, all gas
// consumed), Uns (a path not modelled yet: the seam answers IfRes.Unavailable
// so the block counts as unavailable instead of wrong), NotPc: no precompile.
//
// Call context (tl-exec tempo.tl tp_pc_is_static / tp_pc_is_delegate, set
// by its CALL path): a DELEGATECALL / CALLCODE into a precompile reverts
// with DelegateCallNotAllowed() before any gas (lib.rs execute); inside a
// static context every mutating entry point rejects once its arguments
// decoded (dispatch.rs mutate: revert StaticCallNotAllowed() before T12,
// exceptional halt from T12; np_mut), and a storage write that gets past
// that halts (storage/evm.rs ensure_not_static in sstore and tstore).

enum PcStatus { Ok,     // the step succeeded: go on
    Rev,                // revert: np_out holds the revert data
    Oog,                // out of gas: exceptional halt, all gas consumed
    Uns,                // a path not modelled yet (IfRes.Unavailable)
    NotPc, }

@deterministic;


const NP_DEBUG = 0;       // 1: print "PCG <addr> <selector> <gas used> <status>" per call

// Return or revert data: a static array whose pages fill in as written, so the
// cap only bounds outputs no block gas limit could pay for (getAllowedCalls
// reads one storage slot per word it returns).
const NP_OUTCAP = 16777216;

const E_STATIC_CALL = 0xbeaba5b7;     // StaticCallNotAllowed()
const E_DELEGATE_CALL = 0x0d89438e;   // DelegateCallNotAllowed()

var np_inited: u64;
var np_w_buf: [u8; 2048];
var np_b: u64;            // 4096 scratch bytes (np_pb: 0..2047, np_tb: 2048..)
var np_b_buf: [u8; 4096];
var np_out: u64;          // return / revert data: bufaddr(np_outb), set by np_init
var np_out_len: Len;
var np_outb: [u8; NP_OUTCAP];

@total @span(return, NP_OUTCAP) fn np_outb_at() -> u64 {
    return bufaddr(np_outb);
}

@halts("unreviewed") @span(return, NP_OUTCAP) fn np_o() -> u64 {
    if np_out == 0 {
        rt_fatal(98);                   // used before np_init: halt, never a read near address 0
    }
    return np_out;
}

var np_env: u64;
var np_chain: u64;        // the chain id of the call (np_env's BE_CHAIN_ID)
var np_now: u64;          // the block timestamp of the call (np_env's BE_TIMESTAMP)          // BE_* block env of the call
var np_bn: BlockNum;           // the block number of the call (np_env's BE_NUMBER)
var np_flag: u64;         // boolean results of the np_* checks
var np_pid: u64;          // transfer policy id result
var np_nuns: u64;         // calls answered IfRes.Unavailable
var np_nomint: u64;       // 1: TIP-1060 x->0 clears mint no credit (set_tip1060_storage_credit_minting(false))
var np_uns_why: u64;      // reason code of the last PcStatus.Uns
var np_ncalls: u64;
var np_a_403: u64;        // 20-byte constants
var np_a_kc: u64;        // bufaddr(np_akc): checked code names np_akc itself
var np_akc: [u8; 32];     // AccountKeychain 0xaaaaaaaa.. (20 bytes, 12 zero)
var np_agd: [u8; 32];     // ReceivePolicyGuard 0xb10c.. (np_a_guard = np_agd_at())
var np_a_zv: u64;
var np_a_guard: u64;
var np_a_fdc0: u64;
var np_a_cred: u64;
var np_a_cc: u64;         // CurrentCommittee 0xc077e000..
var np_a_vc: u64;         // ValidatorConfig 0xcccccccc..00
var np_a_dex: u64;        // StablecoinDEX 0xdec0..00
var np_topb: [u8; 384];     // event signatures, 32 bytes at 32 * NP_T_*
const NP_T_TRANSFER = 0;
const NP_T_APPROVAL = 1;
const NP_T_MINT = 2;
const NP_T_BURN = 3;
const NP_T_MEMO = 4;
const NP_T_SPEND = 5;
const NP_T_BBLK = 6;
const NP_T_RDIST = 7;
const NP_T_RRSET = 8;
const NP_T_QTU = 9;
const NP_T_LOGO = 10;
const NP_T_BAT = 11;
var np_r_issuer: u64;     // ISSUER_ROLE
var np_ev: u64;           // event topics buffer (4 * 32): bufaddr(np_evb)
var np_evd: u64;          // event data buffer (256): bufaddr(np_evdb)
var np_evb: [u8; 160];
var np_evdb: [u8; 256];
var np_k: u64;            // 32-byte key scratch
var np_v: u64;            // 32-byte value scratch
// The 32-byte words np_init points the globals above at (np_cw): the
// constant addresses (20 bytes, 12 zero) and ISSUER_ROLE, np_k and np_v,
// and np_noncred_init's four.
const NP_C_403 = 0;
const NP_C_ZV = 1;
const NP_C_FDC0 = 2;
const NP_C_CRED = 3;
const NP_C_CC = 4;
const NP_C_VC = 5;
const NP_C_DEX = 6;
const NP_C_ISSUER = 7;
const NP_C_K = 8;
const NP_C_V = 9;
const NP_C_NCTOK = 10;
const NP_C_NCKC = 11;
const NP_C_NCS1 = 12;
const NP_C_NCS2 = 13;
const NP_C_N = 14;
var np_cb: [u8; 448];     // NP_C_N words of 32 bytes

@total @span(return, 32) @pre(k < NP_C_N) fn np_cw(k: u64) -> u64 {
    return bufaddr(np_cb) + 32 * k;
}

@once @total fn np_init() -> u64 {
    if np_inited == 1 {
        return 0;
    }
    np_inited = 1;
    hd_init();
    np_b = bufaddr(np_b_buf);
    np_out = np_outb_at();
    np_put20(np_cw(NP_C_403), 0x403c0000);
    np_a_403 = np_cw(NP_C_403);
    np_put20(bufaddr(np_akc), 0xaaaaaaaa);
    np_a_kc = np_akc_at();
    np_put20(np_cw(NP_C_ZV), 0x5a560000);
    np_a_zv = np_cw(NP_C_ZV);
    np_put20(bufaddr(np_agd), 0xb10c0000);
    np_a_guard = np_agd_at();
    np_put20(np_cw(NP_C_FDC0), 0xfdc00000);
    np_a_fdc0 = np_cw(NP_C_FDC0);
    np_put20(np_cw(NP_C_CRED), 0x10600000);
    np_a_cred = np_cw(NP_C_CRED);
    np_put20(np_cw(NP_C_CC), 0xc077e000);
    np_a_cc = np_cw(NP_C_CC);
    np_put20(np_cw(NP_C_VC), 0xcccccccc);
    np_a_vc = np_cw(NP_C_VC);
    np_put20(np_cw(NP_C_DEX), 0xdec00000);
    np_a_dex = np_cw(NP_C_DEX);
    np_zf_a();
    np_put32(bufaddr(np_topb) + 32 * NP_T_TRANSFER, 0xddf252ad1be2c89b, 0x69c2b068fc378daa, 0x952ba7f163c4a116, 0x28f55a4df523b3ef);
    np_put32(bufaddr(np_topb) + 32 * NP_T_APPROVAL, 0x8c5be1e5ebec7d5b, 0xd14f71427d1e84f3, 0xdd0314c0f7b2291e, 0x5b200ac8c7c3b925);
    np_put32(bufaddr(np_topb) + 32 * NP_T_MINT, 0x0f6798a560793a54, 0xc3bcfe86a93cde1e, 0x73087d944c0ea205, 0x44137d4121396885);
    np_put32(bufaddr(np_topb) + 32 * NP_T_BURN, 0xcc16f5dbb4873280, 0x815c1ee09dbd0673, 0x6cffcc184412cf7a, 0x71a0fdb75d397ca5);
    np_put32(bufaddr(np_topb) + 32 * NP_T_MEMO, 0x57bc7354aa85aed3, 0x39e000bccffabbc5, 0x29466af35f0772c8, 0xf8ee1145927de7f0);
    np_put32(bufaddr(np_topb) + 32 * NP_T_SPEND, 0xe0815e3aaadddf4d, 0xd75bde97fc060f0c, 0x38afe18e87a169be, 0x86a3f5c28247f192);
    np_put32(bufaddr(np_topb) + 32 * NP_T_BBLK, 0xeff07194896bfa62, 0x54e521809f217f70, 0xdbdd9cefa6b894f5, 0x326af3ce8402c320);
    np_put32(bufaddr(np_topb) + 32 * NP_T_RDIST, 0xe34918ff1c708497, 0x0068b53fd71ad6d8, 0xb04e9f15d3886cbf, 0x006443e6cdc52ea6);
    np_put32(bufaddr(np_topb) + 32 * NP_T_RRSET, 0xbbf8c20751167a65, 0xb38d4dd87c3eba00, 0xbfae01d85fb809a8, 0x9eee1ba842673b98);
    np_put32(bufaddr(np_topb) + 32 * NP_T_QTU, 0xa2bc96949c0ac82a, 0x2c9b213d46c45d74, 0x5e1e2567d1496b5e, 0x117d9c808ef004f3);
    np_put32(bufaddr(np_topb) + 32 * NP_T_LOGO, 0x85e241dac85a2158, 0x68931b91ac54f59c, 0xbac1b80f05dbc678, 0xb4376e4f2ce4c835);
    np_put32(bufaddr(np_topb) + 32 * NP_T_BAT, 0x9272a54543b703f7, 0x620d2c151ff14b83, 0x0f777d251b5f5667, 0x8d191a9009ee9f35);
    np_put32(np_cw(NP_C_ISSUER), 0x114e74f6ea3bd819, 0x998f78687bfcb11b, 0x140da08e9b7d222f, 0xa9c1f1ba1f2aa122);
    np_r_issuer = np_cw(NP_C_ISSUER);
    np_ev = bufaddr(np_evb);
    np_evd = bufaddr(np_evdb);
    np_k = np_cw(NP_C_K);
    np_v = np_cw(NP_C_V);
    return 0;
}

// The 32-byte big-endian constant (a, b, c, d) into p.
@total @span(p, 32) fn np_put32(p: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    hd_put64be(p, a);
    hd_put64be(p + 8, b);
    hd_put64be(p + 16, c);
    hd_put64be(p + 24, d);
    return 0;
}

// bufaddr(np_akc), through a span return so np_a_kc is a span global
// (tl0c/region.tl) the generated module's checked account accessor returns.
@total @span(return, 32) fn np_akc_at() -> u64 {
    return bufaddr(np_akc);
}

// bufaddr(np_agd), the guard's address np_a_guard, for checked code.
@total @span(return, 32) fn np_agd_at() -> u64 {
    return bufaddr(np_agd);
}

// The 20-byte address whose first 4 bytes are hi32, the rest zero, into the
// 32 bytes at p (np_c20 without the allocation).
@total @span(p, 32) fn np_put20(p: u64, hi32: u64) -> u64 {
    hd_zero(p, 32);
    store8(p, (hi32 >> 24) & 255);
    store8(p + 1, (hi32 >> 16) & 255);
    store8(p + 2, (hi32 >> 8) & 255);
    store8(p + 3, hi32 & 255);
    return 0;
}

// 20-byte address whose first 4 bytes are hi32, the rest zero (32 allocated).
@span(return, 32) fn np_c20(hi32: u64) -> u64 {
    let a = arena_alloc(32);
    hd_zero(a, 32);
    store8(a, (hi32 >> 24) & 255);
    store8(a + 1, (hi32 >> 16) & 255);
    store8(a + 2, (hi32 >> 8) & 255);
    store8(a + 3, hi32 & 255);
    return a;
}

@span(return, 32) fn np_c32(a: u64, b: u64, c: u64, d: u64) -> u64 {
    let p = arena_alloc(32);
    hd_put64be(p, a);
    hd_put64be(p + 8, b);
    hd_put64be(p + 16, c);
    hd_put64be(p + 24, d);
    return p;
}

@total @span(return, 32) @pre(k < 64) fn np_tw(k: u64) -> u64 {
    return bufaddr(np_w_buf) + 32 * k;
}

// A TIP-20's address (pointer to its 20 bytes): only an address
// np_is_tip20 was proved of (tl0c/units.tl "sealed NAME = p(x);") is one,
// so the TIP-20 storage entry points (np_tip20, np_t20_*, tok: Tip20Addr)
// never run on another precompile's or account's storage: as the
// reference's TIP20Token::from_address, which fails InvalidToken first.
sealed Tip20Addr = np_is_tip20(a20);
@total @span(a20, 12) fn np_is_tip20(a20: u64) -> u64 {
    return load8(a20) == 0x20 && load8(a20 + 1) == 0xc0 && hd_iszero(a20 + 2, 10);
}

// ---- metered storage context (storage/evm.rs) ------------------------------

@total fn np_use(g: u64) -> PcStatus {
    if ev_use(g) == 0 {
        return PcStatus.Oog;
    }
    return PcStatus.Ok;
}

// T4+ (storage/evm.rs skip_cold_load): once the static part is paid, a
// slot that is not warm while the frame has less gas than the cold
// surcharge is not loaded at all and the access runs out of gas; its
// account is still warmed. 1 when that happens to a20 / k32. An account
// with no slot in state.tl yet has no warm storage, so the access is
// skipped without making it one (sx_lookup, as evm.tl ev_cold_acct_skip):
// the warming would be taken back with the failed call, and the account
// table only takes accounts whose cold surcharge was paid.
// The charged accessors' raw lookups (docs/PROPERTIES.md, @after): every
// call of these comes after an ev_use (a gas charge) on every path of its
// caller (132 otherwise), and the accessors that use them (np_sload,
// np_tload, np_tstore, np_credit_read) hold no rawstate grant, so a read
// before its charge, or one around these wrappers, does not compile.
// np_sstore reads first and charges the dynamic cost after (the reference
// prices SSTORE from the slot's values), so it keeps the grant.
@grant(rawstate) @total @after(ev_use) @span(a20, 20, k32, 32) fn np_ent_c(a20: u64, k32: u64) -> u64 {
    return hd_ent(a20, k32);
}

@grant(rawstate) @total @after(ev_use) fn np_find_c(t: u64, ai: u64, kw: u64) -> u64 {
    return sx_sfind(t, ai, kw, 1);
}

@grant(rawstate) @halts("unreviewed") @after(ev_use) fn np_cold_skip(a20: u64, k32: u64) -> u64 {
    if tempo_before(Fork.T4) || cf_gas >= wsub(gp(GP_COLD_SLOAD), gp(GP_WARM)) {
        return 0;
    }
    let aw = np_tw(60);
    w_from_be(aw, a20, 0, 20);
    if sx_lookup(aw) == 0 {
        return 1;
    }
    let ai = sx_slot(aw);        // the slot it has
    let kw = np_tw(61);
    w_from_be(kw, k32, 0, 32);
    let e = sx_sfind(0, ai, kw, 0);
    if e != 0 {
        if e > SX_MAXS {
            rt_fatal(95); return 0;
        }
        if sx_ef(e - 1, 13) == 1 {
            return 0;
        }
    }
    sx_warm_acct(ai);
    return 1;
}

// SLOAD of a20 at k32 into out32 (sload_inner).
@halts("unreviewed") @span(a20, 20, k32, 32) fn np_sload(a20: u64, k32: u64, out32: u64) -> PcStatus {
    if ev_use(gp(GP_WARM)) == 0 {
        return PcStatus.Oog;
    }
    if np_cold_skip(a20, k32) == 1 {
        return PcStatus.Oog;
    }
    let e = np_ent_c(a20, k32);
    if e >= SX_MAXS {
        rt_fatal(95); return PcStatus.Oog;
    }
    let cold = np_warm(a20, e);
    if NP_DEBUG == 2 {
        put(32); put(83); put(32); hd_phex(a20, 4); put(32); hd_phex(k32, 32); put(32); put_num(cold); put(10);
    }
    if cold {
        if ev_use(wsub(gp(GP_COLD_SLOAD), gp(GP_WARM))) == 0 {
            return PcStatus.Oog;
        }
    }
    w_to_be(out32, 0, sx_ent(e) + 40);
    return PcStatus.Ok;
}

// SSTORE of v32 to a20 at k32 (sstore_inner): the opcode's gas, TIP-1060
// credits, T4+ refund.
@grant(rawstate) @halts("unreviewed") @span(a20, 20, k32, 32, v32, 32) fn np_sstore(a20: u64, k32: Slot, v32: u64) -> PcStatus {
    if tp_pc_is_static() == 1 {
        return PcStatus.Oog;                       // ensure_not_static: halt
    }
    if tempo_at(Fork.T12) && cf_gas <= gp(GP_SSTORE_STIPEND) {
        return PcStatus.Oog;
    }
    if tempo_at(Fork.T4) {
        // the static part first; a cold load the rest cannot pay is skipped
        if ev_use(gp(GP_WARM)) == 0 {
            return PcStatus.Oog;
        }
        let skip = np_cold_skip(a20, k32);
        cf_gas = wadd(cf_gas, gp(GP_WARM));  // charged again below with the dynamic part
        if skip == 1 {
            cf_gas = wsub(cf_gas, gp(GP_WARM));
            return PcStatus.Oog;
        }
    }
    let e = hd_ent(a20, k32);
    if e >= SX_MAXS {
        rt_fatal(95); return PcStatus.Oog;
    }
    let ea = sx_ent(e);
    let cur = ea + 40;
    let orig = ea + 72;
    let val = np_tw(63);
    w_from_be(val, v32, 0, 32);
    let g = 0;
    let cold = np_warm(a20, e);
    if NP_DEBUG == 2 {
        put(32); put(87); put(32); hd_phex(a20, 4); put(32); hd_phex(k32, 32); put(32); put_num(cold); put(10);
    }
    if cold {
        g = gp(GP_COLD_SLOAD);
    }
    let warm = gp(GP_WARM);
    let rf = 0;
    if w_eq(cur, val) {
        g = wadd(g, warm);
    } else if w_eq(orig, cur) {
        if w_is_zero(orig) {
            g = wadd(g, gp(GP_SSTORE_SET));
        } else {
            g = wadd(g, gp(GP_SSTORE_RESET));
            if w_is_zero(val) {
                rf = gp(GP_SSTORE_CLEAR_REFUND);
            }
        }
    } else {
        g = wadd(g, warm);
        if w_is_zero(orig) == 0 {
            if w_is_zero(cur) {
                rf = neg(gp(GP_SSTORE_CLEAR_REFUND));
            } else if w_is_zero(val) {
                rf = gp(GP_SSTORE_CLEAR_REFUND);
            }
        }
        if w_eq(orig, val) {
            if w_is_zero(orig) {
                rf = wadd(rf, gp(GP_SSTORE_SET_REFUND));
            } else {
                rf = wadd(rf, wsub(gp(GP_SSTORE_RESET), warm));
            }
        }
    }
    // SstoreStatic (warm) is deducted on its own before the dynamic part,
    // so an out-of-gas dynamic charge has spent it. Before T4 the journal
    // write comes first (sstore_journal, then the charges), so a slot whose
    // charge runs out of gas is written anyway. Both show only where the
    // OOG is swallowed with no checkpoint revert: the DEX's pre-T1A flip.
    if ev_use(warm) == 0 || ev_use(wsub(g, warm)) == 0 {
        if tempo_before(Fork.T4) && w_eq(cur, val) == 0 {
            sx_sto_write(e, val);
        }
        return PcStatus.Oog;
    }
    if tempo_at(Fork.T7) {
        let aw = np_tw(62);
        w_from_be(aw, a20, 0, 20);
        if w_is_zero(cur) == 0 && w_is_zero(val) && (np_nomint == 1 || np_noncred(a20, k32) == 1) {
            if np_credit_read(aw) == 0 {
                return PcStatus.Oog;
            }
        } else if tp_sstore_credits(sx_slot(aw), cur, val) == 0 {
            return PcStatus.Oog;
        }
    }
    if rf != 0 && tempo_at(Fork.T4) {
        sx_refund_add(rf);
    }
    if w_eq(cur, val) == 0 {
        sx_sto_write(e, val);
    }
    return PcStatus.Ok;
}

// NonCreditableSlots (T7, set by collect_fee when it collected a fee): the
// fee payer's balance slot in the fee token and, for a fee-paying access
// key that enforces limits, its remaining-limit slot in the keychain. An
// x -> 0 clear of either mints no credit.
var np_nc_on: u64;
var np_nc_haskey: u64;
var np_nc_tok: u64;      // 20 bytes (of np_cw's 32)
var np_nc_kc: u64;       // 20 bytes: the keychain address
var np_nc_s1: u64;       // 32 bytes
var np_nc_s2: u64;       // 32 bytes
var np_nc_inited: u64;

@once @total fn np_noncred_init() -> u64 {
    if np_nc_inited == 1 {
        return 0;
    }
    np_nc_inited = 1;
    np_nc_tok = np_cw(NP_C_NCTOK);
    np_nc_kc = np_cw(NP_C_NCKC);
    np_nc_s1 = np_cw(NP_C_NCS1);
    np_nc_s2 = np_cw(NP_C_NCS2);
    return 0;
}

@total fn np_noncred_clear() -> u64 {
    np_nc_on = 0;
    np_nc_haskey = 0;
    return 0;
}

// initialize(fee_payer, fee_token, keychain_fee_key): s1 the payer's balance
// slot, s2 (when haskey) the key's remaining-limit slot.
@halts("unreviewed") @span(tok20, 20, kc20, 20, s1, 32, s2, 32) fn np_noncred_set(tok20: u64, kc20: u64, s1: u64, haskey: u64, s2: u64) -> u64 {
    np_noncred_init();
    if np_nc_tok == 0 || np_nc_kc == 0 || np_nc_s1 == 0 || np_nc_s2 == 0 { exit(99); }   // np_noncred_init sets all four
    np_nc_on = 1;
    hd_copy(np_nc_tok, tok20, 20);
    hd_copy(np_nc_kc, kc20, 20);
    hd_copy(np_nc_s1, s1, 32);
    np_nc_haskey = haskey;
    if haskey {
        hd_copy(np_nc_s2, s2, 32);
    }
    return 0;
}

@total fn np_noncred(a20: u64, k32: u64) -> u64 {
    if np_nc_on == 0 || np_nc_tok == 0 || hd_iszero(np_nc_tok, 20) {   // np_nc_on: np_noncred_set allocated it
        return 0;
    }
    if hd_eq(a20, np_nc_tok, 20) && hd_eq(k32, np_nc_s1, 32) {
        return 1;
    }
    if np_nc_haskey && hd_eq(a20, np_nc_kc, 20) && hd_eq(k32, np_nc_s2, 32) {
        return 1;
    }
    return 0;
}

// sstore_storage_credits for an x -> 0 clear with minting off: the credit
// balance of owner word aw is read (warm read, cold surcharge) and left as
// is. 0 when out of gas.
@halts("unreviewed") fn np_credit_read(aw: u64) -> u64 {
    if w_eq(aw, tp_cred) {
        return 1;
    }
    if ev_use(gp(GP_WARM)) == 0 {
        return 0;
    }
    let e1 = np_find_c(0, sx_slot(tp_cred), aw);
    if e1 == 0 {
        rt_fatal(95); return 0;
    }
    if e1 > SX_MAXS {
        rt_fatal(95); return 0;
    }
    let e = e1 - 1;
    if sx_warm_slot(e) {
        if ev_use(wsub(gp(GP_COLD_SLOAD), gp(GP_WARM))) == 0 {
            return 0;
        }
    }
    return 1;
}

// Warms the account of a20 (free: storage access loads it) and slot e;
// 1 when the slot was cold.
@halts("unreviewed") fn np_warm(a20: u64, e: u64) -> u64 {
    // e is hd_ent's entry for a20, which holds a20's account index
    if e >= SX_MAXS {
        rt_fatal(95); return 0;
    }
    let ai = sx_ef(e, 0);
    if ai >= SX_MAXA {
        rt_fatal(96); return 0;
    }
    sx_warm_acct(ai);
    return sx_warm_slot(e);
}

// TLOAD of a20 at k32 into out32.
@halts("unreviewed") fn np_tload(a20: u64, k32: u64, out32: u64) -> PcStatus {
    if ev_use(gp(GP_WARM)) == 0 {
        return PcStatus.Oog;
    }
    let aw = np_tw(62);
    w_from_be(aw, a20, 0, 20);
    let kw = np_tw(61);
    w_from_be(kw, k32, 0, 32);
    let t1 = np_find_c(1, sx_slot(aw), kw);
    if t1 == 0 {
        rt_fatal(95); return PcStatus.Oog;
    }
    if t1 > SX_MAXT {
        rt_fatal(95); return PcStatus.Oog;
    }
    let te = t1 - 1;
    w_to_be(out32, 0, sx_tent(te) + 40);
    return PcStatus.Ok;
}

// TSTORE of v32 to a20 at k32 (100).
@halts("unreviewed") fn np_tstore(a20: u64, k32: u64, v32: u64) -> PcStatus {
    if tp_pc_is_static() == 1 {
        return PcStatus.Oog;                       // ensure_not_static: halt
    }
    if ev_use(gp(GP_WARM)) == 0 {
        return PcStatus.Oog;
    }
    let aw = np_tw(62);
    w_from_be(aw, a20, 0, 20);
    let kw = np_tw(61);
    w_from_be(kw, k32, 0, 32);
    let t1 = np_find_c(1, sx_slot(aw), kw);
    if t1 == 0 {
        rt_fatal(95); return PcStatus.Oog;
    }
    if t1 > SX_MAXT {
        rt_fatal(95); return PcStatus.Oog;
    }
    let te = t1 - 1;
    let vw = np_tw(60);
    w_from_be(vw, v32, 0, 32);
    sx_t_write(te, vw);
    return PcStatus.Ok;
}

// emit_event: LOG gas, then the journaled log record.
@total @span(a20, 20, topics, ntop * 32, data, n) @pre(ntop <= 4 && n <= 16777216) fn np_emit(a20: u64, ntop: u64, topics: u64, data: u64, n: u64) -> PcStatus {
    if ev_use(375 + 375 * ntop + 8 * n) == 0 {
        return PcStatus.Oog;
    }
    hd_lg_add(a20, ntop, topics, data, n);
    return PcStatus.Ok;
}

// Before T4 a struct store loads each packed slot group first
// (precompiles-macros storable.rs gen_store_impl; T4 starts the group from
// zero): one more SLOAD of the group's slot k32 right before its SSTORE
// (TIP-20 UserRewardInfo, FeeAMM Pool, TIP-403 PolicyData).
var np_glb: [u8; 32];     // the group load's value (read, then dropped)

// A struct's first word has a Packed key: np_sstore takes a Slot, which a
// Packed key cannot be (tl0c units, 112), so a hand-written struct store
// goes through np_group_store and cannot skip the pre-T4 group load (its
// SLOAD, charged gas: #49 skipped it for the keychain's spending limit).
// (Slot and Packed are rt.tl's domain units.)

@total @span(a20, 20, k32, 32) fn np_group_load(a20: u64, k32: Packed) -> PcStatus {
    if tempo_at(Fork.T4) {
        return PcStatus.Ok;
    }
    let k: u64 = k32;
    return np_sload(a20, k, bufaddr(np_glb));
}

// Store v32 at a struct's first word k32: the pre-T4 group load, then SSTORE.
@total @span(a20, 20, k32, 32, v32, 32) fn np_group_store(a20: u64, k32: Packed, v32: u64) -> PcStatus {
    let r = np_group_load(a20, k32);
    if r != PcStatus.Ok {
        return r;
    }
    let k: u64 = k32;
    return np_sstore(a20, k, v32);
}

// 1 when the account at word aw is warm in this transaction, read without
// making it a slot: its slot's flag, or with no slot yet, whether its slot
// would start warm (a precompile: tempo.tl tp_miss_acct).
@total @span(aw, 32) fn np_acct_warm(aw: u64) -> u64 {
    let f = sx_lookup(aw);
    if f == 0 {
        if tp_pcw_on == 1 && tp_pcw_is_s(aw) == 1 {
            return 1;
        }
        return 0;
    }
    if f > SX_MAXA {
        return 0;
    }
    return sx_warm[f - 1];
}

// with_account_info: sets np_flag = 1 when a20 has code (non-empty code hash;
// code a lazy witness left out, tp_cmiss, has a non-empty hash).
// The cold surcharge is charged before the account takes a slot in
// state.tl, so an account the frame cannot pay for is not read and takes
// no slot (with_loaded_account's skip of a cold load); the gas charged and
// the out-of-gas answer are the same either way.
@total fn np_acct_code(a20: u64) -> PcStatus {
    if ev_use(gp(GP_WARM)) == 0 {
        return PcStatus.Oog;
    }
    let aw = np_tw(62);
    w_from_be(aw, a20, 0, 20);
    if np_acct_warm(aw) == 0 {
        if ev_use(wsub(gp(GP_COLD_ACCOUNT), gp(GP_WARM))) == 0 {
            return PcStatus.Oog;
        }
    }
    let i = sx_slot(aw);
    sx_warm_acct(i);
    np_flag = 0;
    if acct_code_len(i) > 0 || tp_cmiss[i] == 1 {
        np_flag = 1;
    }
    return PcStatus.Ok;
}

// is_retired_root(a) into np_flag (storage/thread_local.rs, TIP-1113): from
// T14, with_loaded_account's gas (np_acct_code's), then a nonzero
// configuration commitment in the account extension (exec's tp_reg, set
// through tempo_set_registered). Before T14: false, no read, no gas.
@total fn np_retired_root(a20: u64) -> PcStatus {
    np_flag = 0;
    if tempo_before(Fork.T14) {
        return PcStatus.Ok;
    }
    let r = np_acct_code(a20);
    if r != PcStatus.Ok {
        return r;
    }
    let aw = np_tw(62);
    w_from_be(aw, a20, 0, 20);
    np_flag = tp_root_key_retired(sx_slot(aw));
    return PcStatus.Ok;
}

// Calldata decoding gas (lib.rs input_cost).
@total fn np_input_cost(n: u64) -> u64 {
    let w = n / 32 + (n % 32 + 31) / 32;
    if tempo_at(Fork.T11) {
        return w * 30;
    }
    return w * 6;
}

// dispatch.rs mutate: PcStatus.Ok outside a static context; inside one, revert
// StaticCallNotAllowed() before T12 and halt from T12. Each mutating entry
// point calls it once its arguments decoded.
@total fn np_mut() -> PcStatus {
    if tp_pc_is_static() == 0 {
        return PcStatus.Ok;
    }
    if tempo_at(Fork.T12) {
        return PcStatus.Oog;
    }
    return np_rev(E_STATIC_CALL);
}

// ---- results ---------------------------------------------------------------

@total fn np_rev(sel: u64) -> PcStatus {
    np_out_len = 4;
    let o = np_o();
    store8(o, (sel >> 24) & 255);
    store8(o + 1, (sel >> 16) & 255);
    store8(o + 2, (sel >> 8) & 255);
    store8(o + 3, sel & 255);
    return PcStatus.Rev;
}

// A revert with one address argument, such as RootKeyRetired(address).
@total @span(a20, 20) fn np_rev_addr(sel: u64, a20: u64) -> PcStatus {
    np_rev(sel);
    let o = np_o();
    hd_zero(o + 4, 12);
    hd_copy(o + 16, a20, 20);
    np_out_len = 36;
    return PcStatus.Rev;
}

@total fn np_rev_empty() -> PcStatus {
    np_out_len = 0;
    return PcStatus.Rev;
}

// A selector the precompile's interface lacks (dispatch.rs
// unknown_selector_result): revert UnknownFunctionSelector(bytes4).
@total fn np_unknown_sel(sel: u64) -> PcStatus {
    np_rev(0xaa4bc69a);
    let npo1 = np_o();
    hd_zero(npo1 + 4, 32);
    store8(npo1 + 4, (sel >> 24) & 255);
    store8(npo1 + 5, (sel >> 16) & 255);
    store8(npo1 + 6, (sel >> 8) & 255);
    store8(npo1 + 7, sel & 255);
    np_out_len = 36;
    return PcStatus.Rev;
}

// Calldata shorter than a selector (dispatch.rs missing_selector_result):
// an empty revert from T1, an exceptional halt before.
@total fn np_nosel() -> PcStatus {
    if tempo_at(Fork.T1) {
        return np_rev_empty();
    }
    return PcStatus.Oog;
}

@total fn np_uns(why: u64) -> PcStatus {
    np_uns_why = why;
    return PcStatus.Uns;
}

// Return one 32-byte word (big-endian at p).
@total @span(p, 32) fn np_ret32(p: u64) -> PcStatus {
    hd_copy(np_o(), p, 32);
    np_out_len = 32;
    return PcStatus.Ok;
}

@total fn np_ret64(v: u64) -> PcStatus {
    let o = np_o();
    hd_zero(o, 24);
    hd_put64be(o + 24, v);
    np_out_len = 32;
    return PcStatus.Ok;
}

@total @span(a20, 20) fn np_ret_addr(a20: u64) -> PcStatus {
    let o = np_o();
    hd_zero(o, 12);
    hd_copy(o + 12, a20, 20);
    np_out_len = 32;
    return PcStatus.Ok;
}

// ---- ABI arguments ---------------------------------------------------------

// Argument i (32 bytes) of calldata inp.
@trusted("address of ABI word i of the call input: callers check np_need(n, i + 1) first, so the input holds its 32 bytes") @span(return, 32) fn np_arg(inp: u64, i: u64) -> u64 {
    return inp + 4 + 32 * i;
}

// Argument words decode laxly here at every fork: an address is its low 20
// bytes, a uintN its low N/8, a bool any nonzero word, as alloy does before
// T11. From T11 strict decoding rejects a dirty word, and that check is
// np_abi_ok's (pc_abi.tl), the one fork gate: every precompile entry and
// every generated module runs it on the whole call, from the reference's
// own signatures, before it reads an argument. An entry never checks a
// word's high bytes itself, so it cannot check them at the wrong fork
// (#88, #99, #100, #101, #102).
@total @span(return, 20) fn np_arg_addr(inp: u64, i: u64) -> u64 {
    return np_arg(inp, i) + 12;
}

// ---- the seam --------------------------------------------------------------

@span(addr20, 20, caller20, 20, inp, n) fn np_dispatch(addr20: u64, caller20: u64, inp: u64, n: u64) -> PcStatus {
    if np_is_tip20(addr20) {
        np_t20_a = np_t20_acct(addr20);     // the module's account
        return tlg_tip20_node_abi(caller20, inp, n);
    }
    let hi = np_be(addr20, 4);
    if hi == 0xcccccccc && hd_iszero(addr20 + 4, 15) && load8(addr20 + 19) == 1 {
        return np_valconf2(caller20, inp, n);
    }
    if hd_iszero(addr20 + 4, 16) {
        if hi == 0x51653000 {
            return np_sigver(caller20, inp, n);
        }
        if hi == 0xfdc00000 {
            return tlg_address_registry_abi(caller20, inp, n);
        }
        if hi == 0x403c0000 {
            return tlg_tip403_registry_abi(caller20, inp, n);
        }
        if hi == 0x5af20000 {
            return tlg_zone_factory_abi(caller20, inp, n);
        }
        if hi == 0x5a560000 {
            return np_zv_abi(caller20, inp, n);
        }
        if hi == 0x4d505000 {
            ch_init();                          // ch_a, the module's account
            return tlg_tip20_channel_reserve_node_abi(caller20, inp, n);
        }
        if hi == 0xaaaaaaaa {
            return tlg_account_keychain_abi(caller20, inp, n);
        }
        if hi == 0xfeec0000 {
            return tlg_fee_manager_node_abi(caller20, inp, n);
        }
        if hi == 0xdec00000 {
            return np_dex_call(caller20, inp, n);
        }
        if hi == 0x20fc0000 {
            tf_init();                          // tf_a, the module's account
            return tlg_tip20_factory_node_abi(caller20, inp, n);
        }
        if hi == 0xcccccccc {
            return tlg_validator_config_abi(caller20, inp, n);
        }
        if hi == 0xb10c0000 {
            return gd_abi(caller20, inp, n);
        }
        if hi == 0xc077e000 {
            // gen0's module of examples/precompiles/current_committee.tl
            return tlg_current_committee_abi(caller20, inp, n);
        }
        if hi == 0x10600000 {
            return tlg_storage_credits_abi(caller20, inp, n);
        }
        if hi == 0xaacc0000 {
            return np_ca(caller20, inp, n);
        }
    }
    hd_aa_init();
    if hd_eq(addr20, hd_a_nonce, 20) {
        return tlg_nonce_abi(caller20, inp, n);
    }
    // unreachable: the EVM calls in only for tp_is_precompile addresses
    // (exec/tempo.tl), each dispatched above
    return np_uns(1);
}

// The Nonce precompile 0x4e4f4e4345 00.. (NonceManager; reference
// crates/precompiles/src/nonce/dispatch.rs) is tlg_nonce_abi, generated
// from examples/precompiles/nonce.tl's node declarations: getNonce runs
// the checked get_nonce over metered SLOADs.

// The gas a call used: what it was given less what its frame has left
// (cf_gas only goes down while a precompile runs); halts otherwise.
@halts("unreviewed") fn np_gas_used(gas: Gas, left: Gas) -> u64 {
    if left > gas {
        rt_fatal(99); return 0;
    }
    return gas - left;
}

@span(addr20, 20, caller20, 20, value32, 32, inp, in_len, env, 64) fn tempo_precompile_call(addr20: u64, caller20: u64, value32: u64, inp: u64, in_len: Len, gas: Gas, env: u64) -> u64 {
    np_init();
    np_env = env;
    np_now = load64(env + BE_TIMESTAMP);
    np_bn = load64(env + BE_NUMBER);
    np_chain = load64(env + BE_CHAIN_ID);
    np_ncalls = wadd(np_ncalls, 1);
    np_nomint = 0;
    np_abi_bad = 0;
    let saved = cf_gas;
    cf_gas = gas;
    np_out_len = 0;
    let st = PcStatus.Ok;
    if tp_pc_is_delegate() == 1 {
        st = np_rev(E_DELEGATE_CALL);      // lib.rs execute: destination != call target
    } else {
        st = np_dispatch(addr20, caller20, inp, in_len);
    }
    let left = cf_gas;
    cf_gas = saved;
    if NP_DEBUG >= 1 {
        put(80); put(67); put(71); put(32); put_num(load64(env + BE_NUMBER)); put(32); hd_phex(addr20, 20); put(32);
        if in_len >= 4 { hd_phex(inp, 4); } else { put(45); }
        put(32); put_num(np_gas_used(gas, left)); put(32); put_num(st); put(32); put_num(np_uns_why); put(10);
    }
    if st == PcStatus.Uns {
        np_nuns = wadd(np_nuns, 1);
        return IfRes.Unavailable;
    }
    if st == PcStatus.NotPc {
        return IfRes.NotPrecompile;
    }
    if_pc_out = np_out;
    if_pc_out_len = np_out_len;
    if st == PcStatus.Oog {
        if_pc_gas = gas;
        if_pc_out_len = 0;
        if_pc_success = 2;
        return IfRes.Ok;
    }
    if_pc_gas = np_gas_used(gas, left);
    if st == PcStatus.Ok {
        if_pc_success = 1;
    } else {
        if_pc_success = 0;
    }
    return IfRes.Ok;
}

// TIP-1114 configurable accounts (T14+): the [0xef] account code's shim
// (pc_ca.tl ca_shim) in account20's frame, answered like a precompile call.
@total @span(account20, 20, inp, in_len, env, 64) fn tempo_account_call(account20: u64, inp: u64, in_len: Len, gas: Gas, env: u64) -> u64 {
    np_init();
    np_env = env;
    np_now = load64(env + BE_TIMESTAMP);
    np_bn = load64(env + BE_NUMBER);
    np_chain = load64(env + BE_CHAIN_ID);
    np_abi_bad = 0;
    let saved = cf_gas;
    cf_gas = gas;
    np_out_len = 0;
    let st = ca_shim(account20, inp, in_len);
    let left = cf_gas;
    cf_gas = saved;
    if st == PcStatus.Uns {
        np_nuns = wadd(np_nuns, 1);
        return IfRes.Unavailable;
    }
    if_pc_out = np_out;
    if_pc_out_len = np_out_len;
    if st == PcStatus.Oog {
        if_pc_gas = gas;
        if_pc_out_len = 0;
        if_pc_success = 2;
        return IfRes.Ok;
    }
    if_pc_gas = np_gas_used(gas, left);
    if st == PcStatus.Ok {
        if_pc_success = 1;
    } else {
        if_pc_success = 0;
    }
    return IfRes.Ok;
}
// store_bytes_like(p[0..l]) at slot s32 of account a20: the one string store
// the precompiles use (tf_store_str, the validator configs, zones). full = 1
// is LayoutCtx::FULL: from T5 the old head is read first and a long old
// value's data slots past the new length are zeroed (#57: a shorter token
// logo URI left its old tail slots, a state root mismatch); full = 0 is
// INIT (a fresh slot: no read). The clear lives only here, so no caller can
// store a string without it. Returns PcStatus.Ok, np_sload's or np_sstore's
// error, or Panic(0x11) when the old head's length is past u32::MAX (the
// reference's calc_string_length UnderOverflow). l is at most u32::MAX
// (every caller's string is a calldata or storage string, bounded far
// below that by gas): a longer one is np_uns(97), unreachable.
const NP_STR_CH = 134217728;            // (u32::MAX + 31) / 32 data slots
@total @span(a20, 20, s32, 32, p, l) fn np_store_str(a20: u64, s32: u64, p: u64, l: u64, full: u64) -> PcStatus {
    if l > 0xffffffff {
        return np_uns(97);                  // unreachable: calldata- and storage-bounded strings
    }
    let v = np_tw(25);
    let ck = np_tw(26);
    let base = np_tw(27);
    let cw = np_tw(28);
    let inc = np_tw(8);
    let r = PcStatus.Ok;
    let nch = 0;
    if l > 31 {
        nch = (l + 31) / 32;
    }
    keccak256(s32, 32, ck);
    w_from_be(base, ck, 0, 32);
    if full != 0 && tempo_at(Fork.T5) {
        r = np_sload(a20, s32, v);
        if r != PcStatus.Ok {
            return r;
        }
        if (load8(v + 31) & 1) != 0 {
            let pl = vc_long_len(v);
            if pl > 0xffffffff {
                return np_t20_ovf();            // vc_long_len: u32::MAX or less, else ~0
            }
            let pch = (pl + 31) / 32;
            w_set64(inc, nch);
            w_add(cw, base, inc);
            w_set64(inc, 1);
            hd_zero(v, 32);
            let j = nch;
            while j < pch fuel NP_STR_CH {
                w_to_be(ck, 0, cw);
                r = np_sstore(a20, ck, v);
                if r != PcStatus.Ok {
                    return r;
                }
                w_add(cw, cw, inc);
                j = j + 1;
            }
        }
    }
    hd_zero(v, 32);
    if l <= 31 {
        hd_copy(v, p, l);
        store8(v + 31, l * 2);
        return np_sstore(a20, s32, v);
    }
    hd_put64be(v + 24, l * 2 + 1);
    r = np_sstore(a20, s32, v);
    if r != PcStatus.Ok {
        return r;
    }
    w_set64(inc, 0);
    w_add(cw, base, inc);
    w_set64(inc, 1);
    let i = 0;
    while i < nch fuel NP_STR_CH {
        w_to_be(ck, 0, cw);
        hd_zero(v, 32);
        let o = 32 * i;
        if o >= l {
            return np_uns(97);                  // unreachable: i < nch = (l + 31) / 32
        }
        if l - o >= 32 {
            hd_copy(v, mem_sl(p, l, o, 32), 32);
        } else {
            let c = l - o;
            if c > 31 {
                return np_uns(97);              // unreachable: l - o < 32
            }
            hd_copy(v, mem_sl(p, l, o, c), c);
        }
        r = np_sstore(a20, ck, v);
        if r != PcStatus.Ok {
            return r;
        }
        w_add(cw, cw, inc);
        i = i + 1;
    }
    return PcStatus.Ok;
}

