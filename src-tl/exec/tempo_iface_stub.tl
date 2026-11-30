// Exec-build stand-ins for the node/precompile seams tempo.tl calls (the
// same names and conventions as node/iface.tl). A node build drops this
// file and takes iface.tl's (or the precompiles lane's) definitions;
// tempo_account_call is new here and goes into iface.tl next to
// tempo_precompile_call.
@deterministic;

// The node/iface.tl seam's results (a state backend, the precompile
// dispatch): node/iface.tl declares them, and a program that links a
// stub in its place declares the same enum.
enum IfRes {
    Ok,
    Unavailable,
    Invalid,
    NotPrecompile,
}

var if_pc_success: u64;   // 1 success, 0 revert, 2 halt (exceptional)
var if_pc_out: u64;
var if_pc_out_len: Len;
var if_pc_gas: Gas;

// Test hook: tests/evm/tempo drivers point tps_mode at canned answers.
var tps_mode: u64;        // 0: unavailable; 1: echo input, gas tps_gas; 2: revert
var tps_gas: Gas;
var tps_calls: u64;
var tps_pre_fail: u64;    // nonzero: tempo_tx_pre rejects the tx (fee collection failed)

@total fn tempo_precompile_call(addr20: u64, caller20: u64, value32: u64, inp: u64, in_len: Len, gas: Gas, env: u64) -> u64 {
    tps_calls = wadd(tps_calls, 1);
    if tps_mode == 0 {
        return IfRes.Unavailable;
    }
    if_pc_success = 1;
    if tps_mode == 2 {
        if_pc_success = 0;
    }
    if_pc_out = inp;
    if_pc_out_len = in_len;
    if_pc_gas = tps_gas;
    return IfRes.Ok;
}

// Build seams with their exec-build answers (the zone EVM's zevm_iface.tl
// replaces this file): tp_is_precompile asks tempo_precompile_set first
// (2 = use the L1 list), ev_blockhash asks tempo_blockhash (0 = the state
// tests' keccak stand-in), ev_create asks tempo_create_allowed (1 = yes).
@total fn tempo_precompile_set(addr_w: u64) -> u64 {
    return 2;
}

fn tempo_blockhash(d: u64, n: u64) -> u64 {
    return 0;
}

@total fn tempo_create_allowed(self_i: u64) -> u64 {
    return 1;
}

// 0xef configurable-account shim (TIP-1114) on account20 with the frame's
// input: same if_pc_* answers.
@total fn tempo_account_call(account20: u64, inp: u64, in_len: Len, gas: Gas, env: u64) -> u64 {
    return tempo_precompile_call(account20, account20, 0, inp, in_len, gas, env);
}

// State seam stand-ins (node/iface.tl declares the real ones). tp_miss is
// off in exec builds, so these are never reached there; tempotest turns on
// tns_on for a small in-memory node state (64 accounts, 256 slots) to test
// node_adapter's write-back (tempo.tl tp_write_back) and lazy loads.
@cell(nonce) var if_nonce: Nonce;
var if_code: u64;
var if_shint: u64;
var if_code_len: Len;

const TNS_MAXA = 64;
const TNS_AE = 128;       // account: addr20 (pad 32), bal32, codehash32, nonce, exists, code, code_len
const TNS_MAXS = 256;
const TNS_SE = 72;        // slot: account index, key32, val32
const TNS_AB = 8192;     // TNS_AE * TNS_MAXA: the account table
const TNS_SB = 18432;    // TNS_SE * TNS_MAXS: the slot table
var tns_on: u64;
@range(140737488355328) var tns_a: u64;
@capacity(TNS_MAXA, fatal) var tns_na: u64;
@range(140737488355328) var tns_s: u64;
@capacity(TNS_MAXS, fatal) var tns_ns: u64;
@range(140737488355328) var tns_eh: u64;          // keccak256("")
var tns_destroys: u64;    // state_destroy calls
@range(140737488355328) var tns_dl: u64;          // addr20 of the last state_destroy

const TNS_TOP = 140737488355328;   // 2^47: every arena block lies below it

// n bytes of code and 8 zero-pad bytes after them (n <= 2^20).
@trusted("arena_alloc(n + 8) maps n + 8 >= n bytes and halts when the arena is full") @span(return, n) @pre(n <= 1048576) fn tns_alloc_pad(n: u64) -> u64 {
    return arena_alloc(n + 8);
}

fn tns_reset() -> u64 {
    if tns_a == 0 {
        let a = rt_alloc(TNS_AE * TNS_MAXA);
        let s = rt_alloc(TNS_SE * TNS_MAXS);
        let h = rt_alloc(32);
        let d = rt_alloc(32);
        if a >= TNS_TOP || s >= TNS_TOP || h >= TNS_TOP || d >= TNS_TOP {
            rt_fatal(99);
            return 0;
        }
        tns_a = a;
        tns_s = s;
        tns_eh = h;
        tns_dl = d;
        keccak256(tns_eh, 0, tns_eh);
    }
    tns_na = 0;
    tns_ns = 0;
    tns_destroys = 0;
    return 0;
}

// The tables tns_reset maps (their only assignments), halting before it ran.
@trusted("tns_a is 0 or the TNS_AB-byte block tns_reset allocated (its only assignment); halts on 0") @span(return, TNS_AB) fn tns_ag() -> u64 {
    if tns_a == 0 { rt_fatal(93); return 0; }
    return tns_a;
}

@trusted("tns_s is 0 or the TNS_SB-byte block tns_reset allocated (its only assignment); halts on 0") @span(return, TNS_SB) fn tns_sg() -> u64 {
    if tns_s == 0 { rt_fatal(93); return 0; }
    return tns_s;
}

@trusted("tns_eh is 0 or the 32-byte block tns_reset allocated (its only assignment); halts on 0") @span(return, 32) fn tns_ehg() -> u64 {
    if tns_eh == 0 { rt_fatal(93); return 0; }
    return tns_eh;
}

@trusted("tns_dl is 0 or the 32-byte block tns_reset allocated (its only assignment); halts on 0") @span(return, 32) fn tns_dlg() -> u64 {
    if tns_dl == 0 { rt_fatal(93); return 0; }
    return tns_dl;
}

// a[0..n] == b[0..n] (n-byte buffers).
@span(a, n, b, n) @pre(n <= 32) fn tns_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 32 {
        if span_ld8(a, n, i) != span_ld8(b, n, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@span(d, n, s, n) @pre(n <= 32) fn tns_cp(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 32 {
        span_st8(d, n, i, span_ld8(s, n, i) & 255);
        i = i + 1;
    }
    return 0;
}

@span(d, n) @pre(n <= TNS_AE) fn tns_zero(d: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel TNS_AE {
        span_st8(d, n, i, 0);
        i = i + 1;
    }
    return 0;
}

// Index + 1 of addr20's record, or 0.
fn tns_find(addr20: u64) -> u64 {
    let i = 0;
    while i < tns_na fuel TNS_MAXA {
        if tns_eq(tns_ag() + TNS_AE * i, addr20, 20) == 1 {
            return i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Index of addr20's record, made (absent: exists 0, empty) when missing.
fn tns_ri(addr20: u64) -> u64 {
    let e = tns_find(addr20);
    if e != 0 {
        if e > TNS_MAXA {
            rt_fatal(99);
            return 0;
        }
        return e - 1;
    }
    if tns_na >= TNS_MAXA {
        rt_fatal(93);
        return 0;
    }
    let i = tns_na;
    let r = tns_ag() + TNS_AE * i;
    tns_na = tns_na + 1;
    tns_zero(r, TNS_AE);
    tns_cp(r, addr20, 20);
    tns_cp(r + 64, tns_ehg(), 32);
    return i;
}

// addr20's record (16 words: addr20 pad 32, bal32, codehash32, nonce,
// exists, code, code_len), made when missing.
fn tns_rec(addr20: u64) -> u64 {
    let i = tns_ri(addr20);
    if i >= TNS_MAXA {
        rt_fatal(99);
        return tns_ag();
    }
    return tns_ag() + TNS_AE * i;
}

// Index of (addr20, slot32)'s slot record (9 words: account index, key32,
// val32); made (zero) when missing and mk is 1, else TNS_MAXS.
fn tns_si(addr20: u64, slot32: u64, mk: u64) -> u64 {
    let ai = tns_ri(addr20);
    let i = 0;
    while i < tns_ns fuel TNS_MAXS {
        let q = tns_sg() + TNS_SE * i;
        if span_ld64(q, 9, 0) == ai && tns_eq(q + 8, slot32, 32) == 1 {
            return i;
        }
        i = i + 1;
    }
    if mk == 0 {
        return TNS_MAXS;
    }
    if tns_ns >= TNS_MAXS {
        rt_fatal(93);
        return 0;
    }
    let j = tns_ns;
    let qn = tns_sg() + TNS_SE * j;
    tns_ns = tns_ns + 1;
    span_st64(qn, 9, 0, ai);
    tns_cp(qn + 8, slot32, 32);
    tns_zero(qn + 40, 32);
    return j;
}

@unspecced("if_nonce is the nonce word of a stub account record: no term names it") @span(addr20, 20, bal32, 32, codehash32, 32) fn state_account(addr20: u64, bal32: u64, codehash32: CodeHash) -> u64 {
    if tns_on == 0 {
        return IfRes.Unavailable;
    }
    let r = tns_rec(addr20);
    if r >= TNS_TOP {
        rt_fatal(99);
        return 0;
    }
    if_nonce = span_ld64(r, 16, 12);
    tns_cp(bal32, r + 32, 32);
    tns_cp(codehash32, r + 64, 32);
    return IfRes.Ok;
}

@span(addr20, 20, slot32, 32, out32, 32) fn state_sload(addr20: u64, slot32: u64, out32: u64) -> u64 {
    if tns_on == 0 {
        return IfRes.Unavailable;
    }
    let i = tns_si(addr20, slot32, 0);
    tns_zero(out32, 32);
    if i < TNS_MAXS {
        tns_cp(out32, tns_sg() + TNS_SE * i + 40, 32);
    }
    return IfRes.Ok;
}

@span(codehash32, 32) fn state_code(codehash32: CodeHash) -> u64 {
    if tns_on == 0 {
        return IfRes.Unavailable;
    }
    if_code_len = 0;
    let i = 0;
    while i < tns_na fuel TNS_MAXA {
        let r = tns_ag() + TNS_AE * i;
        if span_ld64(r, 16, 15) != 0 && tns_eq(r + 64, codehash32, 32) == 1 {
            if_code = span_ld64(r, 16, 14);
            if_code_len = span_ld64(r, 16, 15);
            return IfRes.Ok;
        }
        i = i + 1;
    }
    return IfRes.Ok;
}

@span(addr20, 20, bal32, 32, codehash32, 32) fn state_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: CodeHash) -> u64 {
    if tns_on == 0 {
        return IfRes.Unavailable;
    }
    let r = tns_rec(addr20);
    if r >= TNS_TOP {
        rt_fatal(99);
        return 0;
    }
    span_st64(r, 16, 12, nonce);
    span_st64(r, 16, 13, 1);
    tns_cp(r + 32, bal32, 32);
    tns_cp(r + 64, codehash32, 32);
    return IfRes.Ok;
}

@span(addr20, 20, code, code_len) fn state_set_code(addr20: u64, code: u64, code_len: Len) -> u64 {
    if tns_on == 0 {
        return IfRes.Unavailable;
    }
    if code_len > 1048576 {
        rt_fatal(99);
        return 0;
    }
    let r = tns_rec(addr20);
    if r >= TNS_TOP {
        rt_fatal(99);
        return 0;
    }
    let c = tns_alloc_pad(code_len);
    let i = 0;
    while i < code_len fuel 1048576 {
        span_st8(c, code_len, i, span_ld8(code, code_len, i) & 255);
        i = i + 1;
    }
    span_st64(r, 16, 14, c);
    span_st64(r, 16, 15, code_len);
    return IfRes.Ok;
}

@span(addr20, 20, slot32, 32, val32, 32) fn state_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 {
    if tns_on == 0 {
        return IfRes.Unavailable;
    }
    let i = tns_si(addr20, slot32, 1);
    if i >= TNS_MAXS {
        rt_fatal(99);
        return 0;
    }
    tns_cp(tns_sg() + TNS_SE * i + 40, val32, 32);
    return IfRes.Ok;
}

// The write-back's trie-key offer (exec/tempo.tl tp_hk): not taken here.
@total @span(k32, 32, h32, 32) fn state_hslot_offer(k32: u64, h32: u64) -> u64 {
    return 0;
}

// node/iface.tl (agreed with node2 / tl-store2): delete addr20 from the
// block's write set, account and all its storage; no-op when missing. A
// later state_set_account / state_sstore re-creates it with empty storage.
@span(addr20, 20) fn state_destroy(addr20: u64) -> u64 {
    if tns_on == 0 {
        return IfRes.Unavailable;
    }
    tns_destroys = wadd(tns_destroys, 1);
    tns_cp(tns_dlg(), addr20, 20);
    let e = tns_find(addr20);
    if e == 0 {
        return IfRes.Ok;
    }
    if e > TNS_MAXA {
        rt_fatal(99);
        return 0;
    }
    let r = tns_ag() + TNS_AE * (e - 1);
    tns_zero(r + 32, 32);
    tns_cp(r + 64, tns_ehg(), 32);
    span_st64(r, 16, 12, 0);
    span_st64(r, 16, 13, 0);
    span_st64(r, 16, 15, 0);
    let i = 0;
    while i < tns_ns fuel TNS_MAXS {
        let q = tns_sg() + TNS_SE * i;
        if span_ld64(q, 9, 0) == e - 1 {
            tns_zero(q + 40, 32);
        }
        i = i + 1;
    }
    return IfRes.Ok;
}

// node/iface.tl: the TIP-1108 config commitment of addr20. The stub state
// has no account extensions: zero (tests mark registration directly with
// tempo_set_registered).
@span(addr20, 20, out32, 32) fn state_config_commitment(addr20: u64, out32: u64) -> u64 {
    tns_zero(out32, 32);
    return IfRes.Ok;
}

@total fn state_set_config_commitment(addr20: u64, h32: u64) -> u64 {
    return IfRes.Unavailable;
}

// node/iface.tl: 1 when addr20 exists (in the parent state and not
// destroyed, or written this block), else 0. The stub answers 0, so an
// empty account is treated as absent (as before state_exists).
@total fn state_exists(addr20: u64) -> u64 {
    return 0;
}

// node/iface.tl: 1 when addr20 has any non-zero storage slot (storage root
// != empty root) in parent state + block writes, else 0 (missing too).
@span(addr20, 20) fn state_has_storage(addr20: u64) -> u64 {
    if tns_on == 0 {
        return 0;
    }
    let e = tns_find(addr20);
    if e == 0 {
        return 0;
    }
    let i = 0;
    while i < tns_ns fuel TNS_MAXS {
        let q = tns_sg() + TNS_SE * i;
        if span_ld64(q, 9, 0) == e - 1 {
            let k = 0;
            while k < 32 fuel 32 {
                if span_ld8(q, TNS_SE, 40 + k) != 0 {
                    return 1;
                }
                k = k + 1;
            }
        }
        i = i + 1;
    }
    return 0;
}

// Fee manager seams called by tx_run on Tempo forks (node build: handler.tl).
// sender is the account slot; ev_price holds the effective gas price.
// tempo_tx_pre: collect the max fee before execution; non-zero = invalid tx
// (must not write before failing). tempo_tx_post: settle after refunds.
@total fn tempo_tx_pre(chain: ChainOk, sender: u64, gl: Gas) -> u64 {
    if tps_pre_fail != 0 {
        return 1;
    }
    return 0;
}

@total fn tempo_tx_post(sender: u64, used: Gas, gl: Gas) -> u64 {
    return 0;
}
