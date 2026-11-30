// Stand-in for state.tl, logs.tl, root.tl, evm.tl and tx.tl, only to test
// the harness's loader and comparison (not part of the real build):
//   tlc build0 src-tl/rt.tl src-tl/exec/span.tl src-tl/exec/abi.tl src-tl/exec/word.tl tests/evm/stub_evm.tl \
//     src-tl/lib/json.tl src-tl/exec/statetest.tl src-tl/exec/drivers/statetest.tl
// tx_run applies nothing and rejects every transaction, and the state root
// and logs hash are zero, so every case reports a failure: the run shows the
// loader reads every fixture and the comparison reports each case.

var evm_unsupported: u64;

const SX_MAXA = 65536;     // state.tl's account-table bound
@trusted("test stand-in for the exec build: loader test only") fn exec_init() -> u64 { return 0; }
@trusted("test stand-in for the exec build: loader test only") fn er_init() -> u64 { return 0; }
// logs.tl's logs hash: no tx runs, so no logs (the stub leaves zeros).
@trusted("test stand-in for the exec build: loader test only") fn lg_hash(out32: u64) -> u64 { w_zero(out32); return 0; }
@trusted("test stand-in for the exec build: loader test only") fn lg_count() -> u64 { return 0; }
@trusted("test stand-in for the exec build: loader test only") fn lg_reset() -> u64 { return 0; }
// root.tl's state root: not computed by the stub (zeros).
@trusted("test stand-in for the exec build: loader test only") fn er_root(out32: u64) -> u64 { w_zero(out32); return 0; }

// Accounts: 96-byte records: addr word, balance word, nonce, code, code len, live.
const SB_ACCTS = 4096;
const SB_SLOTS = 65536;
var sb_acc: u64;
var sb_n: u64;
var sb_sto: u64;   // 72-byte records: account, key word, value word
var sb_ns: u64;

@trusted("test stand-in for the exec build: loader test only") fn sx_reset() -> u64 {
    if sb_acc == 0 {
        sb_acc = arena_alloc(SB_ACCTS * 96);
        sb_sto = arena_alloc(SB_SLOTS * 72);
    }
    sb_n = 0;
    sb_ns = 0;
    return 0;
}

@trusted("test stand-in for the exec build: loader test only") fn sb_rec(i: u64) -> u64 {
    return sb_acc + i * 96;
}

@trusted("test stand-in for the exec build: loader test only") fn acct_find(a: u64) -> u64 {
    let i = 0;
    while i < sb_n fuel SB_ACCTS {
        if w_eq(sb_rec(i), a) && load64(sb_rec(i) + 88) {
            return i + 1;
        }
        i = i + 1;
    }
    return 0;
}

@trusted("test stand-in for the exec build: loader test only") fn acct_get(a: u64) -> u64 {
    let f = acct_find(a);
    if f != 0 {
        return f - 1;
    }
    let i = sb_n;
    let p = sb_rec(i);
    w_copy(p, a);
    w_set64(p + 32, 0);
    store64(p + 64, 0);
    store64(p + 72, 0);
    store64(p + 80, 0);
    store64(p + 88, 1);
    sb_n = sb_n + 1;
    return i;
}

@trusted("test stand-in for the exec build: loader test only") fn acct_addr(i: u64) -> u64 { return sb_rec(i); }
@trusted("test stand-in for the exec build: loader test only") fn acct_balance(i: u64) -> u64 { return sb_rec(i) + 32; }
@trusted("test stand-in for the exec build: loader test only") fn acct_nonce(i: u64) -> u64 { return load64(sb_rec(i) + 64); }
@trusted("test stand-in for the exec build: loader test only") fn acct_set_nonce(i: u64, n: u64) -> u64 { store64(sb_rec(i) + 64, n); return 0; }
@trusted("test stand-in for the exec build: loader test only") fn acct_code(i: u64) -> u64 { return load64(sb_rec(i) + 72); }
@trusted("test stand-in for the exec build: loader test only") fn acct_code_len(i: u64) -> u64 { return load64(sb_rec(i) + 80); }
@trusted("test stand-in for the exec build: loader test only") fn acct_count() -> u64 { return sb_n; }
@trusted("test stand-in for the exec build: loader test only") fn acct_live(i: u64) -> u64 { return load64(sb_rec(i) + 88); }

@trusted("test stand-in for the exec build: loader test only") fn acct_set_code(i: u64, buf: u64, off: u64, n: u64) -> u64 {
    let b = arena_alloc(n + 8);
    let k = 0;
    while k < n fuel 268435456 {
        store8(b + k, load8(buf + off + k));
        k = k + 1;
    }
    store64(sb_rec(i) + 72, b);
    store64(sb_rec(i) + 80, n);
    return 0;
}

@trusted("test stand-in for the exec build: loader test only") fn sb_slot(i: u64, key: u64) -> u64 {
    let s = 0;
    while s < sb_ns fuel SB_SLOTS {
        let p = sb_sto + s * 72;
        if load64(p) == i && w_eq(p + 8, key) {
            return s + 1;
        }
        s = s + 1;
    }
    return 0;
}

@trusted("test stand-in for the exec build: loader test only") fn sto_set(i: u64, key: u64, val: u64) -> u64 {
    let s = sb_slot(i, key);
    if s == 0 {
        s = sb_ns + 1;
        sb_ns = sb_ns + 1;
    }
    let p = sb_sto + (s - 1) * 72;
    store64(p, i);
    w_copy(p + 8, key);
    w_copy(p + 40, val);
    return 0;
}

@trusted("test stand-in for the exec build: loader test only") fn sto_get(i: u64, key: u64, out: u64) -> u64 {
    let s = sb_slot(i, key);
    if s == 0 {
        w_set64(out, 0);
    } else {
        w_copy(out, sb_sto + (s - 1) * 72 + 40);
    }
    return 0;
}

@trusted("test stand-in for the exec build: loader test only") fn sto_count_nonzero(i: u64) -> u64 {
    let c = 0;
    let s = 0;
    while s < sb_ns fuel SB_SLOTS {
        let p = sb_sto + s * 72;
        if load64(p) == i && !w_is_zero(p + 40) {
            c = c + 1;
        }
        s = s + 1;
    }
    return c;
}

@trusted("test stand-in for the exec build: loader test only") fn sto_slot(i: u64, k: u64, ko: u64, vo: u64) -> u64 {
    let c = 0;
    let s = 0;
    while s < sb_ns fuel SB_SLOTS {
        let p = sb_sto + s * 72;
        if load64(p) == i && !w_is_zero(p + 40) {
            if c == k {
                w_copy(ko, p + 8);
                w_copy(vo, p + 40);
                return 1;
            }
            c = c + 1;
        }
        s = s + 1;
    }
    return 0;
}

@trusted("test stand-in for the exec build: loader test only") fn env_set(e: u64, w: u64) -> u64 { return 0; }
@trusted("test stand-in for the exec build: loader test only") fn tx_reset() -> u64 { return 0; }
@trusted("test stand-in for the exec build: loader test only") fn tx_set(t: u64, w: u64) -> u64 { return 0; }
@trusted("test stand-in for the exec build: loader test only") fn tx_set_data(buf: u64, off: u64, n: u64) -> u64 { return 0; }
@trusted("test stand-in for the exec build: loader test only") fn tx_add_access(a: u64) -> u64 { return 0; }
@trusted("test stand-in for the exec build: loader test only") fn tx_add_access_key(j: u64, k: u64) -> u64 { return 0; }
@trusted("test stand-in for the exec build: loader test only") fn tx_add_auth(chain: u64, addr: u64, nonce: u64, y: u64, r: u64, s: u64) -> u64 { return 0; }
@trusted("test stand-in for the exec build: loader test only") fn tx_add_blob_hash(w: u64) -> u64 { return 0; }
@trusted("test stand-in for the exec build: loader test only") fn tx_set_fork(f: u64) -> u64 { return 0; }
@trusted("test stand-in for the exec build: loader test only") fn tx_run() -> TxErr { return TxErr.Other; }
@legacy;
