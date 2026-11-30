// eth_getProof (EIP-1186) for the follower's RPC (node/rpc.tl dispatches
// it): the account's fields and its Merkle proof in the state trie, and per
// requested storage key its value and proof in the account's storage trie,
// as reth's EthState::get_proof answers them (rpc-eth-api helpers/state.rs).
// The proofs come from the build's state through the pf_* seam:
// node/rpc_proof_full.tl walks the full state's tries (store/state.tl,
// mpt_mem.tl), node/rpc_proof_sparse.tl the witness build's post-state trie
// (node/witness.tl), which holds only the paths the head block's witness
// revealed.
//
// Rules, as reth (default config) has them:
//   - params: address, keys (required array of JsonStorageKey), block
//     (optional, latest). A key is "0x" + 64 hex digits (or 64 digits
//     without the prefix), echoed in that full form, or else a U256 (hex
//     with 0x, decimal without), echoed as a minimal quantity.
//   - more than 1024 keys (DEFAULT_MAX_PROOF_SLOTS): -32602 "storage key
//     count N exceeds limit 1024", before the block is looked at.
//   - the block may be up to PF_WINDOW below the head (rpc.tempo.xyz runs
//     --rpc.eth-proof-window 5000; reth's default is 0). An older one is
//     4444 "distance to target block exceeds maximum proof window"; a
//     number past the head, an unknown hash and "pending" are -32001
//     "block not found: <id>". The seam positions the state at an older
//     block (pf_goto) and back (pf_home); one it cannot reach is "state
//     unavailable".
//   - every node on the key's path is in the proof, root first, the last
//     one where the path ends or leaves the trie (alloy-trie's proof
//     retainer keeps embedded nodes too). An absent account reads nonce 0,
//     balance 0, code hash and storage hash zero, and its slots have empty
//     proofs.
// The seam answers 2 (unavailable) for a path that leaves what the build
// holds; the request is then -32000 "state unavailable".

@deterministic;

const PF_MAXK = 1024;
const PF_WINDOW = 5000;

var rn_getProof: [u8; 16] = "eth_getProof";
var rk_pf_address: [u8; 8] = "address";
var rk_pf_balance: [u8; 8] = "balance";
var rk_pf_codeHash: [u8; 16] = "codeHash";
var rk_pf_nonce: [u8; 8] = "nonce";
var rk_pf_storageHash: [u8; 16] = "storageHash";
var rk_pf_accountProof: [u8; 16] = "accountProof";
var rk_pf_storageProof: [u8; 16] = "storageProof";
var rk_pf_key: [u8; 4] = "key";
var rk_pf_value: [u8; 8] = "value";
var rk_pf_proof: [u8; 8] = "proof";
var rm_pf_window: [u8; 56] = "distance to target block exceeds maximum proof window";
var rm_pf_count: [u8; 24] = "storage key count ";
var rm_pf_limit: [u8; 24] = " exceeds limit 1024";
var rm_pf_nf: [u8; 24] = "block not found: ";
var rm_pf_hash: [u8; 8] = "hash ";
var rm_pf_pending: [u8; 8] = "pending";

var pf_keys: [u8; 32768];   // PF_MAXK x 32: the keys as words
var pf_kfull: [u8; PF_MAXK]; // 1: echoed as 32 bytes, else as a quantity
var pf_nk: u64;
var pf_msg: u64;             // 256: error messages built here
var pf_dd: [u8; 24];
var pf_at: u64;              // the block asked for (pf_block)
var pf_n_old: u64;           // answers at an older block (stats)
var pf_addr: [u8; 32];
var pf_val: [u8; 32];
// filled by the seam's pf_account
@cell(nonce) var pf_nonce: Nonce;
var pf_bal: [u8; 32];
var pf_ch: [u8; 32];
var pf_sroot: [u8; 32];

@total fn pf_buf_init() -> u64 {
    if pf_msg == 0 {
        pf_msg = nd_alloc(256);
    }
    return 0;
}

const PF_MSGN = 256;

// pf_msg, the error message buffer (pf_buf_init maps it first).
@halts("unreviewed") @span(return, PF_MSGN) fn pf_msgp() -> u64 {
    if pf_msg == 0 {
        exit(99);
    }
    return pf_msg;
}

// Key i's 32 bytes in pf_keys (i < PF_MAXK).
@halts("unreviewed") @span(return, 32) fn pf_keyp(i: u64) -> u64 {
    if i >= PF_MAXK {
        exit(99);
    }
    return mem_sl(bufaddr(pf_keys), 32768, 32 * i, 32);
}

// Byte c at pf_msg + n when it fits; returns the new length (n when full:
// the messages built here stay far below PF_MSGN).
@total fn pf_put(n: u64, c: u64) -> u64 {
    if n >= PF_MSGN {
        return n;
    }
    store8(mem_sl(pf_msgp(), PF_MSGN, n, 1), c & 255);
    return n + 1;
}

// Appends the zero-terminated literal s at pf_msg + n; returns the new length.
@total @span(s, sn) fn pf_cat(n: u64, s: u64, sn: u64) -> u64 {
    let i = 0;
    while n < 250 && i < sn && i < 256 && load8(s + i) != 0 fuel 256 {
        n = pf_put(n, load8(s + i));
        i = i + 1;
    }
    return n;
}

@total fn pf_cat_dec(n: u64, v: u64) -> u64 {
    let k = 0;
    if v == 0 {
        return pf_put(n, '0');
    }
    while v > 0 && k < 24 fuel 24 {
        pf_dd[k] = '0' + v % 10;
        v = v / 10;
        k = k + 1;
    }
    while k > 0 fuel 24 {
        k = k - 1;
        n = pf_put(n, pf_dd[k]);
    }
    return n;
}


// "0x" + minimal hex of v.
@total fn pf_cat_qty(n: u64, v: u64) -> u64 {
    n = pf_put(n, '0');
    n = pf_put(n, 'x');
    // z leading zero nibbles skipped (the last one always written)
    let z = 0;
    while z < 15 && ((v >> (60 - 4 * z)) & 15) == 0 fuel 16 {
        z = z + 1;
    }
    let i = z;
    while i < 16 fuel 16 {
        n = pf_put(n, hex_nib((v >> (60 - 4 * i)) & 15));
        i = i + 1;
    }
    return n;
}

@total @span(a, len) fn pf_cat_hex(n: u64, a: u64, len: Len) -> u64 {
    n = pf_put(n, '0');
    n = pf_put(n, 'x');
    let i = 0;
    while i < len && i < 64 fuel 64 {
        let b = load8(a + i);
        n = pf_put(n, hex_nib(b >> 4));
        n = pf_put(n, hex_nib(b & 15));
        i = i + 1;
    }
    return n;
}

// Fails the request with pf_msg's first m bytes as its message.
@total fn pf_fail(neg: u64, code: u64, m: u64) -> u64 {
    if m > PF_MSGN {
        m = PF_MSGN;
    }
    return rpc_fail_buf(neg, code, pf_msgp(), m);
}

// One JsonStorageKey (the raw JSON value a[0..n]) into key i; 1 when
// malformed. Untagged as alloy has it: B256 first (64 hex digits, the 0x
// optional), then U256 (0x hex up to 2^256-1, leading zeros allowed, or
// decimal).
@span(a, n) fn pf_key(a: u64, n: u64, i: u64) -> u64 {
    if i >= PF_MAXK || n < 2 || pa_ch(a, n, 0) != '"' || pa_ch(a, n, n - 1) != '"' {
        return 1;
    }
    let sl = n - 2;
    let dst = pf_keyp(i);
    let j = 0;
    while j < 32 fuel 32 {
        store8(dst + j, 0);
        j = j + 1;
    }
    let hex = 0;
    let p = 1;
    let pl = sl;
    if sl >= 2 && pa_ch(a, n, 1) == '0' && (pa_ch(a, n, 2) == 'x' || pa_ch(a, n, 2) == 'X') {
        hex = 1;
        p = 3;
        pl = sl - 2;
    }
    let allhex = 1;
    j = 0;
    while j < pl fuel 268435456 {
        if hex_val(pa_ch(a, n, p + j)) > 15 {
            allhex = 0;
            break;
        }
        j = j + 1;
    }
    if pl == 64 && allhex == 1 {
        pf_kfull[i] = 1;
        j = 0;
        while j < 32 fuel 32 {
            store8(dst + j, (hex_val(pa_ch(a, n, p + 2 * j)) * 16 + hex_val(pa_ch(a, n, p + 2 * j + 1))) & 255);
            j = j + 1;
        }
        return 0;
    }
    pf_kfull[i] = 0;
    if hex == 1 {
        if allhex == 0 {
            return 1;
        }
        // leading zeros skipped, then at most 64 digits, right-aligned
        let z = 0;
        while z < pl && pa_ch(a, n, p + z) == '0' fuel 268435456 {
            z = z + 1;
        }
        if z > pl {
            return 1;
        }
        let d = pl - z;
        if d > 64 {
            return 1;
        }
        j = 0;
        while j < d fuel 64 {
            let v = hex_val(pa_ch(a, n, p + z + j)) & 15;
            let pos = 64 - d + j;
            if pos >= 64 {
                return 1;           // never: j < d
            }
            let b = dst + pos / 2;
            if pos % 2 == 0 {
                store8(b, load8(b) | (v << 4));
            } else {
                store8(b, load8(b) | v);
            }
            j = j + 1;
        }
        return 0;
    }
    // decimal: w = w * 10 + digit, refusing overflow
    if pl == 0 {
        return 1;
    }
    j = 0;
    while j < pl fuel 268435456 {
        let c = pa_ch(a, n, p + j);
        if c < '0' || c > '9' {
            return 1;
        }
        let carry = c - '0';
        let kk = 0;
        while kk < 32 fuel 32 {
            let k = 31 - kk;
            let v = load8(dst + k) * 10 + carry;
            store8(dst + k, v & 255);
            carry = v >> 8;
            kk = kk + 1;
        }
        if carry != 0 {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// The block argument (param 2, default latest) must be within PF_WINDOW of
// the head: 0 when it is (its number in pf_at), else the error is set and 1
// returned.
fn pf_block() -> u64 {
    pf_at = rs_head;
    if rpc_np < 3 {
        if rs_have == 0 {
            return rpc_fail(1, 32000, rm_nostate, 32);
        }
        return 0;
    }
    let n = rpc_pl[2];
    if n > 268435456 {
        return rpc_inv();
    }
    let a = rq_param(2, n);
    if rq_is_str(a, n, rt_pending) == 1 {
        let m = pf_cat(0, rm_pf_nf, 24);
        m = pf_cat(m, rm_pf_pending, 8);
        return pf_fail(1, 32001, m);
    }
    let s = RS_NONE;
    let byhash = 0;
    if n == 68 && pa_ch(a, n, 0) == '"' && pa_ch(a, n, 1) == '0' {
        s = rpc_sel_hashv(a, n);
        byhash = 1;
    } else {
        s = rpc_sel_tag(a, n);
        byhash = rpc_sel_hash;
    }
    if rpc_bad == 1 {
        return rpc_inv();
    }
    if rs_have == 0 {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    if s == RS_NONE {
        let m = pf_cat(0, rm_pf_nf, 24);
        if byhash == 1 {
            m = pf_cat(m, rm_pf_hash, 8);
            if rs_tmp != 0 {
                m = pf_cat_hex(m, mem_sl(rs_tmp, 256, 0, 32), 32);
            }
        } else {
            if rpc_sel_num <= rs_head {
                // older than the store holds: the Rust node has the header
                if rs_head - rpc_sel_num > PF_WINDOW {
                    return rpc_fail(0, 4444, rm_pf_window, 56);
                }
                return rpc_fail(1, 32000, rm_nostate, 32);
            }
            m = pf_cat_qty(m, rpc_sel_num);
        }
        return pf_fail(1, 32001, m);
    }
    pf_at = load64(rs_rec(s));
    if pf_at > rs_head || rs_head - pf_at > PF_WINDOW {
        return rpc_fail(0, 4444, rm_pf_window, 56);
    }
    return 0;
}

// Positions the seam at pf_at when it is older than the head: 0 done, 1
// unavailable.
fn pf_seek() -> u64 {
    if pf_at == rs_head {
        return 0;
    }
    let s = rs_slot(pf_at);
    if s == RS_NONE || rpc_open(s) == 0 {
        return 1;
    }
    let sr = fld(imp_inner(fld(rpc_root, 0)), 3);
    if sr >= POOL || pl[sr] != 32 {
        return 1;
    }
    if pf_goto(pf_at, pool_span(sr, 32)) != 0 {
        return 1;
    }
    pf_n_old = wadd(pf_n_old, 1);
    return 0;
}

fn m_get_proof() -> u64 {
    let r = pf_answer();
    pf_home();
    return r;
}

fn pf_answer() -> u64 {
    pf_buf_init();
    if rpc_np < 2 {
        return rpc_inv();
    }
    let n0 = rpc_pl[0];
    if n0 > 268435456 {
        return rpc_inv();
    }
    if rq_hex(rq_param(0, n0), n0, bufaddr(pf_addr), 20) != 20 || rq_hex_digits != 40 {
        return rpc_inv();
    }
    // the keys array, walked value by value (rq_elems holds 64)
    let an = rpc_pl[1];
    if an == 0 || an > 268435456 {
        return rpc_inv();
    }
    let a = rq_param(1, an);
    if pa_ch(a, an, 0) != '[' {
        return rpc_inv();
    }
    let q = rq_ws_i(a, an, 1);
    let k = 0;
    let it = 0;
    while it < 1048576 && q < an && pa_ch(a, an, q) != ']' fuel 1048576 {
        it = it + 1;
        let ve = rq_skip_i(a, an, q);
        if ve <= q || ve > an {
            return rpc_inv();
        }
        if k < PF_MAXK {
            let vl = ve - q;
            if pf_key(mem_sl(a, an, q, vl), vl, k) != 0 {
                return rpc_inv();
            }
        }
        k = k + 1;
        q = rq_ws_i(a, an, ve);
        if q < an && pa_ch(a, an, q) == ',' {
            q = rq_ws_i(a, an, q + 1);
        }
    }
    if it >= 1048576 {
        return rpc_inv();
    }
    if k > PF_MAXK {
        let m = pf_cat(0, rm_pf_count, 24);
        m = pf_cat_dec(m, k);
        m = pf_cat(m, rm_pf_limit, 24);
        return pf_fail(1, 32602, m);
    }
    pf_nk = k;
    if pf_block() != 0 {
        return 1;
    }
    if pf_ready() != 0 || pf_seek() != 0 {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    let ex = pf_account(bufaddr(pf_addr));
    if ex == 2 {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    rj_obj();
    rj_key(rk_pf_address); rj_hex(bufaddr(pf_addr), 20);
    rj_key(rk_pf_balance); rj_qty_be(bufaddr(pf_bal), 32);
    rj_key(rk_pf_codeHash); rj_hex(bufaddr(pf_ch), 32);
    rj_key(rk_pf_nonce); rj_qty(pf_nonce);
    rj_key(rk_pf_storageHash); rj_hex(bufaddr(pf_sroot), 32);
    rj_key(rk_pf_accountProof);
    rj_arr();
    if pf_acct_nodes(bufaddr(pf_addr)) != 0 {
        return rpc_fail(1, 32000, rm_nostate, 32);
    }
    rj_end_arr();
    rj_key(rk_pf_storageProof);
    rj_arr();
    let i = 0;
    while i < pf_nk && i < PF_MAXK fuel PF_MAXK {
        let key = pf_keyp(i);
        rj_obj();
        rj_key(rk_pf_key);
        if pf_kfull[i] == 1 {
            rj_hex(key, 32);
        } else {
            rj_qty_be(key, 32);
        }
        rj_key(rk_pf_value);
        if ex == 1 {
            if pf_slot(bufaddr(pf_addr), key, bufaddr(pf_val)) != 0 {
                return rpc_fail(1, 32000, rm_nostate, 32);
            }
            rj_qty_be(bufaddr(pf_val), 32);
        } else {
            rj_qty(0);
        }
        rj_key(rk_pf_proof);
        rj_arr();
        if ex == 1 {
            if pf_slot_nodes(bufaddr(pf_addr), key) != 0 {
                return rpc_fail(1, 32000, rm_nostate, 32);
            }
        }
        rj_end_arr();
        rj_end_obj();
        i = i + 1;
    }
    rj_end_arr();
    rj_end_obj();
    return 0;
}

