// state_disk3_pf.tl: the keys a transaction will read, for disk3's cold-read
// prefetch (docs/ENGINE.md 3 item 2; store/v3_pf.tl reads them), prefix
// v3k_. Admission (or the block's start) hands each decoded transaction's
// fields to v3k_tx and v3k_call, and the expiring-nonce hash to
// v3k_expiring; the keys collect in v3k's list (deduplicated), each an
// account (addr) or a slot (addr, slot), for v3p_acct / v3p_slotk.
// A shape it does not know adds nothing (a key it misses is read at
// execution, as before). Slot layouts (from the precompiles' storage, as
// node/pc_lg_tip20_core.tl, pc_lg_tip403_registry.tl and pc_lg_nonce.tl
// address them): a mapping m keyed by k is keccak256(pad32(k) || pad32(m)).
//   TIP-20 token (0x20c0 + 10 zero bytes + 8): balances[a] is mapping 9,
//   slots 4, 7 and 12 its config words
//   FeeManager (0xfeec00..): user_tokens[payer], mapping 1 (node/handler.tl
//   HD_FM_USER)
//   TIP-403 registry (0x403c00..): has_receive_policy[a], mapping 3
//   Nonce (NONCE_PRECOMPILE): expiring_nonce_seen[h] mapping 1, ring[i]
//   mapping 2, ring_ptr slot 3
// tests/node/v3_pf_keys/run.sh checks the derived set against every read the
// executor makes building blocks of TIP-20 transfers (txgen's tip20 preset:
// expiring nonces, pathUSD fees).

@deterministic;

const V3K_CAP = 16384;            // keys per list (store/v3_pf.tl's V3P_CAP)
const V3K_E = 64;                 // 0 kind (1 account, 2 slot) | 8 addr (20) | 32 slot (32)
const V3K_B = 1048576;            // V3K_CAP * V3K_E
const V3K_HC = 32768;             // dedupe cells: key index + 1, 0 empty (twice V3K_CAP)
const V3K_HB = 262144;            // V3K_HC * 8
const V3K_HALT = 85;
const V3K_TIP20_BAL = 9;
const V3K_FM_USER = 1;            // FeeManager user_tokens[payer]
const V3K_FM_VALIDATOR = 0;       // FeeManager validator_tokens[coinbase]
const V3K_FM_COLLECTED = 2;       // FeeManager collected_fees[coinbase][token]
const V3K_TIP403_RECV = 3;
const V3K_NONCE_SEEN = 1;
const V3K_NONCE_RING = 2;
const V3K_NONCE_PTR = 3;

var v3k_l: u64;                   // V3K_B
var v3k_ht: u64;                  // V3K_HB
@capacity(16384, drop) var v3k_n: u64;
var v3k_misses: u64;              // keys dropped: the list was full
var v3k_nres: u64;                // 1: the nonce ring and seen set are resident
                                  // (disk2's v2q_*, node/state_disk2_hot.tl):
                                  // v3k_expiring and v3k_ring add nothing
var v3k_pre: [u8; 64];            // a mapping's preimage
var v3k_sl: [u8; 32];
var v3k_a: [u8; 32];              // an address built here (20 bytes)
var v3k_ix: [u8; 32];             // a ring index
var v3k_cb: [u8; 32];             // v3k_block_fees' copies of its addresses
var v3k_vt: [u8; 32];
var v3k_fm: [u8; 32];

var v3k_ready: u64;

@once fn v3k_init() -> u64 {
    if v3k_ready == 1 {
        return 0;
    }
    v3k_l = mpt_block(V3K_B, 1);
    v3k_ht = mpt_block(V3K_HB, 1);
    v3k_ready = 1;
    return 0;
}

@span(return, V3K_E) fn v3k_ep(i: u64) -> u64 {
    if v3k_l == 0 || i >= V3K_CAP {
        exit(V3K_HALT);
    }
    return mpt_sl(v3k_l, V3K_B, i * V3K_E, V3K_E);
}

// An empty list (the dedupe cells its keys used cleared).
fn v3k_reset() -> u64 {
    v3k_init();
    let i = 0;
    while i < v3k_n && i < V3K_CAP fuel V3K_CAP {
        let e = v3k_ep(i);
        v3k_hset(pf_r8(e, V3K_E, 28) | (pf_r8(e, V3K_E, 29) << 8), 0);
        i = i + 1;
    }
    v3k_n = 0;
    return 0;
}

// Key (kind, addr, slot)'s hash (slot read only for kind 2).
@total @span(addr, 20, slot, 32) fn v3k_hash(kind: u64, addr: u64, slot: u64) -> u64 {
    let h = wadd(wmul(pf_r64(addr, 20, 0), 0x9E3779B97F4A7C15), wmul(pf_r64(addr, 20, 8), 0xC2B2AE3D27D4EB4F));
    h = wadd(h, wmul(pf_r64(addr, 20, 12), 0x165667B19E3779F9));
    if kind == 2 {
        h = wadd(h, wmul(pf_r64(slot, 32, 0), 0x27D4EB2F165667C5));
        h = wadd(h, wmul(pf_r64(slot, 32, 8), 0x94D049BB133111EB));
        h = wadd(h, wmul(pf_r64(slot, 32, 16), 0xBF58476D1CE4E5B9));
        h = wadd(h, wmul(pf_r64(slot, 32, 24), 0x2545F4914F6CDD1D));
    }
    h = h ^ (h >> 31);
    h = wmul(h, 0xBF58476D1CE4E5B9);
    return h ^ (h >> 29);
}

// 1 when list entry i is key (kind, addr, slot).
@span(addr, 20, slot, 32) fn v3k_is(i: u64, kind: u64, addr: u64, slot: u64) -> u64 {
    let e = v3k_ep(i);
    if pf_r64(e, V3K_E, 0) == kind && pf_cmp20(mpt_sl(e, V3K_E, 8, 20), addr) == 1 && (kind == 1 || v2k_eq32(mpt_sl(e, V3K_E, 32, 32), slot) == 1) {
        return 1;
    }
    return 0;
}

@span(return, 8) fn v3k_hc(c: u64) -> u64 {
    if v3k_ht == 0 {
        exit(V3K_HALT);
    }
    return mpt_sl(v3k_ht, V3K_HB, (c % V3K_HC) * 8, 8);
}

fn v3k_hget(c: u64) -> u64 {
    return pf_r64(v3k_hc(c), 8, 0);
}

fn v3k_hset(c: u64, v: u64) -> u64 {
    return pf_w64(v3k_hc(c), 8, 0, v);
}

// The dedupe cell of key (kind, addr, slot): the one holding it, else the
// empty cell it goes in (the cells outnumber the keys twice, so a probe
// meets an empty one).
@span(addr, 20, slot, 32) fn v3k_cell(kind: u64, addr: u64, slot: u64) -> u64 {
    let c = v3k_hash(kind, addr, slot) % V3K_HC;
    let n = 0;
    while n < V3K_HC fuel V3K_HC {
        let v = v3k_hget(c);
        if v == 0 {
            return c;
        }
        if v <= V3K_CAP && v3k_is(v - 1, kind, addr, slot) == 1 {
            return c;
        }
        c = (c + 1) % V3K_HC;
        n = n + 1;
    }
    exit(V3K_HALT);
    return 0;
}

// Key (kind, addr, slot) into the list unless it is there (its dedupe
// cell kept in the entry's bytes 28-29, for v3k_reset).
@span(addr, 20, slot, 32) fn v3k_add(kind: u64, addr: u64, slot: u64) -> u64 {
    v3k_init();
    let c = v3k_cell(kind, addr, slot);
    if v3k_hget(c) != 0 {
        return 0;
    }
    if v3k_n >= V3K_CAP {
        v3k_misses = wadd(v3k_misses, 1);
        return 0;
    }
    v3k_hset(c, v3k_n + 1);
    let e2 = v3k_ep(v3k_n);
    v3k_n = v3k_n + 1;
    pf_zero(e2, V3K_E);
    pf_w64(e2, V3K_E, 0, kind);
    rlp_copy_from(e2, V3K_E, 8, addr, 20, 0, 20);
    if kind == 2 {
        rlp_copy_from(e2, V3K_E, 32, slot, 32, 0, 32);
    }
    pf_w8(e2, V3K_E, 28, c & 255);
    pf_w8(e2, V3K_E, 29, (c >> 8) & 255);
    return 0;
}

@total @span(a, 20, b, 20) fn pf_cmp20(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 20 fuel 20 {
        if pf_r8(a, 20, i) != pf_r8(b, 20, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total @span(a, 32, b, 32) fn v2k_eq32(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if pf_r8(a, 32, i) != pf_r8(b, 32, i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@span(addr, 20) fn v3k_acct(addr: u64) -> u64 {
    return v3k_add(1, addr, bufaddr(v3k_sl));
}

// Slot keccak256(pad32(key[0..klen]) || pad32(m)) of account addr.
@span(addr, 20, key, klen) @pre(klen <= 32) fn v3k_map(addr: u64, key: u64, klen: u64, m: u64) -> u64 {
    let p = bufaddr(v3k_pre);
    pf_zero(p, 64);
    rlp_copy_from(p, 64, 32 - klen, key, klen, 0, klen);
    let k = 0;
    while k < 8 fuel 8 {
        pf_w8(p, 64, 63 - k, (m >> (8 * k)) & 255);
        k = k + 1;
    }
    keccak256(p, 64, bufaddr(v3k_sl));
    return v3k_add(2, addr, bufaddr(v3k_sl));
}

// Slot number s of account addr.
@span(addr, 20) fn v3k_fixed(addr: u64, s: u64) -> u64 {
    let q = bufaddr(v3k_sl);
    pf_zero(q, 32);
    let k = 0;
    while k < 8 fuel 8 {
        pf_w8(q, 32, 31 - k, (s >> (8 * k)) & 255);
        k = k + 1;
    }
    return v3k_add(2, addr, q);
}

// A TIP-20's address: 0x20c0, then ten zero bytes (node/pc.tl np_is_tip20).
@total @span(a, 20) fn v3k_is_tip20(a: u64) -> u64 {
    if pf_r8(a, 20, 0) != 0x20 || pf_r8(a, 20, 1) != 0xc0 {
        return 0;
    }
    let i = 2;
    while i < 12 fuel 10 {
        if pf_r8(a, 20, i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@span(return, 20) fn v3k_c20(hi: u64, lo: u64) -> u64 {
    let a = bufaddr(v3k_a);
    pf_zero(a, 32);
    let k = 0;
    while k < 4 fuel 4 {
        pf_w8(a, 32, 3 - k, (hi >> (8 * k)) & 255);
        k = k + 1;
    }
    k = 0;
    while k < 8 fuel 8 {
        pf_w8(a, 32, 19 - k, (lo >> (8 * k)) & 255);
        k = k + 1;
    }
    return mpt_sl(a, 32, 0, 20);
}

// A TIP-20's own words every transfer and fee reads: 4, 7 and 12 (its
// packed config, policy and currency words, as traced).
@span(tok, 20) fn v3k_token(tok: u64) -> u64 {
    v3k_fixed(tok, 4);
    v3k_fixed(tok, 7);
    return v3k_fixed(tok, 12);
}

// A transaction from sender whose fee payer is payer, paying in fee token
// ftok (has 1: named; 0: the payer's stored preference, not derived here):
// the sender's account, the payer's fee-token balance.
@span(sender, 20, payer, 20, ftok, 20) fn v3k_tx(sender: u64, payer: u64, ftok: u64, has: u64) -> u64 {
    v3k_acct(sender);
    if has == 1 && v3k_is_tip20(ftok) == 1 {
        v3k_map(ftok, payer, 20, V3K_TIP20_BAL);
        v3k_token(ftok);
    }
    v3k_map(v3k_c20(0xfeec0000, 0), payer, 20, V3K_FM_USER);
    return 0;
}

// A call of the transaction to with n bytes of data: a TIP-20 transfer
// (transfer(address,uint256), a9059cbb) reads the sender's and the
// recipient's balances and the recipient's TIP-403 receive policy.
@span(sender, 20, to, 20, data, n) fn v3k_call(sender: u64, to: u64, data: u64, n: u64) -> u64 {
    if v3k_is_tip20(to) == 0 || n < 68 {
        return 0;
    }
    if pf_r8(data, n, 0) != 0xa9 || pf_r8(data, n, 1) != 0x05 || pf_r8(data, n, 2) != 0x9c || pf_r8(data, n, 3) != 0xbb {
        return 0;
    }
    let rcpt = mpt_sl(data, n, 16, 20);
    v3k_token(to);
    v3k_map(to, sender, 20, V3K_TIP20_BAL);
    v3k_map(to, rcpt, 20, V3K_TIP20_BAL);
    v3k_map(v3k_c20(0x403c0000, 0), rcpt, 20, V3K_TIP403_RECV);
    return 0;
}

// The expiring nonce hash h (keccak256(encode_for_signing || sender)):
// expiring_nonce_seen[h].
@span(h, 32) fn v3k_expiring(h: u64) -> u64 {
    if v3k_nres == 1 {
        return 0;
    }
    return v3k_map(v3k_nonce(), h, 32, V3K_NONCE_SEEN);
}

// The nonce precompile's address, "NONCE" then zeros... as node/handler.tl's
// hd_a_nonce: 0x4e4f4e4345 followed by 15 zero bytes.
@span(return, 20) fn v3k_nonce() -> Addr20 {
    let a = bufaddr(v3k_a);
    pf_zero(a, 32);
    pf_w8(a, 32, 0, 0x4e);
    pf_w8(a, 32, 1, 0x4f);
    pf_w8(a, 32, 2, 0x4e);
    pf_w8(a, 32, 3, 0x43);
    pf_w8(a, 32, 4, 0x45);
    return mpt_sl(a, 32, 0, 20);
}

// A block whose expiring-nonce transactions take ring slots ptr .. ptr + n:
// the pointer, the ring slots (whose old hashes' seen entries are a second
// read, v3k_expiring of each).
fn v3k_ring(ptr: u64, n: u64) -> u64 {
    if v3k_nres == 1 {
        return 0;
    }
    v3k_fixed(v3k_nonce(), V3K_NONCE_PTR);
    let w = bufaddr(v3k_ix);
    let i = 0;
    while i < n && i < V3K_CAP fuel V3K_CAP {
        let x = wadd(ptr, i) % 3000000;
        pf_zero(w, 32);
        let k = 0;
        while k < 8 fuel 8 {
            pf_w8(w, 32, 31 - k, (x >> (8 * k)) & 255);
            k = k + 1;
        }
        v3k_map(v3k_nonce(), w, 32, V3K_NONCE_RING);
        i = i + 1;
    }
    return 0;
}

// The accounts every block reads at its start (the precompiles and system
// contracts the executor checks for existence and code, as traced by
// tests/node/v3_pf_keys/run.sh): 0x00..0x11 and 0x100, the EIP-2935 history
// contract and Tempo's system addresses (bytes 0-3 | 4-11 | 12-19).
const V3K_NSYS = 14;
// System address k's bytes 0-3 (part 0), 4-11 (1), 12-19 (2).
@total fn v3k_sys(k: u64, part: u64) -> u64 {
    if k == 0 {
        if part == 0 {
            return 0x0000f908;
        }
        if part == 1 {
            return 0x27f1c53a10cb7a02;
        }
        if part == 2 {
            return 0x335b175320002935;
        }
        return 0;
    }
    if k == 1 {
        if part == 0 {
            return 0x10600000;
        }
        return 0;
    }
    if k == 2 {
        if part == 0 {
            return 0x20c00000;
        }
        return 0;
    }
    if k == 3 {
        if part == 0 {
            return 0x403c0000;
        }
        return 0;
    }
    if k == 4 {
        if part == 0 {
            return 0x4d505000;
        }
        return 0;
    }
    if k == 5 {
        if part == 0 {
            return 0x4e4f4e43;
        }
        if part == 1 {
            return 0x4500000000000000;
        }
        return 0;
    }
    if k == 6 {
        if part == 0 {
            return 0x51653000;
        }
        return 0;
    }
    if k == 7 {
        if part == 0 {
            return 0x5af20000;
        }
        return 0;
    }
    if k == 8 {
        if part == 0 {
            return 0xaaaaaaaa;
        }
        return 0;
    }
    if k == 9 {
        if part == 0 {
            return 0xb10c0000;
        }
        return 0;
    }
    if k == 10 {
        if part == 0 {
            return 0xc077e000;
        }
        return 0;
    }
    if k == 11 {
        if part == 0 {
            return 0xcccccccc;
        }
        if part == 2 {
            return 1;
        }
        return 0;
    }
    if k == 12 {
        if part == 0 {
            return 0xfdc00000;
        }
        return 0;
    }
    if k == 13 {
        if part == 0 {
            return 0xfeec0000;
        }
        return 0;
    }
    return 0;
}

fn v3k_block_accounts() -> u64 {
    let i = 0;
    while i <= 0x11 fuel 18 {
        v3k_acct(v3k_c20(0, i));
        i = i + 1;
    }
    v3k_acct(v3k_c20(0, 0x100));
    let k = 0;
    while k < V3K_NSYS fuel V3K_NSYS {
        let a = v3k_c20(v3k_sys(k, 0), v3k_sys(k, 2));
        let mid = v3k_sys(k, 1);
        let j = 0;
        while j < 8 fuel 8 {
            pf_w8(a, 20, 11 - j, (mid >> (8 * j)) & 255);
            j = j + 1;
        }
        v3k_acct(a);
        k = k + 1;
    }
    return 0;
}

// A block's keys: the accounts above, and with expiring nonces the ring
// from ptr (the ring pointer's value at the block's start) for n
// transactions.
fn v3k_block(ptr: u64, n: u64) -> u64 {
    v3k_block_accounts();
    return v3k_ring(ptr, n);
}

// The fee keys of a block whose beneficiary is coinbase and whose validator
// token is vtok (its stored preference, pathUSD by default): FeeManager's
// validator_tokens[coinbase] (mapping 0), collected_fees[coinbase][vtok]
// (mapping 2, nested), and the FeeManager's vtok balance.
@span(coinbase, 20, vtok, 20) fn v3k_block_fees(coinbase: u64, vtok: u64) -> u64 {
    // v3k_c20 builds in v3k_a, which a caller's address may be: copies first
    let cb = bufaddr(v3k_cb);
    let vt = bufaddr(v3k_vt);
    rlp_copy_from(cb, 32, 0, coinbase, 20, 0, 20);
    rlp_copy_from(vt, 32, 0, vtok, 20, 0, 20);
    let fm = bufaddr(v3k_fm);
    rlp_copy_from(fm, 32, 0, v3k_c20(0xfeec0000, 0), 20, 0, 20);
    v3k_map(mpt_sl(fm, 32, 0, 20), mpt_sl(cb, 32, 0, 20), 20, V3K_FM_VALIDATOR);
    v3k_map2(mpt_sl(fm, 32, 0, 20), mpt_sl(vt, 32, 0, 20), mpt_sl(cb, 32, 0, 20), V3K_FM_COLLECTED);
    v3k_map(mpt_sl(vt, 32, 0, 20), mpt_sl(fm, 32, 0, 20), 20, V3K_TIP20_BAL);
    return 0;
}

// Slot keccak256(pad32(k2) || keccak256(pad32(k1) || pad32(m))) of addr:
// mapping m's entry k1, then its entry k2 (20-byte keys).
@span(addr, 20, k2, 20, k1, 20) fn v3k_map2(addr: u64, k2: u64, k1: u64, m: u64) -> u64 {
    let p = bufaddr(v3k_pre);
    pf_zero(p, 64);
    rlp_copy_from(p, 64, 12, k1, 20, 0, 20);
    pf_w8(p, 64, 63, m & 255);
    keccak256(p, 64, mpt_sl(p, 64, 32, 32));
    pf_zero(mpt_sl(p, 64, 0, 32), 32);
    rlp_copy_from(p, 64, 12, k2, 20, 0, 20);
    keccak256(p, 64, bufaddr(v3k_sl));
    return v3k_add(2, addr, bufaddr(v3k_sl));
}
