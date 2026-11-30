// Node hooks: the recovery entry points the node lane calls (agent 65's
// src-tl/node/sighash.tl stubs), with their exact signatures. All arguments
// are arena addresses of big-endian bytes; results are 0 ok, 1 unavailable,
// 2 invalid.
//
// Build: crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl
// crypto/secp256k1.tl crypto/ecrecover.tl crypto/p256.tl crypto/webauthn.tl
// crypto/hooks.tl. p256_verify lives in p256.tl and webauthn_verify in
// webauthn.tl (same signatures and result codes); config_verify stays a
// stub until configurable accounts are ported.

// Tempo's secp256k1 sender recovery: alloy_consensus::crypto::secp256k1::
// recover_signer (tt_signature.rs), which recovers keccak256(pub)[12..32]
// and rejects s > n/2 (EIP-2). recid is the y parity, 0 or 1.
@span(hash32, 32, r32, 32, s32, 32, out20, 20)
fn secp256k1_recover(hash32: u64, recid: u64, r32: u64, s32: u64, out20: u64) -> u64 {
    if recid > 1 {
        return 2;
    }
    if srq_on == 1 && out20 == srq_dst && srq_n < EB_MAX {
        let o = 97 * srq_n;
        let k = 0;
        while k < 32 fuel 32 {
            ecb_in[o + k] = load8(hash32 + k);
            ecb_in[o + 32 + k] = load8(r32 + k);
            ecb_in[o + 64 + k] = load8(s32 + k);
            k = k + 1;
        }
        ecb_in[o + 96] = recid;
        srq_out[srq_n] = out20;
        srq_n = srq_n + 1;
        srq_dst = 0;
        return 0;
    }
    let i = 0;
    while i < 32 fuel 32 {
        ec_in[i] = load8(hash32 + i);
        ec_in[32 + i] = load8(r32 + i);
        ec_in[64 + i] = load8(s32 + i);
        i = i + 1;
    }
    if ecrecover_address(recid) == 0 {
        return 2;
    }
    if ec_low_s != 1 {
        return 2;
    }
    i = 0;
    while i < 20 fuel 20 {
        store8(out20 + i, ec_addr[i]);
        i = i + 1;
    }
    return 0;
}

// Batched sender recovery (TL_SIGBATCH): a caller that only reads the
// recovered address later arms the queue for its destination (srq_arm),
// and the next secp256k1_recover into exactly that destination is queued
// (ec_recover_batch's input) and answers 0 at once; srq_flush then
// recovers the whole queue in one batch, writes each address to its
// destination (only when valid, as above) and leaves each one's code (0 ok,
// 2 invalid) in srq_rc, in queue order. Any other recovery runs at once.
// A caller tells a queued call by srq_n having grown (its position is the
// srq_n it saw before).
var srq_on: u64;
var srq_dst: u64;
@capacity(EB_MAX, drop) var srq_n: u64;    // full: recovered at once
var srq_out: [u64; 256];
var srq_rc: [u64; 256];

// Arms the queue for dst; returns the position the call would take.
@bound(8) fn srq_arm(dst: u64) -> u64 {
    srq_on = 1;
    srq_dst = dst;
    return srq_n;
}

@bound(8) fn srq_disarm() -> u64 {
    srq_on = 0;
    srq_dst = 0;
    return 0;
}

// 1 when the queue cannot take another entry.
fn srq_full() -> u64 {
    if srq_n >= EB_MAX {
        return 1;
    }
    return 0;
}

// Recovers the queued signatures; returns how many there were.
@trusted("raw stores of each 20-byte address to the destination secp256k1_recover queued (its out20, a 20-byte @span there); i < srq_n <= EB_MAX")
fn srq_flush() -> u64 {
    let n = srq_n;
    srq_n = 0;
    if n == 0 {
        return 0;
    }
    ecrecover_address_batch(n);
    let i = 0;
    while i < n fuel EB_MAX {
        let rc = 2;
        if ecb_ok[i] == 1 && ecb_lows[i] == 1 {
            let k = 0;
            while k < 20 fuel 20 {
                store8(srq_out[i] + k, ecb_addr[20 * i + k]);
                k = k + 1;
            }
            rc = 0;
        }
        srq_rc[i] = rc;
        i = i + 1;
    }
    return n;
}

// sha256 of n bytes at src into the 32 bytes at out32.
@total @span(src, n, out32, 32)
fn sha256(src: u64, n: u64, out32: u64) -> u64 {
    return sha256_to(src, n, out32);
}

// Configurable-account owner quorum: not ported yet.
fn config_verify(ca_slot: u64, hash32: u64) -> u64 {
    return 1;
}
