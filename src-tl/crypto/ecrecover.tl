// ecrecover as the Ethereum precompile (0x01) and transaction sender
// recovery return it: the address keccak256(X || Y)[12..32] of the public
// key secp256k1.tl recovers. Build: rt.tl (optional) crypto/keccak.tl
// crypto/keccak_f.tl crypto/secp256k1.tl crypto/ecrecover.tl YOURS.tl.
//
// API: fill ec_in = hash || r || s (32 bytes each, big-endian), call
// ecrecover_address(v) with v = 27/28 (or recid 0/1). Returns 1 with the
// 20-byte address in ec_addr (and ec_out = X || Y), or 0 on failure (the
// precompile then returns empty output). ec_low_s is the EIP-2 flag.

var ec_addr: [u8; 20];

// ec_addr = keccak256(ec_out[0..64])[12..32].
// ct-public-fn: hashes a recovered public key into its address
@total
fn ec_hash_address() -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        kmsg[i] = ec_out[i];
        i = i + 1;
    }
    keccak256_buf(0, 64);
    i = 0;
    while i < 20 fuel 20 {
        ec_addr[i] = kout[12 + i];
        i = i + 1;
    }
    return 0;
}

// ct-public-fn: the ecrecover precompile's address on public input
@total
fn ecrecover_address(v: u64) -> u64 {
    if ecrecover_bytes(v) == 0 {
        return 0;
    }
    ec_hash_address();
    return 1;
}

// ecrecover_address over secp256k1.tl's batch: ecb_in's n entries (hash ||
// r || s || recid) recovered at once (ec_recover_batch), each recovered
// key's address at ecb_addr + 20 i. Returns how many recovered (ecb_ok).
var ecb_addr: [u8; 5120];

// ct-public-fn: the ecrecover precompile's addresses on public input
@total
fn ecrecover_address_batch(n: u64) -> u64 {
    let got = ec_recover_batch(n);
    let i = 0;
    while i < n && i < EB_MAX fuel EB_MAX {
        if ecb_ok[i] == 1 {
            let k = 0;
            while k < 64 fuel 64 {
                kmsg[k] = ecb_out[64 * i + k];
                k = k + 1;
            }
            keccak256_buf(0, 64);
            k = 0;
            while k < 20 fuel 20 {
                ecb_addr[20 * i + k] = kout[12 + k];
                k = k + 1;
            }
        }
        i = i + 1;
    }
    return got;
}

// ---- the ecrecover precompile (address 0x01) ----
//
// Input: up to 128 bytes hash || v || r || s, right-padded with zeros
// (bytes beyond 128 are ignored). v is a 32-byte big-endian word that must
// be exactly 27 or 28 (upper 31 bytes zero); r and s must be in [1, n-1]
// (high s is allowed, as in geth). Output: the 20-byte address left-padded
// to 32 bytes in ec_pout, or empty (length 0) on any failure.

var ec_pin: [u8; 128];
var ec_pout: [u8; 32];

// Runs the precompile on ec_pin; returns the output length (32 or 0).
// ct-public-fn: the ecrecover precompile on public input
fn ecrecover_precompile() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        ec_pout[i] = 0;
        i = i + 1;
    }
    let hi = 0;
    i = 32;
    while i < 63 fuel 31 {
        hi = hi | ec_pin[i];
        i = i + 1;
    }
    let v = ec_pin[63];
    if hi != 0 || (v != 27 && v != 28) {
        return 0;
    }
    i = 0;
    while i < 32 fuel 32 {
        ec_in[i] = ec_pin[i];
        ec_in[32 + i] = ec_pin[64 + i];
        ec_in[64 + i] = ec_pin[96 + i];
        i = i + 1;
    }
    if ecrecover_address(v) == 0 {
        return 0;
    }
    i = 0;
    while i < 20 fuel 20 {
        ec_pout[12 + i] = ec_addr[i];
        i = i + 1;
    }
    return 32;
}

