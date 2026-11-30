// @effect(decode): selection on admitted records (W4's AdmOk path) must
// never decode, re-encode or re-hash a transaction: admission did that once.
// vt_decode, enc_tx_2718 and tx_sighash carry @effect(decode); the places
// that legitimately decode (admission's classification, the block builder's
// encoder) hold @grant(decode); selection (pr_select, pr_take) holds none,
// so a decode call there is error 90 (reject_cap_decode.tl). Runs: exit 0.
sealed AdmOk = adm_ok(i);
var raw: [u64; 8];
var rec: [u64; 8];
var picked: u64;
@effect(decode) fn vt_decode(i: u64) -> u64 {
    if i >= 8 {
        return 0;
    }
    return raw[i];
}
@effect(decode) fn enc_tx_2718(i: u64) -> u64 {
    if i >= 8 {
        return 0;
    }
    return raw[i] | 1;
}
@effect(decode) fn tx_sighash(i: u64) -> u64 {
    if i >= 8 {
        return 0;
    }
    return raw[i] ^ 85;
}
// Admission: decodes, hashes and keeps the record (the grant).
@grant(decode) fn adm_classify(i: u64) -> u64 {
    if i >= 8 {
        return 0;
    }
    rec[i] = vt_decode(i);
    return tx_sighash(i) != 0;
}
// The builder encodes the selected transactions into the block (the grant).
@grant(decode) fn bld_encode(i: u64) -> u64 {
    return enc_tx_2718(i);
}
@total fn adm_ok(i: u64) -> u64 {
    if i >= 8 {
        return 0;
    }
    return rec[i] != 0;
}
// Selection reads only admitted records: no grant.
@total fn pr_take(a: AdmOk) -> u64 {
    if a >= 8 {
        return 0;
    }
    let v = rec[a];
    if picked > 1000000 || v > 1000000 {
        return 0;
    }
    picked = picked + v;
    return 1;
}
@total fn pr_select(i: u64) -> u64 {
    if adm_ok(i) == 0 {
        return 0;
    }
    return pr_take(i);
}
fn main() -> u64 {
    raw[0] = 42;
    raw[1] = 0;
    adm_classify(0);
    adm_classify(1);
    let n = pr_select(0) + pr_select(1);
    if n != 1 || picked != 42 || bld_encode(0) != 43 {
        return 1;
    }
    return 0;
}
