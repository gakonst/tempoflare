// tl0c: error 213 line 33.
// An authorization kept in a global outlives the key's generation.
gen Kc ends by kc_revoke;
unit KcAuth = kc_verify until Kc;
var kc_keys: [u64; 4];

fn kc_revoke(k: u64) -> u64 {
    if k < 4 {
        kc_keys[k] = 0;
    }
    return 0;
}

fn kc_verify(k: u64, sig: u64) -> KcAuth {
    if k < 4 && sig != 0 && kc_keys[k] == sig {
        return k + 1;
    }
    return 0;
}

fn kc_spend(a: KcAuth, amount: u64) -> u64 {
    if a == 0 {
        return 0;
    }
    return amount & 255;
}

var kc_kept: u64;

fn main() -> u64 {
    kc_keys[1] = 7;
    let a = kc_verify(1, 7);
    kc_kept = a;
    return 0;
}
