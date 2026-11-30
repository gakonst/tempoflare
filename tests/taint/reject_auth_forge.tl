// tl0c: error 115 line 30.
// Only kc_verify makes an authorization: a plain value turned into one
// elsewhere is 115, as for any "unit NAME = f".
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

fn main() -> u64 {
    let a: KcAuth = 3;
    return kc_spend(a, 1) & 0;
}
