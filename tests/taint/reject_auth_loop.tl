// tl0c: error 212 line 35.
// A loop whose body may revoke makes an authorization from before it
// stale at its entry: the next turn runs past the revocation.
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
    kc_keys[2] = 9;
    let a = kc_verify(2, 9);
    let s = 0;
    let i = 0;
    while i < 3 fuel 3 {
        s = s | kc_spend(a, i);
        if i == 1 {
            kc_revoke(2);
        }
        i = i + 1;
    }
    return s & 0;
}
