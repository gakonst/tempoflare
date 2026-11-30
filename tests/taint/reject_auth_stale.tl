// tl0c: error 212 line 41.
// An authorization proven against a key, used after a call that may
// revoke the key (kc_retire reaches kc_revoke, the generation's ender):
// 212 at the use.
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

fn kc_retire(k: u64) -> u64 {
    return kc_revoke(k);
}

fn main() -> u64 {
    kc_keys[1] = 7;
    let a = kc_verify(1, 7);
    if a == 0 {
        return 1;
    }
    kc_retire(1);
    return kc_spend(a, 3) & 0;
}
