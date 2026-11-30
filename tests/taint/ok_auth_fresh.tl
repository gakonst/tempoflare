// An authorization proven again after the revocation is fresh: it is the
// new key state's (here the key is gone, so kc_verify says no). A plain
// "unit NAME = f" beside it is no authorization: a KcNote kept across the
// revocation is fine.
// Runs: exit 0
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

unit KcNote = kc_note;

fn kc_note(k: u64) -> KcNote {
    return k + 1;
}

fn main() -> u64 {
    let note = kc_note(1);
    kc_keys[1] = 7;
    let a = kc_verify(1, 7);
    if a == 0 {
        return 1;
    }
    if kc_spend(a, 3) != 3 {
        return 1;
    }
    kc_revoke(1);
    a = kc_verify(1, 7);
    if a != 0 {
        return 1;
    }
    if note != 2 {
        return 1;
    }
    return 0;
}
