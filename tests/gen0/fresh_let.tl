// gen0 unit test (tests/gen0/run.sh): a fresh let ("node fresh check typ",
// src-tl/gen0.tl's P_pforget). The let of typ[b] forgets that one packed
// word, so it is loaded again even when the op read it just before (b ==
// a), as the reference reads each struct through its own getter into a
// local (TIP-403's compound policy checks its sender and recipient
// policies, which may be the same), while the other words the op kept
// (other's) are not loaded again.

ledger fresh_let;

const ONE: u64 = 1;

state typ: map[u64] u256;
state tag: map[u64] u256;
state other: u256;
// shares other's word, so other is a packed cell too
state pad: u256;
state res: u256;

op set(k: u64, t: u64, g: u64, o: u64) {
    typ[k] = t;
    tag[k] = g;
    other = o;
}

// other's word, then typ[a]'s (the current word when the let forgets it)
op check(a: u64, b: u64) {
    if other == ONE && typ[a] == ONE {
        let tb = typ[b];
        if tb == ONE && tag[b] == 0 && other == ONE {
            res = 1;
        } else {
            res = 2;
        }
    } else {
        res = 3;
    }
}

// typ[a]'s word, then other's (typ[a]'s is a kept word when the let
// forgets it)
op check2(a: u64, b: u64) {
    if typ[a] == ONE && other == ONE {
        let tb2 = typ[b];
        if tb2 == ONE && other == ONE && typ[a] == ONE {
            res = 1;
        } else {
            res = 2;
        }
    } else {
        res = 3;
    }
}

node account t_acct;
node slot typ = 3 field 24 8;
node slot tag = 3 field 16 8;
node slot other = 5 field 24 8;
node slot pad = 5 field 16 8;
node slot res = 6;
node pad 3 field 0 16 kept;
node pad 5 field 0 16 kept;
node entry set;
node entry check;
node entry check2;
node fresh check typ;
node fresh check2 typ;
