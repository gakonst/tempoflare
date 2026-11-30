// cttaint's slot scratch (crypto/cttaint.tl "slot scratch"): @slots
// regions followed per call tree through slot parameters. Each marked
// line must be flagged and nothing else. cs_secret leaves a secret in
// region CS_R (two slots of cs_fe, four limbs each) and its part CS_P;
// a function that overwrites a slot through a slot parameter (cs_copy,
// cs_set, a loop, both arms of an if, a call that succeeded) before it
// reads it does not see that secret; one that reads it first, overwrites
// only some slots or limbs, or on one path only, does.
// tests/crypto/ctlint/ctslot.expected is ctx86's exact output.
var cs_fe: [u64; 256];
@slots(cs_fe, 2) const CS_R = 8;
@slots(cs_fe, 4) const CS_Q = 16;
@slots(cs_fe, 1, CS_Q) const CS_P = 17;
@slots(cs_fe, 4) const CS_V = 24;
@slots(cs_fe, 1, CS_V) const CS_W = 25;
@slots(cs_fe, 1) const CS_K = 4;
@slots(cs_fe, 1) const CS_Z = 2;

// d = a (four limbs)
@slots(cs_fe, d, a)
@pre(d < 64 && a < 64)
fn cs_copy(d: u64, a: u64) -> u64 {
    let dd = d * 4;
    let ao = a * 4;
    cs_fe[dd + 0] = cs_fe[ao + 0];
    cs_fe[dd + 1] = cs_fe[ao + 1];
    cs_fe[dd + 2] = cs_fe[ao + 2];
    cs_fe[dd + 3] = cs_fe[ao + 3];
    return 0;
}

// d = v in every limb
@slots(cs_fe, d)
@pre(d < 64)
fn cs_set(d: u64, v: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        cs_fe[d * 4 + i] = v;
        i = i + 1;
    }
    return 0;
}

// limb 0 of slot a
@slots(cs_fe, a)
@pre(a < 64)
fn cs_lo(a: u64) -> u64 {
    return cs_fe[a * 4];
}

// slot d from 8 bytes at p; 0 when they are all zero (d then untouched)
@slots(cs_fe, d)
@span(p, 8) @pre(d < 64)
fn cs_load(d: u64, p: u64) -> u64 {
    let x = mem_ld64(p, 8, 0);
    if x == 0 {
        return 0;
    }
    cs_set(d, x);
    return 1;
}

// ct-secret: k
@span(k, 8)
fn cs_secret(k: u64) -> u64 {
    cs_fe[CS_K * 4] = mem_ld64(k, 8, 0);
    cs_fe[CS_K * 4 + 1] = 0;
    cs_fe[CS_K * 4 + 2] = 0;
    cs_fe[CS_K * 4 + 3] = 0;
    cs_copy(CS_R, CS_K);
    cs_copy(CS_R + 1, CS_K);
    cs_copy(CS_P, CS_K);
    cs_copy(CS_W, CS_K);
    return 0;
}

// overwritten through a slot parameter before it is read: clean
fn cs_kill(v: u64) -> u64 {
    cs_set(CS_R, v);
    cs_set(CS_R + 1, v);
    if cs_lo(CS_R + 1) == 7 {
        return 1;
    }
    return 0;
}

// read before it is overwritten
fn cs_stale(v: u64) -> u64 {
    // branch: the slots cs_secret left
    if cs_lo(CS_R) == 7 {
        return 1;
    }
    cs_set(CS_R, v);
    return 0;
}

// slot 0 overwritten, slot 1 read
fn cs_part(v: u64) -> u64 {
    cs_set(CS_R, v);
    // branch: slot 1 still holds the secret
    if cs_lo(CS_R + 1) == 7 {
        return 1;
    }
    return 0;
}

// limbs 0 and 1 of slot 0 written, limb 2 read
fn cs_limb(v: u64) -> u64 {
    cs_fe[CS_R * 4] = v;
    cs_fe[CS_R * 4 + 1] = v;
    // branch: limb 2 still holds the secret
    if cs_fe[CS_R * 4 + 2] == 7 {
        return 1;
    }
    return 0;
}

// both arms overwrite: clean; one arm only: not
fn cs_arms(c: u64, v: u64) -> u64 {
    if c == 1 {
        cs_set(CS_R, v);
    } else {
        cs_copy(CS_R, CS_Z);
    }
    cs_set(CS_R + 1, v);
    if cs_lo(CS_R) == 7 {
        return 1;
    }
    return 0;
}

fn cs_onearm(c: u64, v: u64) -> u64 {
    if c == 1 {
        cs_set(CS_R, v);
    }
    cs_set(CS_R + 1, v);
    // branch: overwritten on one path only
    if cs_lo(CS_R) == 7 {
        return 1;
    }
    return 0;
}

// a loop over both slots, walked per iteration: clean
fn cs_loop(v: u64) -> u64 {
    let i = 0;
    while i < 2 fuel 2 {
        cs_set(CS_R + i, v);
        i = i + 1;
    }
    if cs_lo(CS_R + 1) == 7 {
        return 1;
    }
    return 0;
}

// read only after the load succeeded: clean
@span(p, 8)
fn cs_ok(p: u64) -> u64 {
    if cs_load(CS_R, p) == 0 {
        return 0;
    }
    cs_set(CS_R + 1, 1);
    if cs_lo(CS_R) == 7 {
        return 1;
    }
    return 0;
}

// a part of CS_Q (CS_P, slot 17) holds the secret: CS_Q read through
// that slot is the part's; CS_V's part CS_W too, but cs_over_ok
// overwrites every slot of CS_V first
fn cs_over(v: u64) -> u64 {
    cs_set(CS_Q, v);
    cs_set(CS_Q + 2, v);
    cs_set(CS_Q + 3, v);
    // branch: slot 17 is CS_P's
    if cs_lo(CS_Q + 1) == 7 {
        return 1;
    }
    return 0;
}

fn cs_over_ok(v: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        cs_set(CS_V + i, v);
        i = i + 1;
    }
    if cs_lo(CS_V + 1) == 7 {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    let k = mem_alloc8(8);
    cs_set(CS_Z, 0);
    cs_secret(k);
    let r = cs_kill(1) + cs_stale(1) + cs_part(1) + cs_limb(1) + cs_arms(1, 2) + cs_onearm(1, 2) + cs_loop(3) + cs_ok(k) + cs_over(4) + cs_over_ok(5);
    exit(r & 1);
    return 0;
}
