// cttaint's scratch state (crypto/cttaint.tl "scratch state"): each marked
// line must be flagged and nothing else. ts_st is a scratch state (ts_reset
// overwrites it in full); ts_secret leaves a secret in it. A function that
// kills it before reading it (ts_public, ts_botharms, ts_alias_ok) does not
// see that secret; one that reads it first, kills it on some paths only,
// overwrites part of it or reads it through a parameter before a kill
// does. tests/crypto/ctlint/ctsbad.expected is ctx86's exact output.
var ts_st: [u8; 32];
var ts_buf: [u8; 32];

fn ts_reset() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        ts_st[i] = 0;
        i = i + 1;
    }
    return 0;
}

@trusted("planted: raw loads of the caller's 32 bytes")
fn ts_absorb(p: u64) -> u64 {
    let j = 0;
    while j < 32 fuel 32 {
        ts_st[j] = ts_st[j] ^ load8(p + j);
        j = j + 1;
    }
    return 0;
}

fn ts_out() -> u64 {
    return ts_st[0];
}

// ct-secret: k
@span(k, 32)
fn ts_secret(k: u64) -> u64 {
    ts_reset();
    return ts_absorb(k);
}

@span(p, 32)
fn ts_public(p: u64) -> u64 {
    ts_reset();
    ts_absorb(p);
    if ts_out() == 7 {
        return 1;
    }
    return 0;
}

fn ts_stale() -> u64 {
    // branch: the state the secret left
    if ts_out() == 7 {
        return 1;
    }
    return 0;
}

fn ts_onearm(c: u64) -> u64 {
    if c == 1 {
        ts_reset();
    }
    // branch: killed on one path only
    if ts_out() == 7 {
        return 1;
    }
    return 0;
}

@span(p, 32)
fn ts_botharms(c: u64, p: u64) -> u64 {
    if c == 1 {
        ts_reset();
    } else {
        ts_reset();
    }
    ts_absorb(p);
    if ts_out() == 7 {
        return 1;
    }
    return 0;
}

fn ts_partial() -> u64 {
    let i = 0;
    while i < 31 fuel 31 {
        ts_st[i] = 0;
        i = i + 1;
    }
    // branch: ts_st[31] is the secret's
    if ts_st[31] == 7 {
        return 1;
    }
    return 0;
}

fn ts_brk(c: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        ts_st[i] = 0;
        if c == i {
            break;
        }
        i = i + 1;
    }
    // branch: the loop may stop early
    if ts_st[31] == 7 {
        return 1;
    }
    return 0;
}

@trusted("planted: a raw load")
fn ts_peek(q: u64) -> u64 {
    return load8(q + 31);
}

fn ts_alias() -> u64 {
    let v = ts_peek(bufaddr(ts_st));
    // branch: read through the parameter before a kill
    if v == 7 {
        return 1;
    }
    return 0;
}

@trusted("planted: a raw load")
fn ts_rehash(q: u64, p: u64) -> u64 {
    ts_reset();
    ts_absorb(p);
    return load8(q + 31);
}

@span(p, 32)
fn ts_alias_ok(p: u64) -> u64 {
    if ts_rehash(bufaddr(ts_st), p) == 7 {
        return 1;
    }
    return 0;
}

fn main() -> u64 {
    ts_secret(bufaddr(ts_buf));
    let a = ts_public(bufaddr(ts_buf)) + ts_stale() + ts_onearm(1) + ts_botharms(1, bufaddr(ts_buf));
    return a + ts_partial() + ts_brk(2) + ts_alias() + ts_alias_ok(bufaddr(ts_buf));
}
