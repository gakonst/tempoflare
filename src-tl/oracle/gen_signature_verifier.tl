// signature_verifier's generator for the live driver (oracle/live.tl's
// interface). examples/precompiles/signature_verifier.tl against
// SignatureVerifier (oracle/src/precompiles/signature_verifier.rs). After NEW
// and UNIVERSE: CELLS (genesis), TIME (T0 + seed % 4096), then ENV key rows
// that make most universe signatures verify (every actor's root, keyA as
// secp256k1 and keyP as P256, 300..1300 s from now), CELLS; then an
// opening: step 0 sets the clock to 0, actor0's keyA row to expire at 1 and
// probes it with verify_keychain (an expiry of 1 is live at time 0), then
// sets the clock back and renews the row; step 1 is verify_keychain_admin of
// signature 32 (when the universe has it); then per step
//   - one step in 150: ENV genesis, CELLS;
//   - one in 5: ENV key: the row a keychain signature of ids 0..15 needs
//     (its actor and key; one time in 8 each any address instead) with the
//     key's own type two times in three, else any of 0..3, its expiry 0,
//     now - 1, now, now + 1, now + 2..1001 or 2^64 - 1, revoked one time in
//     4, and the enforce_limits and is_admin bits drawn (no effect at T15),
//     CELLS; half the time the step's op is then verify_keychain (or one
//     time in four verify_keychain_admin) of that signature, its actor and
//     H1;
//   - one in 70: ENV retire (an address's configuration commitment set),
//     CELLS;
//   - [TIME, on a step without such a probe: the clock moves 0..3 s one
//     step in four, so rows expire at their edge];
//   - an op: verify_keychain (45%), verify_keychain_admin (25%), recover
//     (15%) or verify (15%), mostly with a signature, account and hash that
//     go together (the signature's user, the hash it signs, the signer it
//     recovers), else any; verify_keychain_admin one time in 10 with
//     signature 32; EXTERNS2, OP, CELLS.
// Signature ids (signature_verifier.rs SIGS): 0..15 keychain V2 signatures
// of actor i / 4 by its root, keyA, keyB, keyP (i % 4) over H1; 16, 17 V1
// ones (actor0 by keyA, actor1 by keyB); 18, 19 V2 over H2 (actor0 by keyA,
// actor1 by keyP); 20..23 primitive (keyA, actor0, keyP over H1; keyA over
// H2); 24..31 malformed; 32 V2 of actor0 whose inner signature is a
// configurable account (owner keyA), never sent to verify_keychain, whose T14
// delegate path is not modelled. Addresses: actors 0..3, zero 4, keyA 5, keyB 6,
// keyP 7; words 0, H1, H2, H3.

const GSV_MSG_LEN = 65;
const GSV_NSIG = 32;

var gsv_msgs: [u8; GSV_MSG_LEN] = "recoververifyverify_keychainverify_keychain_admingenesiskeyretire";
var gsv_recover: u64;
var gsv_verify: u64;
var gsv_kc: u64;
var gsv_admin: u64;

@span(w, 32) @pre(n <= 32 && o <= GSV_MSG_LEN) fn gsv_name(w: u64, o: u64, n: u64) -> u64 {
    lv_wzero(w);
    let i = 0;
    while i < n && i < 32 fuel 32 {
        let j = o + i;
        if j >= GSV_MSG_LEN {
            // past the end of gsv_msgs: the old index trapped here
            lv_die(2);
            return 0;
        }
        store8(w + i, gsv_msgs[j]);
        i = i + 1;
    }
    return 0;
}

fn gen_signature_verifier_init() -> u64 {
    gsv_name(lv_rqw(0), 0, 7);
    gsv_recover = lv_need_op_w(lv_rqw(0));
    gsv_name(lv_rqw(0), 7, 6);
    gsv_verify = lv_need_op_w(lv_rqw(0));
    gsv_name(lv_rqw(0), 13, 15);
    gsv_kc = lv_need_op_w(lv_rqw(0));
    gsv_name(lv_rqw(0), 28, 21);
    gsv_admin = lv_need_op_w(lv_rqw(0));
    return 0;
}

// ENV key (account a, key k: universe address indexes) with an AuthorizedKey
// word: type t at byte 0, expiry at bytes 1..9, enforce_limits at 9,
// is_revoked at 10, is_admin at 11.
fn gsv_key(a: u64, k: u64, t: u64, expiry: u64, enforce: u64, revoked: u64, admin: u64) -> u64 {
    gsv_name(lv_rqw(0), 56, 3);
    lv_wcopy(lv_rqw(1), lv_addrw(a));
    lv_wcopy(lv_rqw(2), lv_addrw(k));
    let w = lv_rqw(3);
    lv_wzero(w);
    if t > 255 || enforce > 255 || revoked > 255 || admin > 255 {
        // unreachable: a type, flags; the old byte stores trapped here
        lv_die(2);
        return 0;
    }
    store8(w, t);
    let i = 0;
    while i < 8 fuel 8 {
        store8(w + 1 + i, (expiry >> (i * 8)) & 255);
        i = i + 1;
    }
    store8(w + 9, enforce);
    store8(w + 10, revoked);
    store8(w + 11, admin);
    lv_env4();
    return 0;
}

fn gen_signature_verifier_start(seed: u64) -> u64 {
    lv_ask(T_CELLS, lv_list());
    lv_ts = LV_T0 + seed % 4096;
    lv_time();
    let a = 0;
    while a < 4 fuel 4 {
        gsv_key(a, a, 0, wadd(lv_ts, wadd(300, lv_below(1000))), 0, 0, 0);
        gsv_key(a, 5, 0, wadd(lv_ts, wadd(300, lv_below(1000))), 0, 0, 0);
        gsv_key(a, 7, 1, wadd(lv_ts, wadd(300, lv_below(1000))), 0, 0, 0);
        a = a + 1;
    }
    lv_cells();
    return 0;
}

// The key's own signature type: keyP's P256, else secp256k1.
@total fn gsv_type_of(k: u64) -> u64 {
    if k == 7 {
        return 1;
    }
    return 0;
}

// The key of keychain signature s < 16: actor s / 4's root, keyA, keyB, keyP.
@total fn gsv_key_of(s: u64) -> u64 {
    let j = s % 4;
    if j == 0 {
        return s / 4;
    }
    return 4 + j;
}

// The account a signature names (its keychain user), or 8 for none.
@total fn gsv_user(s: u64) -> u64 {
    if s < 16 {
        return s / 4;
    }
    if s == 16 || s == 18 || s == GSV_NSIG {
        return 0;
    }
    if s == 17 || s == 19 {
        return 1;
    }
    return 8;
}

// The universe word a signature signs: H2 (2) for 18, 19 and 23, else H1.
@total fn gsv_hash_of(s: u64) -> u64 {
    if s == 18 || s == 19 || s == 23 {
        return 2;
    }
    return 1;
}

// The address a primitive signature recovers to (20..23), else 8.
@total fn gsv_signer_of(s: u64) -> u64 {
    if s == 20 || s == 23 {
        return 5;
    }
    if s == 21 {
        return 0;
    }
    if s == 22 {
        return 7;
    }
    return 8;
}

fn gsv_any_addr() -> u64 {
    return lv_addrw(lv_below(lv_naddr));
}

fn gen_signature_verifier_step(step: u64) -> u64 {
    if step == 0 {
        // Opening: at block time 0, actor0's keyA row expiring at 1 (live:
        // a nonzero expiry after now) probed with keyA's signature; then the
        // clock back and the row renewed.
        let ts = lv_ts;
        lv_ts = 0;
        lv_time();
        gsv_key(0, 5, 0, 1, 0, 0, 0);
        lv_cells();
        lv_wcopy(lv_arg(0), lv_addrw(0));
        lv_wcopy(lv_arg(1), lv_addrw(0));
        lv_wcopy(lv_arg(2), lv_b32w(1));
        lv_wsmall(lv_arg(3), 1);
        lv_externs2(gsv_kc, 0);
        lv_op(gsv_kc, 0);
        lv_cells();
        lv_ts = ts;
        lv_time();
        gsv_key(0, 5, 0, wadd(lv_ts, 600), 0, 0, 0);
        lv_cells();
        return 0;
    }
    if step == 1 && lv_npol > GSV_NSIG {
        // verifyKeychainAdmin of the keychain signature with a configurable
        // account inside (id 32, when the universe has it).
        lv_wcopy(lv_arg(0), lv_addrw(0));
        lv_wcopy(lv_arg(1), lv_addrw(0));
        lv_wcopy(lv_arg(2), lv_b32w(1));
        lv_wsmall(lv_arg(3), GSV_NSIG);
        lv_externs2(gsv_admin, 0);
        lv_op(gsv_admin, 0);
        lv_cells();
        return 0;
    }
    if lv_below(150) == 0 {
        gsv_name(lv_rqw(0), 49, 7);
        lv_wzero(lv_rqw(1));
        lv_wzero(lv_rqw(2));
        lv_wzero(lv_rqw(3));
        lv_env4();
        lv_cells();
    }
    // A key row, half the time probed by the next op with the signature it
    // grants (keychain id s: actor s / 4, key s % 4).
    let probe = GSV_NSIG;
    if lv_below(5) == 0 {
        let s = lv_below(16);
        let a = s / 4;
        let k = gsv_key_of(s);
        if lv_below(8) == 0 {
            a = lv_below(lv_naddr);
        }
        if lv_below(8) == 0 {
            k = lv_below(lv_naddr);
        }
        let t = gsv_type_of(k);
        if lv_below(3) == 0 {
            t = lv_below(4);
        }
        let e = lv_below(8);
        let expiry = wadd(lv_ts, wadd(2, lv_below(1000)));
        if e == 0 {
            expiry = 0;
        } else if e == 1 {
            expiry = wsub(lv_ts, 1);
        } else if e == 2 {
            expiry = lv_ts;
        } else if e == 3 {
            expiry = wadd(lv_ts, 1);
        } else if e == 4 {
            expiry = U64_MAX;
        }
        let revoked = 0;
        if lv_below(4) == 0 {
            revoked = 1;
        }
        gsv_key(a, k, t, expiry, lv_below(2), revoked, lv_below(2));
        lv_cells();
        if lv_below(2) == 0 {
            probe = s;
        }
    }
    if lv_below(70) == 0 {
        gsv_name(lv_rqw(0), 59, 6);
        lv_wcopy(lv_rqw(1), gsv_any_addr());
        lv_wzero(lv_rqw(2));
        lv_wzero(lv_rqw(3));
        lv_env4();
        lv_cells();
    }
    if probe == GSV_NSIG && lv_below(4) == 0 {
        lv_ts = wadd(lv_ts, lv_below(4));
        lv_time();
    }
    lv_wcopy(lv_arg(0), lv_addrw(lv_below(lv_na)));
    if probe != GSV_NSIG {
        let pop = gsv_kc;
        if lv_below(4) == 0 {
            pop = gsv_admin;
        }
        lv_wcopy(lv_arg(1), lv_addrw(probe / 4));
        lv_wcopy(lv_arg(2), lv_b32w(1));
        lv_wsmall(lv_arg(3), probe);
        lv_externs2(pop, 0);
        lv_op(pop, 0);
        lv_cells();
        return 0;
    }
    let c = lv_below(20);
    if c < 6 {
        // recover (c < 3) or verify: mostly a primitive signature on its hash.
        let s = wadd(20, lv_below(4));
        if lv_below(2) == 0 {
            s = lv_below(GSV_NSIG);
        }
        let hw = gsv_hash_of(s);
        if lv_below(4) == 0 {
            hw = lv_below(lv_nb32);
        }
        if c < 3 {
            lv_wcopy(lv_arg(1), lv_b32w(hw));
            lv_wsmall(lv_arg(2), s);
            lv_externs2(gsv_recover, 0);
            lv_op(gsv_recover, 0);
            lv_cells();
            return 0;
        }
        let who = gsv_signer_of(s);
        if who == 8 || lv_below(2) == 0 {
            lv_wcopy(lv_arg(1), gsv_any_addr());
        } else {
            lv_wcopy(lv_arg(1), lv_addrw(who));
        }
        lv_wcopy(lv_arg(2), lv_b32w(hw));
        lv_wsmall(lv_arg(3), s);
        lv_externs2(gsv_verify, 0);
        lv_op(gsv_verify, 0);
        lv_cells();
        return 0;
    }
    let op = gsv_kc;
    if c >= 15 {
        op = gsv_admin;
    }
    let s = lv_below(16);
    if lv_below(10) < 3 {
        s = lv_below(GSV_NSIG);
    }
    if op == gsv_admin && lv_npol > GSV_NSIG && lv_below(10) == 0 {
        s = GSV_NSIG;
    }
    let a = gsv_user(s);
    if a == 8 || lv_below(4) == 0 {
        lv_wcopy(lv_arg(1), gsv_any_addr());
    } else {
        lv_wcopy(lv_arg(1), lv_addrw(a));
    }
    let hw = gsv_hash_of(s);
    if lv_below(5) == 0 {
        hw = lv_below(lv_nb32);
    }
    lv_wcopy(lv_arg(2), lv_b32w(hw));
    lv_wsmall(lv_arg(3), s);
    lv_externs2(op, 0);
    lv_op(op, 0);
    lv_cells();
    return 0;
}
