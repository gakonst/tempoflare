// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/pad_whole.tl's
// module (prefix tlh) over the stub node (stub.tl, its gas_tempo the fork): a
// write of a whole-record word clears its pad from T4 and keeps it before,
// metered or not; a kept pad stays at every fork, and from T4 a metered
// write of its word loads it again first (the reference's field store).

// map key k's word at slot s, byte i (stub.tl's hd_map)
fn t_mw(s: u64, k: u64) -> u64 {
    let w = arena_alloc(32);
    hd_zero(w, 32);
    store8(w + 31, k);
    store8(w, 128 + s);
    return bufaddr(t_vals) + 32 * t_ent(w);
}

// scalar slot k's word
fn t_sw(k: u64) -> u64 {
    let s = arena_alloc(32);
    hd_u64_32(s, k);
    return bufaddr(t_vals) + 32 * t_ent(s);
}

// fills bytes 0..n of word w with 0xff (stray bytes)
fn t_dirty(w: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 32 {
        store8(w + i, 255);
        i = i + 1;
    }
    return 0;
}

// the number of bytes 0..n of word w that are 0xff
fn t_ff(w: u64, n: u64) -> u64 {
    let c = 0;
    let i = 0;
    while i < n fuel 32 {
        if load8(w + i) == 255 {
            c = c + 1;
        }
        i = i + 1;
    }
    return c;
}

// set_admin(k, a) metered: P_err
fn t_set_admin(k: u64, a: u64) -> u64 {
    let p = tlh_nw() + 128;
    lr_set(p, k, 0, 0, 0);
    lr_set(p + 32, a, 0, 0, 0);
    tlh_m = 1;
    tlh_err = PcStatus.Ok;
    tlh_set_admin(p);
    tlh_pflush();
    tlh_m = 0;
    return tlh_err;
}

// set_lo(x) metered: P_err
fn t_set_lo(x: u64) -> u64 {
    let p = tlh_nw() + 128;
    lr_set(p, x, 0, 0, 0);
    tlh_m = 1;
    tlh_err = PcStatus.Ok;
    tlh_set_lo(p);
    tlh_pflush();
    tlh_m = 0;
    return tlh_err;
}

fn main() -> u64 {
    w_init();
    // before T4: the record's stray bytes stay (the struct store loads the
    // word first), unmetered and metered
    gas_tempo = Fork.T0;
    t_dirty(t_mw(3, 1), 11);
    tlh_do_create(1, 2, 7);
    t_want(1, t_ff(t_mw(3, 1), 11), 11);
    t_want(2, load8(t_mw(3, 1) + 31), 2);
    t_want(3, load8(t_mw(3, 1) + 30), 7);
    t_want(4, t_set_admin(1, 9), PcStatus.Ok);
    t_want(5, t_ff(t_mw(3, 1), 11), 11);
    t_want(6, load8(t_mw(3, 1) + 30), 9);
    // from T4: every write of the word's cells clears them
    gas_tempo = Fork.T4;
    t_dirty(t_mw(3, 2), 11);
    tlh_do_create(2, 3, 8);
    t_want(10, t_ff(t_mw(3, 2), 11), 0);
    t_want(11, load8(t_mw(3, 2) + 31), 3);
    t_want(12, load8(t_mw(3, 2) + 30), 8);
    t_dirty(t_mw(3, 2), 11);
    t_want(13, t_set_admin(2, 5), PcStatus.Ok);
    t_want(14, t_ff(t_mw(3, 2), 11), 0);
    t_want(15, load8(t_mw(3, 2) + 31), 3);
    t_want(16, load8(t_mw(3, 2) + 30), 5);
    // a kept pad stays from T4: lo's word is written field by field
    t_dirty(t_sw(4), 16);
    tlh_do_set_lo(4);
    t_want(20, t_ff(t_sw(4), 16), 16);
    t_want(21, load8(t_sw(4) + 31), 4);
    // a kept word's metered write is a field store (Packable::store): from
    // T4 it loads the word again (one np_sload), then stores it; before T4
    // the flush's np_group_load is that load. A whole word's write loads
    // nothing from T4.
    t_sl = 0;
    t_gl = 0;
    t_ss = 0;
    t_want(30, t_set_lo(5), PcStatus.Ok);
    t_count(31, 1, 1, 1);
    t_want(34, t_ff(t_sw(4), 16), 16);
    t_want(35, load8(t_sw(4) + 31), 5);
    t_want(36, t_set_admin(2, 6), PcStatus.Ok);
    t_count(37, 0, 1, 1);
    gas_tempo = Fork.T0;
    t_want(40, t_set_lo(6), PcStatus.Ok);
    t_count(41, 0, 1, 1);
    t_want(44, load8(t_sw(4) + 31), 6);
    exit(t_fail);
    return t_fail;
}
