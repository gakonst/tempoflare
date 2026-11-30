// gen0 unit test driver (tests/gen0/run.sh): runs tests/gen0/packed.tl's
// module (prefix tlp) over a stub node, a storage of 8 words of account
// t_acct, its metered calls counted (stub.tl).

// the word at slot k (a scalar's), byte i
fn t_byte(k: u64, i: u64) -> u64 {
    let s = arena_alloc(32);
    hd_u64_32(s, k);
    return load8(bufaddr(t_vals) + 32 * t_ent(s) + i);
}

// the word at key a (a map's), byte i
fn t_mbyte(s: u64, a: u64, i: u64) -> u64 {
    let k = arena_alloc(32);
    hd_zero(k, 32);
    store8(k + 31, a);
    store8(k, 128 + s);
    return load8(bufaddr(t_vals) + 32 * t_ent(k) + i);
}

fn main() -> u64 {
    w_init();
    // unmetered: each write reads and stores the word through, keeping the
    // other field
    tlp_do_set(5, 7);
    t_want(1, t_byte(3, 31), 5);
    t_want(2, t_byte(3, 23), 7);
    t_want(3, t_hs, 2);
    tlp_do_bump();
    t_want(4, t_byte(3, 31), 6);
    t_want(5, t_byte(3, 23), 7);
    // metered read-modify-write: one sload, then the struct write's group
    // load and one sstore at the end
    let a = tlp_nw() + 128;
    tlp_m = 1;
    tlp_err = PcStatus.Ok;
    tlp_bump(a);
    t_count(10, 1, 0, 0);
    tlp_pflush();
    tlp_m = 0;
    t_count(20, 0, 1, 1);
    t_want(6, t_byte(3, 31), 7);
    t_want(7, t_byte(3, 23), 7);
    // metered write only: no sload, one store of both fields
    lr_set(a, 9, 0, 0, 0);
    lr_set(a + 32, 11, 0, 0, 0);
    tlp_m = 1;
    tlp_set(a);
    t_count(30, 0, 0, 0);
    tlp_pflush();
    tlp_m = 0;
    t_count(40, 0, 1, 1);
    t_want(8, t_byte(3, 31), 9);
    t_want(9, t_byte(3, 23), 11);
    // two words: the first flushes when the second is reached
    hd_zero(a, 64);
    store8(a, 1);
    store8(a + 32, 2);
    tlp_m = 1;
    tlp_mark(a);
    t_count(50, 0, 1, 1);
    tlp_pflush();
    tlp_m = 0;
    t_count(60, 0, 1, 1);
    t_want(10, t_mbyte(4, 1, 30), 1);
    t_want(11, t_mbyte(4, 2, 30), 2);
    exit(t_fail);
    return t_fail;
}
