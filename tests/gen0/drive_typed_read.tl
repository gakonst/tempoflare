// Compiled with gen0's actual output and stub.tl, never a model read.
// Expected bytes are seeded independently through the stub's full storage
// key. The caller's 20-byte result has sentinels on both sides.
var tr_out: [u8; 32];
var tr_key: [u8; 32];
var tr_word: [u8; 32];
var tr_id: [u8; 4];
var tr_asym_addr: [u8; 20];

fn tr_fill(p: u64, n: u64, v: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        store8(p + i, v);
        i = i + 1;
    }
    return 0;
}

// Stub hd_map pads a numeric key right, then marks the slot in byte 0.
// Deliberately do not call the generated slot helper to seed expectations.
fn tr_seed(id: u64, first: u64) -> u64 {
    let k = bufaddr(tr_key);
    hd_u64_32(k, id);
    store8(k, 128);
    let v = bufaddr(tr_word);
    tr_fill(v, 12, 0xee);              // reserved bytes must not leak
    let i = 0;
    while i < 20 fuel 20 {
        store8(v + 12 + i, first + i);
        i = i + 1;
    }
    hd_sstore(bufaddr(t_acct), k, v);
    return 0;
}

fn tr_check(what: u64, first: u64) -> u64 {
    let p = bufaddr(tr_out);
    let i = 0;
    while i < 32 fuel 32 {
        let want = 0xa5;
        if i >= 5 && i < 25 {
            want = first + i - 5;
        }
        t_want(what + i, load8(p + i), want);
        i = i + 1;
    }
    return 0;
}

fn tr_unchanged(what: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        t_want(what + i, load8(bufaddr(tr_out) + i), 0xa5);
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    w_init();
    let p = bufaddr(tr_out);
    tr_seed(0, 0x80);
    tr_seed(4294967295, 0x40);
    tr_seed(18446744073709551615, 0x20);
    tr_seed(305419896, 0x60);           // 0x12345678, not byte-symmetric
    let writes = t_hs;
    tr_fill(p, 32, 0xa5);
    t_want(1, tlrda_read_master(0, p + 5), PcStatus.Ok);
    tr_check(100, 0x80);              // all 160 bits, not load64
    t_count(2, 1, 0, 0);
    t_want(5, tlrda_m, 0);
    // Repeat after storage changes: exactly one fresh metered read.
    tr_seed(0, 0xa0);
    writes = t_hs;
    t_want(6, tlrda_read_master(0, p + 5), PcStatus.Ok);
    tr_check(200, 0xa0);
    t_count(7, 1, 0, 0);
    // A caller converts the address's first four bytes as a number; the
    // entry itself never accepts a pointer or an ABI-left-aligned word.
    tr_fill(bufaddr(tr_id), 4, 255);
    let id = load8(bufaddr(tr_id));
    id = (id << 8) | load8(bufaddr(tr_id) + 1);
    id = (id << 8) | load8(bufaddr(tr_id) + 2);
    id = (id << 8) | load8(bufaddr(tr_id) + 3);
    t_want(10, tlrda_read_master(id, p + 5), PcStatus.Ok);
    tr_check(300, 0x40);
    t_count(11, 1, 0, 0);
    t_want(14, tlrda_read_master(18446744073709551615, p + 5), PcStatus.Ok);
    tr_check(400, 0x20);
    t_count(15, 1, 0, 0);
    // Independently seeded asymmetric numeric key: reversing its bytes
    // must not reach this distinct full-width master.
    tr_fill(p, 32, 0xa5);
    t_want(36, tlrda_read_master(305419896, p + 5), PcStatus.Ok);
    tr_check(800, 0x60);
    t_count(37, 1, 0, 0);
    t_want(40, tlrda_m, 0);
    // The same id from an actual 20-byte virtual address's first four
    // bytes, not an ABI word or a pointer passed as the numeric key.
    tr_fill(bufaddr(tr_asym_addr), 20, 0xfd);
    store8(bufaddr(tr_asym_addr), 0x12);
    store8(bufaddr(tr_asym_addr) + 1, 0x34);
    store8(bufaddr(tr_asym_addr) + 2, 0x56);
    store8(bufaddr(tr_asym_addr) + 3, 0x78);
    id = load8(bufaddr(tr_asym_addr));
    id = (id << 8) | load8(bufaddr(tr_asym_addr) + 1);
    id = (id << 8) | load8(bufaddr(tr_asym_addr) + 2);
    id = (id << 8) | load8(bufaddr(tr_asym_addr) + 3);
    t_want(41, id, 305419896);
    tr_fill(p, 32, 0xa5);
    t_want(42, tlrda_read_master(id, p + 5), PcStatus.Ok);
    tr_check(900, 0x60);
    t_count(43, 1, 0, 0);
    t_want(46, tlrda_m, 0);
    // Unregistered: exactly 20 zero bytes, not a revert or stale address.
    t_want(18, tlrda_read_master(7, p + 5), PcStatus.Ok);
    let j = 0;
    while j < 20 fuel 20 {
        t_want(500 + j, load8(p + 5 + j), 0);
        j = j + 1;
    }
    t_want(19, load8(p + 4), 0xa5);
    t_want(20, load8(p + 25), 0xa5);
    t_count(21, 1, 0, 0);
    // Stub error 77 is propagated exactly (rather than hard-coded OOG).
    // No output byte is changed, even after a previous successful read.
    tr_fill(p, 32, 0xa5);
    t_sl_fail = 1;
    t_want(24, tlrda_read_master(0, p + 5), T_IO_ERROR);
    tr_unchanged(600);
    t_want(25, tlrda_err, T_IO_ERROR);
    t_want(26, tlrda_m, 0);
    t_count(27, 1, 0, 0);
    t_sl_fail = 0;
    t_want(30, tlrda_read_master(0, p + 5), PcStatus.Ok);
    tr_check(700, 0xa0);
    t_count(31, 1, 0, 0);
    t_want(34, t_hs, writes);        // no unmetered write either
    t_want(35, tlrda_err, PcStatus.Ok);    // error state resets between calls
    exit(t_fail);
    return t_fail;
}
