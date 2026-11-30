// TIP-1108 config commitments in the full node state (node/state_full.tl
// over tl-store's state.tl): the commitment is part of the account record,
// its leaf (incremental root and state_root_full), the journal and the
// voter overlays (a switch between candidates restores it both ways).
// Roots are checked against alloy-trie 0.9.9's (account-ext) for the same
// accounts as drivers/node_state_cc.tl: parent P (A: nonce 1, balance 100,
// code 0xef, commitment 0x11..11, slot 1 = 5; B: balance 50; C: nonce 2,
// balance 10, code 0xef, commitment 0x22..22, slot 3 = 9), F1 (A balance
// 70, B registered with 0x33..33, C destroyed) and PMUT (A's commitment's
// last byte flipped). Build (tests/node/state_full/run.sh): as
// drivers/node_state_full.tl. Prints a summary line; exits 1 on any failure.

// The node/iface.tl seam's results (a state backend, the precompile
// dispatch): node/iface.tl declares them, and a program that links a
// stub in its place declares the same enum.
enum IfRes {
    Ok,
    Unavailable,
    Invalid,
    NotPrecompile,
}
var if_nonce: u64;
var if_rec: u64;          // node/iface.tl's, which store/state.tl writes
var if_code: u64;
var if_shint: u64;
var if_code_len: u64;

var cf_n: u64;
var cf_bad: u64;
var cf_ab: [u8; 320];      // 20 per account, 16 accounts
var cf_w: [u8; 512];       // 32-byte scratch words
var cf_ef: [u8; 32];
var cf_ech: [u8; 32];
var cf_h: [u8; 160];       // 32 per commitment
var cf_got: [u8; 32];
var cf_gold: [u8; 128];    // 32 per gold root
var cf_dig: [u8; 128];     // 32 per overlay digest
var cf_one: [u8; 8];
var cf_t: [u8; 512];

const FA = 0;
const FB = 1;
const FC = 2;

var cf_gold_hex: [u8; 260] = "9957089e90c108bda27dfa27c4a966ac59486569303ce3396979896068d707b7f5a59b2c5bc34abb33c44a146b338e147e203a03981f9e6e1f8313035c094a39edb243b8476515c95f18d7d54d8c7cf5e783366b0366af93ab545d97c1a2231f2a4a12356a6fe3856164ce099ee447aa48fa47b2400e40321cc4e639fd1c20a8";

@pre(k < 16) @span(return, 20) fn cf_a(k: u64) -> u64 {
    return bufaddr(cf_ab) + 20 * k;
}

@pre(k < 5) @span(return, 32) fn cf_hh(k: u64) -> u64 {
    return bufaddr(cf_h) + 32 * k;
}

@pre(k < 4) @span(return, 32) fn cf_g(k: u64) -> u64 {
    return bufaddr(cf_gold) + 32 * k;
}

@pre(k < 4) @span(return, 32) fn cf_d(k: u64) -> u64 {
    return bufaddr(cf_dig) + 32 * k;
}

@pre(k < 16) @span(return, 32) fn cf_word(k: u64, v: u64) -> u64 {
    let p = bufaddr(cf_w) + 32 * k;
    let i = 0;
    while i < 32 fuel 32 {
        store8(p + i, 0);
        i = i + 1;
    }
    let j = 0;
    while j < 8 fuel 8 {
        store8(p + 31 - j, (v >> (8 * j)) & 255);
        j = j + 1;
    }
    return p;
}

fn ck(id: u64, got: u64, want: u64) -> u64 {
    cf_n = wadd(cf_n, 1);
    if got != want {
        cf_bad = wadd(cf_bad, 1);
        put('f'); put('a'); put('i'); put('l'); put(' ');
        put_num(id);
        put(' '); put('g'); put('o'); put('t'); put(' ');
        put_num(got);
        put(' '); put('w'); put('a'); put('n'); put('t'); put(' ');
        put_num(want);
        put('\n');
        flush();
    }
    return 0;
}

// Discards the open block as ovl_drop(0) does (its writes undone, the
// state left at its parent), without passing 0 for a digest.
fn ovl_drop_open() -> u64 {
    if st_in_block == 1 {
        state_abort();
    }
    return 0;
}

fn ck_cc(id: u64, k: u64, j: u64) -> u64 {
    ck(id, state_config_commitment(cf_a(k), bufaddr(cf_got)), IfRes.Ok);
    ck(id + 1, st_eq(bufaddr(cf_got), cf_hh(j), 32), 1);
    return 0;
}

// Incremental root and state_root_full both equal gold root g.
fn ck_root(id: u64, g: u64) -> u64 {
    ck(id, state_root(bufaddr(cf_got)), IfRes.Ok);
    ck(id + 1, st_eq(bufaddr(cf_got), cf_g(g), 32), 1);
    ck(id + 2, state_root_full(bufaddr(cf_got)), IfRes.Ok);
    ck(id + 3, st_eq(bufaddr(cf_got), cf_g(g), 32), 1);
    return 0;
}

fn cf_blocks() -> u64 {
    ovl_head(cf_d(0));
    ck(1, ovl_open(cf_d(0)), IfRes.Ok);
    // the empty state's root as the parent (0 would skip the check)
    state_root(bufaddr(cf_got));
    ck(2, state_begin_block(1, bufaddr(cf_got)), IfRes.Ok);
    state_set_account(cf_a(FA), 1, cf_word(0, 100), bufaddr(cf_ech));
    state_set_code(cf_a(FA), bufaddr(cf_one), 1);
    state_sstore(cf_a(FA), cf_word(1, 1), cf_word(2, 5));
    ck(3, state_set_config_commitment(cf_a(FA), cf_hh(1)), IfRes.Ok);
    state_set_account(cf_a(FB), 0, cf_word(0, 50), bufaddr(cf_ech));
    state_set_account(cf_a(FC), 2, cf_word(0, 10), bufaddr(cf_ech));
    state_set_code(cf_a(FC), bufaddr(cf_one), 1);
    state_sstore(cf_a(FC), cf_word(1, 3), cf_word(2, 9));
    state_set_config_commitment(cf_a(FC), cf_hh(2));
    ck_cc(4, FA, 1);
    ck_cc(6, FB, 0);
    ck_cc(8, FC, 2);
    ck_root(10, 0);
    ck(14, ovl_seal(cf_d(1)), IfRes.Ok);
    ck(15, ovl_commit(cf_d(1)), IfRes.Ok);

    // candidate 2 on P: F1
    ck(20, ovl_open(cf_d(1)), IfRes.Ok);
    ck(21, state_begin_block(2, cf_g(0)), IfRes.Ok);
    state_set_account(cf_a(FA), 1, cf_word(0, 70), bufaddr(cf_ef));
    ck_cc(22, FA, 1);                            // an account write keeps it
    state_set_code(cf_a(FB), bufaddr(cf_one), 1);
    state_set_config_commitment(cf_a(FB), cf_hh(3));
    let cp = state_checkpoint();
    state_destroy(cf_a(FC));
    ck_cc(24, FC, 0);
    state_revert(cp);
    ck_cc(26, FC, 2);
    state_destroy(cf_a(FC));
    ck_cc(28, FB, 3);
    ck_root(30, 3);
    ck(34, ovl_seal(cf_d(2)), IfRes.Ok);

    // candidate 3 on P: the commitments come back, then PMUT
    ck(40, ovl_open(cf_d(1)), IfRes.Ok);
    ck(41, state_begin_block(2, cf_g(0)), IfRes.Ok);
    ck_cc(42, FA, 1);
    ck_cc(44, FB, 0);
    ck_cc(46, FC, 2);
    let cp2 = state_checkpoint();
    state_set_config_commitment(cf_a(FA), cf_hh(4));
    ck_root(48, 2);
    state_revert(cp2);
    ck_root(52, 0);
    state_set_config_commitment(cf_a(FA), cf_hh(4));
    ck(56, ovl_seal(cf_d(3)), IfRes.Ok);

    // back on candidate 2, then 3
    ck(60, ovl_open(cf_d(2)), IfRes.Ok);
    ck(61, state_begin_block(3, cf_g(3)), IfRes.Ok);
    ck_cc(62, FA, 1);
    ck_cc(64, FB, 3);
    ck_cc(66, FC, 0);
    ck_root(68, 3);
    ck(72, ovl_open(cf_d(3)), IfRes.Ok);
    ck(73, state_begin_block(3, cf_g(2)), IfRes.Ok);
    ck_cc(74, FA, 4);
    ck_cc(76, FB, 0);
    ck_root(78, 2);
    ovl_drop_open();
    return 0;
}

fn main() -> u64 {
    let t = bufaddr(cf_t);
    let k = 0;
    while k < 16 fuel 16 {
        let i = 0;
        while i < 20 fuel 20 {
            store8(cf_a(k) + i, (0x10 * (k + 1) + i % 16) & 255);
            i = i + 1;
        }
        k = k + 1;
    }
    let i = 0;
    while i < 32 fuel 32 {
        store8(cf_hh(0) + i, 0);
        store8(cf_hh(1) + i, 0x11);
        store8(cf_hh(2) + i, 0x22);
        store8(cf_hh(3) + i, 0x33);
        store8(cf_hh(4) + i, 0x11);
        store8(cf_d(0) + i, 0xd0);
        store8(cf_d(1) + i, 0xd1);
        store8(cf_d(2) + i, 0xd2);
        store8(cf_d(3) + i, 0xd3);
        i = i + 1;
    }
    store8(cf_hh(4) + 31, 0x10);
    i = 0;
    while i < 256 fuel 256 {
        store8(t + i, cf_gold_hex[i]);
        i = i + 1;
    }
    hex_decode(t, 256, bufaddr(cf_gold), 128);
    store8(bufaddr(cf_one), 0xef);
    st_init();
    st_keccak256(bufaddr(cf_one), 1, bufaddr(cf_ef));
    st_keccak256(bufaddr(cf_one), 0, bufaddr(cf_ech));
    cf_blocks();
    put_str_cf();
    put_num(cf_n);
    put(' ');
    put('f'); put('a'); put('i'); put('l'); put('e'); put('d'); put('=');
    put_num(cf_bad);
    put('\n');
    flush();
    if cf_bad != 0 {
        exit(1);
    }
    return 0;
}

var cf_txt: [u8; 40] = "config_commitment full checks=";

@total fn put_str_cf() -> u64 {
    let i = 0;
    while i < 30 fuel 40 {
        put(cf_txt[i]);
        i = i + 1;
    }
    return 0;
}
