// state_destroy / state_exists / state_has_storage check (node2 state).
// Builds a parent state (a sparse-trie witness built here and fed into
// witness.tl's node table), then in one block: destroys accounts with storage,
// refunds / rewrites them, reverts destroys at checkpoints, and checks every
// read (no resurrection of parent storage) and the state root against an
// independent root from tl-store's batch MPT (store/state_root.tl, its own
// keccak) over the expected final account set. Build (tests/node/state/run.sh):
//   rt.tl node/hex.tl node/rlp.tl <crypto> store/{keccak,rlp,mpt,state_root}.tl
//   node/iface.tl node/witness.tl node/state_store.tl node/state_api.tl this file
// Prints "fail <id> got <v> want <w>" per failed check and a summary line;
// exits 1 on any failure.

var sd_n: u64;
var sd_bad: u64;
const SD_AB = 320;
const SD_W = 512;
const SD_BUF = 8192;
var sd_ab: [u8; SD_AB];   // 20 per test account, 16 accounts
var sd_w: [u8; SD_W];     // 32-byte scratch words
var sd_ch: [u8; 32];      // keccak of the test code
var sd_ech: [u8; 32];     // keccak("")
var sd_code: [u8; 8];
var sd_buf: [u8; SD_BUF];
var sd_key: [u8; 64];
var sd_root: [u8; 32];    // parent root
var sd_exp: [u8; 32];
var sd_got: [u8; 32];
var sd_bal: [u8; 32];
var sd_cht: [u8; 32];

const SA = 0;
const SB = 1;
const SC = 2;
const SD = 3;
const SE = 4;
const SF = 5;
const SG = 6;
const SH = 7;

@span(return, 20) @pre(k < 16) fn sd_a(k: u64) -> u64 {
    return mem_sl(bufaddr(sd_ab), SD_AB, 20 * k, 20);
}

// Scratch word k (32 bytes).
@span(return, 32) @pre(k < 16) fn sd_wp(k: u64) -> u64 {
    return mem_sl(bufaddr(sd_w), SD_W, 32 * k, 32);
}

// The 32-byte big-endian word v at slot k of the scratch words.
@span(return, 32) @pre(k < 16) fn sd_word(k: u64, v: u64) -> u64 {
    let p = sd_wp(k);
    let i = 0;
    while i < 32 fuel 32 {
        mem_st8(p, 32, i, 0);
        i = i + 1;
    }
    let j = 0;
    while j < 8 fuel 8 {
        mem_st8(p, 32, 31 - j, (v >> (8 * j)) & 255);
        j = j + 1;
    }
    return p;
}

@span(p, 32) fn sd_val(p: u64) -> u64 {
    let v = 0;
    let j = 24;
    while j < 32 fuel 8 {
        v = (v << 8) | mem_ld8(p, 32, j);
        j = j + 1;
    }
    return v;
}

fn ck(id: u64, got: u64, want: u64) -> u64 {
    sd_n = wadd(sd_n, 1);
    if got != want {
        sd_bad = wadd(sd_bad, 1);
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

@pre(k < 16) fn sload(k: u64, slot: u64) -> u64 {
    let o = sd_wp(15);
    state_sload(sd_a(k), sd_word(14, slot), o);
    return sd_val(o);
}

@pre(k < 16) fn sstore(k: u64, slot: u64, v: u64) -> u64 {
    sd_word(13, v);
    return state_sstore(sd_a(k), sd_word(14, slot), sd_wp(13));
}

// Checks account k reads nonce / balance and (code 1: the test code, 0:
// none) code hash.
@pre(k < 16) fn ck_acct(id: u64, k: u64, nonce: u64, bal: u64, code: u64) -> u64 {
    state_account(sd_a(k), bufaddr(sd_bal), bufaddr(sd_cht));
    ck(id, if_nonce, nonce);
    ck(wadd(id, 1), sd_val(bufaddr(sd_bal)), bal);
    if code == 1 {
        ck(wadd(id, 2), mem_eq(bufaddr(sd_cht), bufaddr(sd_ch), 32), 1);
    } else {
        ck(wadd(id, 2), mem_eq(bufaddr(sd_cht), bufaddr(sd_ech), 32), 1);
    }
    return 0;
}

@pre(k < 16) fn set_acct(k: u64, nonce: u64, bal: u64) -> u64 {
    sd_word(12, bal);
    return state_set_account(sd_a(k), nonce, sd_wp(12), bufaddr(sd_ech));
}

// ---- parent state (witness mode: a trie dumped into the witness table) ----

// Adds every node of trie id to the witness table (d: the depth budget).
@rec(WT_REC) fn sd_dump(d: u64, id: u64) -> u64 {
    if id >= WT_MAXN || d == 0 {
        exit(90);
        return 0;
    }
    let k = WtKind(wn_kind[id]);
    if k != WtKind.Leaf && k != WtKind.Ext && k != WtKind.Branch {
        return 0;
    }
    let n = wt_enc(id, bufaddr(sd_buf));
    wt_add(bufaddr(sd_buf), n);
    if k == WtKind.Ext {
        sd_dump(d - 1, wn_c[id]);
    } else if k == WtKind.Branch {
        let ch = wt_mem(wn_a[id], 128);
        let j = 0;
        while j < 16 fuel 16 {
            sd_dump(d - 1, wt_chld(ch, j));
            j = j + 1;
        }
    }
    return 0;
}

var sd_atrie: u64;
var sd_strie: u64;

fn sd_slot(slot: u64, v: u64) -> u64 {
    wt_hkey(sd_word(10, slot), 32, bufaddr(sd_key));
    let n = rlp_put_uint_be_s(bufaddr(sd_buf), SD_BUF, 0, sd_word(11, v), 32);
    sd_strie = wt_put(sd_strie, bufaddr(sd_key), 64, 0, bufaddr(sd_buf), n);
    return 0;
}

// Ends account k's storage (sd_slot calls since sd_strie = 0) and puts its leaf.
@pre(k < 16) fn sd_leaf(k: u64, nonce: u64, bal: u64, code: u64) -> u64 {
    let sroot = sd_wp(9);
    wt_root(sd_strie, sroot);
    sd_dump(WT_REC, sd_strie);
    let pay = mem_sl(bufaddr(sd_buf), SD_BUF, 2048, 1024);
    let o = 0;
    o = wadd(o, rlp_put_uint_be_s(pay, 1024, o, sd_word(10, nonce), 32));
    o = wadd(o, rlp_put_uint_be_s(pay, 1024, o, sd_word(11, bal), 32));
    o = wadd(o, rlp_put_bytes_s(pay, 1024, o, sroot, 32));
    if code == 1 {
        o = wadd(o, rlp_put_bytes_s(pay, 1024, o, bufaddr(sd_ch), 32));
    } else {
        o = wadd(o, rlp_put_bytes_s(pay, 1024, o, bufaddr(sd_ech), 32));
    }
    if o > 1024 {
        exit(90);
        return 0;
    }
    let vn = wadd(rlp_hlen(o), o);
    let v = mem_sl(bufaddr(sd_buf), SD_BUF, 3072, vn);
    let l = mpt_wrap_s(v, vn, 0, pay, o);
    wt_hkey(sd_a(k), 20, bufaddr(sd_key));
    sd_atrie = wt_put(sd_atrie, bufaddr(sd_key), 64, 0, v, l);
    sd_strie = 0;
    return 0;
}

// The parent (both modes): sd_pre_acct(k, nonce, balance, code?), then
// sd_pre_slot for its slots, then sd_pre_end (the prestate table takes the
// account line first; the witness trie needs the storage root first).
var sd_pk: u64;
var sd_pn: u64;
var sd_pb: u64;
var sd_pc: u64;

@pre(k < 16) fn sd_pre_acct(k: u64, nonce: u64, bal: u64, code: u64) -> u64 {
    sd_pk = k;
    sd_pn = nonce;
    sd_pb = bal;
    sd_pc = code;
    sd_strie = 0;
    return 0;
}

fn sd_pre_slot(slot: u64, v: u64) -> u64 {
    return sd_slot(slot, v);
}

fn sd_pre_end() -> u64 {
    if sd_pk >= 16 {
        exit(90);
        return 0;
    }
    sd_leaf(sd_pk, sd_pn, sd_pb, sd_pc);
    return 0;
}

fn sd_parent() -> u64 {
    sd_strie = 0;
    sd_atrie = 0;
    sd_pre_acct(SA, 1, 100, 1);
    sd_pre_slot(1, 5);
    sd_pre_slot(2, 7);
    sd_pre_end();
    sd_pre_acct(SB, 0, 50, 0);
    sd_pre_end();
    sd_pre_acct(SC, 1, 10, 0);
    sd_pre_slot(3, 9);
    sd_pre_end();
    sd_pre_acct(SD, 0, 0, 0);
    sd_pre_end();
    sd_pre_acct(SF, 2, 1, 0);
    sd_pre_slot(5, 6);
    sd_pre_end();
    sd_pre_acct(SG, 0, 5, 0);
    sd_pre_slot(7, 7);
    sd_pre_end();
    sd_pre_acct(SH, 0, 3, 0);
    sd_pre_slot(9, 9);
    sd_pre_end();
    wt_root(sd_atrie, bufaddr(sd_root));
    sd_dump(WT_REC, sd_atrie);
    return 0;
}

// The same parent through tl-store's batch builder (independent keccak / MPT).
@span(out32, 32) fn sd_exp_parent(out32: u64) -> u64 {
    sr_begin();
    sr_account(sd_a(SA), 1, sd_word(0, 100), bufaddr(sd_ch));
    sr_slot(sd_word(1, 1), sd_word(2, 5));
    sr_slot(sd_word(1, 2), sd_word(2, 7));
    sr_account(sd_a(SB), 0, sd_word(0, 50), bufaddr(sd_ech));
    sr_account(sd_a(SC), 1, sd_word(0, 10), bufaddr(sd_ech));
    sr_slot(sd_word(1, 3), sd_word(2, 9));
    sr_account(sd_a(SD), 0, sd_word(0, 0), bufaddr(sd_ech));
    sr_account(sd_a(SF), 2, sd_word(0, 1), bufaddr(sd_ech));
    sr_slot(sd_word(1, 5), sd_word(2, 6));
    sr_account(sd_a(SG), 0, sd_word(0, 5), bufaddr(sd_ech));
    sr_slot(sd_word(1, 7), sd_word(2, 7));
    sr_account(sd_a(SH), 0, sd_word(0, 3), bufaddr(sd_ech));
    sr_slot(sd_word(1, 9), sd_word(2, 9));
    sr_root(out32);
    return 0;
}

// Expected state after the block: A recreated (balance 30, slot 4 = 11),
// B, D destroyed, C slot 3 cleared, F untouched, G refunded (balance 40,
// no storage), H recreated by a slot write alone (slot 10 = 2).
@span(out32, 32) fn sd_exp_final(out32: u64) -> u64 {
    sr_begin();
    sr_account(sd_a(SA), 0, sd_word(0, 30), bufaddr(sd_ech));
    sr_slot(sd_word(1, 4), sd_word(2, 11));
    sr_account(sd_a(SC), 1, sd_word(0, 10), bufaddr(sd_ech));
    sr_account(sd_a(SF), 2, sd_word(0, 1), bufaddr(sd_ech));
    sr_slot(sd_word(1, 5), sd_word(2, 6));
    sr_account(sd_a(SG), 0, sd_word(0, 40), bufaddr(sd_ech));
    sr_account(sd_a(SH), 0, sd_word(0, 0), bufaddr(sd_ech));
    sr_slot(sd_word(1, 10), sd_word(2, 2));
    sr_root(out32);
    return 0;
}

fn sd_block() -> u64 {
    // parent reads
    ck(100, sload(SA, 1), 5);
    ck(101, state_exists(sd_a(SA)), 1);
    ck(102, state_has_storage(sd_a(SA)), 1);
    ck(103, state_has_storage(sd_a(SB)), 0);
    ck(104, state_exists(sd_a(SE)), 0);
    ck(105, state_exists(sd_a(SB)), 1);
    ck(106, state_exists(sd_a(SD)), 1);   // existing empty account
    ck(107, state_has_storage(sd_a(SF)), 1);
    ck(108, state_has_storage(sd_a(SE)), 0);
    ck_acct(110, SA, 1, 100, 1);

    // destroy C inside a checkpoint, recreate it, revert
    let cp0 = state_checkpoint();
    ck(120, state_destroy(sd_a(SC)), IfRes.Ok);
    ck_acct(121, SC, 0, 0, 0);
    ck(124, sload(SC, 3), 0);
    ck(125, state_exists(sd_a(SC)), 0);
    ck(126, state_has_storage(sd_a(SC)), 0);
    sstore(SC, 8, 1);
    ck(127, state_exists(sd_a(SC)), 1);
    ck(128, state_has_storage(sd_a(SC)), 1);
    ck(129, sload(SC, 3), 0);
    state_revert(cp0);
    ck_acct(130, SC, 1, 10, 0);
    ck(133, sload(SC, 3), 9);
    ck(134, sload(SC, 8), 0);
    ck(135, state_exists(sd_a(SC)), 1);
    ck(136, state_has_storage(sd_a(SC)), 1);

    // destroy A (slot 2 never read before: must not come back from the parent)
    state_destroy(sd_a(SA));
    ck_acct(140, SA, 0, 0, 0);
    ck(143, sload(SA, 1), 0);
    ck(144, sload(SA, 2), 0);
    ck(145, state_has_storage(sd_a(SA)), 0);
    ck(146, state_exists(sd_a(SA)), 0);
    state_commit();    // a later tx refunds it
    set_acct(SA, 0, 30);
    sstore(SA, 4, 11);
    ck(150, sload(SA, 4), 11);
    ck(151, sload(SA, 1), 0);
    ck(152, sload(SA, 2), 0);
    ck(153, state_has_storage(sd_a(SA)), 1);
    ck(154, state_exists(sd_a(SA)), 1);
    let cp2 = state_checkpoint();
    state_destroy(sd_a(SA));
    ck(155, sload(SA, 4), 0);
    state_revert(cp2);
    ck_acct(160, SA, 0, 30, 0);
    ck(163, sload(SA, 4), 11);
    ck(164, sload(SA, 1), 0);
    ck(165, state_exists(sd_a(SA)), 1);

    // C's only slot cleared: storage empty (parent root with block writes)
    sstore(SC, 3, 0);
    ck(170, state_has_storage(sd_a(SC)), 0);
    ck(171, state_exists(sd_a(SC)), 1);

    // B, D (existing empty), E (absent) destroyed
    state_destroy(sd_a(SB));
    state_destroy(sd_a(SD));
    state_destroy(sd_a(SE));
    ck(180, state_exists(sd_a(SB)), 0);
    ck(181, state_exists(sd_a(SD)), 0);
    ck(182, state_exists(sd_a(SE)), 0);
    ck_acct(183, SB, 0, 0, 0);

    // G refunded by an account write alone; H recreated by a slot write alone
    state_destroy(sd_a(SG));
    set_acct(SG, 0, 40);
    ck(190, sload(SG, 7), 0);
    ck(191, state_has_storage(sd_a(SG)), 0);
    state_destroy(sd_a(SH));
    sstore(SH, 10, 2);
    ck(192, sload(SH, 9), 0);
    ck(193, state_has_storage(sd_a(SH)), 1);
    ck(194, state_exists(sd_a(SH)), 1);
    ck_acct(195, SH, 0, 0, 0);
    return 0;
}

var sd_txt: [u8; 96] = "state_destroy |vec|witness| checks=| failed=| root=|match|bad|skip|";

// Word k of sd_txt: 0 header, 1 vec, 2 witness, 3 checks, 4 failed, 5 root,
// 6 match, 7 bad, 8 skip.
fn sd_say(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 96 fuel 96 {
        if sd_txt[i] == '|' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 96 && sd_txt[i] != '|' fuel 96 {
        put(sd_txt[i]);
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    sr_init();                   // tl-store allocations (explicit init)
    let k = 0;
    while k < 16 fuel 16 {
        let i = 0;
        while i < 20 fuel 20 {
            sd_ab[20 * k + i] = (0x10 * (k + 1) + i % 16) & 255;
            i = i + 1;
        }
        k = k + 1;
    }
    sd_code[0] = 0x60;
    sd_code[1] = 0x01;
    sd_code[2] = 0x00;
    keccak256(bufaddr(sd_code), 3, bufaddr(sd_ch));
    keccak256(bufaddr(sd_code), 0, bufaddr(sd_ech));
    prestate_reset();
    wt_init();
    sd_parent();
    sd_exp_parent(bufaddr(sd_exp));
    ck(1, mem_eq(bufaddr(sd_root), bufaddr(sd_exp), 32), 1);
    state_begin_block(2, bufaddr(sd_root));
    sd_block();
    let r = state_root(bufaddr(sd_got));
    let rs = 0;    // 0 skipped, 1 match, 2 mismatch
    ck(200, r, IfRes.Ok);
    sd_exp_final(bufaddr(sd_exp));
    rs = 2;
    if mem_eq(bufaddr(sd_got), bufaddr(sd_exp), 32) == 1 {
        rs = 1;
    }
    ck(201, rs, 1);
    // a destroy reverted to the block start leaves the parent root
    state_abort();
    prestate_reset();   // a new block: fresh table over the same witness
    state_begin_block(3, bufaddr(sd_root));
    let cp = state_checkpoint();
    state_destroy(sd_a(SA));
    state_destroy(sd_a(SF));
    state_revert(cp);
    ck(210, sload(SA, 2), 7);
    ck(211, state_has_storage(sd_a(SF)), 1);
    state_root(bufaddr(sd_got));
    ck(212, mem_eq(bufaddr(sd_got), bufaddr(sd_root), 32), 1);
    sd_say(0);
    sd_say(2);
    sd_say(3);
    put_num(sd_n);
    sd_say(4);
    put_num(sd_bad);
    sd_say(5);
    if rs == 1 {
        sd_say(6);
    } else if rs == 2 {
        sd_say(7);
    } else {
        sd_say(8);
    }
    put('\n');
    flush();
    if sd_bad > 0 {
        exit(1);
    }
    return 0;
}
