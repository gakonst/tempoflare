// TIP-1108 config commitments in the node state (node/iface.tl
// state_config_commitment): account leaves carrying Tempo's extension item
// (alloy-trie account-ext: rlp([nonce, balance, storage_root, code_hash,
// 0x00 || h])): node/state_store.tl over a witness built here from
// hand-encoded leaves. The roots are checked against
// constants alloy-trie 0.9.9 (account-ext) computed for the same accounts
// (cc_gold), and against tl-store's batch builder (store/state_root.tl
// with sr_account_ext). Build (tests/node/state/run.sh):
//   rt.tl node/hex.tl rlp.tl node/rlp.tl <crypto> store/{mpt,state_root}.tl
//   node/iface.tl node/witness.tl node/state_store.tl node/state_api.tl this file
// Prints "fail <id> got <v> want <w>" per failed check and a summary line;
// exits 1 on any failure.
//
// Parent P: A (nonce 1, balance 100, code 0xef, commitment 0x11..11, slot
// 1 = 5), B (nonce 0, balance 50, no code, no commitment), C (nonce 2,
// balance 10, code 0xef, commitment 0x22..22, slot 3 = 9). Block F1: A's
// balance 70, B registered (code 0xef, commitment 0x33..33), C destroyed.
// PMUT: P with A's commitment's last byte flipped; PNOX: P without
// extensions.

var cc_n: u64;
var cc_bad: u64;
const CC_AB = 320;
const CC_W = 512;
const CC_BUF = 8192;
const CC_E = 4096;        // the extension bytes in cc_buf
var cc_ab: [u8; CC_AB];   // 20 per account, 16 accounts
var cc_w: [u8; CC_W];     // 32-byte scratch words
var cc_ef: [u8; 32];      // keccak([0xef])
var cc_ech: [u8; 32];     // keccak("")
var cc_h: [u8; 160];      // 32 per commitment: 0 zero, 1 0x11.., 2 0x22.., 3 0x33.., 4 0x11.. with the last byte ^ 1
var cc_buf: [u8; CC_BUF];
var cc_key: [u8; 64];
var cc_got: [u8; 32];
var cc_exp: [u8; 32];
var cc_gold_b: [u8; 128]; // 32 per gold root: 0 P, 1 PNOX, 2 PMUT, 3 F1
var cc_root_p: [u8; 32];  // the witness parent P
var cc_root_m: [u8; 32];  // the witness parent with the malformed leaves
var cc_atrie: u64;
var cc_strie: u64;
var cc_one: [u8; 8];      // the 1-byte code 0xef

const CA = 0;
const CB = 1;
const CC = 2;
const CE = 3;          // never in the state
const CM = 4;          // malformed leaves: CM + 0 .. CM + 7

// Roots alloy-trie 0.9.9 (features account-ext, ethereum) computes for P,
// PNOX, PMUT and F1 (state_root_unhashed over TrieAccount::with_extension).
var cc_gold: [u8; 260] = "9957089e90c108bda27dfa27c4a966ac59486569303ce3396979896068d707b7f5a59b2c5bc34abb33c44a146b338e147e203a03981f9e6e1f8313035c094a39edb243b8476515c95f18d7d54d8c7cf5e783366b0366af93ab545d97c1a2231f2a4a12356a6fe3856164ce099ee447aa48fa47b2400e40321cc4e639fd1c20a8";

@span(return, 20) @pre(k < 16) fn cc_a(k: u64) -> u64 {
    return mem_sl(bufaddr(cc_ab), CC_AB, 20 * k, 20);
}

@span(return, 32) @pre(k < 5) fn cc_hh(k: u64) -> u64 {
    return mem_sl(bufaddr(cc_h), 160, 32 * k, 32);
}

@span(return, 32) @pre(k < 4) fn cc_g(k: u64) -> u64 {
    return mem_sl(bufaddr(cc_gold_b), 128, 32 * k, 32);
}

// Scratch word k (32 bytes).
@span(return, 32) @pre(k < 16) fn cc_wp(k: u64) -> u64 {
    return mem_sl(bufaddr(cc_w), CC_W, 32 * k, 32);
}

@span(return, 32) @pre(k < 16) fn cc_word(k: u64, v: u64) -> u64 {
    let p = cc_wp(k);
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

@span(p, 32) fn cc_val(p: u64) -> u64 {
    let v = 0;
    let j = 24;
    while j < 32 fuel 8 {
        v = (v << 8) | mem_ld8(p, 32, j);
        j = j + 1;
    }
    return v;
}

fn ck(id: u64, got: u64, want: u64) -> u64 {
    cc_n = wadd(cc_n, 1);
    if got != want {
        cc_bad = wadd(cc_bad, 1);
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

// The commitment of account k equals commitment j (status IfRes.Ok).
@pre(k < 16 && j < 5) fn ck_cc(id: u64, k: u64, j: u64) -> u64 {
    ck(id, state_config_commitment(cc_a(k), bufaddr(cc_got)), IfRes.Ok);
    ck(wadd(id, 1), mem_eq(bufaddr(cc_got), cc_hh(j), 32), 1);
    return 0;
}

@pre(g < 4) fn ck_root(id: u64, g: u64) -> u64 {
    ck(id, state_root(bufaddr(cc_got)), IfRes.Ok);
    ck(wadd(id, 1), mem_eq(bufaddr(cc_got), cc_g(g), 32), 1);
    return 0;
}

// ---- the parent witness: hand-encoded leaves ----

// Adds every node of trie id to the witness table (d: the depth budget).
@rec(WT_REC) fn cc_dump(d: u64, id: u64) -> u64 {
    if id >= WT_MAXN || d == 0 {
        exit(90);
        return 0;
    }
    let k = WtKind(wn_kind[id]);
    if k != WtKind.Leaf && k != WtKind.Ext && k != WtKind.Branch {
        return 0;
    }
    let n = wt_enc(id, bufaddr(cc_buf));
    wt_add(bufaddr(cc_buf), n);
    if k == WtKind.Ext {
        cc_dump(d - 1, wn_c[id]);
    } else if k == WtKind.Branch {
        let ch = wt_mem(wn_a[id], 128);
        let j = 0;
        while j < 16 fuel 16 {
            cc_dump(d - 1, wt_chld(ch, j));
            j = j + 1;
        }
    }
    return 0;
}

fn cc_slot(slot: u64, v: u64) -> u64 {
    wt_hkey(cc_word(10, slot), 32, bufaddr(cc_key));
    let n = rlp_put_uint_be_s(bufaddr(cc_buf), CC_BUF, 0, cc_word(11, v), 32);
    cc_strie = wt_put(cc_strie, bufaddr(cc_key), 64, 0, bufaddr(cc_buf), n);
    return 0;
}

// Ends account k's storage (cc_slot calls since cc_strie = 0) and puts its
// leaf: rlp([nonce, balance, storage root, code hash]) followed, inside
// the list, by the ext bytes (elen bytes at cc_buf + CC_E; 0: none),
// written as they are, so malformed extensions can be built too.
@pre(k < 16) fn cc_leaf(k: u64, nonce: u64, bal: u64, ef: u64, elen: u64) -> u64 {
    let sroot = cc_wp(9);
    wt_root(cc_strie, sroot);
    cc_dump(WT_REC, cc_strie);
    let pay = mem_sl(bufaddr(cc_buf), CC_BUF, 2048, 1024);
    let o = 0;
    o = wadd(o, rlp_put_uint_be_s(pay, 1024, o, cc_word(10, nonce), 32));
    o = wadd(o, rlp_put_uint_be_s(pay, 1024, o, cc_word(11, bal), 32));
    o = wadd(o, rlp_put_bytes_s(pay, 1024, o, sroot, 32));
    if ef == 1 {
        o = wadd(o, rlp_put_bytes_s(pay, 1024, o, bufaddr(cc_ef), 32));
    } else {
        o = wadd(o, rlp_put_bytes_s(pay, 1024, o, bufaddr(cc_ech), 32));
    }
    rlp_copy_from(pay, 1024, o, bufaddr(cc_buf), CC_BUF, CC_E, elen);
    o = wadd(o, elen);
    if o > 1024 {
        exit(90);
        return 0;
    }
    let vn = wadd(rlp_hlen(o), o);
    let v = mem_sl(bufaddr(cc_buf), CC_BUF, 3072, vn);
    let l = mpt_wrap_s(v, vn, 0, pay, o);
    wt_hkey(cc_a(k), 20, bufaddr(cc_key));
    cc_atrie = wt_put(cc_atrie, bufaddr(cc_key), 64, 0, v, l);
    cc_strie = 0;
    return 0;
}

// The extension item of commitment j (0xa1, 0x00, hash) at cc_buf + CC_E.
@pre(j < 5) fn cc_ext(j: u64) -> u64 {
    cc_buf[CC_E] = 0xa1;
    cc_buf[CC_E + 1] = 0;
    rlp_copy_from(bufaddr(cc_buf), CC_BUF, CC_E + 2, cc_hh(j), 32, 0, 32);
    return 0;
}

// The parent's accounts A, B, C: their leaves.
fn cc_parent_abc() -> u64 {
    cc_strie = 0;
    cc_slot(1, 5);
    cc_ext(1);
    cc_leaf(CA, 1, 100, 1, 34);
    cc_leaf(CB, 0, 50, 0, 0);
    cc_slot(3, 9);
    cc_ext(2);
    cc_leaf(CC, 2, 10, 1, 34);
    return 0;
}

// Malformed extension k (0..7) at cc_buf + CC_E; returns its length.
//   0 an empty string (alloy-trie: "empty account extension must be omitted")
//   1 tag 0x01 (unsupported format)          2 a 32-byte payload (0x00 + 31)
//   3 an explicit zero hash                  4 a list instead of a string
//   5 a valid extension then a sixth item    6 the 33 bytes behind a long-form header (0xb8 0x21)
//   7 a 34-byte payload (0x00 + hash + 1 byte)
fn cc_bad_ext(k: u64) -> u64 {
    if k == 0 {
        cc_buf[CC_E] = 0x80;
        return 1;
    }
    if k == 1 {
        cc_ext(1);
        cc_buf[CC_E + 1] = 1;
        return 34;
    }
    if k == 2 {
        cc_ext(1);
        cc_buf[CC_E] = 0xa0;
        return 33;
    }
    if k == 3 {
        cc_ext(0);
        return 34;
    }
    if k == 4 {
        cc_ext(1);
        cc_buf[CC_E] = 0xe1;
        return 34;
    }
    if k == 5 {
        cc_ext(1);
        cc_buf[CC_E + 34] = 0x01;
        return 35;
    }
    if k == 6 {
        cc_buf[CC_E] = 0xb8;
        cc_buf[CC_E + 1] = 0x21;
        cc_buf[CC_E + 2] = 0;
        rlp_copy_from(bufaddr(cc_buf), CC_BUF, CC_E + 3, cc_hh(1), 32, 0, 32);
        return 35;
    }
    cc_ext(1);
    cc_buf[CC_E] = 0xa2;
    cc_buf[CC_E + 34] = 0x07;
    return 35;
}

fn cc_parents() -> u64 {
    cc_atrie = 0;
    cc_parent_abc();
    wt_root(cc_atrie, bufaddr(cc_root_p));
    cc_dump(WT_REC, cc_atrie);
    // P plus the malformed leaves
    let k = 0;
    while k < 8 fuel 8 {
        let n = cc_bad_ext(k);
        cc_leaf(CM + k, 0, 1, 1, n);
        k = k + 1;
    }
    wt_root(cc_atrie, bufaddr(cc_root_m));
    cc_dump(WT_REC, cc_atrie);
    return 0;
}

// tl-store's batch builder over account sets (its own MPT and RLP): A with
// balance abal and commitment acc, B registered (b = 1) or not, C present
// (c = 1) or not; ext = 0 leaves every extension out.
fn cc_sr_abc(abal: u64, acc: u64, b: u64, c: u64, ext: u64) -> u64 {
    sr_begin();
    sr_account(cc_a(CA), 1, cc_word(0, abal), bufaddr(cc_ef));
    if ext == 1 {
        sr_account_ext(cc_hh(acc));
    }
    sr_slot(cc_word(1, 1), cc_word(2, 5));
    if b == 0 {
        sr_account(cc_a(CB), 0, cc_word(0, 50), bufaddr(cc_ech));
    } else {
        sr_account(cc_a(CB), 0, cc_word(0, 50), bufaddr(cc_ef));
        sr_account_ext(cc_hh(3));
    }
    if c == 1 {
        sr_account(cc_a(CC), 2, cc_word(0, 10), bufaddr(cc_ef));
        if ext == 1 {
            sr_account_ext(cc_hh(2));
        }
        sr_slot(cc_word(1, 3), cc_word(2, 9));
    }
    sr_root(bufaddr(cc_exp));
    return 0;
}

@span(root, 32) fn cc_begin(hf: u64, root: u64) -> u64 {
    prestate_reset();
    if_state_hf = hf;
    return state_begin_block(2, root);
}

fn cc_witness_blocks() -> u64 {
    // the parent root: hand-encoded leaves, alloy-trie's and tl-store's
    ck(1, mem_eq(bufaddr(cc_root_p), cc_g(0), 32), 1);
    cc_sr_abc(100, 1, 0, 1, 1);
    ck(2, mem_eq(bufaddr(cc_exp), cc_g(0), 32), 1);
    cc_sr_abc(100, 1, 0, 1, 0);
    ck(3, mem_eq(bufaddr(cc_exp), cc_g(1), 32), 1);       // without the extensions: PNOX
    cc_sr_abc(100, 4, 0, 1, 1);
    ck(4, mem_eq(bufaddr(cc_exp), cc_g(2), 32), 1);       // a mutated commitment: PMUT
    ck(5, mem_eq(cc_g(0), cc_g(2), 32), 0);      // canary: it changes the root
    ck(6, mem_eq(cc_g(0), cc_g(1), 32), 0);

    // block 1 (T14): decode, re-encode identically, write
    ck(10, cc_begin(IF_HF_T14, bufaddr(cc_root_p)), IfRes.Ok);
    ck_cc(11, CA, 1);
    ck_cc(13, CB, 0);
    ck_cc(15, CC, 2);
    ck_cc(17, CE, 0);
    ck_root(19, 0);                              // nothing written: P
    state_account(cc_a(CA), cc_wp(5), cc_wp(6));
    ck(21, if_nonce, 1);
    ck(22, cc_val(cc_wp(5)), 100);
    ck(23, mem_eq(cc_wp(6), bufaddr(cc_ef), 32), 1);
    state_set_account(cc_a(CA), 1, cc_word(5, 100), bufaddr(cc_ef));   // rewritten as it was
    ck_root(24, 0);
    let cp = state_checkpoint();
    state_set_config_commitment(cc_a(CA), cc_hh(4));
    ck_cc(26, CA, 4);
    ck_root(28, 2);                              // PMUT
    state_revert(cp);
    ck_cc(30, CA, 1);
    ck_root(32, 0);
    state_set_account(cc_a(CA), 1, cc_word(5, 70), bufaddr(cc_ef));
    state_set_code(cc_a(CB), bufaddr(cc_one), 1);
    state_set_config_commitment(cc_a(CB), cc_hh(3));
    let cp2 = state_checkpoint();
    state_destroy(cc_a(CC));
    ck_cc(34, CC, 0);
    state_revert(cp2);
    ck_cc(36, CC, 2);
    state_destroy(cc_a(CC));
    ck_cc(38, CC, 0);
    ck_cc(40, CB, 3);
    ck_cc(42, CA, 1);
    ck_root(44, 3);                              // F1
    cc_sr_abc(70, 1, 1, 0, 1);
    ck(46, mem_eq(bufaddr(cc_exp), cc_g(3), 32), 1);
    state_abort();

    // block 2 (T13): an extension before T14 is rejected
    ck(50, cc_begin(IF_HF_T14 - 1, bufaddr(cc_root_p)), IfRes.Ok);
    ck(51, state_config_commitment(cc_a(CA), bufaddr(cc_got)), IfRes.Invalid);
    ck_cc(52, CB, 0);
    ck(54, state_root(bufaddr(cc_got)), IfRes.Unavailable);
    state_abort();

    // block 3 (T14): malformed extensions are rejected; the good ones read
    ck(60, cc_begin(IF_HF_T14, bufaddr(cc_root_m)), IfRes.Ok);
    ck_cc(61, CA, 1);
    ck(63, state_root(bufaddr(cc_got)), IfRes.Ok);
    ck(64, mem_eq(bufaddr(cc_got), bufaddr(cc_root_m), 32), 1);
    state_abort();
    ck(65, cc_begin(IF_HF_T14, bufaddr(cc_root_m)), IfRes.Ok);
    let k = 0;
    while k < 8 fuel 8 {
        ck(wadd(70, k), state_config_commitment(cc_a(CM + k), bufaddr(cc_got)), IfRes.Invalid);
        k = k + 1;
    }
    ck_cc(80, CA, 1);
    ck(82, state_root(bufaddr(cc_got)), IfRes.Unavailable);
    state_abort();
    return 0;
}

var cc_txt: [u8; 64] = "config_commitment |vec|witness| checks=| failed=|";

fn cc_say(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 64 fuel 64 {
        if cc_txt[i] == '|' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 64 && cc_txt[i] != '|' fuel 64 {
        put(cc_txt[i]);
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    sr_init();
    let k = 0;
    while k < 16 fuel 16 {
        let i = 0;
        while i < 20 fuel 20 {
            cc_ab[20 * k + i] = (0x10 * (k + 1) + i % 16) & 255;
            i = i + 1;
        }
        k = k + 1;
    }
    let i = 0;
    while i < 32 fuel 32 {
        cc_h[i] = 0;
        cc_h[32 + i] = 0x11;
        cc_h[64 + i] = 0x22;
        cc_h[96 + i] = 0x33;
        cc_h[128 + i] = 0x11;
        i = i + 1;
    }
    cc_h[128 + 31] = 0x10;
    hex_decode(bufaddr(cc_gold), 256, bufaddr(cc_gold_b), 128);
    cc_one[0] = 0xef;
    keccak256(bufaddr(cc_one), 1, bufaddr(cc_ef));
    keccak256(bufaddr(cc_one), 0, bufaddr(cc_ech));
    prestate_reset();
    wt_init();
    cc_parents();
    cc_witness_blocks();
    cc_say(0);
    cc_say(2);
    cc_say(3);
    put_num(cc_n);
    cc_say(4);
    put_num(cc_bad);
    put('\n');
    flush();
    if cc_bad != 0 {
        exit(1);
    }
    return 0;
}
