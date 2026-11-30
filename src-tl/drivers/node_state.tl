// Stateless state root check: replays each block's
// state diff onto the parent's witness trie and compares the root with the
// header. Built from rt.tl node/hex.tl, crypto (keccak256), node/vectors.tl,
// node/iface.tl, node/witness.tl, node/state_store.tl, this file. Reads the
// lines of node/fetch_state.sh on stdin:
//   B <number> <hash> <ntx>      starts a block (T/F/A/S lines are skipped
//                                or loaded as prestate)
//   W <rlp node hex>             witness trie node (parent state)
//   H <parent state root> <state root> <parent hash>
//   X <addr> <balance32> <nonce> <code hex>   account after the block
//   Y <addr> <slot32> <value32>                slot after the block
//   Z <addr>                                   account destroyed
//   R <raw block>                end of the block: root check
// plus the EIP-2935 history write (slot (N-1) % 8191 := parent hash) that
// system calls make and traces do not show. Prints "state_bad <n>" for a
// mismatch and a summary line.

const SR_CN = 1048576;   // a code, slot value or witness node line's bytes
var sr_num: u64;
var sr_have_h: u64;
var sr_proot: [u8; 32];
var sr_root: [u8; 32];
var sr_phash: [u8; 32];
var sr_out: [u8; 32];
var sr_a: [u8; 64];
var sr_b: [u8; 64];
var sr_c: [u8; SR_CN];
var sr_k: [u8; 32];      // the EIP-2935 slot
var sr_t: [u8; 64];      // scratch (block hash, code hash, slot value)
var sr_h2935: [u8; 32];
var n_st_blocks: u64;
var n_st_ok: u64;
var n_st_bad: u64;
var n_st_unavail: u64;
var n_st_noh: u64;
var sr_hs: [u8; 48] = "0000f90827f1c53a10cb7a02335b175320002935";

@span(p, n) @pre(n <= 64) fn sr_put_hex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        let b = mem_ld8(p, n, i);
        put(hex_digit(b >> 4));
        put(hex_digit(b & 15));
        i = i + 1;
    }
    return 0;
}

fn hex_digit(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return wsub(wadd('a', v), 10);
}

fn sr_begin() -> u64 {
    state_begin_block(sr_num, bufaddr(sr_proot));
    // EIP-2935: history storage slot (N-1) % 8191 := parent hash
    sv_zero(bufaddr(sr_k), 32);
    let k = wsub(sr_num, 1) % 8191;
    sr_k[30] = (k >> 8) & 255;
    sr_k[31] = k & 255;
    state_sstore(bufaddr(sr_h2935), bufaddr(sr_k), bufaddr(sr_phash));
    return 0;
}

fn main() -> u64 {
    read_in();
    // 0x0000F90827F1C53a10cb7A02335B175320002935
    let i = 0;
    while i < 20 fuel 20 {
        sr_h2935[i] = (hex_val(sr_hs[2 * i]) & 15) * 16 + (hex_val(sr_hs[2 * i + 1]) & 15);
        i = i + 1;
    }
    let begun = 0;
    let it = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'B' {
            sr_num = get_dec();
            get_hex(bufaddr(sr_t), 64);
            get_dec();
            prestate_reset();
            sr_have_h = 0;
            begun = 0;
        } else if tag == 'A' {
            get_hex(bufaddr(sr_a), 64);
            get_hex(bufaddr(sr_b), 64);
            let nn = get_dec();
            let cl = get_hex(bufaddr(sr_c), SR_CN);
            if cl > SR_CN {
                cl = SR_CN;           // get_hex writes at most its cap
            }
            prestate_account(bufaddr(sr_a), bufaddr(sr_b), nn, bufaddr(sr_c), cl);
        } else if tag == 'S' {
            get_hex(bufaddr(sr_a), 64);
            get_hex(bufaddr(sr_b), 64);
            get_hex(bufaddr(sr_c), SR_CN);
            prestate_slot(bufaddr(sr_a), bufaddr(sr_b), bufaddr(sr_c));
        } else if tag == 'W' {
            let n = get_hex(bufaddr(sr_c), SR_CN);
            witness_node(bufaddr(sr_c), n);
        } else if tag == 'H' {
            get_hex(bufaddr(sr_proot), 32);
            get_hex(bufaddr(sr_root), 32);
            get_hex(bufaddr(sr_phash), 32);
            sr_have_h = 1;
            sr_begin();
            begun = 1;
        } else if tag == 'X' {
            get_hex(bufaddr(sr_a), 64);
            get_hex(bufaddr(sr_b), 64);
            let nn = get_dec();
            let cl = get_hex(bufaddr(sr_c), SR_CN);
            keccak256(bufaddr(sr_c), cl, bufaddr(sr_t));
            state_set_account(bufaddr(sr_a), nn, bufaddr(sr_b), bufaddr(sr_t));
        } else if tag == 'Y' {
            get_hex(bufaddr(sr_a), 64);
            get_hex(bufaddr(sr_b), 64);
            get_hex(bufaddr(sr_t), 64);
            state_sstore(bufaddr(sr_a), bufaddr(sr_b), bufaddr(sr_t));
        } else if tag == 'Z' {
            get_hex(bufaddr(sr_a), 64);
            state_destroy(bufaddr(sr_a));
        } else if tag == 'R' {
            skip_line();
            n_st_blocks = wadd(n_st_blocks, 1);
            if begun == 0 {
                n_st_noh = wadd(n_st_noh, 1);
            } else {
                let r = state_root(bufaddr(sr_out));
                if r != IfRes.Ok {
                    // one line per missing collapse sibling (or one bare
                    // line): "state_unavailable <n> <misses> <addr> <1 storage
                    // | 0 account trie> <nibble path>"
                    n_st_unavail = wadd(n_st_unavail, 1);
                    let nk = wt_need_n;
                    if nk > WT_NEEDS {
                        nk = WT_NEEDS;
                    }
                    let lines = nk;
                    if lines == 0 {
                        lines = 1;            // one bare line
                    }
                    let k = 0;
                    while k < lines fuel WT_NEEDS {
                        put_str_unavail();
                        put_num(sr_num);
                        put(' ');
                        put_num(wt_missing);
                        if nk > 0 {
                            put(' ');
                            sr_put_hex(sv_ap(wt_need_t[k] / 2), 20);
                            put(' ');
                            put_num(wt_need_t[k] % 2);
                            put(' ');
                            let np = mem_sl(wt_needp(), WT_NEEDB, 64 * k, 64);
                            let q = 0;
                            while q < wt_need_l[k] && q < 64 fuel 64 {
                                put(hex_digit(mem_ld8(np, 64, q)));
                                q = q + 1;
                            }
                        }
                        put('\n');
                        k = k + 1;
                    }
                } else if mem_eq(bufaddr(sr_out), bufaddr(sr_root), 32) == 1 {
                    n_st_ok = wadd(n_st_ok, 1);
                } else {
                    n_st_bad = wadd(n_st_bad, 1);
                    put_str_bad();
                    put_num(sr_num);
                    put(' ');
                    sr_put_hex(bufaddr(sr_out), 32);
                    put(' ');
                    sr_put_hex(bufaddr(sr_root), 32);
                    put('\n');
                }
            }
            flush();
        } else {
            skip_line();
        }
    }
    put_str_sum();
    put_num(n_st_blocks);
    put_str_ok();
    put_num(n_st_ok);
    put_str_bad2();
    put_num(n_st_bad);
    put_str_un2();
    put_num(n_st_unavail);
    put_str_noh();
    put_num(n_st_noh);
    put('\n');
    flush();
    return 0;
}

var sr_words: [u8; 128] = "state_bad |state_unavailable |state blocks=| matched=| bad=| unavailable=| no_header=|";

fn sr_word(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 128 fuel 128 {
        if sr_words[i] == '|' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 128 && sr_words[i] != '|' fuel 128 {
        put(sr_words[i]);
        i = i + 1;
    }
    return 0;
}

fn put_str_bad() -> u64 { return sr_word(0); }
fn put_str_unavail() -> u64 { return sr_word(1); }
fn put_str_sum() -> u64 { return sr_word(2); }
fn put_str_ok() -> u64 { return sr_word(3); }
fn put_str_bad2() -> u64 { return sr_word(4); }
fn put_str_un2() -> u64 { return sr_word(5); }
fn put_str_noh() -> u64 { return sr_word(6); }
