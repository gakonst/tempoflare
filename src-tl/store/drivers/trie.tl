// tl-store trie driver: reads the line format of src-tl/store/drivers/
// trie_vec.tl and genesis_vec.tl on stdin and checks every root.
//
//   T <name>        start a test (entries reset)
//   S               secure trie: keys are hashed with keccak-256
//   P <key> <val>   put (hex, optional 0x; an empty value deletes)
//   D <key>         delete
//   A <addr> <nonce> <balance> <code|->   an account (hex); K lines follow
//   K <slot> <value>                      a storage slot of the last account
//   R <root>        compute the root and compare (32-byte hex)
//
// Prints "FAIL <name> got <root> want <root>" per mismatch and a final
// "trie passed=<p> of=<n>". Exit 0 iff every root matched.

const TR_BUF = 4194304;
var tr_secure: u64;
var tr_mark: u64;
var tr_acct: u64;
var tr_pass: u64;
var tr_total: u64;
var tr_ekh: u64;
var tr_kb: [u8; TR_BUF];
var tr_vb: [u8; TR_BUF];
var tr_hb: [u8; 32];
var tr_addr: [u8; 32];
var tr_nonce: [u8; 32];
var tr_bal: [u8; 32];
var tr_ch: [u8; 32];
var tr_ekc: [u8; 32];
var tr_slot: [u8; 32];
var tr_val: [u8; 32];
var tr_w: [u8; 1024];
@range(MV_IN) var tr_name_s: u64;
@range(MV_IN) var tr_name_e: u64;

// Put (or, with vl == 0, delete) tr_kb[0..kl] -> tr_vb[0..vl].
@halts("unreviewed") fn tr_add(kl: u64, vl: u64) -> u64 {
    if kl > TR_BUF || vl > TR_BUF {
        exit(9);
        return 0;
    }
    if tr_secure == 1 {
        st_keccak256(bufaddr(tr_kb), kl, bufaddr(tr_hb));
        mpt_put(bufaddr(tr_hb), 32, bufaddr(tr_vb), vl);
    } else {
        mpt_put(bufaddr(tr_kb), kl, bufaddr(tr_vb), vl);
    }
    return 0;
}

// Left-pad the current hex token into a 32-byte big-endian word at dst.
@halts("unreviewed") @span(dst, 32) fn tr_word(dst: u64) -> u64 {
    let n = mv_unhex(bufaddr(tr_w), 1024);
    if n > 32 {
        exit(6);
        return 0;
    }
    let off = 32 - n;
    let j = 0;
    while j < 32 fuel 32 {
        let b = 0;
        if j >= off {
            let k = j - off;
            if k < 1024 {
                b = tr_w[k];
            }
        }
        store8(dst + j, b);
        j = j + 1;
    }
    return 0;
}

@total fn tr_start(s: u64, e: u64) -> u64 {
    mpt_truncate(0);
    if s <= e && s <= MV_IN && e <= MV_IN {
        tr_name_s = s;
        tr_name_e = e;
    }
    tr_secure = 0;
    tr_acct = 0;
    tr_mark = mpt_mark();
    return 0;
}

// T <name>: the rest of the line, without its line end.
@total fn tr_test() -> u64 {
    mv_skip_sp();
    let s = mv_pos;
    mv_eol();
    let e = mv_pos;
    while e > s && e <= MV_IN fuel MV_IN {
        let c = mv_in[e - 1];
        if c != '\n' && c != '\r' {
            break;
        }
        e = e - 1;
    }
    tr_start(s, e);
    return 0;
}

// A <addr> <nonce> <balance> <code|->
@halts("unreviewed") fn tr_account() -> u64 {
    if tr_acct == 0 {
        sr_begin();
        tr_acct = 1;
    }
    mv_tok();
    if mv_unhex(bufaddr(tr_addr), 32) != 20 {
        exit(5);
        return 0;
    }
    mv_tok();
    tr_word(bufaddr(tr_nonce));
    let i = 0;
    while i < 24 fuel 24 {
        if tr_nonce[i] != 0 {
            exit(6);
            return 0;
        }
        i = i + 1;
    }
    let nonce = tr_nonce[24];
    i = 25;
    while i < 32 fuel 8 {
        nonce = (nonce << 8) | tr_nonce[i];
        i = i + 1;
    }
    mv_tok();
    tr_word(bufaddr(tr_bal));
    mv_tok();
    let cl = mv_unhex(bufaddr(tr_kb), TR_BUF);
    if cl > TR_BUF {
        exit(9);
        return 0;
    }
    if cl == 0 && tr_ekh == 1 {
        rlp_copy(bufaddr(tr_ch), bufaddr(tr_ekc), 32);
    } else {
        st_keccak256(bufaddr(tr_kb), cl, bufaddr(tr_ch));
    }
    if cl == 0 && tr_ekh == 0 {
        // keccak of empty code, kept for the next code-less account
        rlp_copy(bufaddr(tr_ekc), bufaddr(tr_ch), 32);
        tr_ekh = 1;
    }
    sr_account(bufaddr(tr_addr), nonce, bufaddr(tr_bal), bufaddr(tr_ch));
    return 0;
}

// R <root>: compare the root of what was listed since the last T or R.
@total fn tr_check() -> u64 {
    mv_tok();
    let wl = mv_unhex(bufaddr(tr_kb), TR_BUF);
    if tr_acct == 1 {
        sr_root(bufaddr(tr_hb));
        tr_acct = 0;
    } else {
        mpt_root(tr_mark, bufaddr(tr_hb));
    }
    tr_total = wadd(tr_total, 1);
    let ok = 0;
    if wl == 32 {
        ok = 1;
        let i = 0;
        while i < 32 fuel 32 {
            if tr_kb[i] != tr_hb[i] {
                ok = 0;
            }
            i = i + 1;
        }
    }
    if ok == 1 {
        tr_pass = wadd(tr_pass, 1);
    } else {
        mv_put('F'); mv_put('A'); mv_put('I'); mv_put('L'); mv_put(' ');
        mv_puts(tr_name_s, tr_name_e);
        mv_put(' '); mv_put('g'); mv_put('o'); mv_put('t'); mv_put(' ');
        mv_hexout(bufaddr(tr_hb), 32);
        mv_put(' '); mv_put('w'); mv_put('a'); mv_put('n'); mv_put('t'); mv_put(' ');
        if wl <= MV_IN && wl <= TR_BUF {
            mv_hexout(bufaddr(tr_kb), wl);
        }
        mv_put('\n');
    }
    mpt_truncate(0);
    tr_mark = mpt_mark();
    return 0;
}

// One input line starting with the tag c (its first token).
@halts("unreviewed") fn tr_line(c: u64) -> u64 {
    if c == 'S' {
        tr_secure = 1;
    } else if c == 'P' {
        mv_tok();
        let kl = mv_unhex(bufaddr(tr_kb), TR_BUF);
        mv_tok();
        let vl = mv_unhex(bufaddr(tr_vb), TR_BUF);
        tr_add(kl, vl);
    } else if c == 'D' {
        mv_tok();
        let kl = mv_unhex(bufaddr(tr_kb), TR_BUF);
        tr_add(kl, 0);
    } else if c == 'A' {
        tr_account();
    } else if c == 'K' {
        if tr_acct == 0 {
            exit(7);
            return 0;
        }
        mv_tok();
        tr_word(bufaddr(tr_slot));
        mv_tok();
        tr_word(bufaddr(tr_val));
        sr_slot(bufaddr(tr_slot), bufaddr(tr_val));
    } else if c == 'R' {
        tr_check();
    } else {
        exit(10);
        return 0;
    }
    mv_eol();
    return 0;
}

fn main() -> u64 {
    sr_init();
    mv_read_all();
    tr_start(0, 0);
    let it = 0;
    while mv_pos < mv_len && it < MV_IN fuel MV_IN {
        it = it + 1;
        let n = mv_tok();
        let s = mv_tok_s;
        if n == 0 {
            mv_eol();
        } else if s < MV_IN && mv_in[s] == 'T' {
            tr_test();
        } else if s < MV_IN {
            tr_line(mv_in[s]);
        }
    }
    mv_put('t'); mv_put('r'); mv_put('i'); mv_put('e'); mv_put(' ');
    mv_put('p'); mv_put('a'); mv_put('s'); mv_put('s'); mv_put('e'); mv_put('d'); mv_put('=');
    mv_num(tr_pass);
    mv_put(' '); mv_put('o'); mv_put('f'); mv_put('=');
    mv_num(tr_total);
    mv_put('\n');
    mv_flush();
    if tr_pass == tr_total {
        return 0;
    }
    return 1;
}
