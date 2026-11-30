// A geth-format genesis JSON on stdin ({"alloc": {"<addr>": {"balance",
// "nonce", "code", "storage": {"<slot>": "<value>"}}}}) to the MPT driver's
// line format. Build: rt.tl lib/json.tl store/drivers/genesis_vec.tl.
// Per account, in input order: 'A <address, 20 bytes> <nonce> <balance>
// <code>' then 'K <slot, 32 bytes> <value>' per storage slot, in input
// order. Addresses, slots and code are hex with or without 0x; nonce and
// balance are 0x hex strings, decimal strings or JSON integers, printed as
// minimal big-endian hex; slot values are minimal hex. '-' is the empty
// string (zero, no code; the MPT driver skips zero slots). A missing or null
// field is '-'. With argv[1] (the expected state root, or '-' for none,
// as oracle/'s tl-trie wants), a last line 'R <root>' follows.

var gv_arg: [u8; 80];

// argv 1 into gv_arg[0..80]: its length.
@trusted("argv: copies argument 1 into gv_arg[0..80)") fn gv_argv1() -> u64 {
    return argv(1, gv_arg, 0, 80);
}

// The field value at p (a js_t0), or JS_NONE, as a quantity.
fn gv_quantity(p: u64) -> u64 {
    // p is JS_NONE or a js_t0 (<= JS_CAP).
    if p > JS_CAP {
        put('-');
        return 0;
    }
    js_seek(p);
    return js_put_quantity(0);
}

fn gv_account() -> u64 {
    let addr = js_t0;
    js_want(JsTok.Str);
    js_want(JsTok.Colon);
    let bal = JS_NONE;
    let nonce = JS_NONE;
    let code = JS_NONE;
    let st = JS_NONE;
    js_want(JsTok.LBrace);
    if js_tok != JsTok.RBrace {
        let lp = 0;
        while lp < JS_STEPS fuel JS_STEPS {
            lp = lp + 1;
            let k_bal = js_str_is(7, js_w('b', 'a', 'l', 'a', 'n', 'c', 'e', 0));
            let k_nonce = js_str_is(5, js_w('n', 'o', 'n', 'c', 'e', 0, 0, 0));
            let k_code = js_str_is(4, js_w('c', 'o', 'd', 'e', 0, 0, 0, 0));
            let k_st = js_str_is(7, js_w('s', 't', 'o', 'r', 'a', 'g', 'e', 0));
            js_want(JsTok.Str);
            js_want(JsTok.Colon);
            if js_tok != JsTok.Null {
                if k_bal {
                    bal = js_t0;
                }
                if k_nonce {
                    nonce = js_t0;
                }
                if k_code {
                    code = js_t0;
                }
                if k_st {
                    st = js_t0;
                }
            }
            js_skip_value();
            if js_tok == JsTok.Comma {
                js_next();
                continue;
            }
            break;
        }
    }
    js_want(JsTok.RBrace);
    let resume = js_t0;
    js_seek(addr);
    put('A');
    put(' ');
    js_put_hexfield(40);
    put(' ');
    gv_quantity(nonce);
    put(' ');
    gv_quantity(bal);
    put(' ');
    if code > JS_CAP {
        put('-');
    } else {
        js_seek(code);
        js_put_hexstr();
    }
    put(10);
    if st <= JS_CAP {
        js_seek(st);
        js_want(JsTok.LBrace);
        if js_tok != JsTok.RBrace {
            let lp = 0;
            while lp < JS_STEPS fuel JS_STEPS {
                lp = lp + 1;
                put('K');
                put(' ');
                js_put_hexfield(64);
                js_want(JsTok.Str);
                js_want(JsTok.Colon);
                put(' ');
                js_put_hexfield(0);
                js_want(JsTok.Str);
                put(10);
                if js_tok == JsTok.Comma {
                    js_next();
                    continue;
                }
                break;
            }
        }
        js_want(JsTok.RBrace);
    }
    js_seek(resume);
    return 0;
}

fn gv_alloc() -> u64 {
    js_want(JsTok.LBrace);
    if js_tok == JsTok.RBrace {
        js_next();
        return 0;
    }
    let lp = 0;
    while lp < JS_STEPS fuel JS_STEPS {
        lp = lp + 1;
        gv_account();
        if js_tok == JsTok.Comma {
            js_next();
            continue;
        }
        break;
    }
    js_want(JsTok.RBrace);
    return 0;
}

fn main() -> u64 {
    js_init();
    js_want(JsTok.LBrace);
    if js_tok != JsTok.RBrace {
        let lp = 0;
        while lp < JS_STEPS fuel JS_STEPS {
            lp = lp + 1;
            let k_alloc = js_str_is(5, js_w('a', 'l', 'l', 'o', 'c', 0, 0, 0));
            js_want(JsTok.Str);
            js_want(JsTok.Colon);
            if k_alloc {
                gv_alloc();
            } else {
                js_skip_value();
            }
            if js_tok == JsTok.Comma {
                js_next();
                continue;
            }
            break;
        }
    }
    js_want(JsTok.RBrace);
    js_end();
    if argc() > 1 {
        let n = gv_argv1();
        let i = 0;
        if n >= 2 && gv_arg[0] == '0' && (gv_arg[1] == 'x' || gv_arg[1] == 'X') {
            i = 2;
        }
        put('R');
        put(' ');
        if n == 1 && gv_arg[0] == '-' {
            // no expected root: the oracle shim fills it in
            put('-');
            i = 1;
        }
        while i < n && i < 80 fuel 80 {
            let h = js_hexval(gv_arg[i]);
            if h == 16 {
                flush();
                exit(1);
            }
            if h < 10 {
                put('0' + h);
            } else {
                put('a' + h - 10);
            }
            i = i + 1;
        }
        put(10);
    }
    flush();
    return 0;
}
