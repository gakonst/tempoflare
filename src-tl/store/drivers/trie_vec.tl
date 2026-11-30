// TrieTests (ethereum/tests TrieTests/*.json) on stdin to the MPT driver's
// line format on stdout. Build: rt.tl lib/json.tl store/drivers/trie_vec.tl.
// Per test with a "root": 'T <name>', 'S' when argv[1] is "secure" (the
// MPT driver hashes keys with keccak), then per operation in order
// 'P <hexkey> <hexvalue>' or 'D <hexkey>' (a null value), then
// 'R <hexroot>'. "in" is a list of [key, value] pairs or, in the
// trieanyorder files, an object. Keys and values starting with 0x are hex,
// other strings their bytes; '-' is the empty string (an empty value is a
// delete for the MPT driver, as in geth's test runner). Tests without a
// "root" (trietestnextprev.json) print nothing.

var tv_arg: [u8; 64];
var tv_secure: u64;

// argv 1 into tv_arg[0..64]: its length.
@trusted("argv: copies argument 1 into tv_arg[0..64)") fn tv_argv1() -> u64 {
    return argv(1, tv_arg, 0, 64);
}

fn tv_op_value() -> u64 {
    if js_tok == JsTok.Null {
        js_next();
        return 0;
    }
    put(' ');
    js_put_data();
    js_next();
    return 0;
}

// One operation; the key is the current string token.
fn tv_op() -> u64 {
    let save = js_t0;
    js_next();
    let del = 0;
    if js_tok == JsTok.Comma || js_tok == JsTok.Colon {
        js_next();
        del = js_tok == JsTok.Null;
    }
    js_seek(save);
    if del {
        put('D');
    } else {
        put('P');
    }
    put(' ');
    js_put_data();
    js_next();
    if js_tok != JsTok.Comma && js_tok != JsTok.Colon {
        js_pos = js_t0;
        js_fail();
    }
    js_next();
    tv_op_value();
    put(10);
    return 0;
}

// The test's "in" value at the current token.
fn tv_ops() -> u64 {
    if js_tok == JsTok.LBrace {
        js_next();
        if js_tok == JsTok.RBrace {
            return 0;
        }
        let lp = 0;
        while lp < JS_STEPS fuel JS_STEPS {
            lp = lp + 1;
            tv_op();
            if js_tok == JsTok.Comma {
                js_next();
                continue;
            }
            js_want(JsTok.RBrace);
            return 0;
        }
    }
    js_want(JsTok.LBrack);
    if js_tok == JsTok.RBrack {
        return 0;
    }
    let lp = 0;
    while lp < JS_STEPS fuel JS_STEPS {
        lp = lp + 1;
        js_want(JsTok.LBrack);
        tv_op();
        js_want(JsTok.RBrack);
        if js_tok == JsTok.Comma {
            js_next();
            continue;
        }
        js_want(JsTok.RBrack);
        return 0;
    }
    return 0;
}

// One test: the name is the current token. Prints it once both "in" and
// "root" are seen (in either order).
fn tv_test() -> u64 {
    let name = js_t0;
    js_want(JsTok.Str);
    js_want(JsTok.Colon);
    let in_at = JS_NONE;
    let root_at = JS_NONE;
    js_want(JsTok.LBrace);
    if js_tok != JsTok.RBrace {
        let lp = 0;
        while lp < JS_STEPS fuel JS_STEPS {
            lp = lp + 1;
            let k_in = js_str_is(2, js_w('i', 'n', 0, 0, 0, 0, 0, 0));
            let k_root = js_str_is(4, js_w('r', 'o', 'o', 't', 0, 0, 0, 0));
            js_want(JsTok.Str);
            js_want(JsTok.Colon);
            if k_in {
                in_at = js_t0;
            }
            if k_root {
                if js_tok != JsTok.Str {
                    js_pos = js_t0;
                    js_fail();
                }
                root_at = js_t0;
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
    // in_at and root_at are JS_NONE or a js_t0 (<= JS_CAP).
    if in_at <= JS_CAP && root_at <= JS_CAP {
        js_seek(name);
        put('T');
        put(' ');
        js_put_text();
        put(10);
        if tv_secure {
            put('S');
            put(10);
        }
        js_seek(in_at);
        tv_ops();
        js_seek(root_at);
        put('R');
        put(' ');
        js_put_hexfield(64);
        put(10);
    }
    js_seek(resume);
    return 0;
}

fn main() -> u64 {
    if argc() > 1 {
        let n = tv_argv1();
        tv_secure = n == 6 && tv_arg[0] == 's' && tv_arg[1] == 'e' && tv_arg[2] == 'c' && tv_arg[3] == 'u' && tv_arg[4] == 'r' && tv_arg[5] == 'e';
    }
    js_init();
    js_want(JsTok.LBrace);
    if js_tok != JsTok.RBrace {
        let lp = 0;
        while lp < JS_STEPS fuel JS_STEPS {
            lp = lp + 1;
            tv_test();
            if js_tok == JsTok.Comma {
                js_next();
                continue;
            }
            break;
        }
    }
    js_want(JsTok.RBrace);
    js_end();
    flush();
    return 0;
}
