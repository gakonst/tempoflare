// RLPTests (ethereum/tests RLPTests/rlptest.json, invalidRLPTest.json,
// RandomRLPTests/*.json) on stdin to lines. Build: rt.tl lib/json.tl
// store/drivers/rlp_vec.tl. Per test: 'T <name>'; for a valid test whose
// "in" is a value (not the string "VALID"), 'I <tree>', the input to
// encode: a byte string in hex ('-' when empty; strings are their bytes,
// integers and "#<decimal>" big integers their minimal big-endian bytes) or
// '[' items ']', tokens separated by one space; then 'V <out hex>' for a
// valid test or 'X <out hex>' when "in" is "INVALID" (out must fail to
// decode).

// dep counts the levels left: RV_REC at the top, so a value more than
// JS_DEPTH deep fails at the same token as the old d > JS_DEPTH check.
const RV_REC = 513;

@rec(RV_REC) fn rv_tree(dep: u64) -> u64 {
    if dep == 0 {
        js_pos = js_t0;
        js_fail();
        return 0;
    }
    if js_tok == JsTok.Num {
        js_put_quantity(0);
        js_next();
        return 0;
    }
    if js_tok == JsTok.Str {
        let n = js_str();
        if n > JS_CAP {
            js_fail();
            return 0;
        }
        if n >= 1 && span_ld8(js_sb(), JS_CAP, 0) == '#' {
            js_put_quantity(1);
        } else {
            js_put_scratch(n);
        }
        js_next();
        return 0;
    }
    js_want(JsTok.LBrack);
    put('[');
    if js_tok != JsTok.RBrack {
        let lp = 0;
        while lp < JS_STEPS fuel JS_STEPS {
            lp = lp + 1;
            put(' ');
            rv_tree(dep - 1);
            if js_tok == JsTok.Comma {
                js_next();
                continue;
            }
            break;
        }
    }
    js_want(JsTok.RBrack);
    put(' ');
    put(']');
    return 0;
}

fn rv_test() -> u64 {
    let name = js_t0;
    js_want(JsTok.Str);
    js_want(JsTok.Colon);
    let in_at = JS_NONE;
    let out_at = JS_NONE;
    js_want(JsTok.LBrace);
    if js_tok != JsTok.RBrace {
        let lp = 0;
        while lp < JS_STEPS fuel JS_STEPS {
            lp = lp + 1;
            let k_in = js_str_is(2, js_w('i', 'n', 0, 0, 0, 0, 0, 0));
            let k_out = js_str_is(3, js_w('o', 'u', 't', 0, 0, 0, 0, 0));
            js_want(JsTok.Str);
            js_want(JsTok.Colon);
            if k_in {
                in_at = js_t0;
            }
            if k_out {
                out_at = js_t0;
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
    // in_at and out_at are JS_NONE or a js_t0 (<= JS_CAP).
    if in_at > JS_CAP || out_at > JS_CAP {
        js_pos = resume;
        js_fail();
        return 0;
    }
    js_seek(name);
    put('T');
    put(' ');
    js_put_text();
    put(10);
    js_seek(in_at);
    let invalid = js_str_is(7, js_w('I', 'N', 'V', 'A', 'L', 'I', 'D', 0));
    let marker = js_str_is(5, js_w('V', 'A', 'L', 'I', 'D', 0, 0, 0));
    if !invalid && !marker {
        put('I');
        put(' ');
        rv_tree(RV_REC);
        put(10);
    }
    js_seek(out_at);
    if invalid {
        put('X');
    } else {
        put('V');
    }
    put(' ');
    js_put_hexstr();
    put(10);
    js_seek(resume);
    return 0;
}

fn main() -> u64 {
    js_init();
    js_want(JsTok.LBrace);
    if js_tok != JsTok.RBrace {
        let lp = 0;
        while lp < JS_STEPS fuel JS_STEPS {
            lp = lp + 1;
            rv_test();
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
