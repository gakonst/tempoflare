// Re-serializes the JSON on stdin as minified JSON with keys in input
// order, strings escaped like Python's json.dumps(ensure_ascii=False) and
// numbers copied verbatim. Build: rt.tl lib/json.tl
// store/drivers/json_test.tl. tests/store/json_test.sh diffs it against
// python3 json.dumps(separators=(",",":"), ensure_ascii=False).

fn jt_str() -> u64 {
    let n = js_str();
    if n > JS_CAP {
        js_fail();
        return 0;
    }
    put(34);
    let k = 0;
    while k < n && k < JS_CAP fuel JS_STEPS {
        let b = span_ld8(js_sb(), JS_CAP, k);
        if b == 34 || b == 92 {
            put(92);
            put(b);
        } else if b == 10 {
            put(92);
            put('n');
        } else if b == 13 {
            put(92);
            put('r');
        } else if b == 9 {
            put(92);
            put('t');
        } else if b == 8 {
            put(92);
            put('b');
        } else if b == 12 {
            put(92);
            put('f');
        } else if b < 32 {
            put(92);
            put('u');
            put('0');
            put('0');
            js_put_hex(b);
        } else {
            put(b);
        }
        k = k + 1;
    }
    put(34);
    return 0;
}

// dep counts the levels left: JT_REC at the top, so a value more than
// JS_DEPTH deep fails at the same token as the old d > JS_DEPTH check.
const JT_REC = 513;

@rec(JT_REC) fn jt_value(dep: u64) -> u64 {
    if dep == 0 {
        js_pos = js_t0;
        js_fail();
        return 0;
    }
    let t = js_tok;
    if t == JsTok.Str {
        jt_str();
        js_next();
        return 0;
    }
    if t == JsTok.Num || t == JsTok.True || t == JsTok.False || t == JsTok.Null {
        js_put_raw(js_s, js_e);
        js_next();
        return 0;
    }
    if t == JsTok.LBrack {
        put('[');
        js_next();
        if js_tok == JsTok.RBrack {
            put(']');
            js_next();
            return 0;
        }
        let lp = 0;
        while lp < JS_STEPS fuel JS_STEPS {
            lp = lp + 1;
            jt_value(dep - 1);
            if js_tok == JsTok.Comma {
                put(',');
                js_next();
                continue;
            }
            js_want(JsTok.RBrack);
            put(']');
            return 0;
        }
    }
    if t == JsTok.LBrace {
        put('{');
        js_next();
        if js_tok == JsTok.RBrace {
            put('}');
            js_next();
            return 0;
        }
        let lp = 0;
        while lp < JS_STEPS fuel JS_STEPS {
            lp = lp + 1;
            if js_tok != JsTok.Str {
                js_pos = js_t0;
                js_fail();
            }
            jt_str();
            js_next();
            js_want(JsTok.Colon);
            put(':');
            jt_value(dep - 1);
            if js_tok == JsTok.Comma {
                put(',');
                js_next();
                continue;
            }
            js_want(JsTok.RBrace);
            put('}');
            return 0;
        }
    }
    js_pos = js_t0;
    js_fail();
    return 0;
}

fn main() -> u64 {
    js_init();
    jt_value(JT_REC);
    js_end();
    put(10);
    flush();
    return 0;
}
