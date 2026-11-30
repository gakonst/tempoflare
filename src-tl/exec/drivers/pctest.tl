// Precompile test driver: each stdin line is "<n> <gas> <hex input>";
// prints "<status> <gas used> <hex output>" per line.
const PT_BUF = 1048576;    // input bytes per case (geth g1msm-1024 is 160 KiB)
const PT_LINES = 100000;   // cases per run

var pt_pos: u64;

// The input byte at i, or 0 past its end (rt.tl's at).
fn pt_at(i: u64) -> u64 {
    let c = js_at(i);
    if c > 255 {
        return 0;
    }
    return c;
}

fn pt_hexval(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    return wadd(wsub(c, 'A'), 10);
}

fn pt_num() -> u64 {
    let v = 0;
    let k = 0;
    while pt_at(pt_pos) >= '0' && pt_at(pt_pos) <= '9' && k < 64 fuel 64 {
        v = wadd(wmul(v, 10), wsub(pt_at(pt_pos), '0'));
        pt_pos = wadd(pt_pos, 1);
        k = k + 1;
    }
    pt_pos = wadd(pt_pos, 1);
    return v;
}

fn pt_hex(c: u64) -> u64 {
    if c < 10 {
        put('0' + c);
    } else {
        put('a' + c - 10);
    }
    return 0;
}

fn main() -> u64 {
    // pctest [scalar|tl0]: pc_jit_mode 1 (no SHA extensions) or 2 (no generated code)
    if argc() > 1 {
        st_argv_raw(1);                 // into statetest.tl's st_arg
        if st_arg[0] == 's' {
            pc_jit_mode = 1;
        } else if st_arg[0] == 't' {
            pc_jit_mode = 2;
        }
    }
    exec_init();
    js_read_all();
    if js_len >= MAX_SRC {
        return 3;                       // rt.tl's read_all limit
    }
    let len = js_len;
    let buf = rt_alloc(PT_BUF);
    pt_pos = 0;
    let line = 0;
    while pt_pos < len && line < PT_LINES fuel PT_LINES {
        line = line + 1;
        let n = pt_num();
        let gas = pt_num();
        let k = 0;
        while pt_at(pt_pos) != '\n' && pt_pos < len && k < PT_BUF fuel PT_BUF {
            let v = wadd(wmul(pt_hexval(pt_at(pt_pos)), 16), pt_hexval(pt_at(wadd(pt_pos, 1))));
            span_st8(buf, PT_BUF, k, v & 255);
            k = k + 1;
            pt_pos = wadd(pt_pos, 2);
        }
        pt_pos = wadd(pt_pos, 1);
        let st = pc_call(n, buf, 0, k, gas);
        put_num(st);
        put(' ');
        put_num(pc_gas);
        put(' ');
        let i = 0;
        let m = pc_out_len;
        while i < m && i < PC_OUT_CAP fuel PC_OUT_CAP {
            pt_hex(span_ld8(pc_outp(), PC_OUT_CAP, i) >> 4);
            pt_hex(span_ld8(pc_outp(), PC_OUT_CAP, i) & 15);
            i = i + 1;
        }
        put('\n');
    }
    flush();
    return 0;
}
