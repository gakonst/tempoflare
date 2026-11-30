// The WebAssembly module writer (the counterpart of elf.tl): LEB128,
// the current function's code (wb_f), the code section's bodies (wb_cs),
// one section at a time (wb_s), and the module's bytes on stdout (put).
// tl0c/wasm.tl emits straight into these buffers, as gen.tl emits into
// asm_code. Every buffer is a fixed size: past it the compile stops with
// error 45 naming the table (lex.tl's lim_txt item 12, the code's).
//
// A module is the preamble, then sections in their order: type (1),
// import (2), function (3), memory (5), global (6), export (7), code
// (10), data (11). Each section is its id, its size as a uleb, its bytes.

const WB_F_CAP = 16777216;       // one function's code
const WB_CS_CAP = 134217728;     // every function's body
const WB_S_CAP = 4194304;        // one section other than the code's

var wb_f: [u8; WB_F_CAP];
@capacity(WB_F_CAP, fatal) var wb_fn: u64;
var wb_cs: [u8; WB_CS_CAP];
@capacity(WB_CS_CAP, fatal) var wb_csn: u64;
var wb_s: [u8; WB_S_CAP];
@capacity(WB_S_CAP, fatal) var wb_sn: u64;

// ---- the function's code ----

@total fn wf_b(c: u64) -> u64 {
    if wb_fn == WB_F_CAP {
        t0_lim(12);
    }
    wb_f[wb_fn] = c & 255;
    wb_fn = wb_fn + 1;
    return 0;
}

@total fn wf_b2(a: u64, b: u64) -> u64 {
    wf_b(a);
    wf_b(b);
    return 0;
}

@total fn wf_b3(a: u64, b: u64, c: u64) -> u64 {
    wf_b(a);
    wf_b(b);
    wf_b(c);
    return 0;
}

// v as an unsigned LEB128.
@total fn wf_u(v: u64) -> u64 {
    let x = v;
    let i = 0;
    while i < 10 fuel 10 {
        i = i + 1;
        let c = x & 127;
        x = x >> 7;
        if x == 0 {
            wf_b(c);
            return 0;
        }
        wf_b(c | 128);
    }
    return 0;
}

// v (two's complement) as a signed LEB128 (i64.const's immediate).
@total fn wf_s(v: u64) -> u64 {
    let x = v;
    let i = 0;
    while i < 10 fuel 10 {
        i = i + 1;
        let c = x & 127;
        x = sar(x, 7);
        if (x == 0 && (c & 64) == 0) || (x == 18446744073709551615 && (c & 64) != 0) {
            wf_b(c);
            return 0;
        }
        wf_b(c | 128);
    }
    return 0;
}

// ---- the section being built ----

@total fn ws_b(c: u64) -> u64 {
    if wb_sn == WB_S_CAP {
        t0_lim(12);
    }
    wb_s[wb_sn] = c & 255;
    wb_sn = wb_sn + 1;
    return 0;
}

@total fn ws_u(v: u64) -> u64 {
    let x = v;
    let i = 0;
    while i < 10 fuel 10 {
        i = i + 1;
        let c = x & 127;
        x = x >> 7;
        if x == 0 {
            ws_b(c);
            return 0;
        }
        ws_b(c | 128);
    }
    return 0;
}

@total fn ws_s(v: u64) -> u64 {
    let x = v;
    let i = 0;
    while i < 10 fuel 10 {
        i = i + 1;
        let c = x & 127;
        x = sar(x, 7);
        if (x == 0 && (c & 64) == 0) || (x == 18446744073709551615 && (c & 64) != 0) {
            ws_b(c);
            return 0;
        }
        ws_b(c | 128);
    }
    return 0;
}

// A name: its length, then its bytes, from the string token t (tok_val is
// its offset in str_pool, tok_len its length).
fn ws_name_tok(t: u64) -> u64 {
    if t >= MAX_TOK {
        fail_at(1, 0);
    }
    let s = tok_val[t];
    let n = tok_len[t];
    if n > 4096 || s > STR_CAP {
        fail_at(1, 0);
    }
    ws_u(n);
    let i = 0;
    while i < n fuel 4096 {
        let q = s + i;
        if q >= STR_CAP {
            fail_at(1, 0);
        }
        ws_b(str_pool[q]);
        i = i + 1;
    }
    return 0;
}

// A name from w_names (tl0c/wasm.tl's fixed names), n bytes at o.
fn ws_name_lit(o: u64, n: u64) -> u64 {
    if n > 64 || o > W_NAMES_CAP {
        fail_at(1, 0);
    }
    ws_u(n);
    let i = 0;
    while i < n fuel 64 {
        let q = o + i;
        if q >= W_NAMES_CAP {
            fail_at(1, 0);
        }
        ws_b(w_names[q]);
        i = i + 1;
    }
    return 0;
}

// ---- out to stdout ----

@total fn wm_u(v: u64) -> u64 {
    let x = v;
    let i = 0;
    while i < 10 fuel 10 {
        i = i + 1;
        let c = x & 127;
        x = x >> 7;
        if x == 0 {
            put(c);
            return 0;
        }
        put(c | 128);
    }
    return 0;
}

// The section built in wb_s, with id, then wb_s emptied.
fn wm_sec(id: u64) -> u64 {
    let n = wb_sn;
    if n > WB_S_CAP {
        fail_at(1, 0);
    }
    put(id);
    wm_u(n);
    let i = 0;
    while i < n fuel WB_S_CAP {
        put(wb_s[i]);
        i = i + 1;
    }
    wb_sn = 0;
    return 0;
}

// The bytes of v as a uleb.
@total fn wm_ulen(v: u64) -> u64 {
    let x = v;
    let n = 1;
    while x >= 128 && n < 10 fuel 10 {
        x = x >> 7;
        n = n + 1;
    }
    return n;
}

@total fn wcs_b(c: u64) -> u64 {
    if wb_csn == WB_CS_CAP {
        t0_lim(12);
    }
    wb_cs[wb_csn] = c & 255;
    wb_csn = wb_csn + 1;
    return 0;
}

@total fn wcs_u(v: u64) -> u64 {
    let x = v;
    let i = 0;
    while i < 10 fuel 10 {
        i = i + 1;
        let c = x & 127;
        x = x >> 7;
        if x == 0 {
            wcs_b(c);
            return 0;
        }
        wcs_b(c | 128);
    }
    return 0;
}

// The current function's code as one body of the code section: its
// locals (nloc i64s past the parameters), its code, wb_f emptied.
fn wm_body(nloc: u64) -> u64 {
    let n = wb_fn;
    if n > WB_F_CAP {
        fail_at(1, 0);
    }
    // the locals' vector: 0, or 1 entry of nloc i64s
    let hd = 1;
    if nloc != 0 {
        hd = 2 + wm_ulen(nloc);
    }
    wcs_u(hd + n);
    if nloc == 0 {
        wcs_b(0);
    } else {
        wcs_b(1);
        wcs_u(nloc);
        wcs_b(0x7e);
    }
    let i = 0;
    while i < n fuel WB_F_CAP {
        wcs_b(wb_f[i]);
        i = i + 1;
    }
    wb_fn = 0;
    return 0;
}

// The code section: the count of bodies, then wb_cs.
fn wm_code(nf: u64) -> u64 {
    let n = wb_csn;
    if n > WB_CS_CAP {
        fail_at(1, 0);
    }
    put(10);
    wm_u(wm_ulen(nf) + n);
    wm_u(nf);
    let i = 0;
    while i < n fuel WB_CS_CAP {
        put(wb_cs[i]);
        i = i + 1;
    }
    wb_csn = 0;
    return 0;
}
@halts("the compiler: a full table stops it with its error code");
