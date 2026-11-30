// tests/tvx/x86s_cov.tl: decoder coverage of tvx/x86s.tl over a whole
// program. Reads the exact tlc build0 input (files separated by \034) on
// stdin, runs tl0c's passes in process, decodes every function's code
// (cost.tl's ic_fp0..ic_fp1) with tvx86_dec, checks each length against
// x86dec.tl's xd_dec, and prints the counts per operation, the forms it
// does not decode (their first bytes, counted) and the length mismatches.
// Exit 1 when any instruction is not decoded or a length differs.
//
// build: (cd src-tl && for f in $(cat tests/tvx/x86s_cov.files); do cat $f;
//         printf '\n\034'; done | ../seed/tlc build0 > x86s_cov)

var xc_ops: [u64; 64];
var xc_uk: [u64; 4096];          // unknown forms: their first 4 bytes + 1
var xc_un: [u64; 4096];          // counts
var xc_uf: [u64; 4096];          // the first function's symbol
var xc_xd: [u8; XD_SZ];

fn xc_compile() -> u64 {
    asm_reset();
    lx_init();
    t0_lex();
    t0_enum();
    t0_scope();
    decls();
    en_post();
    sf_rep = 1;
    sf_check();
    sf_pv_final();
    gen_program();
    return 0;
}

// Count the unknown form at p (code to lim) of function symbol s.
fn xc_unknown(p: u64, lim: u64, s: u64) -> u64 {
    if p >= ASM_CAP {
        return 0;
    }
    let k = 0;
    let i = 0;
    while i < 4 fuel 4 {
        let q = p + i;
        let v = 0;
        if q < lim && q < ASM_CAP {
            v = asm_code[q];
        }
        k = ((k << 8) & 0xffffffff) | v;
        i = i + 1;
    }
    let h = wmul(k, 2654435761) & 4095;
    let t = 0;
    while t < 4096 fuel 4096 {
        let j = (h + t) & 4095;
        if xc_uk[j] == 0 {
            xc_uk[j] = k + 1;
            xc_un[j] = 1;
            xc_uf[j] = s;
            return 0;
        }
        if xc_uk[j] == k + 1 {
            if xc_un[j] < 0xffffffff {
                xc_un[j] = wadd(xc_un[j], 1);
            }
            return 0;
        }
        t = t + 1;
    }
    return 0;
}

fn xc_word(a: u64, b: u64, c: u64) -> u64 {
    put(' ');
    put(a);
    put(b);
    put(c);
    put(' ');
    return 0;
}

fn main() -> u64 {
    read_all();
    xc_compile();
    let xs = bufaddr(xc_xd);
    let ninsn = 0;
    let nunk = 0;
    let nmis = 0;
    let nfn = 0;
    let nfok = 0;
    let i = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let a = ic_fp0[i];
        let b = ic_fp1[i];
        let s = fl_sym[i];
        let bad = 0;
        if b > ASM_CAP || a > b {
            b = a;
        }
        xd_set(xs, XD_W_LIM, b);
        tvx86_lim = b;
        let p = a;
        let it = 0;
        while p < b && it < ASM_CAP fuel ASM_CAP {
            it = it + 1;
            let l = tvx86_dec(p);
            let xl = xd_dec(xs, p);
            if xl == 0 || xl > 64 {
                xl = 1;
            }
            if ninsn < 0xffffffffffff {
                ninsn = ninsn + 1;
            }
            if l == 0 {
                bad = 1;
                if nunk < 0xffffffffffff {
                    nunk = nunk + 1;
                }
                xc_unknown(p, b, s);
                l = xl;
            } else {
                if tvx86_o < 64 && xc_ops[tvx86_o] < 0xffffffffffff {
                    xc_ops[tvx86_o] = wadd(xc_ops[tvx86_o], 1);
                }
                if l != xl {
                    bad = 1;
                    if nmis < 20 {
                        put('m');
                        xc_word('i', 's', ':');
                        tvx86_put_sym(s);
                        put(' ');
                        put_num(l);
                        put('/');
                        put_num(xl);
                        put(':');
                        put(' ');
                        tvx86_put_bytes(p, 12, b);
                        put('\n');
                    }
                    if nmis < 0xffffffffffff {
                        nmis = nmis + 1;
                    }
                }
            }
            if l > 64 {
                l = 1;
            }
            p = p + l;
        }
        nfn = wadd(nfn, 1);
        if bad == 0 {
            nfok = wadd(nfok, 1);
        }
        i = i + 1;
    }
    let k = 0;
    while k < 4096 fuel 4096 {
        if xc_uk[k] != 0 {
            put('u');
            xc_word('n', 'k', ':');
            tvx86_put_hex(wsub(xc_uk[k], 1), 8);
            put(' ');
            put_num(xc_un[k]);
            put(' ');
            tvx86_put_sym(xc_uf[k]);
            put('\n');
        }
        k = k + 1;
    }
    k = 1;
    while k < TVX86_O_N && k < 64 fuel 64 {
        put('o');
        xc_word('p', ' ', ' ');
        put_num(k);
        put(' ');
        put_num(xc_ops[k]);
        put('\n');
        k = k + 1;
    }
    put_num(nfn);
    xc_word('f', 'n', 's');
    put_num(nfok);
    xc_word('o', 'k', ' ');
    put_num(ninsn);
    xc_word('i', 'n', 's');
    put_num(nunk);
    xc_word('u', 'n', 'k');
    put_num(nmis);
    xc_word('m', 'i', 's');
    put('\n');
    flush();
    if nunk != 0 || nmis != 0 {
        rt_die(1);
    }
    return 0;
}
