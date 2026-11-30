// The parser tables driver (built from rt.tl u256.tl lex.tl parse.tl
// drivers/parse_tables.tl): the canonical AST dump of stdin, then the tables
// it leaves out (state flags and key types, constants, guards, op key terms
// and op guard instances), which tests/selfhost_parse.rs rebuilds from
// tempolang::ast::Program; then the lang2 tables (lang2_tables).

fn tables() -> u64 {
    let i = 0;
    while i < n_states fuel MAX_STATES {
        put('s');
        put('t');
        sp();
        put_num(i);
        sp();
        put_num(st_bool[i]);
        sp();
        put_num(st_ext[i]);
        sp();
        put_num(st_b32[i]);
        sp();
        put_num(st_addr[i]);
        sp();
        put_num(st_k0ty[i]);
        sp();
        put_num(st_k1ty[i]);
        nl();
        i = i + 1;
    }
    i = 0;
    while i < n_consts fuel MAX_CONSTS {
        put('c');
        put('o');
        put('n');
        put('s');
        put('t');
        sp();
        put_src(cn_s[i], cn_e[i]);
        sp();
        put_num(cn_ty[i]);
        sp();
        put_num(cn_line[i]);
        sp();
        u_put(CN_SLOT + i);
        nl();
        i = i + 1;
    }
    i = 0;
    while i < n_guards fuel MAX_GUARDS {
        put('g');
        put('u');
        put('a');
        put('r');
        put('d');
        sp();
        put_src(gd_s[i], gd_e[i]);
        sp();
        put_num(gd_line[i]);
        sp();
        put_num(gd_mask[i]);
        bar(gd_ts[i], gd_te[i]);
        i = i + 1;
    }
    i = 0;
    while i < n_ops fuel MAX_OPS {
        put('o');
        put('p');
        put('x');
        sp();
        put_num(i);
        sp();
        put_num(op_nt[i]);
        let k = 0;
        let nt = op_nt[i];
        if nt > MAX_TERMS {
            rt_fatal(70);
            return 0;
        }
        while k < nt fuel MAX_TERMS {
            sp();
            let t = wadd(op_t0[i], k);
            if t >= 65536 {
                rt_fatal(70);
                return 0;
            }
            put_key(tm_k[t]);
            k = k + 1;
        }
        nl();
        k = 0;
        let ng = op_ng[i];
        if ng > MAX_GUARDS {
            rt_fatal(70);
            return 0;
        }
        while k < ng fuel MAX_GUARDS {
            let g = wadd(op_g0[i], k);
            if g >= MAX_OGS {
                rt_fatal(70);
                return 0;
            }
            indent(1);
            put('o');
            put('g');
            sp();
            put_num(og_g[g]);
            sp();
            put_num(og_n[g]);
            nl();
            dump_atoms(og_a0[g], og_n[g], 2);
            k = k + 1;
        }
        i = i + 1;
    }
    lang2_tables();
    return 0;
}

// The lang2 tables, printed only where present so older programs' output
// is unchanged: "u128 s" per u128 state, "kn n st k0 k1" per key node,
// "invv i vty" per keyed invariant.
fn lang2_tables() -> u64 {
    let i = 0;
    while i < n_states fuel MAX_STATES {
        if st_u128[i] == 2 {
            put_word(W_U64);
            sp();
            put_num(i);
            nl();
        } else if st_u128[i] {
            put_word(W_U128);
            sp();
            put_num(i);
            nl();
        }
        i = i + 1;
    }
    i = 0;
    while i < n_kn fuel MAX_KNODES {
        put('k');
        put('n');
        sp();
        put_num(i);
        sp();
        put_num(kn_st[i]);
        sp();
        put_key(kn_k0[i]);
        sp();
        put_key(kn_k1[i]);
        nl();
        i = i + 1;
    }
    i = 0;
    while i < n_invs fuel MAX_INVS {
        if inv_kind[i] == 2 {
            put('i');
            put('n');
            put('v');
            put('v');
            sp();
            put_num(i);
            sp();
            put_num(inv_vty[i]);
            nl();
        }
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    init_words();
    read_all();
    if lex() != 0 {
        fail(K_SYNTAX, lex_line);
    }
    program();
    dump();
    tables();
    flush();
    return 0;
}
