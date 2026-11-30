// Information-flow labels for Zones: a checker pass over the token table and
// parse.tl's label tables (st_lab, pa_lab, op_zone, op_decl, op_bt), run by
// tlc check after check() and only when the program uses a label, a zone
// clause or declassify (fl_used), so unlabeled programs check as before.
//
// Labels form a small lattice: public <= secret(Z) for each zone Z; two zones
// are incomparable. Rules, per op (its context: public, or zone Z when it is
// marked zone(Z) or declassifier(Z)):
//
//   - scoped read: an op reads (in any expression, condition, map key or
//     the target of += / -=) a secret(W) state only when it is an op of
//     zone W; a public op reads no secret at all. A secret(W) parameter is
//     allowed only on an op of zone W. So every value in an op is public or
//     secret(its zone), and a value's label is the join of its operands'
//     (identifiers: locals, parameters, states; constants and literals are
//     public). A let local gets its expression's label joined with the pc.
//   - explicit flow: assigning a secret value (its right side or a map key)
//     to a public state is an error; assigning a secret(Z) value to a
//     secret(W) state, W != Z, is an error. Raising is allowed.
//   - implicit flow: inside an if (either branch) whose condition is secret,
//     the pc is secret; a public write under a secret pc is an error.
//   - revert bit: an op of zone Z runs inside the zone, so whether it
//     reverts is secret(Z); a require whose condition, joined with the pc,
//     is secret makes it so (checked arithmetic never reverts: check.tl
//     proves it, and guards and invariants are proof obligations). Since a revert
//     undoes the whole op, any public write in such an op, before or after
//     the require, publishes that bit: error. To reveal it on purpose (a
//     withdrawal), declassify the condition in the zone's declassifier.
//   - declassify(e) (an expression) or declassify(atom) (a whole condition)
//     is public, and is allowed only in an op marked declassifier(Z), which
//     can lower only secret(Z) values (scoped read); it never lowers the pc.
//     declassify in a guard (a proof obligation) is an error.
//
// Diagnostics are tlc check's: PATH:LINE: error[flow]: op `NAME`: ...

var fl_strs: [u8; 1024] = ": error[flow]: op `\0`: \0`\0 writes a \0 value to public `\0 value to \0secret(\0)\0 writes public `\0` under a branch on a \0 condition (line \0)\0reads \0 `\0`, but the op is \0; an op reads only its own zone's secrets\0public\0zone(\0parameter `\0` is \0declassify outside a declassifier; only an op marked declassifier(ZONE) lowers a label\0`, but the op can revert on a \0 condition at line \0; the revert leaks one bit (declassify the condition in a declassifier op)\0guard `\0declassify in guard `\0`; a guard cannot lower a label\0\n\0declassifier(\0, but the op is \0";

const FS_HEAD = 0;
const FS_QC = 1;
const FS_Q = 2;
const FS_WRITES = 3;
const FS_TOPUB = 4;
const FS_TO = 5;
const FS_SECRET = 6;
const FS_RP = 7;
const FS_WPUB = 8;
const FS_UNDER = 9;
const FS_CONDL = 10;
const FS_RPAR = 11;
const FS_READS = 12;
const FS_SQ = 13;
const FS_BUTOP = 14;
const FS_SCOPED = 15;
const FS_PUBLIC = 16;
const FS_ZONE = 17;
const FS_PARAM = 18;
const FS_IS = 19;
const FS_DECL = 20;
const FS_REVERT = 21;
const FS_ATLINE = 22;
const FS_LEAK = 23;
const FS_GUARD = 24;
const FS_DGUARD = 25;
const FS_NOLOWER = 26;
const FS_NL = 27;
const FS_DECLR = 28;
const FS_BUT = 29;

const FL_MAX_LC = 64;
const FL_MAX_PW = 512;

var fl_path: [u8; 4097];
var fl_nd: u64;
var fl_o: u64;
var fl_ctx: u64;
var fl_dec: u64;
// The first secret revert condition: its label, line and require's tokens
// (fl_ab_s..fl_ab_e).
var fl_ab: u64;
var fl_ab_line: u64;
var fl_ab_s: u64;
var fl_ab_e: u64;
// The line of the outermost secret branch around the current statement.
var fl_pcl: u64;
var lc_s: [u64; FL_MAX_LC];
var lc_e: [u64; FL_MAX_LC];
var lc_lab: [u64; FL_MAX_LC];
@capacity(FL_MAX_LC, drop) var n_lc: u64;
// Public writes in the current op: line, state, statement tokens.
var pw_line: [u64; FL_MAX_PW];
var pw_st: [u64; FL_MAX_PW];
var pw_s: [u64; FL_MAX_PW];
var pw_e: [u64; FL_MAX_PW];
@capacity(FL_MAX_PW, drop) var n_pw: u64;

fn fl_say(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while n < k && n < 1024 && i < 1024 fuel 1024 {
        if i >= 1024 {
            fail(K_LIMIT, 0);
        }
        if fl_strs[i] == 0 {
            n = n + 1;
        }
        i = i + 1;
    }
    if i >= 1024 {
        fail(K_LIMIT, 0);
    }
    while i < 1024 && fl_strs[i] != 0 fuel 1024 {
        put(fl_strs[i]);
        i = i + 1;
    }
    if i >= 1024 {
        fail(K_LIMIT, 0);
    }
    return 0;
}

fn fl_eflush() -> u64 {
    return tlc_eflush();
}

@total fn fl_zname(z: u64) -> u64 {
    if z < 1 || z > MAX_ZONES {
        fail(K_LIMIT, 0);
    }
    put_src(zn_s[z - 1], zn_e[z - 1]);
    return 0;
}

// "public" or "secret(Z)".
fn fl_lab(z: u64) -> u64 {
    if z == 0 {
        return fl_say(FS_PUBLIC);
    }
    fl_say(FS_SECRET);
    fl_zname(z);
    return fl_say(FS_RP);
}

// The op's context: "public", "zone(Z)" or "declassifier(Z)".
fn fl_ctx_text() -> u64 {
    if fl_ctx == 0 {
        return fl_say(FS_PUBLIC);
    }
    if fl_dec {
        fl_say(FS_DECLR);
    } else {
        fl_say(FS_ZONE);
    }
    fl_zname(fl_ctx);
    return fl_say(FS_RP);
}

// "PATH:LINE: error[flow]: op `NAME`: ", counting the diagnostic.
fn fl_head(line: u64) -> u64 {
    fl_nd = ck_inc(fl_nd);
    let i = 0;
    while i < 4096 fuel 4096 {
        let c = fl_path[i];
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    if i >= 4096 {
        fail(K_LIMIT, 0);
    }
    put(':');
    put_num(line);
    fl_say(FS_HEAD);
    put_src(op_s[fl_o], op_e[fl_o]);
    return fl_say(FS_QC);
}

fn fl_end() -> u64 {
    fl_say(FS_NL);
    return fl_eflush();
}

// The source of tokens a..b, in backquotes.
@total fn fl_toks(a: u64, b: u64) -> u64 {
    put('`');
    if a >= MAX_TOKS || b >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    put_src(tk_s[a], tk_e[b]);
    put('`');
    return 0;
}

@total fn fl_join(a: u64, b: u64) -> u64 {
    if a != 0 {
        return a;
    }
    return b;
}

// The label a read of something labeled z contributes; a secret of another
// zone is an error (reported unless quiet) and contributes nothing more.
fn fl_read(t: u64, z: u64, quiet: u64) -> u64 {
    if z == 0 || z == fl_ctx {
        return z;
    }
    if !quiet {
        if t >= MAX_TOKS {
            fail(K_LIMIT, 0);
        }
        fl_head(tk_line[t]);
        fl_say(FS_READS);
        fl_lab(z);
        fl_say(FS_SQ);
        put_src(tk_s[t], tk_e[t]);
        fl_say(FS_BUTOP);
        fl_ctx_text();
        fl_say(FS_SCOPED);
        fl_end();
    }
    return 0;
}

// A read of state st at token t, each state's scoped-read error reported
// once per op (fl_rd: the states reported).
var fl_rd: u64;

fn fl_read_st(t: u64, st: u64) -> u64 {
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    let quiet = (fl_rd >> st) & 1;
    if st_lab[st] != 0 && st_lab[st] != fl_ctx {
        fl_rd = fl_rd | (1 << st);
    }
    return fl_read(t, st_lab[st], quiet);
}

// The index of the ')' matching the '(' at token t.
@total fn fl_close(t: u64) -> u64 {
    let i = t;
    let depth = 0;
    while i < n_tok fuel MAX_TOKS {
        if tk_tag[i] == T_LPAREN {
            if depth >= MAX_TOKS {
                fail(K_LIMIT, 0);
            }
            depth = depth + 1;
        } else if tk_tag[i] == T_RPAREN {
            if depth < 1 {
                fail(K_LIMIT, 0);
            }
            depth = depth - 1;
            if depth == 0 {
                return i;
            }
        }
        i = i + 1;
    }
    return i;
}

// The join of the labels of the identifiers in tokens a..b-1 (resolved as
// parse.tl does: local, parameter, constant, state), reporting scoped-read
// and declassify errors.
fn fl_range(a: u64, b: u64) -> u64 {
    return fl_range_d(ASM_MAX_DEPTH, a, b);
}

// fl_range with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn fl_range_d(dep: u64, a: u64, b: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let lab = 0;
    let i = a;
    let n = 0;
    while i < b && i < MAX_TOKS && n < MAX_TOKS fuel MAX_TOKS {
        n = n + 1;
        if tk_tag[i] != T_IDENT {
            i = i + 1;
        } else if fl_word(i, 3) && fl_tag(i + 1) == T_LPAREN {
            let c = fl_close(i + 1);
            if c >= MAX_TOKS || c <= i {
                fail(K_LIMIT, 0);
            }
            if !fl_dec {
                fl_head(tk_line[i]);
                fl_say(FS_DECL);
                fl_end();
            }
            // Its reads are still scoped; its value is public.
            fl_range_d(dep - 1, i + 2, c);
            i = c + 1;
        } else {
            lab = fl_join(lab, fl_ident(i));
            i = i + 1;
        }
    }
    return lab;
}

// The label of identifier token t in the current op.
fn fl_ident(t: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let s = tk_s[t];
    let e = tk_e[t];
    let k = n_lc;
    while k > 0 fuel FL_MAX_LC {
        k = k - 1;
        if k >= FL_MAX_LC {
            fail(K_LIMIT, 0);
        }
        if src_eq(lc_s[k], lc_e[k], s, e) {
            if k >= FL_MAX_LC {
                fail(K_LIMIT, 0);
            }
            return lc_lab[k];
        }
    }
    let p = 0;
    while p < op_np[fl_o] && p < MAX_PARAMS fuel MAX_PARAMS {
        let q = op_p0[fl_o] + p;
        if q >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        if src_eq(pa_s[q], pa_e[q], s, e) {
            // A mismatched parameter is reported once, at the op.
            return fl_read(t, pa_lab[q], 1);
        }
        p = p + 1;
    }
    if find_const(s, e) != NIL {
        return 0;
    }
    let st = find_state(s, e);
    if st != NIL {
        return fl_read_st(t, st);
    }
    return 0;
}

// Report each declassify in guard g's condition (tokens gd_at[g]..b-1).
fn fl_guard_declassify(g: u64, b: u64) -> u64 {
    if g >= MAX_GUARDS {
        fail(K_LIMIT, 0);
    }
    let i = gd_at[g];
    while i < b && i < MAX_TOKS fuel MAX_TOKS {
        if fl_word(i, 3) && fl_tag(i + 1) == T_LPAREN {
            fl_head(tk_line[i]);
            fl_say(FS_DGUARD);
            put_src(gd_s[g], gd_e[g]);
            fl_say(FS_NOLOWER);
            fl_end();
        }
        i = i + 1;
    }
    return 0;
}

// The first token at or after t with tag tag.
// Token t's tag (t inside the token arrays).
@total fn fl_tag(t: u64) -> u64 {
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    return tk_tag[t];
}

// The next token at or after t: below MAX_TOKS.
@total fn fl_next(t: u64) -> u64 {
    if t >= MAX_TOKS - 1 {
        fail(K_LIMIT, 0);
    }
    return t + 1;
}

@total fn fl_find(t: u64, tag: u64) -> u64 {
    let i = t;
    while i < n_tok && tk_tag[i] != tag fuel MAX_TOKS {
        i = i + 1;
    }
    return i;
}

fn fl_block(t: u64, pc: u64) -> u64 {
    return fl_block_d(ASM_MAX_DEPTH, t, pc);
}

// fl_block with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn fl_block_d(dep: u64, t: u64, pc: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    let i = fl_next(t);
    if i >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let steps = 0;
    while steps < MAX_TOKS && fl_tag(i) != T_RBRACE fuel MAX_TOKS {
        i = fl_stmt_d(dep - 1, i, pc);
        steps = steps + 1;
    }
    if steps >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    return fl_next(i);
}

// Note a require whose condition is labeled l (statement tokens a..b).
@total fn fl_abort(l: u64, line: u64, a: u64, b: u64) -> u64 {
    if l != 0 && fl_ab == 0 {
        fl_ab = l;
        fl_ab_line = line;
        fl_ab_s = a;
        fl_ab_e = b;
    }
    return 0;
}

// One statement at token t under pc; the token after it.
fn fl_stmt(t: u64, pc: u64) -> u64 {
    return fl_stmt_d(ASM_MAX_DEPTH, t, pc);
}

// fl_stmt with a depth budget dep, which the call-depth trap (ASM_MAX_DEPTH frames) bounds anyway.
@rec(ASM_MAX_DEPTH) fn fl_stmt_d(dep: u64, t: u64, pc: u64) -> u64 {
    if dep == 0 {
        rt_fatal(2);
    }
    if t >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    let line = tk_line[t];
    if is_kw(t, W_REQUIRE) {
        let el = t + 1;
        while !is_kw(el, W_ELSE) && el < n_tok fuel MAX_TOKS {
            el = el + 1;
        }
        let semi = fl_find(el, T_SEMI);
        fl_abort(fl_join(fl_range(t + 1, el), pc), line, t, semi);
        return fl_next(semi);
    }
    if is_kw(t, W_LET) {
        let semi = fl_find(t, T_SEMI);
        let l = fl_join(fl_range(t + 3, semi), pc);
        if n_lc < FL_MAX_LC {
            if t >= MAX_TOKS - 1 {
                fail(K_LIMIT, 0);
            }
            lc_s[n_lc] = tk_s[t + 1];
            lc_e[n_lc] = tk_e[t + 1];
            lc_lab[n_lc] = l;
            n_lc = n_lc + 1;
        }
        return fl_next(semi);
    }
    if is_kw(t, W_IF) {
        let b = fl_find(t, T_LBRACE);
        let l = fl_range(t + 1, b);
        let saved = fl_pcl;
        if pc == 0 && l != 0 {
            fl_pcl = line;
        }
        let npc = fl_join(pc, l);
        let n = fl_block_d(dep - 1, b, npc);
        if is_kw(n, W_ELSE) {
            let n1 = fl_next(n);
            if is_kw(n1, W_IF) {
                n = fl_stmt_d(dep - 1, n1, npc);
            } else {
                n = fl_block_d(dep - 1, n1, npc);
            }
        }
        fl_pcl = saved;
        return n;
    }
    // Assignment: TARGET[keys] (= | += | -=) value;
    let st = find_state(tk_s[t], tk_e[t]);
    let a = t + 1;
    if a >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    while a < n_tok && tk_tag[a] != T_ASSIGN && tk_tag[a] != T_PLUS_ASSIGN && tk_tag[a] != T_MINUS_ASSIGN fuel MAX_TOKS {
        a = a + 1;
    }
    let semi = fl_find(a, T_SEMI);
    if st >= MAX_STATES {
        fail(K_LIMIT, 0);
    }
    let tl = st_lab[st];
    if a >= MAX_TOKS {
        fail(K_LIMIT, 0);
    }
    if tk_tag[a] != T_ASSIGN {
        // += and -= read the target.
        fl_read_st(t, st);
    }
    let vl = fl_join(fl_range(t + 1, a), fl_range(a + 1, semi));
    if tl == 0 {
        if vl != 0 {
            fl_head(line);
            fl_toks(t, semi);
            fl_say(FS_WRITES);
            fl_lab(vl);
            fl_say(FS_TOPUB);
            put_src(st_s[st], st_e[st]);
            fl_say(FS_Q);
            fl_end();
        } else if pc != 0 {
            fl_head(line);
            fl_toks(t, semi);
            fl_say(FS_WPUB);
            if st >= MAX_STATES {
                fail(K_LIMIT, 0);
            }
            put_src(st_s[st], st_e[st]);
            fl_say(FS_UNDER);
            fl_lab(pc);
            fl_say(FS_CONDL);
            put_num(fl_pcl);
            fl_say(FS_RPAR);
            fl_end();
        } else if n_pw < FL_MAX_PW {
            pw_line[n_pw] = line;
            pw_st[n_pw] = st;
            pw_s[n_pw] = t;
            pw_e[n_pw] = semi;
            n_pw = n_pw + 1;
        }
    } else {
        let el = fl_join(vl, pc);
        if el != 0 && el != tl {
            fl_head(line);
            fl_toks(t, semi);
            fl_say(FS_WRITES);
            fl_lab(el);
            fl_say(FS_TO);
            fl_lab(tl);
            fl_say(FS_SQ);
            if st >= MAX_STATES {
                fail(K_LIMIT, 0);
            }
            put_src(st_s[st], st_e[st]);
            fl_say(FS_Q);
            fl_end();
        }
    }
    return fl_next(semi);
}

fn fl_op(o: u64) -> u64 {
    fl_o = o;
    fl_ctx = op_zone[o];
    fl_dec = op_decl[o];
    fl_ab = 0;
    fl_pcl = 0;
    n_lc = 0;
    n_pw = 0;
    fl_rd = 0;
    let p = 0;
    while p < op_np[o] && p < MAX_PARAMS fuel MAX_PARAMS {
        let q = op_p0[o] + p;
        if q >= MAX_ALL_PARAMS {
            fail(K_LIMIT, 0);
        }
        if pa_lab[q] != 0 && pa_lab[q] != fl_ctx {
            fl_head(op_line[o]);
            fl_say(FS_PARAM);
            put_src(pa_s[q], pa_e[q]);
            fl_say(FS_IS);
            fl_lab(pa_lab[q]);
            fl_say(FS_BUT);
            fl_ctx_text();
            fl_say(FS_SCOPED);
            fl_end();
        }
        p = p + 1;
    }
    // A guard the op triggers is a proof obligation (check.tl proves the
    // op's requires establish it), not a runtime check: it reads nothing at
    // run time, so only a declassify in it is reported.
    let k = 0;
    while k < op_ng[o] && k < MAX_OGS fuel MAX_OGS {
        if o >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        if o >= MAX_OPS {
            fail(K_LIMIT, 0);
        }
        let g = fl_og_g_at(o, k);
        let b = gd_at[g];
        while !is_kw(b, W_BEFORE) && b < n_tok fuel MAX_TOKS {
            b = b + 1;
        }
        fl_guard_declassify(g, b);
        k = k + 1;
    }
    // op_bt is the first token after the zone clauses; another clause (such
    // as lang3's cost N) may follow them.
    fl_block(fl_find(op_bt[o], T_LBRACE), 0);
    if fl_ab != 0 {
        let w = 0;
        while w < n_pw fuel FL_MAX_PW {
            fl_head(pw_line[w]);
            fl_toks(pw_s[w], pw_e[w]);
            fl_say(FS_WPUB);
            put_src(st_s[pw_st[w]], st_e[pw_st[w]]);
            fl_say(FS_REVERT);
            fl_lab(fl_ab);
            fl_say(FS_ATLINE);
            put_num(fl_ab_line);
            put(' ');
            put('(');
            fl_toks(fl_ab_s, fl_ab_e);
            put(')');
            fl_say(FS_LEAK);
            fl_end();
            w = w + 1;
        }
    }
    return 0;
}

// Check every op; the number of diagnostics printed (to stderr, as
// tlc_diag) for the program at the NUL-terminated path.
@span(path, 4097) fn flow_check(path: u64) -> u64 {
    if !fl_used {
        return 0;
    }
    let i = 0;
    while i < 4096 fuel 4096 {
        let c = load8(path + i);
        fl_path[i] = c;
        if c == 0 {
            break;
        }
        i = i + 1;
    }
    fl_path[4096] = 0;
    fl_nd = 0;
    let o = 0;
    while o < n_ops fuel MAX_OPS {
        fl_op(o);
        o = o + 1;
    }
    return fl_nd;
}

// og_g[op_g0[op] + k], with the checks' bounds on both indexes.
@total fn fl_og_g_at(op: u64, k: u64) -> u64 {
    if op >= MAX_OPS || k >= MAX_OGS {
        fail(K_LIMIT, 0);
    }
    let b = op_g0[op];
    if b >= MAX_OGS {
        fail(K_LIMIT, 0);
    }
    let j = b + k;
    if j >= MAX_OGS {
        fail(K_LIMIT, 0);
    }
    return og_g[j];
}
@halts("the compiler: a bad program or a full table stops it with its error code");
