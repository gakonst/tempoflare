// Differential oracle for the Simplex model against commonware (tl0).
//
// All comparison logic is here; oracle-simplex/ (Rust) only executes events
// on a commonware_consensus::simplex Engine (2026.10.0) playing participant
// 0 and reports what it sent. proto_ext_dst.tl's simulation runs as usual
// (kmode 1) with node 0 as the node under comparison; every event that
// reaches node 0 (a delivered vote, its view timer, the start) is also sent
// to the shim, and after it the votes node 0 emitted for the first time in
// the tl model are compared, as a set, with the votes the engine emitted for
// the first time. Byzantine and honest peers exist on the commonware side
// only as keys: the shim signs and delivers whatever vote the tl network
// delivers to node 0.
//
// Pipe protocol (tl stdout -> shim stdin, shim stdout -> tl stdin), one
// session per seed:
//   blk <id> <view> <parent> <payload>   the tl block table (digest = id)
//   init <leader_offset> <certfail> <seed>   start the engine; it replies
//   v n|z|f <signer> <block|view>        deliver a signed vote to node 0
//   t                                    advance time past node 0's timers
//   q                                    end the session
// Each command except q is answered by lines "o n <block>", "o z <view>",
// "o f <block>" (votes the engine sent), "F <block>" (finalizations it
// reported), "# ..." (notes), then ".".
// Reports go to stderr. Configurations: one epoch, term length 1 (Tempo's),
// certify failure on (cfg 2) or off (cfg 0).

var or_on: u64;
var or_beyond: u64;
var or_seed: u64;
var or_ev: u64;
var or_div: u64;
var or_runs_div: u64;
var or_total_div: u64;
var or_total_ev: u64;
var or_notes: u64;
var or_cw_fin: u64;
var or_kind: u64;
var or_src: u64;
var or_arg: u64;
var t_seen: [u8; 2400];
var c_seen: [u8; 2400];
var t_new: [u64; 256];
@range(256) var t_nn: u64;
var c_new: [u64; 256];
@range(256) var c_nn: u64;
var ob: [u8; 65536];
@range(65536) var ob_n: u64;
var eb: [u8; 4096];
@range(4096) var eb_n: u64;
var ib: [u8; 65536];
@range(65536) var ib_pos: u64;
@range(65536) var ib_len: u64;
var lb: [u8; 512];
@range(512) var lb_n: u64;
var or_sum_t: u64;
var or_sum_c: u64;
var or_only_t: u64;
var or_only_c: u64;
// ob_num/e_num digits, least significant first.
@range(9) var or_dig: [u8; 20];

// Counters halt past 2^62 instead of overflowing (never reached).
const OR_CAP = 4611686018427387904;

@halts("halt primitive: stops the process") fn or_exit(code: u64) -> ! {
    exit(code);
    return 0;
}

fn or_add(a: u64, b: u64) -> u64 {
    if a < OR_CAP && b < OR_CAP {
        return a + b;
    }
    rt_fatal(70);
    return OR_CAP;
}

@total fn ob_flush() -> u64 {
    if ob_n > 0 {
        write(1, ob, 0, ob_n);
    }
    ob_n = 0;
    return 0;
}

@pre(c <= 255) fn ob_put(c: u64) -> u64 {
    if ob_n >= 65536 {
        ob_flush();
    }
    let n = ob_n;
    if n < 65536 {
        ob[n] = c;
        ob_n = n + 1;
    }
    return 0;
}

fn ob_num(v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        or_dig[n] = x % 10;
        x = x / 10;
        n = n + 1;
        if x == 0 {
            break;
        }
    }
    let j = 0;
    while j < 20 fuel 20 {
        if n > 0 && n <= 20 {
            n = n - 1;
            ob_put('0' + or_dig[n]);
        } else {
            break;
        }
        j = j + 1;
    }
    return 0;
}

@total fn e_flush() -> u64 {
    if eb_n > 0 {
        write(2, eb, 0, eb_n);
    }
    eb_n = 0;
    return 0;
}

@pre(c <= 255) fn e_put(c: u64) -> u64 {
    if eb_n >= 4096 {
        e_flush();
    }
    let n = eb_n;
    if n < 4096 {
        eb[n] = c;
        eb_n = n + 1;
    }
    return 0;
}

fn e_num(v: u64) -> u64 {
    let n = 0;
    let x = v;
    while n < 20 fuel 20 {
        or_dig[n] = x % 10;
        x = x / 10;
        n = n + 1;
        if x == 0 {
            break;
        }
    }
    let j = 0;
    while j < 20 fuel 20 {
        if n > 0 && n <= 20 {
            n = n - 1;
            e_put('0' + or_dig[n]);
        } else {
            break;
        }
        j = j + 1;
    }
    return 0;
}

fn e_word(w: u64) -> u64 {
    let x = w;
    let n = 0;
    while n < 8 fuel 8 {
        if x == 0 {
            break;
        }
        e_put(x & 255);
        x = x >> 8;
        n = n + 1;
    }
    return 0;
}

// Read one line from stdin into lb; returns 0 at end of input.
// read(2) into ib; a read error counts as end of input.
@total fn ib_fill() -> u64 {
    let r = read(0, ib, 0, 65536);
    if r > 65536 {
        return 0;
    }
    return r;
}

fn read_line() -> u64 {
    lb_n = 0;
    let it = 0;
    while it < 1048576 fuel 1048576 {
        if ib_pos >= ib_len {
            let r = ib_fill();
            if r <= 65536 {
                ib_len = r;
            } else {
                ib_len = 0;
            }
            ib_pos = 0;
            if ib_len == 0 {
                return lb_n;
            }
        }
        let pos = ib_pos;
        let len = ib_len;
        if pos < len && pos < 65536 {
            let c = ib[pos];
            ib_pos = pos + 1;
            if c == '\n' {
                return lb_n + 1;
            }
            let n = lb_n;
            if n < 512 {
                lb[n] = c;
                lb_n = n + 1;
            }
        }
        it = it + 1;
    }
    // a line longer than the read budget: halt, as the old fuel trap did
    rt_fatal(70);
    return 0;
}

fn lb_num(at: u64) -> u64 {
    let v = 0;
    let k = at;
    let n = lb_n;
    while k < 512 && k < n && lb[k] >= '0' && lb[k] <= '9' fuel 512 {
        let d = lb[k];
        if v < 100000000000000000 && d >= '0' {
            v = v * 10 + (d - '0');
        }
        k = k + 1;
    }
    return v;
}

// A vote as one number: kind * MAXB + arg (arg a block id or a view).
@pre(kind <= 2 && arg < MAXB) fn vote_code(kind: u64, arg: u64) -> u64 {
    return kind * MAXB + arg;
}

fn put_vote(code: u64) -> u64 {
    let kind = code / MAXB;
    if kind == K_NOTAR {
        e_put('n');
    } else if kind == K_NULL {
        e_put('z');
    } else {
        e_put('f');
    }
    e_num(code % MAXB);
    if kind != K_NULL {
        e_put('v');
        e_num(b_view[code % MAXB]);
    }
    return 0;
}

// Hook: node j emitted a vote in the tl model.
fn or_emit(j: u64, kind: u64, arg: u64) -> u64 {
    if or_on == 0 || j != 0 {
        return 0;
    }
    if kind <= 2 && arg < MAXB {
        let c = vote_code(kind, arg);
        if c < 2400 && t_seen[c] == 0 {
            t_seen[c] = 1;
            or_sum_t = or_add(or_sum_t, 1);
            let n = t_nn;
            if n < 256 {
                t_new[n] = c;
                t_nn = n + 1;
            }
        }
    }
    return 0;
}

fn or_begin_start() -> u64 {
    if or_on == 0 {
        return 0;
    }
    or_kind = 9;
    t_nn = 0;
    return 0;
}

fn or_begin_vote(kind: u64, src: u64, arg: u64) -> u64 {
    if or_on == 0 {
        return 0;
    }
    or_kind = kind;
    or_src = src;
    or_arg = arg;
    t_nn = 0;
    ob_put('v');
    ob_put(' ');
    if kind == K_NOTAR {
        ob_put('n');
    } else if kind == K_NULL {
        ob_put('z');
    } else {
        ob_put('f');
    }
    ob_put(' ');
    ob_num(src);
    ob_put(' ');
    if kind == K_NULL {
        ob_num(arg % VS);
    } else {
        ob_num(arg);
    }
    ob_put('\n');
    return 0;
}

fn or_begin_timer() -> u64 {
    if or_on == 0 {
        return 0;
    }
    or_kind = 8;
    t_nn = 0;
    ob_put('t');
    ob_put('\n');
    return 0;
}

fn in_list(c: u64, which: u64) -> u64 {
    let k = 0;
    if which == 0 {
        while k < 256 && k < t_nn fuel 256 {
            if t_new[k] == c {
                return 1;
            }
            k = k + 1;
        }
        return 0;
    }
    while k < 256 && k < c_nn fuel 256 {
        if c_new[k] == c {
            return 1;
        }
        k = k + 1;
    }
    return 0;
}

fn put_event() -> u64 {
    if or_kind == 9 {
        e_word(0x7472617473);
    } else if or_kind == 8 {
        e_word(0x74756f656d6974);
    } else {
        e_word(0x20726576696c6564);
        let kd = or_kind;
        if kd <= 2 {
            put_vote(vote_code(kd, or_arg % MAXB));
        }
        e_word(0x2079622820);
        e_num(or_src);
        e_put(')');
    }
    return 0;
}

// Read the shim's reply to the current event and compare.
fn or_end() -> u64 {
    if or_on == 0 {
        return 0;
    }
    ob_flush();
    c_nn = 0;
    let it = 0;
    let got_end = 0;
    while it < 1048576 fuel 1048576 {
        it = it + 1;
        if read_line() == 0 {
            e_word(0x2065706970206f6e);
            e_put('\n');
            e_flush();
            or_exit(4);
        }
        if lb_n >= 1 && lb[0] == '.' {
            got_end = 1;
            break;
        }
        if lb_n >= 5 && lb[0] == 'o' {
            let kind = K_NOTAR;
            if lb[2] == 'z' {
                kind = K_NULL;
            } else if lb[2] == 'f' {
                kind = K_FIN;
            }
            let arg = lb_num(4);
            let vw = arg;
            let nb = nblocks;
            let mv = nv;
            if kind != K_NULL && arg < nb && arg < MAXB {
                vw = b_view[arg];
            }
            if kind <= 2 && arg < nb && arg < MAXB && vw <= mv {
                let c = vote_code(kind, arg);
                if c < 2400 && c_seen[c] == 0 {
                    c_seen[c] = 1;
                    or_sum_c = or_add(or_sum_c, 1);
                    let n = c_nn;
                    if n < 256 {
                        c_new[n] = c;
                        c_nn = n + 1;
                    }
                }
            } else {
                or_beyond = or_add(or_beyond, 1);
            }
        } else if lb_n >= 1 && lb[0] == 'F' {
            or_cw_fin = or_add(or_cw_fin, 1);
        } else if lb_n >= 1 && lb[0] == '#' {
            or_notes = or_add(or_notes, 1);
            if or_notes <= 8 {
                e_word(0x2065746f6e2020);
                let k = 0;
                let n = lb_n;
                while k < n fuel 512 {
                    e_put(lb[k]);
                    k = k + 1;
                }
                e_put('\n');
            }
        }
    }
    if got_end == 0 {
        // no end marker within the read budget: halt, as the old fuel trap did
        rt_fatal(70);
    }
    or_ev = or_add(or_ev, 1);
    let tn = t_nn;
    let cn = c_nn;
    let same = 1;
    let k = 0;
    while k < 256 && k < tn fuel 256 {
        if in_list(t_new[k], 1) == 0 {
            same = 0;
        }
        k = k + 1;
    }
    k = 0;
    while k < 256 && k < cn fuel 256 {
        if in_list(c_new[k], 0) == 0 {
            same = 0;
        }
        k = k + 1;
    }
    if same == 0 {
        or_div = or_add(or_div, 1);
        if or_div <= 6 {
            e_word(0x6465657320766964);
            e_put(' ');
            e_num(or_seed);
            e_word(0x207665202020);
            e_num(or_ev);
            e_put(' ');
            put_event();
            e_word(0x205b6c7420);
            k = 0;
            while k < 256 && k < tn fuel 256 {
                put_vote(t_new[k]);
                e_put(' ');
                k = k + 1;
            }
            e_word(0x5b776320205d);
            k = 0;
            while k < 256 && k < cn fuel 256 {
                put_vote(c_new[k]);
                e_put(' ');
                k = k + 1;
            }
            e_put(']');
            e_put('\n');
            e_flush();
        }
    }
    return 0;
}

fn or_run_begin(seed: u64) -> u64 {
    or_seed = seed;
    or_ev = 0;
    or_div = 0;
    or_notes = 0;
    or_cw_fin = 0;
    or_sum_t = 0;
    or_sum_c = 0;
    let x = 0;
    while x < 2400 fuel 2400 {
        t_seen[x] = 0;
        c_seen[x] = 0;
        x = x + 1;
    }
    let b = 0;
    let nb = nblocks;
    while b < MAXB && b < nb fuel MAXB {
        ob_word(0x206b6c62);
        ob_num(b);
        ob_put(' ');
        ob_num(b_view[b]);
        ob_put(' ');
        ob_num(b_parent[b]);
        ob_put(' ');
        ob_num(b_payload[b]);
        ob_put('\n');
        b = b + 1;
    }
    ob_word(0x2074696e69);
    ob_num(loff);
    ob_put(' ');
    ob_num(x_cf);
    ob_put(' ');
    ob_num(seed);
    ob_put('\n');
    return 0;
}

fn ob_word(w: u64) -> u64 {
    let x = w;
    let n = 0;
    while n < 8 fuel 8 {
        if x == 0 {
            break;
        }
        ob_put(x & 255);
        x = x >> 8;
        n = n + 1;
    }
    return 0;
}

fn or_run_end() -> u64 {
    ob_put('q');
    ob_put('\n');
    ob_flush();
    let only_t = 0;
    let only_c = 0;
    let x = 0;
    while x < 2400 fuel 2400 {
        if t_seen[x] == 1 && c_seen[x] == 0 {
            only_t = or_add(only_t, 1);
        }
        if c_seen[x] == 1 && t_seen[x] == 0 {
            only_c = or_add(only_c, 1);
        }
        x = x + 1;
    }
    let tfin = 0;
    let b = 0;
    let nb = nblocks;
    while b < MAXB && b < nb fuel MAXB {
        tfin = or_add(tfin, dfin[b]);
        b = b + 1;
    }
    or_only_t = or_add(or_only_t, only_t);
    or_only_c = or_add(or_only_c, only_c);
    or_total_ev = or_add(or_total_ev, or_ev);
    or_total_div = or_add(or_total_div, or_div);
    if or_div > 0 {
        or_runs_div = or_add(or_runs_div, 1);
    }
    e_word(0x64656573206e7572);
    e_put(' ');
    e_num(or_seed);
    e_word(0x2073747665202020);
    e_num(or_ev);
    e_word(0x2076696420);
    e_num(or_div);
    e_word(0x207365746f767420);
    e_num(or_sum_t);
    e_word(0x207365746f766320);
    e_num(or_sum_c);
    e_word(0x20742d796c6e6f20);
    e_num(only_t);
    e_word(0x20632d796c6e6f20);
    e_num(only_c);
    e_word(0x206e69667420);
    e_num(tfin);
    e_word(0x206e69666320);
    e_num(or_cw_fin);
    e_word(0x20686d20);
    e_num(d_fin_height);
    e_put('\n');
    e_flush();
    return 0;
}

fn or_main(seeds: u64, views: u64, base: u64, cfg: u64) -> u64 {
    if cfg == 2 {
        ext_config(1, 1, 1, 1);
    } else {
        ext_config(1, 1, 0, 1);
    }
    or_on = 1;
    if seeds > 1048576 {
        // more seeds than the loop's fuel: halt, as the old fuel trap did
        rt_fatal(70);
    }
    let s = 0;
    while s < 1048576 && s < seeds fuel 1048576 {
        dst_run(or_add(base, s), views, 0, 20000);
        s = s + 1;
    }
    e_word(0x20656c6361726f);
    e_word(0x2073747665202020);
    e_num(or_total_ev);
    e_word(0x2076696420);
    e_num(or_total_div);
    e_word(0x207669646e757220);
    e_num(or_runs_div);
    e_word(0x20742d796c6e6f20);
    e_num(or_only_t);
    e_word(0x20632d796c6e6f20);
    e_num(or_only_c);
    e_word(0x20646e6f79656220);
    e_num(or_beyond);
    e_put('\n');
    e_flush();
    if or_total_div > 0 {
        return 3;
    }
    return 0;
}


@deterministic;
@kinds("outside the node: compares its K_ kinds as numbers");
