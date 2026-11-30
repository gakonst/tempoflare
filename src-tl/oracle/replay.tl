// The oracle's frame and comparison core (build after rt.tl u256.tl lex.tl
// parse.tl num.tl prover.tl check.tl interp.tl sys.tl; the drivers are
// drivers/oracle_replay.tl, and drivers/oracle_live.tl with oracle/live.tl).
// rp_pair() applies one request/reply pair of the tl-ref wire protocol
// (docs/ARCHITECTURE.md, Oracle) to the tl side; replay() feeds it a recorded trace
// ("TLORTRC1", "TLORTRC2" or "TLORTRC3", then request and reply frames in pairs), and
// live.tl feeds it the frames of a session with tl-ref:
//
//   - CELLS (m > 0) sets the cell list, CELLS (m = 0) reuses it; its reply
//     is compared with the state after an OP, and loaded otherwise
//     (genesis, ENV, REGRANT);
//   - EXTERNS writes every extern cell of its reply;
//   - OP runs the op by name and compares the outcome: OK, or REVERT with
//     the same reason name;
//   - NEW sets the program's TOKEN constant from its reply; ENV, REGRANT,
//     COUNTER and v2's TIME, PERMIT and UNIVERSE change nothing on the tl
//     side (their effects reach it through the next CELLS and EXTERNS);
//   - EXTERNS2 (16) writes two-key extern cells (name, k0, k1, value);
//   - WITNESS (18) keeps its reply, the OP's words with the WITNESS arguments
//     filled by the reference, and the next OP runs with them on every side
//     (words after an op's arguments are reference context, such as fees.tl's
//     beneficiary);
//   - EDIT (17; the shim edited its reference) makes the next CELLS a load.
//
// Before the summary, "cover: n/N ops ok and checked" counts the program's
// ops that ran OK on the reference and matched every cell at least once.
//
// The tl side is reached only through side_put, side_get and side_call
// (interp.tl today; another side hooks in there).
//
// With oracle/native_g0.tl and the program's gen0 module linked, every op
// also runs natively (the module, the third side) on its own copy of the cells, loaded and compared the
// same way; its mismatches print "divergence step N op X native ..." lines
// and a second summary line "native: N ops, M matched, D divergences (C
// cells)". rp_native = 0 turns the native side off (oracle/native_off.tl's
// NAT_ON).
//
// Each mismatch prints one "divergence" line (step, op, cell or outcome, tl
// value, reference value) and the reference's value is loaded, so a
// divergence is counted once. Frames are read through a fixed buffer, so a
// trace of any length streams.

const TR_BUF = 1048576;
const MAX_CELLS = 65536;
const FW_CAP = 196608;
const TR_FUEL = 4000000000;

const T_NEW = 1;
const T_OP = 2;
const T_CELLS = 3;
const T_EXTERNS = 4;
const T_ENV = 5;
const T_REGRANT = 6;
const T_COUNTER = 7;
const T_TIME = 8;
const T_PERMIT = 9;
const T_UNIVERSE = 10;
const T_EXTERNS2 = 16;
const T_EDIT = 17;
const T_WITNESS = 18;
const MAGIC_V1 = 0x31435254524f4c54;
const MAGIC_V2 = 0x32435254524f4c54;

// What the last request was, for the CELLS that follow it.
const LAST_LOAD = 0;
const LAST_OP = 1;

// Every message, one string (tl0 has string initializers, not string
// expressions): put_msg(offset, length) prints a slice of it.
const MSG_LEN = 753;
var msgs: [u8; MSG_LEN] = "replay: cannot read the trace\nreplay: truncated frame header\nreplay: frame too long\nreplay: truncated frame\ndivergence step  op replay: bad CELLS request\nreplay: state not in the program: replay: CELLS reply does not match its list\ncell  tl  ref replay: bad EXTERNS reply\nreplay: extern not in the program: okrevert fault overflowfault underflowerror  outcome tl not-in-program ref outcome tl replay: not a TLORTRC1 trace\nreplay: request without a reply\nreplay: unknown request tag replay:  ops,  matched,  divergences ( cells)\nscan:  ops ( ok,  revert,  error),  env,  regrant,  externs,  cells requests over  cells\n cells,  times,  permits\ncover:  ops ok and checked,  witnesses,  edits; uncovered:replay: bad WITNESS reply\nreplay: bad EXTERNS2 reply\n";

@total fn put_msg(o: u64, n: u64) -> u64 {
    if o > MSG_LEN {
        tr_die(2);
        return 0;
    }
    if n > MSG_LEN - o {
        tr_die(2);
        return 0;
    }
    let i = 0;
    while i < n fuel MSG_LEN {
        let k = o + i;
        if k >= MSG_LEN {
            break;
        }
        put(msgs[k]);
        i = i + 1;
    }
    return 0;
}

var tr_fd: u64;
var tr_buf: u64;
var tr_bufb: [u8; 1048640];
var tr_len: u64;
var tr_pos: u64;
var tr_eof: u64;

// The request and reply frames of the current pair: tag, word count and
// words (4 limbs each) in the arena.
var rq_tag: u64;
var rq_n: u64;
var rq_w: u64;
var rp_tag: u64;
var rp_n: u64;
var rp_w: u64;
// Their words (fixed arrays: oracle/live.tl's lv_rqw and lv_rpw are proven
// spans of them).
var rq_buf: [u8; 6291456];
var rp_buf: [u8; 6291456];

// The cell list: state index and key limbs (k0 then k1) per cell.
var cl_n: u64;
var cl_st: [u64; MAX_CELLS];
var cl_k: u64;
var cl_kb: [u8; 4194304];

var rp_ops: u64;
var rp_matched: u64;
var rp_div: u64;
var rp_steps: u64;
var rp_pending: u64;
var rp_bad: u64;
var rp_op: u64;
var rp_step: u64;
var rp_last: u64;
var rp_cells: u64;

// The native side: on, whether the last OP ran natively, and its counts.
// It compiles lazily, at the first OP, after NEW set TOKEN.
var rp_native: u64;
var rn_ran: u64;
var rn_bad: u64;
var rn_ops: u64;
var rn_matched: u64;
var rn_div: u64;
var rn_cells: u64;
const NMSG_LEN = 48;
var nmsgs: [u8; NMSG_LEN] = "native fault native: no module for this program\n";

// The native side's line: "native: N ops, M matched, D divergences (C
// cells)" (oracle/live.tl prints it too).
@total fn put_native() -> u64 {
    put_nmsg(13, 8); // "native: "
    put_num(rn_ops);
    put_msg(490, 6); // " ops, "
    put_num(rn_matched);
    put_msg(496, 10); // " matched, "
    put_num(rn_div);
    put_msg(506, 14); // " divergences ("
    put_num(rn_cells);
    put_msg(520, 8); // " cells)\n"
    return 0;
}

@total fn put_nmsg(o: u64, n: u64) -> u64 {
    if o > NMSG_LEN {
        tr_die(2);
        return 0;
    }
    if n > NMSG_LEN - o {
        tr_die(2);
        return 0;
    }
    let i = 0;
    while i < n fuel NMSG_LEN {
        let k = o + i;
        if k >= NMSG_LEN {
            break;
        }
        put(nmsgs[k]);
        i = i + 1;
    }
    return 0;
}

// WITNESS: the reference's reply (the OP's words with its WITNESS arguments
// filled) is what the next OP runs with.
const WT_CAP = 64;
var wt_pend: u64;
var wt_n: u64;
var wt_w: u64;
var wt_wb: [u8; 2048];
var rp_wit: u64;
var rp_edits: u64;
// Coverage: per op, the ops the reference ran OK that matched every cell.
var rp_okref: u64;
var cov_ok: [u64; MAX_OPS];

@total fn tr_die(code: u64) -> ! {
    flush();
    exit(code);
    return 0;
}

// Make k bytes available at tr_pos; 1 when they are.
@total fn tr_ensure(k: u64) -> u64 {
    let b = bufaddr(tr_bufb);
    let len = tr_len;
    let pos = tr_pos;
    if len > TR_BUF {
        tr_die(2);
        return 0;
    }
    if pos > len {
        tr_die(2);
        return 0;
    }
    if len - pos >= k {
        return 1;
    }
    if tr_eof {
        return 0;
    }
    let rem = len - pos;
    if rem > 64 {
        tr_die(2);
        return 0;
    }
    let i = 0;
    while i < rem fuel 64 {
        let a = pos + i;
        if a >= TR_BUF {
            tr_die(2);
            return 0;
        }
        store8(b + i, load8(b + a));
        i = i + 1;
    }
    tr_len = rem;
    tr_pos = 0;
    len = rem;
    // Stop as soon as k bytes are there: a pipe (live.tl) has no more yet.
    if k > 64 {
        tr_die(2);
        return 0;
    }
    // Each read brings at least one byte, so k <= 64 reads do.
    let it = 0;
    while it < 64 fuel 64 {
        if len >= k || len >= TR_BUF {
            break;
        }
        it = it + 1;
        let r = syscall6(SYS_READ, tr_fd, b + len, TR_BUF - len, 0, 0, 0);
        if slt(r, 0) == 1 {
            rp_msg_read();
            tr_die(2);
            return 0;
        }
        if r == 0 {
            tr_eof = 1;
            break;
        }
        if r > TR_BUF - len {
            tr_die(2);
            return 0;
        }
        len = len + r;
        tr_len = len;
    }
    return len >= k;
}

@total fn rp_msg_read() -> u64 {
    put_msg(0, 30); // "replay: cannot read the trace\n"
    return 0;
}


// Read one frame into (tag, n, words at w); 0 at a clean end of file.
var fr_tag: u64;
var fr_n: u64;
@total @span(w, TC_FWB) fn tr_frame(w: u64) -> u64 {
    if !tr_ensure(8) {
        if tr_len != tr_pos {
            put_msg(30, 31); // "replay: truncated frame header\n"
            tr_die(2);
        }
        return 0;
    }
    let b = bufaddr(tr_bufb);
    let pos = tr_pos;
    if pos > TR_BUF - 8 {
        tr_die(2);
        return 0;
    }
    let h = load64(b + pos);
    tr_pos = pos + 8;
    fr_tag = h & M32;
    fr_n = h >> 32;
    if fr_n > FW_CAP {
        put_msg(61, 23); // "replay: frame too long\n"
        tr_die(2);
        return 0;
    }
    let n = fr_n;
    let i = 0;
    while i < n fuel FW_CAP {
        if !tr_ensure(32) {
            put_msg(84, 24); // "replay: truncated frame\n"
            tr_die(2);
            return 0;
        }
        pos = tr_pos;
        if pos > TR_BUF - 32 {
            tr_die(2);
            return 0;
        }
        let d = w + i * 32;
        store64(d, load64(b + pos));
        store64(d + 8, load64(b + pos + 8));
        store64(d + 16, load64(b + pos + 16));
        store64(d + 24, load64(b + pos + 24));
        tr_pos = pos + 32;
        i = i + 1;
    }
    return 1;
}

// The reply just read (fr_tag, fr_n, words at rp_w) to request rq_tag, a
// v3 DELTA expanded (oracle/trc.tl), into rp_tag and rp_n.
@total fn tr_reply() -> u64 {
    tc_dec(rq_tag, fr_tag, fr_n, rp_rpb());
    if tc_bad {
        put_msg(84, 24); // "replay: truncated frame\n"
        tr_die(2);
    }
    rp_tag = tc_tag;
    rp_n = tc_n;
    return 0;
}

// Byte i of the name word at w.
@total @span(w, 32) fn nm_byte(w: u64, i: u64) -> u64 {
    if i >= 32 {
        tr_die(2);
        return 0;
    }
    return (load64(w + (i / 8) * 8) >> ((i % 8) * 8)) & 255;
}

// Whether the name word at w spells src[s..e] (a name longer than 32
// bytes travels as its first 32, oracle/PROTOCOL.md).
@total @span(w, 32) fn nm_eq(w: u64, s: u64, e: u64) -> u64 {
    if e < s {
        tr_die(2);
        return 0;
    }
    if s > MAX_SRC {
        tr_die(2);
        return 0;
    }
    let n = e - s;
    if n > 32 {
        n = 32;
    }
    let i = 0;
    while i < 32 fuel 32 {
        let b = nm_byte(w, i);
        if i < n {
            let k = s + i;
            if k >= MAX_SRC {
                tr_die(2);
                return 0;
            }
            if b != src[k] {
                return 0;
            }
        } else if b != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total @span(w, 32) fn put_nm(w: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let b = nm_byte(w, i);
        if b == 0 {
            break;
        }
        put(b);
        i = i + 1;
    }
    return 0;
}

@total fn put_hexd(d: u64) -> u64 {
    if d < 10 {
        return put('0' + d);
    }
    if d > 15 {
        tr_die(2);
        return 0;
    }
    return put('a' + d - 10);
}

// A word (4 limbs at w) as 0x hex without leading zeros.
@total @span(w, 32) fn put_hex(w: u64) -> u64 {
    put('0');
    put('x');
    let started = 0;
    let i = 64;
    while i > 0 fuel 64 {
        i = i - 1;
        let l = i / 16;
        if l >= 4 {
            break;
        }
        let d = (load64(w + l * 8) >> ((i % 16) * 4)) & 15;
        if d != 0 || started || i == 0 {
            put_hexd(d);
            started = 1;
        }
    }
    return 0;
}

// The same, for a limb slot.
var hx: [u8; 32];
@total fn put_hex_slot(a: u64) -> u64 {
    if a >= U_LIMBS / 4 {
        tr_die(2);
        return 0;
    }
    let j = 0;
    while j < 4 fuel 4 {
        store64(bufaddr(hx) + j * 8, limb[a * 4 + j]);
        j = j + 1;
    }
    return put_hex(bufaddr(hx));
}

// The state whose name is the word at w, or NIL.
@total @span(w, 32) fn rp_find_state(w: u64) -> u64 {
    let i = 0;
    while i < n_states fuel MAX_STATES {
        if i >= MAX_STATES {
            break;
        }
        if nm_eq(w, st_s[i], st_e[i]) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

// The arguments a frame carries for op: its parameters but its for loops'
// elements (role 3, after the parameters).
@total fn rp_nargs(op: u64) -> u64 {
    if op >= MAX_OPS {
        tr_die(2);
        return 0;
    }
    let p0 = op_p0[op];
    let np = op_np[op];
    let n = 0;
    while n < np fuel MAX_PARAMS {
        let k = p0 + n;
        if k >= MAX_ALL_PARAMS {
            tr_die(2);
            return 0;
        }
        if pa_role[k] == 3 {
            break;
        }
        n = n + 1;
    }
    return n;
}

@total @span(w, 32) fn rp_find_op(w: u64) -> u64 {
    let i = 0;
    while i < n_ops fuel MAX_OPS {
        if i >= MAX_OPS {
            break;
        }
        if nm_eq(w, op_s[i], op_e[i]) {
            return i;
        }
        i = i + 1;
    }
    return NIL;
}

// Limb slot d = the word at w.
@total @span(w, 32) fn slot_from(d: u64, w: u64) -> u64 {
    if d >= U_LIMBS / 4 {
        tr_die(2);
        return 0;
    }
    let j = 0;
    while j < 4 fuel 4 {
        limb[d * 4 + j] = load64(w + j * 8);
        j = j + 1;
    }
    return 0;
}

@total @span(w, 32) fn slot_eq_word(a: u64, w: u64) -> u64 {
    if a >= U_LIMBS / 4 {
        tr_die(2);
        return 0;
    }
    let j = 0;
    while j < 4 fuel 4 {
        if limb[a * 4 + j] != load64(w + j * 8) {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// NEW's OK reply names the reference token first: a program constant named
// TOKEN takes its value (the reference token's address is derived, so
// tip20.tl's placeholder 0x20c0...01 is replaced, as full::with_token does).
@total fn set_token() -> u64 {
    if rp_tag != 0 || rp_n == 0 {
        return 0;
    }
    let c = 0;
    while c < n_consts fuel MAX_CONSTS {
        if c >= MAX_CONSTS {
            break;
        }
        let s = cn_s[c];
        let e = cn_e[c];
        if s > MAX_SRC - 5 {
            tr_die(2);
            return 0;
        }
        if e >= s {
            if e - s == 5 && src[s] == 'T' && src[s + 1] == 'O' && src[s + 2] == 'K' && src[s + 3] == 'E' && src[s + 4] == 'N' {
                slot_from(CN_SLOT + c, rp_rpw(0));
            }
        } else {
            tr_die(2);
            return 0;
        }
        c = c + 1;
    }
    return 0;
}

// The tl side. side hook: a further side (the native side's gen0 module)
// mirrors each of these three.
// Cell (state s, keys in slots k0, k1) = slot v.
@total fn side_put(s: u64, k0: u64, k1: u64, v: u64) -> u64 {
    if rp_native {
        nat_put(s, k0, k1, v);
    }
    return side_st_put(s, k0, k1, v);
}

@total fn side_st_put(s: u64, k0: u64, k1: u64, v: u64) -> u64 { return st_put(s, k0, k1, v); }

// Slot d = cell (state s, keys in slots k0, k1).
@total fn side_get(d: u64, s: u64, k0: u64, k1: u64) -> u64 { return st_get(d, s, k0, k1); }

// Run op with its arguments in slots IS_ARG..: a STOP_* code, and for
// STOP_REVERT the reason's name in src[stop_s..stop_e].
fn side_call(op: u64) -> u64 { return interp_call(op); }

// Keys of cell c into IS_K0, IS_K1.
@total fn cell_keys(c: u64) -> u64 {
    slot_from(IS_K0, cl_kw(c, 0));
    slot_from(IS_K1, cl_kw(c, 1));
    return 0;
}

// Key word j (0 or 1) of cell c.
@total @span(return, 32) fn cl_kw(c: u64, j: u64) -> u64 {
    if c >= MAX_CELLS || j >= 2 {
        tr_die(2);
        return bufaddr(cl_kb);
    }
    return bufaddr(cl_kb) + c * 64 + j * 32;
}

// Words k of the request and reply frames and of the WITNESS reply.
@total @span(return, 32) fn rp_rqw(k: u64) -> u64 {
    if k >= FW_CAP {
        tr_die(2);
        return bufaddr(rq_buf);
    }
    return bufaddr(rq_buf) + k * 32;
}

@total @span(return, 32) fn rp_rpw(k: u64) -> u64 {
    if k >= FW_CAP {
        tr_die(2);
        return bufaddr(rp_buf);
    }
    return bufaddr(rp_buf) + k * 32;
}

@total @span(return, 32) fn wt_wd(k: u64) -> u64 {
    if k >= WT_CAP {
        tr_die(2);
        return bufaddr(wt_wb);
    }
    return bufaddr(wt_wb) + k * 32;
}

// The request and reply frames whole (TC_FW words each).
@total @span(return, TC_FWB) fn rp_rqb() -> u64 {
    return bufaddr(rq_buf);
}

@total @span(return, TC_FWB) fn rp_rpb() -> u64 {
    return bufaddr(rp_buf);
}

@total @span(d, 32, a, 32) fn rp_wcopy(d: u64, a: u64) -> u64 {
    store64(d, load64(a));
    store64(d + 8, load64(a + 8));
    store64(d + 16, load64(a + 16));
    store64(d + 24, load64(a + 24));
    return 0;
}

@total fn put_cell(c: u64) -> u64 {
    if c >= MAX_CELLS {
        tr_die(2);
        return 0;
    }
    let s = cl_st[c];
    if s >= MAX_STATES {
        tr_die(2);
        return 0;
    }
    put_src(st_s[s], st_e[s]);
    if st_kind[s] >= 1 {
        put('[');
        put_hex(cl_kw(c, 0));
        put(']');
    }
    if st_kind[s] == 2 {
        put('[');
        put_hex(cl_kw(c, 1));
        put(']');
    }
    return 0;
}

@total fn put_div_head() -> u64 {
    put_msg(108, 16); // "divergence step "
    put_num(rp_step);
    put_msg(124, 4); // " op "
    if rp_op >= MAX_OPS {
        tr_die(2);
        return 0;
    }
    put_src(op_s[rp_op], op_e[rp_op]);
    return put(' ');
}

// A CELLS request with m > 0 sets the list.
@total fn set_list() -> u64 {
    if rq_n % 3 != 0 || rq_n / 3 > MAX_CELLS {
        put_msg(128, 26); // "replay: bad CELLS request\n"
        tr_die(2);
        return 0;
    }
    cl_n = rq_n / 3;
    let c = 0;
    while c < MAX_CELLS fuel MAX_CELLS {
        if c >= cl_n {
            break;
        }
        let w = rp_rqw(c * 3);
        let s = rp_find_state(w);
        if s == NIL {
            put_msg(154, 34); // "replay: state not in the program: "
            put_nm(w);
            put('\n');
            tr_die(2);
        }
        cl_st[c] = s;
        rp_wcopy(cl_kw(c, 0), rp_rqw(c * 3 + 1));
        rp_wcopy(cl_kw(c, 1), rp_rqw(c * 3 + 2));
        c = c + 1;
    }
    return 0;
}

// Compare (cmp = 1) or load the reply's values into the state.
@total fn do_cells(cmp: u64) -> u64 {
    if rp_tag != 0 || rp_n != cl_n {
        put_msg(188, 44); // "replay: CELLS reply does not match its list\n"
        tr_die(2);
        return 0;
    }
    let c = 0;
    while c < MAX_CELLS fuel MAX_CELLS {
        if c >= cl_n {
            break;
        }
        let w = rp_rpw(c);
        cell_keys(c);
        if cmp {
            side_get(IS_V, cl_st[c], IS_K0, IS_K1);
            if !slot_eq_word(IS_V, w) {
                put_div_head();
                put_msg(232, 5); // "cell "
                put_cell(c);
                put_msg(237, 4); // " tl "
                put_hex_slot(IS_V);
                put_msg(241, 5); // " ref "
                put_hex(w);
                put('\n');
                rp_bad = 1;
                rp_cells = wadd(rp_cells, 1);
                cell_keys(c);
            }
        }
        if cmp && rn_ran {
            nat_get(IS_V, cl_st[c], IS_K0, IS_K1);
            if !slot_eq_word(IS_V, w) {
                put_div_head();
                put_nmsg(0, 7); // "native "
                put_msg(232, 5); // "cell "
                put_cell(c);
                put_msg(237, 4); // " tl "
                put_hex_slot(IS_V);
                put_msg(241, 5); // " ref "
                put_hex(w);
                put('\n');
                rn_bad = 1;
                rn_cells = wadd(rn_cells, 1);
            }
        }
        slot_from(IS_V, w);
        side_put(cl_st[c], IS_K0, IS_K1, IS_V);
        c = c + 1;
    }
    return 0;
}

@total fn do_externs() -> u64 {
    if rp_tag != 0 || rp_n % 3 != 0 {
        put_msg(246, 26); // "replay: bad EXTERNS reply\n"
        tr_die(2);
        return 0;
    }
    let n = rp_n / 3;
    if n > MAX_CELLS {
        tr_die(2);
        return 0;
    }
    let i = 0;
    while i < n fuel MAX_CELLS {
        let w = rp_rpw(i * 3);
        let s = rp_find_state(w);
        if s == NIL {
            put_msg(272, 35); // "replay: extern not in the program: "
            put_nm(w);
            put('\n');
            tr_die(2);
        }
        slot_from(IS_K0, rp_rpw(i * 3 + 1));
        u_zero(IS_K1);
        slot_from(IS_V, rp_rpw(i * 3 + 2));
        side_put(s, IS_K0, IS_K1, IS_V);
        i = i + 1;
    }
    return 0;
}

// Close the pending op: matched unless a mismatch was reported.
// EXTERNS2: (name, k0, k1, value) quadruples, for two-key externs; written
// through side_put, so every side gets them.
@total fn do_externs2() -> u64 {
    if rp_tag != 0 || rp_n % 4 != 0 {
        put_msg(726, 27); // "replay: bad EXTERNS2 reply\n"
        tr_die(2);
        return 0;
    }
    let n = rp_n / 4;
    if n > MAX_CELLS {
        tr_die(2);
        return 0;
    }
    let i = 0;
    while i < n fuel MAX_CELLS {
        let w = rp_rpw(i * 4);
        let s = rp_find_state(w);
        if s == NIL {
            put_msg(272, 35); // "replay: extern not in the program: "
            put_nm(w);
            put('\n');
            tr_die(2);
        }
        slot_from(IS_K0, rp_rpw(i * 4 + 1));
        slot_from(IS_K1, rp_rpw(i * 4 + 2));
        slot_from(IS_V, rp_rpw(i * 4 + 3));
        side_put(s, IS_K0, IS_K1, IS_V);
        i = i + 1;
    }
    return 0;
}

// WITNESS: keep the reply's words for the next OP.
@total fn do_witness() -> u64 {
    if rp_tag != 0 || rp_n == 0 || rp_n > WT_CAP {
        put_msg(700, 26); // "replay: bad WITNESS reply\n"
        tr_die(2);
        return 0;
    }
    let n = rp_n;
    let i = 0;
    while i < n fuel WT_CAP {
        rp_wcopy(wt_wd(i), rp_rpw(i));
        i = i + 1;
    }
    wt_n = n;
    wt_pend = 1;
    return 0;
}

@total fn finish_op() -> u64 {
    if rp_pending {
        if rp_bad {
            rp_div = wadd(rp_div, 1);
        } else {
            rp_matched = wadd(rp_matched, 1);
            if rp_okref && rp_op < MAX_OPS {
                cov_ok[rp_op] = wadd(cov_ok[rp_op], 1);
            }
        }
        if rn_ran {
            rn_ops = wadd(rn_ops, 1);
            if rn_bad {
                rn_div = wadd(rn_div, 1);
            } else {
                rn_matched = wadd(rn_matched, 1);
            }
        }
    }
    rp_pending = 0;
    rp_bad = 0;
    rn_ran = 0;
    rn_bad = 0;
    return 0;
}

@total fn put_tl_outcome(r: u64) -> u64 {
    if r == STOP_NONE {
        return put_msg(307, 2); // "ok"
    }
    if r == STOP_REVERT {
        put_msg(309, 7); // "revert "
        return put_src(stop_s, stop_e);
    }
    if r == STOP_OVERFLOW {
        return put_msg(316, 14); // "fault overflow"
    }
    return put_msg(330, 15); // "fault underflow"
}

@total fn put_ref_outcome() -> u64 {
    if rp_tag == 0 {
        return put_msg(307, 2); // "ok"
    }
    if rp_tag == 1 && rp_n >= 1 {
        put_msg(309, 7); // "revert "
        return put_nm(rp_rpw(0));
    }
    put_msg(345, 6); // "error "
    let n = rp_n;
    if n > FW_CAP {
        tr_die(2);
        return 0;
    }
    let i = 0;
    while i < n fuel FW_CAP {
        put_nm(rp_rpw(i));
        i = i + 1;
    }
    return 0;
}

// Word k of the words an op runs with: the WITNESS reply (wt) or the
// request.
@total @span(return, 32) fn rp_aw(wt: u64, k: u64) -> u64 {
    if wt {
        return wt_wd(k);
    }
    return rp_rqw(k);
}

@total fn do_op() -> u64 {
    rp_ops = wadd(rp_ops, 1);
    rp_step = rp_steps;
    rp_steps = wadd(rp_steps, 1);
    rp_pending = 1;
    rp_bad = 0;
    rp_okref = rp_tag == 0;
    // The words the op runs with (on every side): the WITNESS reply when one
    // came first; words after the arguments are call context for the
    // reference.
    let wt = 0;
    let an = rq_n;
    if wt_pend {
        wt = 1;
        an = wt_n;
        wt_pend = 0;
        rp_wit = wadd(rp_wit, 1);
    }
    let op = NIL;
    if an >= 1 {
        op = rp_find_op(rp_aw(wt, 0));
    }
    if op == NIL || an < rp_nargs(op) + 1 {
        put_msg(108, 16); // "divergence step "
        put_num(rp_step);
        put_msg(124, 4); // " op "
        if rq_n >= 1 {
            put_nm(rp_rqw(0));
        }
        put_msg(351, 31); // " outcome tl not-in-program ref "
        put_ref_outcome();
        put('\n');
        rp_bad = 1;
        rp_op = NIL;
        return 0;
    }
    if op >= MAX_OPS {
        tr_die(2);
        return 0;
    }
    rp_op = op;
    let na = rp_nargs(op);
    let p0 = op_p0[op];
    let p = 0;
    while p < na fuel MAX_PARAMS {
        slot_from(IS_ARG + p, rp_aw(wt, p + 1));
        // An array (lang3; only as the op's last parameter): its word is
        // its first element and the frame's words after the arguments are
        // the rest; an array before the last parameter is its word alone.
        let k = p0 + p;
        if k >= MAX_ALL_PARAMS {
            tr_die(2);
            return 0;
        }
        if pa_role[k] == 1 {
            let n = 1;
            if p + 1 == na {
                if an < na {
                    tr_die(2);
                    return 0;
                }
                n = an - na;
            }
            it_arr_set(p, rp_aw(wt, p + 1), n);
        } else {
            it_arr_set(p, 0, 0);
        }
        p = p + 1;
    }
    let r = side_call(op);
    let same = 0;
    if rp_tag == 0 {
        same = r == STOP_NONE;
    } else if rp_tag == 1 && rp_n >= 1 {
        same = r == STOP_REVERT && nm_eq(rp_rpw(0), stop_s, stop_e);
    }
    if !same {
        put_div_head();
        put_msg(382, 11); // "outcome tl "
        put_tl_outcome(r);
        put_msg(241, 5); // " ref "
        put_ref_outcome();
        put('\n');
        rp_bad = 1;
    }
    if rp_native {
        native_op(op);
    }
    return 0;
}

// The same op natively: compile on first use, run, compare the outcome.
@total fn native_op(op: u64) -> u64 {
    if !nat_ready {
        if nat_compile() != 0 {
            put_nmsg(13, 35); // "native: no module for this program\n"
            rp_native = 0;
            return 0;
        }
    }
    let r = nat_call(op);
    rn_ran = 1;
    let same = 0;
    if rp_tag == 0 {
        same = r == STOP_NONE;
    } else if rp_tag == 1 && rp_n >= 1 {
        same = r == STOP_REVERT && nm_eq(rp_rpw(0), nat_stop_s, nat_stop_e);
    }
    if !same {
        put_div_head();
        put_nmsg(0, 7); // "native "
        put_msg(382, 11); // "outcome tl "
        if r == NAT_FAULT {
            put_nmsg(7, 5); // "fault"
        } else if r == STOP_REVERT {
            put_msg(309, 7); // "revert "
            put_src(nat_stop_s, nat_stop_e);
        } else {
            put_msg(307, 2); // "ok"
        }
        put_msg(241, 5); // " ref "
        put_ref_outcome();
        put('\n');
        rn_bad = 1;
    }
    return 0;
}

// Apply the current pair (rq_*, rp_*) to the tl side.
@total fn rp_pair() -> u64 {
    if rq_tag == T_CELLS {
        if rq_n > 0 {
            set_list();
        }
        do_cells(rp_last == LAST_OP && rp_op != NIL);
        finish_op();
        rp_last = LAST_LOAD;
        return 0;
    }
    finish_op();
    if rq_tag == T_OP {
        do_op();
        rp_last = LAST_OP;
    } else if rq_tag == T_EXTERNS {
        do_externs();
    } else if rq_tag == T_EXTERNS2 {
        do_externs2();
    } else if rq_tag == T_WITNESS {
        do_witness();
    } else if rq_tag == T_EDIT {
        rp_steps = wadd(rp_steps, 1);
        rp_edits = wadd(rp_edits, 1);
        rp_last = LAST_LOAD;
    } else if rq_tag == T_ENV {
        rp_steps = wadd(rp_steps, 1);
        rp_last = LAST_LOAD;
    } else if rq_tag == T_NEW {
        set_token();
        rp_last = LAST_LOAD;
    } else if rq_tag == T_REGRANT || rq_tag == T_COUNTER || rq_tag == T_TIME || rq_tag == T_PERMIT || rq_tag == T_UNIVERSE {
        rp_last = LAST_LOAD;
    } else {
        put_msg(454, 28); // "replay: unknown request tag "
        put_num(rq_tag);
        put('\n');
        tr_die(2);
    }
    return 0;
}

// The frame buffers and the cell list's keys.
@total fn rp_alloc() -> u64 {
    tr_buf = bufaddr(tr_bufb);
    rq_w = bufaddr(rq_buf);
    rp_w = bufaddr(rp_buf);
    cl_k = bufaddr(cl_kb);
    wt_w = bufaddr(wt_wb);
    tc_init();
    return 0;
}

// "cover: n/N ops ok and checked, W witnesses, E edits; uncovered: op ...":
// n of the program's N ops ran OK on the reference and matched every cell
// at least once.
@total fn put_cover() -> u64 {
    let n = 0;
    let o = 0;
    while o < n_ops fuel MAX_OPS {
        if o >= MAX_OPS {
            break;
        }
        if cov_ok[o] > 0 && n < MAX_OPS {
            n = n + 1;
        }
        o = o + 1;
    }
    put_msg(642, 7); // "cover: "
    put_num(n);
    put('/');
    put_num(n_ops);
    put_msg(649, 21); // " ops ok and checked, "
    put_num(rp_wit);
    put_msg(670, 12); // " witnesses, "
    put_num(rp_edits);
    put_msg(682, 18); // " edits; uncovered:"
    o = 0;
    while o < n_ops fuel MAX_OPS {
        if o >= MAX_OPS {
            break;
        }
        if cov_ok[o] == 0 {
            put(' ');
            put_src(op_s[o], op_e[o]);
        }
        o = o + 1;
    }
    return put('\n');
}

// Print "cover: ..." and "replay: N ops, M matched, D divergences (C cells)".
@total fn rp_summary() -> u64 {
    put_cover();
    put_msg(482, 8); // "replay: "
    put_num(rp_ops);
    put_msg(490, 6); // " ops, "
    put_num(rp_matched);
    put_msg(496, 10); // " matched, "
    put_num(rp_div);
    put_msg(506, 14); // " divergences ("
    put_num(rp_cells);
    put_msg(520, 8); // " cells)\n"
    if rn_ops > 0 || rp_native {
        put_native();
    }
    return 0;
}

// Replay the trace at path; returns the number of divergent ops.
// Whether the trace starts with a known magic.
@total fn tr_magic_ok() -> u64 {
    let m = load64(bufaddr(tr_bufb));
    return m == MAGIC_V1 || m == MAGIC_V2 || m == TC_MAGIC3;
}

@total fn replay(path: u64) -> u64 {
    tr_fd = sys_open(path, 0, 0);
    if slt(tr_fd, 0) == 1 {
        rp_msg_read();
        tr_die(2);
    }
    rp_alloc();
    if !tr_ensure(8) || !tr_magic_ok() {
        put_msg(393, 29); // "replay: not a TLORTRC1 trace\n"
        tr_die(2);
    }
    tr_pos = 8;
    rp_last = LAST_LOAD;
    let it = 0;
    while it < TR_FUEL fuel TR_FUEL {
        it = it + 1;
        if !tr_frame(rp_rqb()) {
            break;
        }
        rq_tag = fr_tag;
        rq_n = fr_n;
        if !tr_frame(rp_rpb()) {
            put_msg(422, 32); // "replay: request without a reply\n"
            tr_die(2);
        }
        tr_reply();
        rp_pair();
    }
    finish_op();
    sys_close(tr_fd);
    rp_summary();
    return wadd(rp_div, rn_div);
}

// Read the trace at path without a program: check its framing and count
// requests by kind and OP replies by status. Prints "scan: ..." and returns
// 0 (a malformed trace exits 2 in tr_frame).
var sc_req: [u64; 32];
var sc_ok: u64;
var sc_rev: u64;
var sc_err: u64;
var sc_cells: u64;
@total fn scan(path: u64) -> u64 {
    tr_fd = sys_open(path, 0, 0);
    if slt(tr_fd, 0) == 1 {
        rp_msg_read();
        tr_die(2);
    }
    rp_alloc();
    if !tr_ensure(8) || !tr_magic_ok() {
        put_msg(393, 29); // "replay: not a TLORTRC1 trace\n"
        tr_die(2);
    }
    tr_pos = 8;
    let it = 0;
    while it < TR_FUEL fuel TR_FUEL {
        it = it + 1;
        if !tr_frame(rp_rqb()) {
            break;
        }
        rq_tag = fr_tag;
        rq_n = fr_n;
        if !tr_frame(rp_rpb()) {
            put_msg(422, 32); // "replay: request without a reply\n"
            tr_die(2);
        }
        tr_reply();
        if rq_tag < 32 {
            sc_req[rq_tag] = wadd(sc_req[rq_tag], 1);
        }
        if rq_tag == T_CELLS && rq_n > 0 {
            sc_cells = rq_n / 3;
        }
        if rq_tag == T_OP {
            if rp_tag == 0 {
                sc_ok = wadd(sc_ok, 1);
            } else if rp_tag == 1 {
                sc_rev = wadd(sc_rev, 1);
            } else {
                sc_err = wadd(sc_err, 1);
            }
        }
    }
    put_msg(528, 6); // "scan: "
    put_num(sc_req[T_OP]);
    put_msg(534, 6); // " ops ("
    put_num(sc_ok);
    put_msg(540, 5); // " ok, "
    put_num(sc_rev);
    put_msg(545, 9); // " revert, "
    put_num(sc_err);
    put_msg(554, 9); // " error), "
    put_num(sc_req[T_ENV]);
    put_msg(563, 6); // " env, "
    put_num(sc_req[T_REGRANT]);
    put_msg(569, 10); // " regrant, "
    put_num(sc_req[T_EXTERNS]);
    put_msg(579, 10); // " externs, "
    put_num(sc_req[T_CELLS]);
    put_msg(589, 21); // " cells requests over "
    put_num(sc_cells);
    put_msg(617, 8); // " cells, "
    put_num(sc_req[T_TIME]);
    put_msg(625, 8); // " times, "
    put_num(sc_req[T_PERMIT]);
    put_msg(633, 9); // " permits\n"
    return 0;
}
@halts("a test or tool: bad input or a failed check stops it");
@kinds("outside the node: compares its STOP_, T_ kinds as numbers");
