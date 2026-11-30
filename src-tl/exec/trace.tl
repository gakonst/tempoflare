// tl-exec trace.tl: the call frames, logs and touched state of one
// transaction, recorded for the node's debug_trace* methods
// (node/rpc_trace.tl). While tr_on is 0 every hook costs one flag test at a
// frame boundary, a log or a transaction's end; evm.tl's dispatch loop runs
// no tracer code.
//
// Frames are kept in call order, a parent before its children (revm's call
// trace arena order): evm.tl's ev_call / ev_create / ev_selfdestruct, the
// transaction's top-level call in tx.tl and each call of a 0x76 batch in
// the node's handler.tl call tr_enter before the frame runs and tr_exit
// after it (precompile calls and calls into code-less accounts included).
// A frame that halts exceptionally names its reason (tr_halt, from
// ev_exec_frame, or tr_fail). Logs (logs.tl lg_put inside a transaction)
// are attached to the open frame with their position among its children
// and their index among the transaction's logs.
//
// State: the tracer drops tl-exec's state cache before a traced
// transaction (rpc_trace.tl), so every account and slot in state.tl at its
// end was loaded by it, as revm's per-transaction state is. tr_state_pre
// (sx_tx_end, before deletes) records each account's pre-transaction
// balance, nonce and code (the journal's first old value, else the current
// one) and each slot's original value; tr_state_post (after sx_tx_end)
// the values the transaction leaves.

@deterministic;

const TR_MAXF = 262144;
const TR_FS = 328;           // frame record bytes
const TR_FSW = 41;           // TR_FS / 8 words
const TR_FW = 10747904;      // TR_MAXF * TR_FSW: frame table words
const TR_FB = 85983232;    // TR_FW * 8: bytes
const TRF_PARENT = 0;        // parent frame + 1, 0 for a root
const TRF_KIND = 8;          // TraceKind
const TRF_DEPTH = 16;
const TRF_GAS = 24;          // gas the frame was given
const TRF_LEFT = 32;         // gas it returned
const TRF_IN = 40;           // heap offset, length
const TRF_INN = 48;
const TRF_OUT = 56;
const TRF_OUTN = 64;
const TRF_ST = 72;           // EvStatus.Ok / EvStatus.Revert / EvStatus.Err (EvStatus.Cont while open)
const TRF_HALT = 80;         // the Halt of a frame that did not succeed
const TRF_NCH = 88;          // children so far
const TRF_FIRST = 96;        // first child + 1
const TRF_NEXT = 104;        // next sibling + 1
const TRF_LAST = 112;        // last child + 1
const TRF_LOG0 = 120;        // first log + 1
const TRF_LOGL = 128;        // last log + 1
const TRF_FROM = 136;        // 20 bytes
const TRF_TO = 160;          // 20 bytes
const TRF_VAL = 184;         // 32 bytes big-endian
const TRF_ID = 216;          // the frame's index
const TRF_PRE = 224;         // 1 when the callee is a precompile
const TRF_SD = 232;          // 1: the frame self-destructed
const TRF_SDTO = 240;        // its beneficiary (20 bytes)
const TRF_SDVAL = 264;       // the balance it sent (32 bytes)
const TRF_CSTEP = 296;       // the parent's step that made the call + 1 (vmTrace)
const TRF_CODE_OFF = 304;    // the code the frame ran (heap offset, length; vmTrace)
const TRF_CODE_LEN = 312;
const TRF_LOGK = 320;        // logs counted when the frame began (a failed frame takes its own back)

// A frame's kind (TRF_KIND); the RPC's kind tables are indexed by it.
enum TraceKind {
    Call,
    StaticCall,
    DelegateCall,
    CallCode,
    Create,
    Create2,
    SelfDestruct,
}

// How a frame that did not succeed ended (TRF_HALT), as revm's
// InstructionResult; the RPC's name tables (node/rpc_trace*.tl) are
// indexed by it and list every variant (tl0c/enum.tl).
enum Halt {
    None,
    Revert,
    OutOfGas,
    OpcodeNotFound,
    InvalidFE,
    StackUnderflow,
    StackOverflow,
    InvalidJump,
    StaticChange,
    CodeSizeLimit,
    StartsWithEF,
    Collision,
    CallTooDeep,
    OutOfFunds,
    OutOfOffset,
    NonceOverflow,
}

const TR_HEAP = 268435456;
const TR_MAXL = 262144;
const TR_LS = 64;            // log record: frame, position, index, next + 1, heap offset, ntop, dlen
const TR_LSW = 8;            // TR_LS / 8 words
const TR_LW = 2097152;       // TR_MAXL * TR_LSW
const TR_LB = 16777216;    // TR_LW * 8: bytes
const TR_MAXA = 65536;
const TR_AS = 160;           // account: addr 32 | pre bal 32 | post bal 32 | pre nonce @96 | post nonce @104 | pre code @112, len @120 | post code @128, len @136 | post flags @144 | pre live @152
const TR_ASW = 20;           // TR_AS / 8 words
const TR_AW = 1310720;       // TR_MAXA * TR_ASW
const TR_AB = 10485760;    // TR_AW * 8: bytes
const TR_MAXS = 524288;
const TR_SS = 104;           // slot: account index | key 32 @8 | pre 32 @40 | post 32 @72
const TR_SSW = 13;           // TR_SS / 8 words
const TR_SW = 6815744;       // TR_MAXS * TR_SSW
const TR_SB = 54525952;    // TR_SW * 8: bytes
const TR_TOP = 140737488355328;   // 2^47: every mapping lies below it
const TR_PIDX = 1125899906842624; // 2^50: no record index the node passes comes near it
const TR_MAXK = 4294967296;  // logs of one transaction: far more than memory holds
const TR_MAXMW = 4398046511104;   // 2^42 memory words: 2^47 bytes
const TR_HEAP8 = 268435448;  // TR_HEAP - 8
const TR_FS32 = 296;         // TR_FS - 32: the last 32-byte field of a frame
const TR_AS32 = 128;         // TR_AS - 32
const TR_SS32 = 72;          // TR_SS - 32
const TR_STS232 = 136;       // TR_STS2 - 32
const TR_SE32 = 160;         // SX_SE - 32

var tr_on: u64;
var tr_ready: u64;
@range(140737488355328) var tr_f: u64;
@capacity(TR_MAXF, drop) var tr_nf: u64;
@range(262144) var tr_cur: u64;             // open frame + 1
@range(140737488355328) var tr_heap: u64;
var tr_hp: u64;
@range(140737488355328) var tr_l: u64;
@capacity(TR_MAXL, drop) var tr_nl: u64;
var tr_over: u64;            // a table filled up: the trace is incomplete
var tr_fdrop: u64;           // a frame was dropped: the frame table was full (trf_result answers an error)
@capacity(TR_MAXF, drop) var tr_skip: u64;   // frames opened past the full table, still open: hooks record nothing
var tr_tw: u64;              // scratch
@range(140737488355328) var tr_a: u64;               // account records
@range(65536) var tr_na: u64;
@range(140737488355328) var tr_s: u64;               // slot records
@range(524288) var tr_ns: u64;
var tr_post: u64;            // tr_state_post ran
var tr_logk: u64;            // logs seen this transaction
var tr_batch: u64;           // 1: frame 0 is the root a 0x76 batch's calls run under (handler.tl)

@total fn tr_mmap(n: u64) -> u64 {
    return rt_mmap(n);
}

fn tr_init() -> u64 {
    if tr_ready == 1 {
        return 0;
    }
    tr_ready = 1;
    let f = tr_mmap(TR_FS * TR_MAXF);
    let h = tr_mmap(TR_HEAP);
    let l = tr_mmap(TR_LS * TR_MAXL);
    let a = tr_mmap(TR_AS * TR_MAXA);
    let s = tr_mmap(TR_SS * TR_MAXS);
    tr_tw = tr_mmap(4096);
    if f >= TR_TOP { rt_fatal(99); return 0; }
    if h >= TR_TOP { rt_fatal(99); return 0; }
    if l >= TR_TOP { rt_fatal(99); return 0; }
    if a >= TR_TOP { rt_fatal(99); return 0; }
    if s >= TR_TOP { rt_fatal(99); return 0; }
    tr_f = f;
    tr_heap = h;
    tr_l = l;
    tr_a = a;
    tr_s = s;
    return 0;
}

@trusted("tr_f is 0 or the TR_FS * TR_MAXF-byte mapping tr_init made (its only assignment); halts on 0") @span(return, TR_FB) fn tr_fm() -> u64 {
    if tr_f == 0 { rt_fatal(99); return 0; }
    return tr_f;
}

@trusted("tr_l is 0 or the TR_LS * TR_MAXL-byte mapping tr_init made (its only assignment); halts on 0") @span(return, TR_LB) fn tr_lm() -> u64 {
    if tr_l == 0 { rt_fatal(99); return 0; }
    return tr_l;
}

@trusted("tr_a is 0 or the TR_AS * TR_MAXA-byte mapping tr_init made (its only assignment); halts on 0") @span(return, TR_AB) fn tr_am() -> u64 {
    if tr_a == 0 { rt_fatal(99); return 0; }
    return tr_a;
}

const TR_SEW = 24;   // SX_SE / 8: a storage entry in words
const TR_SEB = 192;        // TR_SEW * 8: bytes

@trusted("tr_s is 0 or the TR_SS * TR_MAXS-byte mapping tr_init made (its only assignment); halts on 0") @span(return, TR_SB) fn tr_sm() -> u64 {
    if tr_s == 0 { rt_fatal(99); return 0; }
    return tr_s;
}

// Starts recording one transaction.
fn tr_begin() -> u64 {
    tr_init();
    tr_nf = 0;
    tr_cur = 0;
    tr_hp = 0;
    tr_nl = 0;
    tr_over = 0;
    tr_fdrop = 0;
    tr_skip = 0;
    tr_na = 0;
    tr_ns = 0;
    tr_post = 0;
    tr_logk = 0;
    tr_batch = 0;
    return 0;
}

// Frame f's record (node/rpc_trace*.tl read it).
@halts("unreviewed") fn tr_fr(f: u64) -> u64 {
    if f >= TR_PIDX { rt_fatal(99); return 0; }
    return tr_f + TR_FS * f;
}

// Word w of frame f's record, and a store to it.
@halts("unreviewed") fn tr_fw(f: u64, w: u64) -> u64 {
    if f >= TR_MAXF { rt_fatal(99); return 0; }
    if w >= TR_FSW { rt_fatal(99); return 0; }
    return span_ld64(tr_fm(), TR_FW, f * TR_FSW + w);
}

@halts("unreviewed") fn tr_fsw(f: u64, w: u64, v: u64) -> u64 {
    if f >= TR_MAXF { rt_fatal(99); return 0; }
    if w >= TR_FSW { rt_fatal(99); return 0; }
    span_st64(tr_fm(), TR_FW, f * TR_FSW + w, v);
    return 0;
}

// Byte off of frame f's record, with 32 bytes from there inside it.
@halts("unreviewed") fn tr_fp(f: u64, off: u64) -> u64 {
    if f >= TR_MAXF { rt_fatal(99); return 0; }
    if off > TR_FS32 { rt_fatal(99); return 0; }
    return tr_f + TR_FS * f + off;
}

// n bytes at p onto the heap: their offset.
fn tr_bytes(p: u64, n: u64) -> u64 {
    let o = tr_hp;
    if n == 0 {
        return o;
    }
    // tr_hp + n + 8 > TR_HEAP
    if o > TR_HEAP8 {
        tr_over = 1;
        return 0;
    }
    let room = TR_HEAP8 - o;
    if n > room {
        tr_over = 1;
        return 0;
    }
    ev_move(tr_heap + o, p, n);
    tr_hp = o + (n + 7) / 8 * 8;
    return o;
}

// The 20-byte address of word w at d.
@total fn tr_addr(d: u64, w: u64) -> u64 {
    w_to_be(tr_tw, 0, w);
    ev_move(d, wadd(tr_tw, 12), 20);
    return 0;
}

// Opens a frame of kind from account word from_w to account word to_w
// carrying value word value_w (0: none), input n bytes at inp, gas.
// Past TR_MAXF frames in one transaction the frame and every frame opened
// inside it are dropped: tr_skip counts the dropped frames still open, so
// tr_exit closes them without touching a record, and the hooks for the open
// frame (tr_fail, tr_mark_pre, tr_selfdestruct, tr_log, tr_frame_code) do
// nothing while one is open. The trace is then answered with an error
// (node/rpc_trace.tl trf_result); execution does not depend on it.
fn tr_enter(kind: TraceKind, from_w: u64, to_w: u64, value_w: u64, inp: u64, n: u64, gas: Gas) -> u64 {
    if tr_nf == TR_MAXF {
        tr_fdrop = 1;
        tr_over = 1;
        if tr_skip < TR_MAXF {
            tr_skip = tr_skip + 1;
        }
        return 0;
    }
    let f = tr_nf;
    tr_nf = f + 1;
    let k = 0;
    while k < TR_FSW fuel TR_FSW {
        tr_fsw(f, k, 0);
        k = k + 1;
    }
    let cur = tr_cur;
    tr_fsw(f, TRF_PARENT / 8, cur);
    if ev_trace == 3 && cur != 0 {
        let d = cf_depth;
        if d >= 1026 { rt_fatal(99); return 0; }
        tr_fsw(f, TRF_CSTEP / 8, tr_pend[d]);
    }
    tr_fsw(f, TRF_KIND / 8, kind);
    tr_fsw(f, TRF_GAS / 8, gas);
    tr_fsw(f, TRF_ST / 8, EvStatus.Cont);
    tr_fsw(f, TRF_ID / 8, f);
    tr_fsw(f, TRF_LOGK / 8, tr_logk);
    tr_fsw(f, TRF_IN / 8, tr_bytes(inp, n));
    tr_fsw(f, TRF_INN / 8, n);
    tr_addr(tr_fp(f, TRF_FROM), from_w);
    tr_addr(tr_fp(f, TRF_TO), to_w);
    if value_w != 0 {
        w_to_be(tr_fp(f, TRF_VAL), 0, value_w);
    }
    if cur != 0 {
        let p = cur - 1;
        // a child is a later frame: depth and children stay below TR_MAXF
        let dp = tr_fw(p, TRF_DEPTH / 8);
        if dp >= TR_MAXF { rt_fatal(99); return 0; }
        tr_fsw(f, TRF_DEPTH / 8, dp + 1);
        let nch = tr_fw(p, TRF_NCH / 8);
        if nch >= TR_MAXF { rt_fatal(99); return 0; }
        tr_fsw(p, TRF_NCH / 8, nch + 1);
        let last = tr_fw(p, TRF_LAST / 8);
        if last == 0 {
            tr_fsw(p, TRF_FIRST / 8, f + 1);
        } else {
            tr_fsw(last - 1, TRF_NEXT / 8, f + 1);
        }
        tr_fsw(p, TRF_LAST / 8, f + 1);
    }
    tr_cur = f + 1;
    return 0;
}

// Closes the open frame: status st, gas left, output.
fn tr_exit(st: EvStatus, left: Gas, out: u64, outn: u64) -> u64 {
    if tr_skip != 0 {
        tr_skip = tr_skip - 1;       // a dropped frame (tr_enter)
        return 0;
    }
    let cur = tr_cur;
    if cur == 0 {
        return 0;
    }
    let f = cur - 1;
    tr_fsw(f, TRF_ST / 8, st);
    tr_fsw(f, TRF_LEFT / 8, left);
    tr_fsw(f, TRF_OUT / 8, tr_bytes(out, outn));
    tr_fsw(f, TRF_OUTN / 8, outn);
    if st == EvStatus.Revert {
        tr_fsw(f, TRF_HALT / 8, Halt.Revert);
    } else if st == EvStatus.Err && tr_fw(f, TRF_HALT / 8) == Halt.None {
        tr_fsw(f, TRF_HALT / 8, Halt.OutOfGas);
    }
    if st != EvStatus.Ok {
        tr_logk = tr_fw(f, TRF_LOGK / 8);  // evm2-inspectors: a failed frame's logs leave the count
    }
    let par = tr_fw(f, TRF_PARENT / 8);
    if par > TR_MAXF { rt_fatal(99); return 0; }
    tr_cur = par;
    return 0;
}

// The open frame's halt reason (set before tr_exit; the first one stays).
@halts("unreviewed") fn tr_fail(h: Halt) -> u64 {
    let cur = tr_cur;
    if cur == 0 || tr_skip != 0 {
        return 0;
    }
    if cur > TR_MAXF { rt_fatal(99); return 0; }
    let x = (cur - 1) * TR_FSW + TRF_HALT / 8;
    if span_ld64(tr_fm(), TR_FW, x) == Halt.None {
        span_st64(tr_fm(), TR_FW, x, h);
    }
    return 0;
}

// SELFDESTRUCT in the open frame to account word to_w with value word v
// (revm's selfdestruct inspector: fields of the frame, not a frame).
fn tr_selfdestruct(to_w: u64, v: u64) -> u64 {
    let cur = tr_cur;
    if cur == 0 || tr_skip != 0 {
        return 0;
    }
    let f = cur - 1;
    tr_fsw(f, TRF_SD / 8, 1);
    tr_addr(tr_fp(f, TRF_SDTO), to_w);
    w_to_be(tr_fp(f, TRF_SDVAL), 0, v);
    return 0;
}

// The open frame calls a precompile.
@halts("unreviewed") fn tr_mark_pre() -> u64 {
    let cur = tr_cur;
    if cur != 0 && tr_skip == 0 {
        if cur > TR_MAXF { rt_fatal(99); return 0; }
        span_st64(tr_fm(), TR_FW, (cur - 1) * TR_FSW + TRF_PRE / 8, 1);
    }
    return 0;
}

// Why a frame stopped with EvStatus.Err at op with gas left and stack height sp
// (evm.tl ev_exec_frame, before it restores the caller): the reasons revm
// names, from the same checks ev_run makes.
// op is a byte, stk an arena stack of at most 1024 words.
@halts("unreviewed") @pre(op < 256 && sp <= 1024 && stk < 140737488355328) fn tr_halt(op: u64, gas: Gas, sp: u64, stat: u64, stk: u64, rdlen: u64) -> u64 {
    let h = Halt.OutOfGas;
    let t = ev_tab[op];
    // CALL's value word is zero (a CALL that got here has its 7 words)
    let vz = 1;
    if sp >= 3 {
        vz = w_is_zero(stk + 32 * (sp - 3));
    }
    if op == 0xfe {
        h = Halt.InvalidFE;
    } else if op_valid[op] == 0 || t >= EV_TBAD {
        h = Halt.OpcodeNotFound;
    } else if gas < (t & EV_M32) {
        h = Halt.OutOfGas;
    } else if sp < ((t >> 32) & 255) {
        h = Halt.StackUnderflow;
    } else if sp > (t >> 40) {
        h = Halt.StackOverflow;
    } else if op == 0x56 || op == 0x57 {
        h = Halt.InvalidJump;
    } else if stat == 1 && (op == 0x55 || op == 0x5d || (op >= 0xa0 && op <= 0xa4) || op == 0xf0 || op == 0xf5 || op == 0xff) {
        h = Halt.StaticChange;
    } else if stat == 1 && op == 0xf1 && vz == 0 {
        h = Halt.StaticChange;
    } else if op == 0x3e {
        // RETURNDATACOPY past the return data (it has its 3 words)
        if sp < 3 { rt_fatal(99); return 0; }
        let o = stk + 32 * (sp - 2);
        let s = stk + 32 * (sp - 3);
        if w_fits64(o) == 0 || w_fits64(s) == 0 {
            h = Halt.OutOfOffset;
        } else {
            let sl = w_low64(s);
            if sl > rdlen {
                h = Halt.OutOfOffset;
            } else if w_low64(o) > rdlen - sl {
                h = Halt.OutOfOffset;
            }
        }
    }
    return tr_fail(h);
}

// A log the open frame emitted (logs.tl lg_put): k is its index among the
// transaction's logs so far; the record at rec (logs.tl layout) is copied.
@event("trace mode only: debug/RPC tracing, not the block path") @span(rec, rl) fn tr_log(k0: u64, rec: u64, rl: u64) -> u64 {
    let k = tr_logk;                 // the inspector's count: logs of frames that failed are taken back
    if k >= TR_MAXK { rt_fatal(99); return 0; }
    tr_logk = k + 1;
    if tr_nl == TR_MAXL {
        tr_over = 1;
        return 0;
    }
    let nl = tr_nl;
    let cur = tr_cur;
    if cur == 0 || tr_skip != 0 {
        return 0;
    }
    // the record's header: journal position, ntop, data length (logs.tl
    // lg_put keeps ntop at most 4 and the data inside its heap)
    if rec >= TR_TOP { rt_fatal(99); return 0; }
    let hdr = mem_sl(rec, rl, 0, 24);   // halts on a record shorter than its header
    let ntop = span_ld64(hdr, 3, 1);
    let n = span_ld64(hdr, 3, 2);
    if ntop > 4 { rt_fatal(99); return 0; }
    if n > TR_HEAP { rt_fatal(99); return 0; }
    if 44 + 32 * ntop + n > rl { rt_fatal(99); return 0; }   // the address, topics and data lie inside the record
    let f = cur - 1;
    tr_lsw(nl, 0, f);
    tr_lsw(nl, 1, tr_fw(f, TRF_NCH / 8));
    tr_lsw(nl, 2, k);
    tr_lsw(nl, 3, 0);
    tr_lsw(nl, 4, tr_bytes(rec + 24, 20 + 32 * ntop + n));
    tr_lsw(nl, 5, ntop);
    tr_lsw(nl, 6, n);
    let ll = tr_fw(f, TRF_LOGL / 8);
    if ll == 0 {
        tr_fsw(f, TRF_LOG0 / 8, nl + 1);
    } else {
        tr_lsw(ll - 1, 3, nl + 1);
    }
    tr_fsw(f, TRF_LOGL / 8, nl + 1);
    tr_nl = nl + 1;
    return 0;
}

// A store to word w of log record l.
@halts("unreviewed") fn tr_lsw(l: u64, w: u64, v: u64) -> u64 {
    if l >= TR_MAXL { rt_fatal(99); return 0; }
    if w >= TR_LSW { rt_fatal(99); return 0; }
    span_st64(tr_lm(), TR_LW, l * TR_LSW + w, v);
    return 0;
}

// ---- touched state ---------------------------------------------------------

// Account and slot records (node/rpc_trace*.tl read them).
@halts("unreviewed") fn tr_acct(j: u64) -> u64 {
    if j >= TR_PIDX { rt_fatal(99); return 0; }
    return tr_a + TR_AS * j;
}

@halts("unreviewed") fn tr_slot(j: u64) -> u64 {
    if j >= TR_PIDX { rt_fatal(99); return 0; }
    return tr_s + TR_SS * j;
}

// Byte off of account j's record, with 32 bytes from there inside it.
@halts("unreviewed") fn tr_ap(j: u64, off: u64) -> u64 {
    if j >= TR_MAXA { rt_fatal(99); return 0; }
    if off > TR_AS32 { rt_fatal(99); return 0; }
    return tr_a + TR_AS * j + off;
}

// Word w of account j's record, and a store to it.
@halts("unreviewed") fn tr_ar(j: u64, w: u64) -> u64 {
    if j >= TR_MAXA { rt_fatal(99); return 0; }
    if w >= TR_ASW { rt_fatal(99); return 0; }
    return span_ld64(tr_am(), TR_AW, j * TR_ASW + w);
}

@halts("unreviewed") fn tr_asw(j: u64, w: u64, v: u64) -> u64 {
    if j >= TR_MAXA { rt_fatal(99); return 0; }
    if w >= TR_ASW { rt_fatal(99); return 0; }
    span_st64(tr_am(), TR_AW, j * TR_ASW + w, v);
    return 0;
}

// Byte off of slot e's record, with 32 bytes from there inside it.
@halts("unreviewed") fn tr_sp(e: u64, off: u64) -> u64 {
    if e >= TR_MAXS { rt_fatal(99); return 0; }
    if off > TR_SS32 { rt_fatal(99); return 0; }
    return tr_s + TR_SS * e + off;
}

// Byte off of state.tl's storage entry e (SX_SE bytes), with 32 bytes from
// there inside it.
@trusted("tr_ep(e, 0) is sx_ent(e), the SX_SE-byte entry e < SX_MAXS of the SX_SE * SX_MAXS-byte sx_sto; it halts while sx_sto is 0 and otherwise") @span(return, TR_SEB) fn tr_ent(e: u64) -> u64 {
    return tr_ep(e, 0);
}

@span(return, 32) fn tr_jw(j: u64) -> u64 {
    if jr_w == 0 || j >= SX_JMAX { rt_fatal(99); return 0; }
    return jr_w + 32 * j;
}

@halts("unreviewed") fn tr_ep(e: u64, off: u64) -> u64 {
    if e >= SX_MAXS { rt_fatal(99); return 0; }
    if off > TR_SE32 { rt_fatal(99); return 0; }
    if sx_sto == 0 { rt_fatal(99); return 0; }      // before sx_init
    let a = sx_ent(e);
    if a >= TR_TOP { rt_fatal(99); return 0; }
    return a + off;
}

// sx_tx_end, before its deletes: every account and slot the transaction
// loaded (record j is state.tl's account / entry j), with its
// pre-transaction values.
// Tracing records the whole cache per transaction (a debug mode).
@grant(cachescan) fn tr_state_pre() -> u64 {
    tr_na = 0;
    tr_ns = 0;
    let i = 0;
    let na = acct_count();
    while i < na fuel SX_MAXA {
        w_copy(tr_ap(i, 0), sx_addr + 32 * i);
        w_copy(tr_ap(i, 32), sx_bal + 32 * i);
        tr_asw(i, 96 / 8, sx_nonce[i]);
        tr_asw(i, 112 / 8, sx_code[i]);
        tr_asw(i, 120 / 8, sx_clen[i]);
        tr_asw(i, 152 / 8, sx_live[i] | (sx_dead[i] << 1));
        i = i + 1;
    }
    tr_na = na;
    // walking the journal back, the earliest entry of each kind wins
    let jn = jr_n;
    let c = 0;
    while c < jn fuel SX_JMAX {
        let c1 = c + 1;
        if c1 > jn { rt_fatal(99); return 0; }
        let j = jn - c1;
        let k = JrKind(jr_k[j]);
        let a = jr_a[j];
        let w = jr_w + 32 * j;
        if k == JrKind.Bal {
            w_copy(tr_ap(a, 32), w);
        } else if k == JrKind.Nonce {
            tr_asw(a, 96 / 8, jr_b[j]);
        } else if k == JrKind.Code {
            tr_asw(a, 112 / 8, jr_b[j]);
            tr_asw(a, 120 / 8, span_ld64(tr_jw(j), 4, 0));    // the journal's 32-byte cell: the old length
        } else if k == JrKind.Live {
            tr_asw(a, 152 / 8, (tr_ar(a, 152 / 8) & 2) | (jr_b[j] & 1));
        }
        c = c + 1;
    }
    let e = 0;
    let sn = sto_count();
    while e < sn fuel SX_MAXS {
        if e >= TR_MAXS {
            tr_over = 1;
            break;
        }
        span_st64(tr_sm(), TR_SW, e * TR_SSW, span_ld64(tr_ent(e), TR_SEW, 0));
        w_copy(tr_sp(e, 8), tr_ep(e, 8));
        if span_ld64(tr_ent(e), TR_SEW, 120 / 8) == 1 {
            w_copy(tr_sp(e, 40), tr_ep(e, 160));       // masked (created over storage): the prior original
        } else {
            w_copy(tr_sp(e, 40), tr_ep(e, 72));
        }
        w_copy(tr_sp(e, 72), tr_ep(e, 40));
        tr_ns = e + 1;
        e = e + 1;
    }
    return 0;
}

// sx_tx_end, after it: the values the transaction leaves (deleted accounts
// read as empty).
fn tr_state_post() -> u64 {
    let i = 0;
    let na = tr_na;
    while i < na fuel SX_MAXA {
        w_copy(tr_ap(i, 64), sx_bal + 32 * i);
        tr_asw(i, 104 / 8, sx_nonce[i]);
        tr_asw(i, 128 / 8, sx_code[i]);
        tr_asw(i, 136 / 8, sx_clen[i]);
        tr_asw(i, 144 / 8, sx_live[i] | (sx_gone[i] << 1) | (sx_new[i] << 2));
        i = i + 1;
    }
    let e = 0;
    let ns = tr_ns;
    while e < ns fuel SX_MAXS {
        w_copy(tr_sp(e, 72), tr_ep(e, 40));
        e = e + 1;
    }
    tr_post = 1;
    return 0;
}

// ---- struct log steps (ev_trace 3) ------------------------------------------------
// evm.tl calls tr_step at every opcode it starts (before its static gas):
// pc, op, gas left, the frame's depth, the refund counter and, as the
// options ask, the stack, memory and return data then. A step's gas cost is
// the gas it took: set when the next step of its frame starts, when its frame
// ends (tr_frame_end) or, for CALL / CREATE, once the gas is forwarded
// (tr_step_cost), as revm's step_end sees it. SLOAD / SSTORE steps keep the
// key and the value stored or pushed (node/rpc_trace_struct.tl decides which
// of them revm's journal records as storage changes).
const TR_MAXST = 2097152;
const TR_STS = 96;           // step: pc | op | gas | cost | depth | refund | stack off | stack words | mem off | mem len | rd off | rd len (each u64, @0..88)
const TR_STSW = 12;          // TR_STS / 8 words
const TR_STW = 25165824;     // TR_MAXST * TR_STSW
const TR_STB = 201326592;  // TR_STW * 8: bytes
const TR_STS2W = 21;         // TR_STS2 / 8 words
const TR_ST2W = 44040192;    // TR_MAXST * TR_STS2W
const TR_ST2B = 352321536; // TR_ST2W * 8: bytes
const TR_STS2 = 168;         // second record: flags | key 32 @8 | value 32 @40 | address 20 @72 | halted @96 | frame + 1 @104 | memory written: offset @112, length @120 (RS_NONE: none) | pushed words: heap offset @128, count @136 | gas after @144 | memory written: heap offset @152, length @160
const TRS_NONE = 18446744073709551615;
const TRSF_COST = 1;         // cost set
const TRSF_SLOAD = 2;        // a storage change: SLOAD (cold)
const TRSF_SSTORE = 4;
const TRSF_PEND = 8;         // a cold SLOAD's value still to read

@range(140737488355328) var tr_st: u64;              // step records
@range(140737488355328) var tr_st2: u64;
var tr_st_ready: u64;
@capacity(TR_MAXST, drop) var tr_nst: u64;
var tr_st_stack: u64;        // options: record the stack, memory, return data
var tr_st_mem: u64;
var tr_st_rd: u64;
var tr_st_vm: u64;           // record vmTrace effects (pushes, memory written, gas after)
var tr_pend: [u64; 1026];    // per frame depth: its open step + 1

@once fn tr_steps_init() -> u64 {
    if tr_st_ready == 0 {
        tr_st_ready = 1;
        let a = tr_mmap(TR_STS * TR_MAXST);
        let b = tr_mmap(TR_STS2 * TR_MAXST);
        if a >= TR_TOP { rt_fatal(99); return 0; }
        if b >= TR_TOP { rt_fatal(99); return 0; }
        tr_st = a;
        tr_st2 = b;
    }
    tr_nst = 0;
    let i = 0;
    while i < 1026 fuel 1026 {
        tr_pend[i] = 0;
        i = i + 1;
    }
    return 0;
}

@trusted("tr_st is 0 or the TR_STS * TR_MAXST-byte mapping tr_steps_init made (its only assignment); halts on 0") @span(return, TR_STB) fn tr_stm() -> u64 {
    if tr_st == 0 { rt_fatal(99); return 0; }
    return tr_st;
}

@trusted("tr_st2 is 0 or the TR_STS2 * TR_MAXST-byte mapping tr_steps_init made (its only assignment); halts on 0") @span(return, TR_ST2B) fn tr_st2m() -> u64 {
    if tr_st2 == 0 { rt_fatal(99); return 0; }
    return tr_st2;
}

@trusted("tr_heap is 0 or the TR_HEAP-byte mapping tr_init made (its only assignment); halts on 0") @span(return, TR_HEAP) fn tr_hm() -> u64 { if tr_heap == 0 { rt_fatal(99); return 0; } return tr_heap; }

// Step i's records (node/rpc_trace*.tl read them).
@halts("unreviewed") fn tr_sr(i: u64) -> u64 {
    if i >= TR_PIDX { rt_fatal(99); return 0; }
    return tr_st + TR_STS * i;
}

@halts("unreviewed") fn tr_sr2(i: u64) -> u64 {
    if i >= TR_PIDX { rt_fatal(99); return 0; }
    return tr_st2 + TR_STS2 * i;
}

// Word w of step i's first record, and a store to it.
@halts("unreviewed") fn tr_s1(i: u64, w: u64) -> u64 {
    if i >= TR_MAXST { rt_fatal(99); return 0; }
    if w >= TR_STSW { rt_fatal(99); return 0; }
    return span_ld64(tr_stm(), TR_STW, i * TR_STSW + w);
}

@halts("unreviewed") fn tr_s1w(i: u64, w: u64, v: u64) -> u64 {
    if i >= TR_MAXST { rt_fatal(99); return 0; }
    if w >= TR_STSW { rt_fatal(99); return 0; }
    span_st64(tr_stm(), TR_STW, i * TR_STSW + w, v);
    return 0;
}

// Word w of step i's second record, and a store to it.
@halts("unreviewed") fn tr_s2(i: u64, w: u64) -> u64 {
    if i >= TR_MAXST { rt_fatal(99); return 0; }
    if w >= TR_STS2W { rt_fatal(99); return 0; }
    return span_ld64(tr_st2m(), TR_ST2W, i * TR_STS2W + w);
}

@halts("unreviewed") fn tr_s2w(i: u64, w: u64, v: u64) -> u64 {
    if i >= TR_MAXST { rt_fatal(99); return 0; }
    if w >= TR_STS2W { rt_fatal(99); return 0; }
    span_st64(tr_st2m(), TR_ST2W, i * TR_STS2W + w, v);
    return 0;
}

// Byte off of step i's second record, with 32 bytes from there inside it.
@halts("unreviewed") fn tr_s2p(i: u64, off: u64) -> u64 {
    if i >= TR_MAXST { rt_fatal(99); return 0; }
    if off > TR_STS232 { rt_fatal(99); return 0; }
    return tr_st2 + TR_STS2 * i + off;
}

// The running frame's stack word k from the top (k at most its height):
// the stack is at most 1024 words in user memory.
@halts("unreviewed") fn tr_stk(k: u64) -> u64 {
    let sp = cf_sp;
    let stk = cf_stk;
    if sp > 1024 { rt_fatal(99); return 0; }
    if stk >= TR_TOP { rt_fatal(99); return 0; }
    if k > sp { rt_fatal(99); return 0; }
    return stk + 32 * (sp - k);
}

// The running frame's memory bytes (below 2^47).
@halts("unreviewed") fn tr_msz() -> u64 {
    let mw = cf_mwords;
    if mw > TR_MAXMW { rt_fatal(99); return 0; }
    return 32 * mw;
}

// Ends step i with gas now left.
fn tr_step_end(i: u64, gas: Gas) -> u64 {
    let f = tr_s2(i, 0);
    if (f & TRSF_COST) == 0 {
        let c = 0;
        let g0 = tr_s1(i, 16 / 8);
        if g0 > gas {
            c = g0 - gas;
        }
        tr_s1w(i, 24 / 8, c);
        tr_s2w(i, 0, f | TRSF_COST);
    }
    if (f & TRSF_PEND) != 0 && cf_sp > 0 {
        w_to_be(tr_s2p(i, 40), 0, tr_stk(1));
        tr_s2w(i, 0, tr_s2(i, 0) & (0xffffffffffffffff - TRSF_PEND));
    }
    if tr_st_vm == 1 {
        let op = tr_s1(i, 8 / 8);
        if op >= 256 { rt_fatal(99); return 0; }
        let sp = cf_sp;
        if sp > 1024 { rt_fatal(99); return 0; }
        let n = ev_out[op];
        if n > sp {
            n = sp;
        }
        if n > 1024 { rt_fatal(99); return 0; }
        tr_s2w(i, 128 / 8, tr_bytes(tr_stk(n), 32 * n));
        tr_s2w(i, 136 / 8, n);
        tr_s2w(i, 144 / 8, gas);
        let mo = tr_s2(i, 112 / 8);
        let ml = tr_s2(i, 120 / 8);
        if ml != TRS_NONE {
            if op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xfa {
                if cf_rdlen < ml {
                    ml = cf_rdlen;     // a call writes back no more than it returned
                }
            }
        }
        if ml == 0 {
            tr_s2w(i, 120 / 8, TRS_NONE);   // a call that wrote nothing back changed no memory
        } else if ml != TRS_NONE {
            let msz = tr_msz();
            let mem = cf_mem;
            let src = mem;
            let d = 0;
            if mo < msz {
                if mem >= TR_TOP { rt_fatal(99); return 0; }
                if mo >= TR_TOP { rt_fatal(99); return 0; }
                src = mem + mo;
                d = msz - mo;
                if ml < d {
                    d = ml;
                }
            }
            tr_s2w(i, 152 / 8, tr_bytes(src, d));   // no bytes (d 0) read none
            tr_s2w(i, 160 / 8, d);
            tr_s2w(i, 120 / 8, ml);
        }
    }
    return 0;
}

// The memory range step op will write (or an MLOAD read), from its operands
// on the stack (revm-inspectors memory_write_range): its offset into
// *off, length returned, TRS_NONE for none.
var tr_moff: u64;
@halts("unreviewed") fn tr_mem_range(op: u64) -> u64 {
    let a = 0;
    let b = 0;
    let fixed = 0;
    if op == 0x52 || op == 0x51 {
        fixed = 32;
    } else if op == 0x53 {
        fixed = 1;
    } else if op == 0x37 || op == 0x39 || op == 0x3e || op == 0x5e {
        b = 2;
    } else if op == 0x3c {
        a = 1;
        b = 3;
    } else if op == 0xf1 || op == 0xf2 {
        a = 5;
        b = 6;
    } else if op == 0xf4 || op == 0xfa {
        a = 4;
        b = 5;
    } else {
        return TRS_NONE;
    }
    if a > 5 { rt_fatal(99); return TRS_NONE; }
    if b > 6 { rt_fatal(99); return TRS_NONE; }
    let need = b + 1;
    if fixed != 0 {
        need = 1;
    }
    // the running frame's stack: at most 1024 words in user memory
    let sp = cf_sp;
    let stk = cf_stk;
    if sp > 1024 { rt_fatal(99); return TRS_NONE; }
    if stk >= 140737488355328 { rt_fatal(99); return TRS_NONE; }
    if sp < need {
        return TRS_NONE;
    }
    let a1 = a + 1;
    if sp < a1 { rt_fatal(99); return TRS_NONE; }
    let ow = stk + 32 * (sp - a1);
    let len = fixed;
    if fixed == 0 {
        let b1 = b + 1;
        if sp < b1 { rt_fatal(99); return TRS_NONE; }
        let lw = stk + 32 * (sp - b1);
        if w_fits64(lw) == 0 {
            return TRS_NONE;
        }
        len = w_low64(lw);
    }
    if len == 0 || w_fits64(ow) == 0 {
        return TRS_NONE;
    }
    tr_moff = w_low64(ow);
    return len;
}

fn tr_step(pc: u64, op: u64) -> u64 {
    let d = cf_depth;
    if d >= 1026 { rt_fatal(99); return 0; }
    let pe = tr_pend[d];
    if pe != 0 {
        tr_step_end(pe - 1, cf_gas);
        tr_pend[d] = 0;
    }
    if tr_nst == TR_MAXST {
        tr_over = 1;
        return 0;
    }
    let i = tr_nst;
    tr_nst = i + 1;
    let b = tr_batch;
    if b > 1 { rt_fatal(99); return 0; }
    tr_s1w(i, 0, pc);
    tr_s1w(i, 1, op);
    tr_s1w(i, 2, cf_gas);
    tr_s1w(i, 3, 0);
    tr_s1w(i, 4, d + 1 + b);
    tr_s1w(i, 5, sx_refund);
    tr_s1w(i, 6, 0);
    tr_s1w(i, 7, 0);
    tr_s1w(i, 8, 0);
    tr_s1w(i, 9, 0);
    tr_s1w(i, 10, 0);
    tr_s1w(i, 11, 0);
    if tr_st_stack == 1 {
        let sp = cf_sp;
        if sp > 1024 { rt_fatal(99); return 0; }
        tr_s1w(i, 6, tr_bytes(cf_stk, 32 * sp));
        tr_s1w(i, 7, sp);
    }
    if tr_st_mem == 1 {
        let msz = tr_msz();
        tr_s1w(i, 8, tr_bytes(cf_mem, msz));
        tr_s1w(i, 9, msz);
    }
    if tr_st_rd == 1 {
        tr_s1w(i, 10, tr_bytes(cf_rd, cf_rdlen));
        tr_s1w(i, 11, cf_rdlen);
    }
    tr_s2w(i, 0, 0);
    tr_s2w(i, 96 / 8, 0);
    tr_s2w(i, 104 / 8, tr_cur);
    tr_s2w(i, 120 / 8, TRS_NONE);
    tr_s2w(i, 136 / 8, 0);
    tr_s2w(i, 160 / 8, 0);
    if tr_st_vm == 1 {
        let ml = tr_mem_range(op);
        tr_s2w(i, 112 / 8, tr_moff);
        tr_s2w(i, 120 / 8, ml);
    }
    if (op == 0x54 || op == 0x55) && cf_sp >= 1 + (op == 0x55) {
        w_to_be(tr_s2p(i, 8), 0, tr_stk(1));
        let me = cf_self;
        if me >= SX_MAXA { rt_fatal(99); return 0; }
        tr_addr(tr_s2p(i, 72), acct_addr(me));
        if op == 0x55 {
            w_to_be(tr_s2p(i, 40), 0, tr_stk(2));
            tr_s2w(i, 0, TRSF_SSTORE);
        } else {
            tr_s2w(i, 0, TRSF_SLOAD | TRSF_PEND);
        }
    }
    tr_pend[d] = i + 1;
    return 0;
}

// The running frame's open step took the gas up to now (a call or create
// forwarded its gas).
@halts("unreviewed") fn tr_step_cost() -> u64 {
    let d = cf_depth;
    if d >= 1026 { rt_fatal(99); return 0; }
    let pe = tr_pend[d];
    if pe != 0 {
        let i = pe - 1;
        if i >= TR_MAXST { rt_fatal(99); return 0; }
        let f2 = span_ld64(tr_st2m(), TR_ST2W, i * TR_STS2W);
        if (f2 & TRSF_COST) == 0 {
            let g0 = span_ld64(tr_stm(), TR_STW, i * TR_STSW + 2);
            let g = cf_gas;
            let c = 0;
            if g0 > g {
                c = g0 - g;
            }
            span_st64(tr_stm(), TR_STW, i * TR_STSW + 3, c);
            span_st64(tr_st2m(), TR_ST2W, i * TR_STS2W, f2 | TRSF_COST);
        }
    }
    return 0;
}

// The code the open frame runs (vmTrace), copied.
fn tr_frame_code(code: u64, n: u64) -> u64 {
    let cur = tr_cur;
    if cur == 0 || tr_skip != 0 {
        return 0;
    }
    let f = cur - 1;
    tr_fsw(f, TRF_CODE_OFF / 8, tr_bytes(code, n));
    tr_fsw(f, TRF_CODE_LEN / 8, n);
    return 0;
}

// The running frame ended with status st: its open step ends here (a halt
// names its reason on it).
fn tr_frame_end(st: EvStatus) -> u64 {
    let d = cf_depth;
    if d >= 1026 { rt_fatal(99); return 0; }
    let pe = tr_pend[d];
    if pe != 0 {
        let i = pe - 1;
        tr_step_end(i, cf_gas);
        if st == EvStatus.Err && tr_cur != 0 {
            tr_s2w(i, 96 / 8, 1);
        }
        tr_pend[d] = 0;
    }
    return 0;
}
unitless tr_fp.off "a byte offset into a frame record (a TRF_* const); kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless tr_ap.off "a byte offset into an account record; kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless tr_sp.off "a byte offset into a slot record; kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless tr_ep.off "a byte offset into a state.tl storage entry; kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless tr_s2p.off "a byte offset into a step's second record; kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
