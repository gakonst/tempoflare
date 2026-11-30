// Node-level consensus model check (src-tl/tests/node_mc.files): the real
// node/voter.tl hooks over the real block import (node/import.tl, the full
// state, execution), and the real node/pipe_cand.tl and node/pipe_glue.tl
// under a file seam that keeps JOURNAL.cand in memory (the page cache and
// the synced bytes apart) and records each write, truncate and fdatasync,
// so a crash can be replayed at every point. Every case runs in a process
// forked from a pristine node (anchored at the fixture's block 0, nothing
// else held): a restart is a fresh fork, which keeps only what the crash
// left durable. The work is split over N worker processes (the online
// CPUs; argument 2 sets N, 0 the default); the counts it reports do not
// depend on N, nor does the violation it prints (the least one). Results
// reach the first process as 512-byte records on one pipe.
//
// usage: node_mc [depth [workers [parts [cons_fuzz DIR]]]] < tests/node_mc/chain3.txt
//   (blocks 0..2 of tests/node/val_full's devnet, genesis alloc first);
//   parts: 1 P1, 2 P3, 4 strict (the known findings below fail the run),
//   8 P4 (default 11: P1, P3, P4)
//
// P1 (#119) certify: over every sequence of at most depth (default 5) hook
// calls from {block arrives, node_verify, node_certify} x {b1, b2 (child of
// b1), x1 (b1 with its state root changed: invalid)}, after each answer:
//   - node_certify(d) = 1 only for a valid d that this incarnation
//     verified: a node_verify of d or of a descendant answered 1 before,
//     or this certify call verified it (vt_n_valid moved);
//   - node_certify(d) of a held d whose ancestors are held decides: 1 for
//     a valid d, 0 for x1, never 2 (#119: a held block, never verified,
//     answered pending forever); of a d not held, 2;
//   - node_verify(d) = 1 only for a valid d, and decides when d and its
//     ancestors are held.
// A restart drops all of voter.tl's memory (none of it is durable) and the
// voter's journaled notarize vote only removes node_verify calls, so the
// restarted node's sequences (certify without verify) are among these.
//
// P2 (#192) catch-up: with arguments 4 and 5 (the cons_fuzz binary, a
// directory), cons_fuzz 0 DIR runs its part D alone (net/resolver.tl's
// catch-up over every gap x failing-finalization case) with its end-state
// checks (cf_dpre, cf_dpost); without them P2 is not checked (said so).
//
// P3 (the W3 restart) proposals: the voter journals its notarize vote for
// our proposal as soon as node_propose (node/pipe_glue.tl
// vgl_vt_node_propose) returns. In every propose path (plain, pipelined
// with peers, pipelined alone) a run proposes p1, p2 on p1, finalizes both
// and proposes p3 on p2 (JOURNAL.cand emptied first). At every crash point
// (after each write, truncate and fdatasync, before and after each
// journaled vote, after each finalization), for every file a power loss
// can leave (the synced bytes, or those plus a prefix of the bytes written
// since, cut at every byte of the next header and the body's first, middle
// and last bytes) and the one a killed process leaves (the page cache), a
// fresh node replays the finalized blocks (taken as durable) and makes its
// first propose call (ppc_init restores JOURNAL.cand): every block the
// journal voted for above the tip must then be held and verified.
//
// Two findings that main had, still counted as "nodemc: known: ..." if
// they come back (failures with parts 4, the default run's): a write,
// fdatasync or open of JOURNAL.cand that fails (EIO) handing the proposal
// to the voter unkept (io), and the file's directory never fsynced after
// O_CREAT, so a power loss can lose the whole file (dir: a crash state
// with no file). Fixed: ppc_keep's PpcKept declines a proposal not kept,
// a failed open or fdatasync stops the validator (vd_die, below), and
// ppc_init fsyncs the directory before the first record.
//
// P4 (#159) the F line only after the durable commit: node/val_fin.tl's
// node_finalized over every held set x verified x one or two finalizations
// (the P4 section below).
//
// Prints "nodemc: ..." (the counts) and "meter: nodemc properties P of 4
// checked, crash points X, cases Y, T s" and exits 1 after a line
// "nodemc: P<n> violated: ..." at a violation.

const NM_MAXW = 64;
const NM_RAW = 1048576;
const NM_FMAX = 65536;            // the in-memory JOURNAL.cand's bytes at most
const NM_WFD = 900;               // the seam's write descriptor
const NM_RFD = 901;               // its read one
const NM_DFD = 902;               // a directory opened (O_DIRECTORY)
const NM_RB = 512;                // a result record's bytes
const NM_NC = 18;                 // counters

// --- output: the checker's own lines go to the saved stdout -----------------------
var nm_out: u64;                  // the saved stdout (dup); the node's output goes to /dev/null
var nm_ob: [u8; 4096];
@capacity(4096, drop) var nm_on: u64;
var nm_null: [u8; 4096] = "/dev/null";

fn nm_emit() -> u64 {
    syscall6(1, nm_out, bufaddr(nm_ob), nm_on, 0, 0, 0);
    nm_on = 0;
    return 0;
}

fn nm_c(c: u64) -> u64 {
    if nm_on < 4096 {
        nm_ob[nm_on] = c & 255;
        nm_on = nm_on + 1;
    }
    return 0;
}

fn nm_n(v: u64) -> u64 {
    let d = 1;
    let i = 0;
    while d <= v / 10 && i < 20 fuel 20 {
        d = wmul(d, 10);
        i = i + 1;
    }
    i = 0;
    while i < 20 && d != 0 fuel 20 {
        nm_c(48 + (v / d) % 10);
        if d == 1 {
            break;
        }
        d = d / 10;
        i = i + 1;
    }
    return 0;
}

@span(s, n) fn nm_s(s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 256 fuel 256 {
        let c = mem_ld8(s, n, i);
        if c == 0 {
            break;
        }
        nm_c(c);
        i = i + 1;
    }
    return 0;
}

@span(d, 32) fn nm_hex8(d: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        let b = mem_ld8(d, 32, i);
        let hi = (b >> 4) & 15;
        let lo = b & 15;
        if hi < 10 { nm_c(48 + hi); } else { nm_c(87 + hi); }
        if lo < 10 { nm_c(48 + lo); } else { nm_c(87 + lo); }
        i = i + 1;
    }
    return 0;
}

// The node prints to stdout: it goes to /dev/null, this checker's lines to a dup.
fn nm_quiet() -> u64 {
    flush();
    nm_out = 99;
    syscall6(33, 1, nm_out, 0, 0, 0, 0);
    let fd = syscall6(2, bufaddr(nm_null), 1, 0, 0, 0, 0);
    if fd < 4096 {
        syscall6(33, fd, 1, 0, 0, 0, 0);
    }
    return 0;
}

// --- processes ----------------------------------------------------------------------
var nm_wst: [u8; 16];
// wait4 for pid: its exit code, or 200 + the signal that killed it (a trap: SIGILL is 4).
fn nm_wait(pid: u64) -> u64 {
    mem_st64(bufaddr(nm_wst), 2, 0, 0);
    let i = 0;
    while i < 1048576 fuel 1048576 {
        let r = syscall6(61, pid, bufaddr(nm_wst), 0, 0, 0, 0);
        if r != wsub(0, 4) {
            break;
        }
        i = i + 1;
    }
    let st = mem_ld64(bufaddr(nm_wst), 2, 0) & 65535;
    if (st & 127) != 0 {
        return 200 + (st & 127);
    }
    return (st >> 8) & 255;
}
var nm_aff: [u8; 128];
fn nm_ncpu() -> u64 {
    let r = syscall6(204, 0, 128, bufaddr(nm_aff), 0, 0, 0);
    if r > 128 {
        return 1;
    }
    let n = 0;
    let i = 0;
    while i < 128 fuel 128 {
        let b = nm_aff[i];
        let j = 0;
        while j < 8 fuel 8 {
            n = wadd(n, (b >> j) & 1);
            j = j + 1;
        }
        i = i + 1;
    }
    if n == 0 {
        return 1;
    }
    return n;
}
var nm_tsb: [u8; 16];
fn nm_ms() -> u64 {
    syscall6(228, 1, bufaddr(nm_tsb), 0, 0, 0, 0);
    return wadd(wmul(mem_ld64(bufaddr(nm_tsb), 2, 0), 1000), mem_ld64(bufaddr(nm_tsb), 2, 1) / 1000000);
}

// --- results: records on the first process's pipe ------------------------------------
// A record (NM_RB bytes, one write(2), so records never interleave): word 0
// its kind: 1 counters (words 1..16: this process's counts since its fork),
// 2 a violation, 3 a known finding (word 1 its key: the least one is
// printed; word 2 its class; word 3 the message's bytes from byte 32).
// Counters: 0 P2's state (1 held, 2 failed, 3 not run), 1 answers, 2 crash
// states, 3 restarts, 4 io cases, 5 io unkept, 6 P3 violations, 7 P1
// sequences, 8 crash points, 9 P1 violations, 10 P2 cases, 11 P2 refusals,
// 12 known findings, 13 P2 violations, 14 dir states, 15 dir lost, 16 P4
// cases, 17 P4 violations.
var nm_wfd: u64;                  // the pipe's write end, inherited by every process
var nm_cnt: [u64; NM_NC];
var nm_rb: [u8; 512];
var nm_strict: u64;               // parts & 4: the known findings are violations

fn nm_add(k: u64, v: u64) -> u64 {
    if k < NM_NC {
        nm_cnt[k] = wadd(nm_cnt[k], v);
    }
    return 0;
}
fn nm_fresh() -> u64 {
    let k = 0;
    while k < NM_NC fuel NM_NC {
        nm_cnt[k] = 0;
        k = k + 1;
    }
    return 0;
}
fn nm_flushcnt() -> u64 {
    let any = 0;
    let k = 0;
    while k < NM_NC fuel NM_NC {
        if nm_cnt[k] != 0 {
            any = 1;
        }
        k = k + 1;
    }
    if any == 0 {
        return 0;
    }
    let r = bufaddr(nm_rb);
    mem_st64(r, 64, 0, 1);
    k = 0;
    while k < NM_NC fuel NM_NC {
        mem_st64(r, 64, k + 1, nm_cnt[k]);
        k = k + 1;
    }
    syscall6(1, nm_wfd, r, NM_RB, 0, 0, 0);
    nm_fresh();
    return 0;
}
fn nm_exit(code: u64) -> ! {
    nm_flushcnt();
    syscall6(231, code, 0, 0, 0, 0, 0);
    return 0;
}
// The message built in nm_ob as a violation (kind 2) or known finding (3)
// of class cls with key.
fn nm_vio(key: u64, cls: u64, kind: u64) -> u64 {
    nm_add(cls, 1);
    let n = nm_on;
    if n > NM_RB - 32 {
        n = NM_RB - 32;
    }
    let r = bufaddr(nm_rb);
    mem_st64(r, 64, 0, kind);
    mem_st64(r, 64, 1, key);
    mem_st64(r, 64, 2, cls);
    mem_st64(r, 64, 3, n);
    mem_copy(mem_sl(r, NM_RB, 32, n), bufaddr(nm_ob), n);
    syscall6(1, nm_wfd, r, NM_RB, 0, 0, 0);
    nm_on = 0;
    return 0;
}

// The first process: every record until every writer is gone.
var nm_rd: [u8; 65536];
var nm_tot: [u64; NM_NC];
var nm_best: [u8; 512];           // the least violation (kind 2)
var nm_bestk: u64;
var nm_bestn: u64;
var nm_known: [u8; 512];          // the least known finding (kind 3)
var nm_knownk: u64;
var nm_knownn: u64;
var nm_known2: [u8; 512];         // the least dir finding (its keys from 2^40)
var nm_known2k: u64;
var nm_known2n: u64;
var nm_n2: u64;                   // violations
var nm_n3: u64;                   // known findings
@span(r, 512) fn nm_take(r: u64) -> u64 {
    let kind = mem_ld64(r, 64, 0);
    if kind == 1 {
        let k = 0;
        while k < NM_NC fuel NM_NC {
            nm_tot[k] = wadd(nm_tot[k], mem_ld64(r, 64, k + 1));
            k = k + 1;
        }
        return 0;
    }
    let key = mem_ld64(r, 64, 1);
    let cls = mem_ld64(r, 64, 2);
    let n = mem_ld64(r, 64, 3);
    if n > NM_RB - 32 {
        n = NM_RB - 32;
    }
    if cls < NM_NC {
        nm_tot[cls] = wadd(nm_tot[cls], 1);
    }
    if kind == 2 {
        nm_n2 = wadd(nm_n2, 1);
        if nm_bestn == 0 || key < nm_bestk {
            nm_bestk = key;
            nm_bestn = n + 1;
            mem_copy(bufaddr(nm_best), mem_sl(r, 512, 32, n), n);
        }
    } else if kind == 3 && key >= 1099511627776 {
        nm_n3 = wadd(nm_n3, 1);
        if nm_known2n == 0 || key < nm_known2k {
            nm_known2k = key;
            nm_known2n = n + 1;
            mem_copy(bufaddr(nm_known2), mem_sl(r, 512, 32, n), n);
        }
    } else if kind == 3 {
        nm_n3 = wadd(nm_n3, 1);
        if nm_knownn == 0 || key < nm_knownk {
            nm_knownk = key;
            nm_knownn = n + 1;
            mem_copy(bufaddr(nm_known), mem_sl(r, 512, 32, n), n);
        }
    }
    return 0;
}
fn nm_collect(rfd: u64) -> u64 {
    let have = 0;
    let it = 0;
    while it < 1073741824 fuel 1073741824 {
        it = it + 1;
        if have > 65536 {
            break;
        }
        let room = 65536 - have;
        let p = mem_sl(bufaddr(nm_rd), 65536, have, room);
        let r = syscall6(0, rfd, p, room, 0, 0, 0);
        if r == 0 || r > room {
            break;
        }
        have = have + r;
        let o = 0;
        while o + NM_RB <= have && o < 65536 fuel 128 {
            nm_take(mem_sl(bufaddr(nm_rd), 65536, o, NM_RB));
            o = o + NM_RB;
        }
        if o > 0 && o <= have {
            mem_copy(bufaddr(nm_rd), mem_sl(bufaddr(nm_rd), 65536, o, have - o), have - o);
            have = have - o;
        }
    }
    return 0;
}

// --- the file seam: JOURNAL.cand in memory ------------------------------------------
// nm_f/nm_fn: the file as the process sees it (the page cache); nm_d/nm_dn:
// what fdatasync made durable. Each operation is a crash point (nm_cp).
var nm_f: [u8; NM_FMAX];
var nm_fn: u64;
var nm_d: [u8; NM_FMAX];
var nm_dn: u64;
var nm_rpos: u64;
var nm_ops: u64;                  // seam operations so far in this run
var nm_failop: u64;               // the operation (1-based) that fails (EIO), 0 none
var nm_failkind: u64;             // the kind of the one that failed
var nm_rec: u64;                  // 1: record crash states (a P3 run)
var nm_dirsync: u64;              // 1 once a directory was fdatasync'd
var nm_created: u64;              // 1 once the file was opened for writing

const NM_OP_OPEN = 1;
const NM_OP_WRITE = 2;
const NM_OP_TRUNC = 3;
const NM_OP_SYNC = 4;
const NM_OP_VOTE0 = 5;            // node_propose returned, the vote not journaled yet
const NM_OP_VOTE = 6;             // the voter journaled its notarize vote
const NM_OP_FIN = 7;              // a finalization

fn nm_failing(kind: u64) -> u64 {
    nm_ops = wadd(nm_ops, 1);
    if nm_failop != 0 && nm_ops == nm_failop {
        nm_failkind = kind;
        return 1;
    }
    return 0;
}

fn sys_open(path: u64, flags: u64, mode: u64) -> u64 {
    if (flags & 65536) != 0 {
        return NM_DFD;
    }
    if (flags & 3) != 0 {
        if nm_failing(NM_OP_OPEN) == 1 {
            return wsub(0, 5);
        }
        nm_created = 1;
        return NM_WFD;
    }
    nm_rpos = 0;
    return NM_RFD;
}
fn sys_close(fd: u64) -> u64 {
    return 0;
}
fn sys_write_all(fd: u64, addr: u64, n: u64) -> u64 {
    if fd != NM_WFD || nm_fn > NM_FMAX || n > NM_FMAX - nm_fn {
        return 1;
    }
    if nm_failing(NM_OP_WRITE) == 1 {
        return 1;
    }
    mem_copy(mem_sl(bufaddr(nm_f), NM_FMAX, nm_fn, n), addr, n);
    nm_fn = wadd(nm_fn, n);
    nm_cp(NM_OP_WRITE);
    return 0;
}
fn dkx_fdatasync(fd: u64) -> u64 {
    if fd == NM_DFD {
        nm_dirsync = 1;
        return 0;
    }
    if nm_failing(NM_OP_SYNC) == 1 {
        return wsub(0, 5);
    }
    if nm_fn <= NM_FMAX {
        mem_copy(bufaddr(nm_d), bufaddr(nm_f), nm_fn);
        nm_dn = nm_fn;
    }
    nm_cp(NM_OP_SYNC);
    return 0;
}
fn bs_sys_end(fd: u64) -> u64 {
    return nm_fn;
}
fn bs_sys_trunc(fd: u64, off: u64) -> u64 {
    if nm_failing(NM_OP_TRUNC) == 1 {
        return wsub(0, 5);
    }
    if off < nm_fn {
        nm_fn = off;
    }
    nm_cp(NM_OP_TRUNC);
    return 0;
}
// net/bstore.tl's bs_durable (the block store drained and fdatasync'd),
// which pipe_cand's ppc_drop is @after: the model assumes finalized blocks
// durable (P3's caveat), so it has nothing to do there; in a P4 case
// (node/val_fin.tl vg_commit) it marks the blocks stored so far durable at
// the node's output position (p4_durable).
fn bs_durable() -> u64 {
    p4_durable();
    return 0;
}
fn sk_read_exact(fd: u64, buf: u64, n: u64, ms: u64) -> u64 {
    if fd != NM_RFD || nm_fn > NM_FMAX || nm_rpos > nm_fn || n > nm_fn - nm_rpos {
        return 1;
    }
    mem_copy(buf, mem_sl(bufaddr(nm_f), NM_FMAX, nm_rpos, n), n);
    nm_rpos = wadd(nm_rpos, n);
    return 0;
}

// net/bstore.tl's record checksum (FNV-1a 64), which pipe_cand's header uses.
const BS_FNV0 = 14695981039346656037;
@span(a, n) fn bs_fnv(h: u64, a: u64, n: u64) -> u64 {
    let x = h;
    let i = 0;
    while i < n fuel 4294967296 {
        x = wmul(x ^ mem_ld8(a, n, i), 1099511628211);
        i = i + 1;
    }
    return x;
}
@span(s, sn) fn ep_strlen(s: u64, sn: u64) -> u64 {
    let n = 0;
    while n < 4096 && n < sn fuel 4096 {
        if mem_ld8(s, sn, n) == 0 {
            return n;
        }
        n = n + 1;
    }
    return n;
}

// --- what pipe_cand and pipe_glue take from the validator (stubs) --------------------
var vg_m_node: [u8; 16] = "node:";
// drivers/sx_validator.tl's vd_die: the validator stops. In an I/O failure
// case (p3_io) that is what pipe_cand does when JOURNAL.cand's contents
// are unknown (a failed open, fdatasync or cut): the proposal never
// reaches the voter, so the case ends there, counted; anywhere else a stop
// is a violation.
var nm_mdie: [u8; 64] = "nodemc: P3 violated: the node stopped (vd_die) with code ";
// The stub is the harness's world seam (tl0c/det.tl): node/pipe_cand.tl is
// @deterministic and reaches vd_die, which reports and exits here.
world node_mc_os { out: vd_die; }
fn vd_die(code: u64) -> ! {
    if nm_failop != 0 {
        nm_add(4, 1);
        nm_exit(0);
    }
    nm_s(bufaddr(nm_mdie), 64);
    nm_n(code);
    nm_c(10);
    nm_vio(0, 6, 2);
    nm_exit(250);
    return 0;
}
fn vga_puts(s: u64, n: u64) -> u64 { return 0; }
const VD_JCAP = 4096;
var vd_jbuf: [u8; 4096] = "/nodemc/JOURNAL";
var vd_n: u64;
var vd_dlog: [u8; 64];
var vd_dlogn: u64;
var vg_block_ms: u64;
var vg_spec: u64;
fn vg_kv(k: u64, kn: u64, v: u64) -> u64 { return 0; }
@span(digest, 32) fn node_block(digest: u64, bytes: u64, len: u64) -> u64 {
    return vt_node_block(digest, bytes, len);
}
// node/pipe.tl: the pipelined build is the plain one here (what pipe_glue
// and pipe_cand do around it is what is checked)
var pp_on: u64;
var pp_tok: [u64; 1];
var pp_n_fresh: u64;
var pp_n_pre: u64;
var pp_n_reexec: u64;
var pp_n_drop: u64;
var pp_n_idle: u64;
var pp_n_local: u64;
var pp_last_piped: u64;
var pp_last_pre_ms: u64;
var pp_last_wait_us: u64;
var pp_last_seal_us: u64;
var pp_last_nt: u64;
var pp_last_full: u64;
var pp_n_empty: u64;
var pp_why: u64;
var pp_xok: u64;
var pp_c_sel: u64;
var pp_c_exe: u64;
var pp_c_dfr: u64;
var pp_c_psl: u64;
var pp_c_call: u64;
var pp_n_hx: u64;
fn pp_init() -> u64 { return 0; }
fn pp_flush() -> u64 { return 0; }
fn pp_pend_ms() -> u64 { return 0; }
fn pp_pend_full() -> u64 { return 0; }
@span(return, n) fn pp_xbytes(n: u64) -> u64 {
    return rt_alloc(n);
}
@span(parent, 32, out, 32) fn pp_xpropose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 {
    return vt_node_propose(parent, view, ts_ms, out);
}
@span(parent, 32, out, 32) fn pp_propose(parent: u64, view: u64, ts_ms: u64, out: u64) -> u64 {
    return vt_node_propose(parent, view, ts_ms, out);
}

// STATE_FILES=full's generated seam (node/sources.sh): tl-exec runs on the
// full state, where absent accounts are known absent.
fn sf_exec_full() -> u64 {
    na_full_state = 1;
    return 0;
}

// --- the fixture --------------------------------------------------------------------
var nm_dg: [u8; 96];              // digests: 0 b1, 1 b2, 2 x1
var nm_raw: [u64; 3];
var nm_len: [u64; 3];
var nm_g: [u8; 32];               // block 0 (the tip)
var nm_bh: [u8; 64];
var nm_pa: [u8; 64];
var nm_pb: [u8; 64];
var nm_num: u64;

@grant(decode) fn nm_load() -> u64 {
    read_in();
    let pcb = rt_alloc(1048576);
    let rawb = rt_alloc(NM_RAW);
    let chain = 4217;
    let inited = 0;
    let it = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'C' {
            chain = get_dec();
        } else if tag == 'B' {
            if inited == 0 {
                imp_init(imp_sched_builtin(chain));   // the model checker runs the chain id's built-in schedule
                vt_init();
                inited = 1;
            }
            nm_num = get_dec();
            get_hex(bufaddr(nm_bh), 64);
            get_dec();
            prestate_reset();
        } else if tag == 'A' {
            get_hex(bufaddr(nm_pa), 64);
            get_hex(bufaddr(nm_pb), 64);
            let pnonce = get_dec();
            let cl = get_hex(pcb, 1048576);
            prestate_account(bufaddr(nm_pa), bufaddr(nm_pb), pnonce, pcb, cl);
        } else if tag == 'S' {
            get_hex(bufaddr(nm_pa), 64);
            get_hex(bufaddr(nm_pb), 64);
            get_hex(pcb, 1048576);
            prestate_slot(bufaddr(nm_pa), bufaddr(nm_pb), pcb);
        } else if tag == 'R' {
            let n = get_hex(rawb, NM_RAW);
            if n > NM_RAW {
                return 0;
            }
            if nm_num == 0 {
                if vt_anchor(rawb, n) != 0 {
                    return 0;
                }
                mem_copy(bufaddr(nm_g), bufaddr(nm_bh), 32);
            } else if nm_num <= 2 {
                let k = nm_num - 1;
                let b = rt_alloc(n + 64);
                mem_copy(b, rawb, n);
                nm_raw[k] = b;
                nm_len[k] = n;
                mem_copy(mem_sl(bufaddr(nm_dg), 96, 32 * k, 32), bufaddr(nm_bh), 32);
            }
        } else {
            skip_line();
        }
    }
    let n1 = nm_len[0];
    if nm_raw[0] == 0 || nm_raw[1] == 0 || vt_have_tip == 0 || n1 == 0 || n1 > NM_RAW {
        return 0;
    }
    // x1: b1 with a state root byte changed (its digest: its own header's hash)
    let x = rt_alloc(n1);
    mem_copy(x, nm_raw[0], n1);
    if vt_decode(x, n1) != 0 {
        return 0;
    }
    let so = pool_o(fld(imp_inner(fld(0, 0)), I_STATE_ROOT));
    if so < x {
        return 0;
    }
    let off = so - x;
    if off >= n1 {
        return 0;
    }
    mem_st8(x, n1, off, mem_ld8(x, n1, off) ^ 64);
    if vt_decode(x, n1) != 0 {
        return 0;
    }
    mem_copy(mem_sl(bufaddr(nm_dg), 96, 64, 32), bufaddr(imp_hash), 32);
    nm_raw[2] = x;
    nm_len[2] = n1;
    return 1;
}

@span(return, 32) fn nm_d32(k: u64) -> u64 {
    let i = k;
    if i >= 3 {
        i = 0;
        rt_fatal(70);
    }
    return mem_sl(bufaddr(nm_dg), 96, 32 * i, 32);
}
// The block's parent: b2's is b1, the others' the tip.
@span(return, 32) fn nm_par(k: u64) -> u64 {
    if k == 1 {
        return nm_d32(0);
    }
    return bufaddr(nm_g);
}
// Block k's bit in a mask of blocks.
fn nm_bit(k: u64) -> u64 {
    if k == 1 {
        return 2;
    }
    if k == 2 {
        return 4;
    }
    return 1;
}
// k and its ancestors above the tip, as a mask of blocks
fn nm_anc(k: u64) -> u64 {
    if k == 1 {
        return 3;
    }
    return nm_bit(k);
}
fn nm_valid(k: u64) -> u64 {
    if k < 2 {
        return 1;
    }
    return 0;
}

// --- P1: certify over every hook sequence ------------------------------------------------
var p1_depth: u64;
var p1_seq: [u64; 16];
var p1_held: u64;                 // blocks whose bytes arrived (mask)
var p1_ver: u64;                  // verified in this incarnation (closed over ancestors)
var p1_k: [u8; 8] = "bvc";
var p1_nm: [u8; 8] = "12x";

fn p1_trace(n: u64) -> u64 {
    let i = 0;
    while i < n && i < 16 fuel 16 {
        let e = p1_seq[i];
        nm_c(32);
        nm_c(p1_k[e % 3]);
        nm_c(p1_nm[(e / 3) % 3]);
        i = i + 1;
    }
    return 0;
}

// A P1 sequence's order among violations: shorter first, then by its calls.
fn p1_key(n: u64) -> u64 {
    let k = n;
    let i = 0;
    while i < 15 fuel 15 {
        let e = 0;
        if i < n && i < 16 {
            e = (p1_seq[i] % 9) + 1;
        }
        k = wadd(wmul(k, 10), e);
        i = i + 1;
    }
    return wadd(k, 4611686018427387904);
}

var p1_m1: [u8; 64] = "nodemc: P1 violated: ";
var p1_m2: [u8; 64] = " answered ";
var p1_m3: [u8; 64] = " after";
var p1_m4: [u8; 64] = " (b: arrives, v: verify, c: certify)";
@span(why, 64) fn p1_bad(why: u64, e: u64, r: u64, n: u64) -> ! {
    nm_s(bufaddr(p1_m1), 64);
    nm_s(why, 64);
    nm_c(58);
    nm_c(32);
    nm_c(p1_k[e % 3]);
    nm_c(p1_nm[(e / 3) % 3]);
    nm_s(bufaddr(p1_m2), 64);
    nm_n(r);
    nm_s(bufaddr(p1_m3), 64);
    p1_trace(n);
    nm_s(bufaddr(p1_m4), 64);
    nm_c(10);
    nm_vio(p1_key(n), 9, 2);
    nm_exit(1);
    return 0;
}
var p1_w1: [u8; 64] = "certified a block this node never verified";
var p1_w2: [u8; 64] = "certified an invalid block";
var p1_w3: [u8; 64] = "certify of a held block did not decide";
var p1_w4: [u8; 64] = "certify of a block not held did not answer pending";
var p1_w5: [u8; 64] = "verify accepted an invalid block";
var p1_w6: [u8; 64] = "verify of a held block did not decide";

// Event e (block e / 3; kind e % 3: arrives, verify, certify) as the n-th call.
fn p1_step(e: u64, n: u64) -> u64 {
    let k = (e / 3) % 3;
    let kind = e % 3;
    let d = nm_d32(k);
    let am = nm_anc(k);
    let bit = nm_bit(k);
    let anc_held = 0;
    if (p1_held & am) == am {
        anc_held = 1;
    }
    if kind == 0 {
        vt_node_block(d, nm_raw[k], nm_len[k]);
        p1_held = p1_held | bit;
        return 0;
    }
    nm_add(1, 1);
    if kind == 1 {
        let r = vt_node_verify(nm_par(k), d);
        if r == 1 && nm_valid(k) == 0 {
            p1_bad(bufaddr(p1_w5), e, r, n);
        }
        if r == 2 && anc_held == 1 {
            p1_bad(bufaddr(p1_w6), e, r, n);
        }
        if r == 1 {
            p1_ver = p1_ver | am;
        }
        return 0;
    }
    let v0 = vt_n_valid;
    let r = vt_node_certify(d);
    let inner = 0;
    if vt_n_valid != v0 {
        inner = 1;
    }
    if r == 1 {
        if nm_valid(k) == 0 {
            p1_bad(bufaddr(p1_w2), e, r, n);
        }
        if (p1_ver & bit) == 0 && inner == 0 {
            p1_bad(bufaddr(p1_w1), e, r, n);
        }
        if inner == 1 {
            p1_ver = p1_ver | am;
        }
    }
    if (p1_held & bit) == 0 {
        if r != 2 {
            p1_bad(bufaddr(p1_w4), e, r, n);
        }
    } else if anc_held == 1 {
        if r != nm_valid(k) {
            p1_bad(bufaddr(p1_w3), e, r, n);
        }
    }
    return 0;
}

// The search, without recursion: a process takes the calls at its depth
// in turn, each in a forked child that makes the call and then goes on as
// the next depth's process (so a child's continuation is its own loop).
// The worker's own process (depth 0) takes the first calls e with
// e % nw == w and returns; every other process exits.
var p1_mt: [u8; 64] = "nodemc: P1 trapped (signal ";
fn p1_worker(w: u64, nw: u64) -> u64 {
    let n = 0;
    let e = 0;
    let mine = 0;                 // 1 in a child (exits instead of returning)
    let it = 0;
    while it < 1024 fuel 1024 {
        it = it + 1;
        if e >= 9 || n >= p1_depth {
            if mine == 1 {
                nm_exit(0);
            }
            return 0;
        }
        let take = 1;
        let bit = nm_bit((e / 3) % 3);
        // a block arrives once per incarnation (again is a no-op: vt_find)
        if e % 3 == 0 && (p1_held & bit) != 0 {
            take = 0;
        }
        if n == 0 && nw != 0 && e % nw != w {
            take = 0;
        }
        if take == 1 {
            let pid = nd_fork();
            if pid == 0 {
                nm_fresh();
                nm_add(7, 1);
                if n < 16 {
                    p1_seq[n] = e;
                }
                let had = p1_held & bit;
                p1_step(e, n + 1);
                // a call about a block not held changes nothing: no continuation
                if e % 3 != 0 && had == 0 {
                    nm_exit(0);
                }
                mine = 1;
                n = n + 1;
                e = 0;
                continue;
            }
            if pid > 4294967295 {
                if mine == 1 {
                    nm_exit(1);
                }
                return 1;
            }
            let c = nm_wait(pid);
            if c >= 200 {
                nm_s(bufaddr(p1_mt), 64);
                nm_n(c - 200);
                nm_c(41);
                nm_s(bufaddr(p1_m3), 64);
                if n < 16 {
                    p1_seq[n] = e;
                }
                p1_trace(n + 1);
                nm_c(10);
                nm_vio(p1_key(n + 1), 9, 2);
            }
        }
        e = e + 1;
    }
    if mine == 1 {
        nm_exit(1);
    }
    return 1;
}

// --- P3: proposals durable at every crash point ------------------------------------------
// A crash state (P3_SSZ bytes) from the run's child to its worker on a pipe:
// words 0 the operation (100 + k: finalized block k's bytes instead), 1 the
// file's bytes, 2 votes journaled, 3 blocks finalized, 4 1 when the file
// is gone (no directory fsync yet: the dir finding); bytes 64..192 the
// votes' digests (a finalized block's digest at 64); then the file.
const P3_SMAX = 1024;             // crash states per run
const P3_SB = 16384;              // a state's file bytes at most
const P3_HB = 192;
const P3_SSZ = 16576;             // P3_HB + P3_SB
const P3_BUFN = 16973824;         // P3_SMAX * P3_SSZ
const P3_VMAX = 4;
var p3_buf: [u8; P3_BUFN];        // the worker's copy of the run's records
var p3_rec: [u8; P3_SSZ];
var p3_idx: [u64; P3_SMAX];       // state i's record
@capacity(P3_SMAX, drop) var p3_ns: u64;
var p3_wfd: u64;                  // the run's pipe (in the run's child)
var p3_votes: [u8; 128];          // the journal's votes so far
@capacity(P3_VMAX, drop) var p3_nv: u64;
var p3_nf: u64;                   // proposals finalized (p1, then p2)
var p3_fin: [u8; 32768];          // the finalized blocks' bytes (P3_SB each)
var p3_fdig: [u8; 64];
var p3_flen: [u64; 2];
var p3_count: u64;                // 1: this run counts crash points and states (worker 0's)

// The determinism world (tl0c/det.tl): the pipelined propose calls this
// host hook (node/pipe_cand.tl ppc_restore); it records the state to the
// checker's pipe.
world node_mc_host { host: p3_state; }

@span(src, n) fn p3_state(op: u64, src: u64, n: u64, gone: u64) -> u64 {
    if nm_rec == 0 || n > P3_SB {
        return 0;
    }
    let r = bufaddr(p3_rec);
    mem_st64(r, P3_SSZ / 8, 0, op);
    mem_st64(r, P3_SSZ / 8, 1, n);
    mem_st64(r, P3_SSZ / 8, 2, p3_nv);
    mem_st64(r, P3_SSZ / 8, 3, p3_nf);
    mem_st64(r, P3_SSZ / 8, 4, gone);
    mem_copy(mem_sl(r, P3_SSZ, 64, 128), bufaddr(p3_votes), 128);
    mem_copy(mem_sl(r, P3_SSZ, P3_HB, n), src, n);
    syscall6(1, p3_wfd, r, P3_SSZ, 0, 0, 0);
    if p3_count == 1 {
        nm_add(2, 1);
        if gone == 1 {
            nm_add(14, 1);
        }
    }
    return 0;
}

// A crash now. The files it can leave: the durable bytes (nm_d); those plus
// a prefix of the bytes written since when the page cache extends them (cut
// at every byte of the next 64-byte header, then the body's first, middle
// and last bytes); the page cache (nm_f: a killed process); and, until a
// directory fsync, no file at all.
fn nm_cp(op: u64) -> u64 {
    let dn = nm_dn;
    let fnn = nm_fn;
    if nm_rec == 0 || fnn > NM_FMAX || dn > NM_FMAX {
        return 0;
    }
    if p3_count == 1 {
        nm_add(8, 1);
    }
    let c = 0;
    while c < dn && c < fnn && c < NM_FMAX && nm_d[c] == nm_f[c] fuel NM_FMAX {
        c = c + 1;
    }
    p3_state(op, mem_sl(bufaddr(nm_d), NM_FMAX, 0, dn), dn, 0);
    if c == dn && fnn > dn {
        let rest = fnn - dn;
        let off = 1;
        let g = 0;
        while off < rest && g < 4096 fuel 4096 {
            g = g + 1;
            let k = dn + off;
            p3_state(op, mem_sl(bufaddr(nm_f), NM_FMAX, 0, k), k, 0);
            if off < 65 {
                off = off + 1;
            } else if rest > 64 && off < 64 + (rest - 64) / 2 {
                off = 64 + (rest - 64) / 2;
            } else if off < rest - 1 {
                off = rest - 1;
            } else {
                off = rest;
            }
        }
    }
    if fnn != dn || c != dn {
        p3_state(op, mem_sl(bufaddr(nm_f), NM_FMAX, 0, fnn), fnn, 0);
    }
    if nm_created == 1 && nm_dirsync == 0 {
        p3_state(op, bufaddr(nm_f), 0, 1);
    }
    return 0;
}

var p3_out: [u8; 32];
var p3_par: [u8; 32];
var p3_last: [u8; 32];

// One proposal on p3_par in view: node_propose (asked again when it
// declined after restoring), then the voter's journaled notarize vote.
fn p3_propose(view: u64) -> u64 {
    let s = vt_find(bufaddr(p3_par));
    let ts = wadd(vt_tip_ms, wmul(500, view));
    if s < VT_N {
        ts = wadd(vt_ms[s], 500);
    }
    let r = 0;
    let tries = 0;
    while tries < 3 fuel 3 {
        r = vgl_vt_node_propose(bufaddr(p3_par), view, ts, bufaddr(p3_out));
        if r == 1 || vt_propose_code != PPC_E_RESTORED {
            break;
        }
        tries = tries + 1;
    }
    if r != 1 {
        return 0;
    }
    nm_cp(NM_OP_VOTE0);
    if p3_nv < P3_VMAX {
        mem_copy(mem_sl(bufaddr(p3_votes), 128, 32 * p3_nv, 32), bufaddr(p3_out), 32);
        p3_nv = p3_nv + 1;
    }
    nm_cp(NM_OP_VOTE);
    mem_copy(bufaddr(p3_par), bufaddr(p3_out), 32);
    return 1;
}

fn p3_finalize(k: u64) -> u64 {
    if k >= 2 {
        return 0;
    }
    let d = mem_sl(bufaddr(p3_votes), 128, 32 * k, 32);
    let s = vt_find(d);
    if s >= VT_N {
        return 0;
    }
    let n = vt_len[s];
    if n > P3_SB {
        return 0;
    }
    let r = bufaddr(p3_rec);
    mem_st64(r, P3_SSZ / 8, 0, 100 + k);
    mem_st64(r, P3_SSZ / 8, 1, n);
    mem_copy(mem_sl(r, P3_SSZ, 64, 32), d, 32);
    mem_copy(mem_sl(r, P3_SSZ, P3_HB, n), vt_rawb(s, n), n);
    if nm_rec == 1 {
        syscall6(1, p3_wfd, r, P3_SSZ, 0, 0, 0);
    }
    vt_node_finalized(d, 0, k + 1, 0, 0);
    if vt_have_tip == 0 || mem_eq(bufaddr(vt_tip), d, 32) == 0 {
        return 0;
    }
    p3_nf = k + 1;
    nm_cp(NM_OP_FIN);
    return 1;
}

// The propose path: 0 plain, 1 pipelined with peers, 2 pipelined alone.
fn p3_setup(path: u64) -> u64 {
    pp_on = 0;
    vd_n = 1;
    if path >= 1 {
        pp_on = 1;
    }
    if path == 1 {
        vd_n = 4;
    }
    return 0;
}
fn p3_run(path: u64) -> u64 {
    p3_setup(path);
    nm_rec = 1;
    mem_copy(bufaddr(p3_par), bufaddr(vt_tip), 32);
    if p3_propose(1) == 0 || p3_propose(2) == 0 {
        return 0;
    }
    if p3_finalize(0) == 0 || p3_finalize(1) == 0 {
        return 0;
    }
    if p3_propose(3) == 0 {
        return 0;
    }
    return 1;
}

var p3_m1: [u8; 64] = "nodemc: P3 violated: path ";
var p3_m1k: [u8; 64] = "nodemc: known: P3 dir: path ";
var p3_m2: [u8; 64] = " crash state ";
var p3_m2b: [u8; 64] = " after op ";
var p3_m3: [u8; 64] = " file bytes ";
var p3_m3g: [u8; 64] = " (the file lost: its directory never fsynced)";
var p3_m4: [u8; 64] = ": the journal voted for ";
var p3_m5: [u8; 64] = ", the restarted node does not hold it verified";
var p3_m6: [u8; 64] = "nodemc: P3 run failed: path ";

// The restart from crash state i of path: 0 when the node holds, verified,
// every block the journal voted for above its tip.
fn p3_restart(path: u64, i: u64) -> u64 {
    if i >= P3_SMAX {
        return 9;
    }
    let s = mem_sl(bufaddr(p3_buf), P3_BUFN, wmul(p3_idx[i], P3_SSZ), P3_SSZ);
    let op = mem_ld64(s, P3_SSZ / 8, 0);
    let n = mem_ld64(s, P3_SSZ / 8, 1);
    let nv = mem_ld64(s, P3_SSZ / 8, 2);
    let nf = mem_ld64(s, P3_SSZ / 8, 3);
    let gone = mem_ld64(s, P3_SSZ / 8, 4);
    if n > P3_SB || nv > P3_VMAX || nf > 2 {
        return 9;
    }
    p3_setup(path);
    nm_rec = 0;
    mem_copy(bufaddr(nm_f), mem_sl(s, P3_SSZ, P3_HB, n), n);
    nm_fn = n;
    mem_copy(bufaddr(nm_d), bufaddr(nm_f), n);
    nm_dn = n;
    // the finalized blocks, from the block store (taken as durable once
    // finalized: JOURNAL.blocks, vg_store_replay)
    let k = 0;
    while k < nf && k < 2 fuel 2 {
        let d = mem_sl(bufaddr(p3_fdig), 64, 32 * k, 32);
        let fl = p3_flen[k];
        if fl <= P3_SB {
            vt_node_block(d, mem_sl(bufaddr(p3_fin), 32768, P3_SB * k, fl), fl);
            vt_node_finalized(d, 0, k + 1, 0, 0);
        }
        k = k + 1;
    }
    // the first propose call after the start (ppc_init restores JOURNAL.cand)
    mem_copy(bufaddr(p3_par), bufaddr(vt_tip), 32);
    vgl_vt_node_propose(bufaddr(p3_par), 9, wadd(vt_tip_ms, 500), bufaddr(p3_last));
    let j = 0;
    while j < nv && j < P3_VMAX fuel P3_VMAX {
        let d = mem_sl(s, P3_SSZ, 64 + 32 * j, 32);
        let t = vt_find(d);
        let ok = 0;
        if t < VT_N && vt_st[t] == VtSt.Valid {
            ok = 1;
        }
        // finalized: the replayed tip or below it
        if vt_have_tip == 1 && mem_eq(d, bufaddr(vt_tip), 32) == 1 {
            ok = 1;
        }
        let f = 0;
        while f < nf && f < 2 fuel 2 {
            if mem_eq(d, mem_sl(bufaddr(p3_fdig), 64, 32 * f, 32), 32) == 1 {
                ok = 1;
            }
            f = f + 1;
        }
        if ok == 0 {
            if gone == 1 {
                nm_s(bufaddr(p3_m1k), 64);
            } else {
                nm_s(bufaddr(p3_m1), 64);
            }
            nm_n(path);
            nm_s(bufaddr(p3_m2), 64);
            nm_n(i);
            nm_s(bufaddr(p3_m2b), 64);
            nm_n(op);
            nm_s(bufaddr(p3_m3), 64);
            nm_n(n);
            if gone == 1 {
                nm_s(bufaddr(p3_m3g), 64);
            }
            nm_s(bufaddr(p3_m4), 64);
            nm_c(112);
            nm_n(j + 1);
            nm_c(32);
            nm_hex8(d);
            nm_s(bufaddr(p3_m5), 64);
            nm_c(10);
            let key = wadd(wmul(path, P3_SMAX), i);
            if gone == 1 {
                key = wadd(key, 1099511627776);
                nm_add(15, 1);
                if nm_strict == 1 {
                    nm_vio(key, 12, 2);
                } else {
                    nm_vio(key, 12, 3);
                }
                return 0;
            }
            nm_vio(key, 6, 2);
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// The run of path in a child, its records read into p3_buf; then the
// states i with i % nw == w, each restarted in a child of this pristine
// process.
var p3_pfd: [u8; 8];
fn p3_path(path: u64, w: u64, nw: u64) -> u64 {
    if syscall6(293, bufaddr(p3_pfd), 0, 0, 0, 0, 0) != 0 {
        return 1;
    }
    let pf = mem_ld64(bufaddr(p3_pfd), 1, 0);
    let rfd = pf & 4294967295;
    let wfd = pf >> 32;
    let pid = nd_fork();
    if pid == 0 {
        nm_fresh();
        syscall6(3, rfd, 0, 0, 0, 0, 0);
        p3_wfd = wfd;
        p3_count = 0;
        if w == 0 {
            p3_count = 1;
        }
        let ok = p3_run(path);
        if ok == 0 {
            nm_s(bufaddr(p3_m6), 64);
            nm_n(path);
            nm_c(32);
            nm_n(p3_nv);
            nm_c(32);
            nm_n(vt_propose_code);
            nm_c(10);
            nm_vio(wmul(path, P3_SMAX), 6, 2);
            nm_exit(3);
        }
        nm_exit(0);
    }
    syscall6(3, wfd, 0, 0, 0, 0, 0);
    let have = 0;
    let it = 0;
    while it < 1073741824 && have < P3_BUFN fuel 1073741824 {
        it = it + 1;
        let room = P3_BUFN - have;
        let p = mem_sl(bufaddr(p3_buf), P3_BUFN, have, room);
        let r = syscall6(0, rfd, p, room, 0, 0, 0);
        if r == 0 || r > room {
            break;
        }
        have = have + r;
    }
    syscall6(3, rfd, 0, 0, 0, 0, 0);
    if nm_wait(pid) != 0 {
        return 0;
    }
    // the records: finalized blocks apart, states indexed
    p3_ns = 0;
    let nr = have / P3_SSZ;
    let q = 0;
    while q < nr && q < P3_SMAX fuel P3_SMAX {
        let s = mem_sl(bufaddr(p3_buf), P3_BUFN, wmul(q, P3_SSZ), P3_SSZ);
        let op = mem_ld64(s, P3_SSZ / 8, 0);
        if op >= 100 && op < 102 {
            let k = op - 100;
            let n = mem_ld64(s, P3_SSZ / 8, 1);
            if n <= P3_SB {
                mem_copy(mem_sl(bufaddr(p3_fin), 32768, P3_SB * k, n), mem_sl(s, P3_SSZ, P3_HB, n), n);
                p3_flen[k] = n;
                mem_copy(mem_sl(bufaddr(p3_fdig), 64, 32 * k, 32), mem_sl(s, P3_SSZ, 64, 32), 32);
            }
        } else if p3_ns < P3_SMAX {
            p3_idx[p3_ns] = q;
            p3_ns = p3_ns + 1;
        }
        q = q + 1;
    }
    let i = 0;
    while i < p3_ns && i < P3_SMAX fuel P3_SMAX {
        if nw != 0 && i % nw == w {
            let c = nd_fork();
            if c == 0 {
                nm_fresh();
                nm_exit(p3_restart(path, i));
            }
            nm_add(3, 1);
            let r = nm_wait(c);
            if r >= 200 {
                nm_s(bufaddr(p3_m6), 64);
                nm_n(path);
                nm_c(32);
                nm_n(i);
                nm_c(32);
                nm_n(r);
                nm_c(10);
                nm_vio(wadd(wmul(path, P3_SMAX), i), 6, 2);
            }
        }
        i = i + 1;
    }
    return 0;
}

// I/O failures: the run with its op-th seam operation failing (EIO); a
// known finding when a proposal reached the voter with its record not
// durable (pipe_glue hands it over whatever ppc_keep did).
var p3_mio: [u8; 64] = "nodemc: known: P3 io: path ";
var p3_mio2: [u8; 64] = " operation ";
var p3_mio3: [u8; 64] = " (EIO) fails: p";
var p3_mio4: [u8; 64] = " handed to the voter with its record not durable";
fn p3_io(path: u64, op: u64) -> u64 {
    let pid = nd_fork();
    if pid == 0 {
        nm_fresh();
        nm_failop = op;
        p3_setup(path);
        nm_rec = 0;
        mem_copy(bufaddr(p3_par), bufaddr(vt_tip), 32);
        let unk = 0;
        let v = 0;
        while v < 2 fuel 2 {
            let d0 = nm_dn;
            if p3_propose(v + 1) == 1 && nm_dn == d0 && unk == 0 {
                unk = v + 1;
            }
            v = v + 1;
        }
        nm_add(4, 1);
        if unk != 0 {
            nm_add(5, 1);
            nm_s(bufaddr(p3_mio), 64);
            nm_n(path);
            nm_s(bufaddr(p3_mio2), 64);
            nm_n(op);
            nm_s(bufaddr(p3_mio3), 64);
            nm_n(unk);
            nm_s(bufaddr(p3_mio4), 64);
            nm_c(10);
            let key = wadd(wmul(path, 64), op);
            if nm_strict == 1 {
                nm_vio(key, 12, 2);
            } else {
                nm_vio(key, 12, 3);
            }
        }
        nm_exit(0);
    }
    nm_wait(pid);
    return 0;
}

fn p3_worker(w: u64, nw: u64) -> u64 {
    let path = 0;
    while path < 3 fuel 3 {
        p3_path(path, w, nw);
        // open, then each proposal's two writes and fdatasync
        let op = 1;
        while op <= 7 fuel 7 {
            if nw != 0 && (path * 7 + op) % nw == w {
                p3_io(path, op);
            }
            op = op + 1;
        }
        path = path + 1;
    }
    return 0;
}

// --- P4 (#159): the F line only after the durable commit ---------------------------
// node/val_fin.tl's node_finalized and vg_commit, the real ones, over the
// stubs below for the validator around them (the simplex state, the block
// store, the stats and the fetcher). The node's stdout goes to a pipe, so
// the bytes it printed are read back; the block store's bs_put records the
// output position (the bytes written plus those put but not yet flushed) at
// which each height was stored, and bs_durable the one at which the stored
// heights became durable. Every case runs in a process forked from the
// pristine node: blocks arrive (a subset of b1, b2 on b1, x1), are verified
// or not, then one or two node_finalized calls (b1, b2 or x1). After each, the
// F line it printed is read: a line that says " n=<h>" must name the voter's
// committed tip h, and every height it committed (above the tip before the
// call, up to h) must be in the block store, stored and made durable
// (bs_durable) before the line's first byte: a height stored after it is
// the commit running inside the line (#159), whose output then lands in it;
// a restart after the line resumes from the block store (vg_store_replay),
// which then holds the height. bs_durable returning is taken as durable
// (net/bstore.tl's own writer and fdatasync are outside this); ' *' (our finalize) and the leader's count are not
// exercised (no simplex state: sxv_slot finds no slot).
const P4_NC = 192;                // cases: 8 held sets x verified x 3 x (none + 3)
const P4_BS = 8;                  // block store records per case
var vd_fin: u64;
var vd_fin_mine: u64;
var vd_tr: u64;
fn vd_tr_ev(ev: u64, view: u64, a: u64) -> u64 { return 0; }
fn vg_dl_run() -> u64 { return 0; }
fn sk_now_ms() -> Millis { return 0; }
const U64_ALL = 18446744073709551615;     // sys.tl's
// consensus/vote.tl's (a certificate's tag)
enum VoteKind {
    Notarize,
    Nullify,
    Finalize,
}
fn vg_wall() -> u64 { return 0; }
fn vg_stats(force: u64) -> u64 { return 0; }
@span(d, 32) fn vg_want_missing(d: u64, at: u64) -> u64 { return 0; }
const VG_PRECLASS_MS = 40;
var vga_pfin: [u8; 32];
var vg_pfin_on: u64;
var vg_pfin_epoch: Epoch;
var vg_pfin_view: View;
var vg_fin_ok: u64;
var vg_fin_pend: u64;
var vg_fin_bad: u64;
var vg_n_stored: u64;
var vg_k_fin: [u8; 8] = "fin_us";
var vg_va: [u8; 32];
@span(d, 32) fn vpx_want(d: u64, early: u64) -> u64 { return 0; }
@span(b, n) fn vg_keep_block(b: u64, n: u64, d: u64) -> u64 { return 0; }
fn rv_bf_stored(h: u64) -> u64 { return 0; }
@span(digest, 32, cert, certlen) fn vgc_cert(digest: u64, cert: u64, certlen: u64) -> u64 { return 0; }
@span(cert, n) fn dw_fin(cert: u64, n: u64) -> u64 { return 0; }
fn vh_fin(height: BlockNum, led: u64) -> u64 { return 0; }
const SX_NI = 4;
const SX_W = 64;
@range(3) var sx_inst: u64;
@range(16) var sxv_n: [u64; SX_NI];
var sx_me: [u64; SX_NI];
var sx_now: [u64; SX_NI];
@range(32) var sv_myfin: [u64; 256];
fn sxv_slot(v: u64) -> u64 { return SX_W * SX_NI; }
fn sx_leader(v: u64) -> u64 { return 0; }
var p4_hexd: [u8; 16] = "0123456789abcdef";
@span(a, n) fn vd_puthex(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 64 fuel 64 {
        let b = mem_ld8(a, n, i);
        put(p4_hexd[(b >> 4) & 15]);
        put(p4_hexd[b & 15]);
        i = i + 1;
    }
    return 0;
}
// val_glue.tl's vgc_v32: slot k's digest, the tip's (k == VT_N); the
// leader's key (VT_N + 1) is not read here.
@span(return, 32) fn vgc_v32(k: u64) -> u64 {
    if k == VT_N {
        return bufaddr(vt_tip);
    }
    if k > VT_N {
        rt_fatal(70);
    }
    return mem_sl(bufaddr(vt_dig), VT_N * 32, k * 32, 32);
}

// The block store: heights and the output position each was stored at.
var p4_bh: [u64; P4_BS];
var p4_bp: [u64; P4_BS];
var p4_bd: [u64; P4_BS];          // the position bs_durable made it durable at (U64_ALL: not yet)
@capacity(P4_BS, drop) var p4_nb: u64;
var p4_fd: u64;                   // the pipe's read end (the node's stdout its write end)
var p4_pfd: [u8; 8];
var p4_cap: [u8; 65536];          // what the node wrote so far
var p4_capn: u64;

// The pipe's bytes so far into p4_cap (its read end does not block).
fn p4_drain() -> u64 {
    let have = p4_capn;
    let it = 0;
    while it < 64 && have < 65536 fuel 64 {
        it = it + 1;
        let room = 65536 - have;
        let p = mem_sl(bufaddr(p4_cap), 65536, have, room);
        let r = syscall6(0, p4_fd, p, room, 0, 0, 0);
        if r == 0 || r > room {
            break;
        }
        have = have + r;
    }
    p4_capn = have;
    return 0;
}
// The node's output position: the bytes it wrote plus those put since.
fn p4_pos() -> u64 {
    p4_drain();
    return wadd(p4_capn, n_out);
}
fn bs_by_height(h: BlockNum) -> u64 {
    let i = 0;
    while i < p4_nb && i < P4_BS fuel P4_BS {
        if p4_bh[i] == h {
            return i;
        }
        i = i + 1;
    }
    return U64_ALL;
}
// The determinism world (tl0c/det.tl): node/val_fin.tl is @deterministic
// and reaches the store through this seam, which reads the node's output.
world node_mc_store { disk: bs_put, bs_durable; }
@span(d, 32, c, cl, b, bl) fn bs_put(h: u64, d: u64, c: u64, cl: u64, b: u64, bl: u64) -> u64 {
    if p4_nb >= P4_BS || bs_by_height(h) != U64_ALL {
        return 0;
    }
    p4_bh[p4_nb] = h;
    p4_bp[p4_nb] = p4_pos();
    p4_bd[p4_nb] = U64_ALL;
    p4_nb = p4_nb + 1;
    return 1;
}

// bs_durable in a P4 case: every record not yet durable is, from here.
fn p4_durable() -> u64 {
    if p4_fd == 0 {
        return 0;
    }
    let pos = p4_pos();
    let i = 0;
    while i < p4_nb && i < P4_BS fuel P4_BS {
        if p4_bd[i] == U64_ALL {
            p4_bd[i] = pos;
        }
        i = i + 1;
    }
    return 0;
}

var p4_ob: [u8; 4096];
var p4_cert: [u8; 8];              // no certificate (certlen 0)
var p4_m1: [u8; 64] = "nodemc: P4 violated: case ";
var p4_m2: [u8; 64] = " (held ";
var p4_m3: [u8; 64] = ", finalized ";
var p4_m4: [u8; 64] = "): the F line ";
var p4_w1: [u8; 64] = "says n= but the voter's tip is ";
var p4_w2: [u8; 64] = "printed before height ";
var p4_w3: [u8; 64] = " reached the block store (the commit ran inside the line)";
var p4_w4: [u8; 64] = "says n= but the block store lacks height ";
var p4_w5: [u8; 64] = "is missing";
var p4_w6: [u8; 64] = " was durable (bs_durable)";
var p4_mt: [u8; 64] = "nodemc: P4 trapped (signal ";

// The violation's head: the case and what it did.
fn p4_head(c: u64, held: u64, ver: u64, f1: u64, f2: u64) -> u64 {
    nm_s(bufaddr(p4_m1), 64);
    nm_n(c);
    nm_s(bufaddr(p4_m2), 64);
    let k = 0;
    while k < 3 fuel 3 {
        if (held & nm_bit(k)) != 0 {
            nm_c(p1_nm[k]);
        }
        k = k + 1;
    }
    if ver == 1 {
        nm_c(32);
        nm_c(118);
    }
    nm_s(bufaddr(p4_m3), 64);
    nm_c(p1_nm[f1 % 3]);
    if f2 != 0 {
        nm_c(32);
        nm_c(p1_nm[wsub(f2, 1) % 3]);
    }
    nm_s(bufaddr(p4_m4), 64);
    return 0;
}

// node_finalized of block k in view; 0, or 1 after a violation.
fn p4_fin(c: u64, held: u64, ver: u64, f1: u64, f2: u64, k: u64, view: u64) -> u64 {
    let tip0 = 0;
    if vt_have_tip == 1 {
        tip0 = vt_tip_num;
    }
    let start = p4_pos();
    node_finalized(nm_d32(k), 0, view, bufaddr(p4_cert), 0);
    flush();
    let end = p4_pos();
    let n = 0;
    if end >= start && end - start <= 4096 {
        n = end - start;
    }
    if n <= 4096 && start <= 61440 {
        let m = n;
        mem_copy(mem_sl(bufaddr(p4_ob), 4096, 0, m), mem_sl(bufaddr(p4_cap), 65536, start, m), m);
    } else {
        n = 0;
    }
    // the F line: at a line's start
    let ls = U64_ALL;
    let i = 0;
    let prev = 10;
    while i < n && i < 4095 fuel 4096 {
        let ch = p4_ob[i];
        if prev == 10 && ch == 70 && p4_ob[i + 1] == 32 {
            ls = i;
            break;
        }
        prev = ch;
        i = i + 1;
    }
    if ls == U64_ALL {
        p4_head(c, held, ver, f1, f2);
        nm_s(bufaddr(p4_w5), 64);
        nm_c(10);
        nm_vio(c, 17, 2);
        return 1;
    }
    // " n=<h>" in it
    let h = U64_ALL;
    i = ls;
    while i < n && i < 4093 fuel 4096 {
        let ch = p4_ob[i];
        if ch == 10 {
            break;
        }
        if ch == 32 && p4_ob[i + 1] == 110 && p4_ob[i + 2] == 61 {
            h = 0;
            let j = i + 3;
            let g = 0;
            while j < n && j < 4096 && g < 24 fuel 24 {
                let dc = p4_ob[j];
                if dc < 48 || dc > 57 {
                    break;
                }
                h = wadd(wmul(h, 10), dc - 48);
                j = j + 1;
                g = g + 1;
            }
            break;
        }
        i = i + 1;
    }
    if h == U64_ALL {
        return 0;
    }
    if vt_have_tip == 0 || vt_tip_num != h || mem_eq(bufaddr(vt_tip), nm_d32(k), 32) == 0 {
        p4_head(c, held, ver, f1, f2);
        nm_s(bufaddr(p4_w1), 64);
        nm_n(vt_tip_num);
        nm_c(10);
        nm_vio(c, 17, 2);
        return 1;
    }
    let at = wadd(start, ls);
    let q = 0;
    while q < P4_BS fuel P4_BS {
        let g = wadd(tip0, q + 1);
        if g > h {
            break;
        }
        let e = bs_by_height(g);
        if e >= P4_BS {
            p4_head(c, held, ver, f1, f2);
            nm_s(bufaddr(p4_w4), 64);
            nm_n(g);
            nm_c(10);
            nm_vio(c, 17, 2);
            return 1;
        }
        if p4_bp[e] > at {
            p4_head(c, held, ver, f1, f2);
            nm_s(bufaddr(p4_w2), 64);
            nm_n(g);
            nm_s(bufaddr(p4_w3), 64);
            nm_c(10);
            nm_vio(c, 17, 2);
            return 1;
        }
        if p4_bd[e] > at {
            p4_head(c, held, ver, f1, f2);
            nm_s(bufaddr(p4_w2), 64);
            nm_n(g);
            nm_s(bufaddr(p4_w6), 64);
            nm_c(10);
            nm_vio(c, 17, 2);
            return 1;
        }
        q = q + 1;
    }
    return 0;
}

// Case c: held = c % 8 (b1, b2, x1), verified (c / 8) % 2, the first
// finalization (c / 16) % 3, the second (c / 48): none, or block - 1.
fn p4_case(c: u64) -> u64 {
    let held = c % 8;
    let ver = (c / 8) % 2;
    let f1 = (c / 16) % 3;
    let f2 = (c / 48) % 4;
    // stdout to a pipe (O_NONBLOCK), read back by p4_drain
    if syscall6(293, bufaddr(p4_pfd), 2048, 0, 0, 0, 0) != 0 {
        return 9;
    }
    let pf = mem_ld64(bufaddr(p4_pfd), 1, 0);
    p4_fd = pf & 4294967295;
    flush();
    syscall6(33, pf >> 32, 1, 0, 0, 0, 0);
    let k = 0;
    while k < 3 fuel 3 {
        if (held & nm_bit(k)) != 0 {
            vt_node_block(nm_d32(k), nm_raw[k], nm_len[k]);
        }
        k = k + 1;
    }
    if ver == 1 {
        k = 0;
        while k < 3 fuel 3 {
            if (held & nm_bit(k)) != 0 {
                vt_node_verify(nm_par(k), nm_d32(k));
            }
            k = k + 1;
        }
    }
    if p4_fin(c, held, ver, f1, f2, f1, 1) != 0 {
        return 1;
    }
    if f2 != 0 && p4_fin(c, held, ver, f1, f2, wsub(f2, 1) % 3, 2) != 0 {
        return 1;
    }
    return 0;
}

// The cases c with c % nw == w, each in a child of this pristine process.
fn p4_worker(w: u64, nw: u64) -> u64 {
    let c = 0;
    while c < P4_NC fuel P4_NC {
        if nw != 0 && c % nw == w {
            let pid = nd_fork();
            if pid == 0 {
                nm_fresh();
                nm_add(16, 1);
                nm_exit(p4_case(c));
            }
            let r = nm_wait(pid);
            if r >= 200 {
                nm_s(bufaddr(p4_mt), 64);
                nm_n(r - 200);
                nm_c(41);
                nm_c(32);
                nm_n(c);
                nm_c(10);
                nm_vio(c, 17, 2);
            }
        }
        c = c + 1;
    }
    return 0;
}


// --- P2: cons_fuzz's part D, from its output ---------------------------------------
// Argument 4 names the output of a cons_fuzz run (stdout, stderr after it
// or not): tests run node_mc after cons_fuzz, so $B/t_cons_fuzz.out holds
// its last run's (part D runs in every run), and tests/node_mc/run.sh runs
// cons_fuzz 0 DIR (part D alone) first. P2 holds when its summary has
// sync_cases and says sync_stalls 0 and sync_bad 0; without the file it is
// not checked (said so).
var p2_out: [u8; 65536];
var p2_k1: [u8; 32] = " sync_cases ";
var p2_k2: [u8; 32] = " sync_stalls 0 ";
var p2_k3: [u8; 32] = " sync_bad 0";
var p2_k4: [u8; 32] = " sync_refused ";
var p2_k5: [u8; 32] = "cons_fuzz: ";
var p2_m1: [u8; 64] = "nodemc: P2 violated: ";
var p2_m2: [u8; 64] = "cons_fuzz part D: sync_stalls or sync_bad not 0 ";
var p2_m3: [u8; 64] = "nodemc: P2 not checked: no cons_fuzz output (argument 4)";

// The file's first bytes into p2_out: how many.
fn p2_read() -> u64 {
    if argc() < 5 {
        return 0;
    }
    let pn = na_arg(4);
    if pn == 0 || pn >= 4095 {
        return 0;
    }
    na_a[pn] = 0;
    let fd = syscall6(2, bufaddr(na_a), 0, 0, 0, 0, 0);
    if fd > 4294967295 {
        return 0;
    }
    let n = 0;
    let i = 0;
    while i < 1048576 && n < 65535 fuel 1048576 {
        let room = 65535 - n;
        let p = mem_sl(bufaddr(p2_out), 65536, n, room);
        let r = syscall6(0, fd, p, room, 0, 0, 0);
        if r == 0 || r > room {
            break;
        }
        n = n + r;
        i = i + 1;
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    if n < 65536 {
        p2_out[n] = 0;
    }
    return n;
}

// The offset just past key (kn <= 32 bytes) in p2_out's first n bytes, or 0.
@span(key, 32) fn p2_find(n: u64, key: u64, kn: u64) -> u64 {
    if kn > 32 || n > 65536 {
        return 0;
    }
    let i = 0;
    while i < 65536 && i + kn <= n fuel 65536 {
        if mem_eq(mem_sl(bufaddr(p2_out), 65536, i, kn), mem_sl(key, 32, 0, kn), kn) == 1 {
            return i + kn;
        }
        i = i + 1;
    }
    return 0;
}
fn p2_num(at: u64) -> u64 {
    let v = 0;
    let i = at;
    let g = 0;
    while g < 32 && i < 65536 fuel 32 {
        let c = p2_out[i];
        if c < 48 || c > 57 {
            break;
        }
        v = wadd(wmul(v, 10), c - 48);
        i = i + 1;
        g = g + 1;
    }
    return v;
}

// Counter 0 (1 held, 2 failed, 3 not checked), 10 cases, 11 refusals; a
// failing run's first "cons_fuzz: " line in the violation.
fn p2_check() -> u64 {
    let n = p2_read();
    let c = p2_find(n, bufaddr(p2_k1), 12);
    if c == 0 {
        nm_s(bufaddr(p2_m3), 64);
        nm_c(10);
        nm_emit();
        nm_add(0, 3);
        return 0;
    }
    nm_add(10, p2_num(c));
    let r = p2_find(n, bufaddr(p2_k4), 14);
    if r != 0 {
        nm_add(11, p2_num(r));
    }
    if p2_find(n, bufaddr(p2_k2), 15) != 0 && p2_find(n, bufaddr(p2_k3), 11) != 0 {
        nm_add(0, 1);
        return 0;
    }
    nm_s(bufaddr(p2_m1), 64);
    let f = p2_find(n, bufaddr(p2_k5), 11);
    if f >= 11 {
        let j = f - 11;
        let g = 0;
        while g < 512 && j < n && j < 65536 && p2_out[j] != 10 fuel 512 {
            nm_c(p2_out[j]);
            j = j + 1;
            g = g + 1;
        }
    } else {
        nm_s(bufaddr(p2_m2), 64);
    }
    nm_c(10);
    nm_vio(2305843009213693952, 13, 2);
    nm_add(0, 2);
    return 0;
}

var nm_m0: [u8; 64] = "nodemc: fixture not read (blocks 0..2 on stdin)";
var nm_m1: [u8; 64] = "meter: nodemc properties ";
var nm_m2: [u8; 64] = " of 4 checked, crash points ";
var nm_m3: [u8; 64] = ", cases ";
var nm_m4: [u8; 64] = "nodemc: depth ";
var nm_m5: [u8; 64] = " workers ";
var nm_m6: [u8; 64] = " P1 sequences ";
var nm_m7: [u8; 64] = " answers ";
var nm_m8: [u8; 64] = " P3 crash_states ";
var nm_m8b: [u8; 64] = " restarts ";
var nm_m9: [u8; 64] = " io_cases ";
var nm_m10: [u8; 64] = " io_unkept ";
var nm_m12: [u8; 64] = " violations ";
var nm_m13: [u8; 64] = " P2 cases ";
var nm_m14: [u8; 64] = " refused ";
var nm_m15: [u8; 64] = " dir_states ";
var nm_m16: [u8; 64] = " dir_lost ";
var nm_m17: [u8; 64] = " known ";
var nm_m18: [u8; 64] = " P4 cases ";
var nm_pid: [u64; 64];
var nm_parts: u64;
var nm_mpfd: [u8; 8];

fn main() -> u64 {
    let t0 = nm_ms();
    nm_quiet();
    tempo_schemas();
    if_txquiet = 1;
    pr_init();
    mp_enable();
    p1_depth = 5;
    if argc() > 1 {
        p1_depth = na_num(1);
    }
    if p1_depth > 15 {
        p1_depth = 15;
    }
    let nw = nm_ncpu();
    if argc() > 2 && na_num(2) != 0 {
        nw = na_num(2);
    }
    if nw < 1 {
        nw = 1;
    }
    if nw > NM_MAXW {
        nw = NM_MAXW;
    }
    nm_parts = 11;
    if argc() > 3 {
        nm_parts = na_num(3);
    }
    nm_strict = (nm_parts >> 2) & 1;
    if nm_load() == 0 {
        nm_s(bufaddr(nm_m0), 64);
        nm_c(10);
        nm_emit();
        return 2;
    }
    if syscall6(293, bufaddr(nm_mpfd), 0, 0, 0, 0, 0) != 0 {
        return 2;
    }
    let pf = mem_ld64(bufaddr(nm_mpfd), 1, 0);
    let rfd = pf & 4294967295;
    nm_wfd = pf >> 32;
    let w = 0;
    while w < nw && w < NM_MAXW fuel NM_MAXW {
        let pid = nd_fork();
        if pid == 0 {
            syscall6(3, rfd, 0, 0, 0, 0, 0);
            nm_fresh();
            if (nm_parts & 2) != 0 {
                p3_worker(w, nw);
            }
            if (nm_parts & 8) != 0 {
                p4_worker(w, nw);
            }
            if (nm_parts & 1) != 0 {
                p1_worker(w, nw);
            }
            nm_exit(0);
        }
        nm_pid[w] = pid;
        w = w + 1;
    }
    let p2pid = nd_fork();
    if p2pid == 0 {
        syscall6(3, rfd, 0, 0, 0, 0, 0);
        nm_fresh();
        p2_check();
        nm_exit(0);
    }
    syscall6(3, nm_wfd, 0, 0, 0, 0, 0);
    nm_collect(rfd);
    let fails = 0;
    w = 0;
    while w < nw && w < NM_MAXW fuel NM_MAXW {
        if nm_wait(nm_pid[w]) != 0 {
            fails = wadd(fails, 1);
        }
        w = w + 1;
    }
    nm_wait(p2pid);
    let p1c = nm_tot[7];
    let rs = nm_tot[3];
    let props = 0;
    if fails == 0 && (nm_parts & 1) != 0 && nm_tot[9] == 0 {
        props = wadd(props, 1);
    }
    if fails == 0 && (nm_parts & 2) != 0 && nm_tot[6] == 0 {
        props = wadd(props, 1);
    }
    if nm_tot[0] == 1 {
        props = wadd(props, 1);
    }
    if fails == 0 && (nm_parts & 8) != 0 && nm_tot[17] == 0 && nm_tot[16] == P4_NC {
        props = wadd(props, 1);
    }
    if nm_bestn > 0 && nm_bestn <= 481 {
        syscall6(1, nm_out, bufaddr(nm_best), nm_bestn - 1, 0, 0, 0);
    }
    if nm_knownn > 0 && nm_knownn <= 481 && nm_strict == 0 {
        syscall6(1, nm_out, bufaddr(nm_known), nm_knownn - 1, 0, 0, 0);
    }
    if nm_known2n > 0 && nm_known2n <= 481 && nm_strict == 0 {
        syscall6(1, nm_out, bufaddr(nm_known2), nm_known2n - 1, 0, 0, 0);
    }
    nm_s(bufaddr(nm_m4), 64);
    nm_n(p1_depth);
    nm_s(bufaddr(nm_m5), 64);
    nm_n(nw);
    nm_s(bufaddr(nm_m6), 64);
    nm_n(p1c);
    nm_s(bufaddr(nm_m7), 64);
    nm_n(nm_tot[1]);
    nm_s(bufaddr(nm_m8), 64);
    nm_n(nm_tot[2]);
    nm_s(bufaddr(nm_m8b), 64);
    nm_n(rs);
    nm_s(bufaddr(nm_m18), 64);
    nm_n(nm_tot[16]);
    nm_s(bufaddr(nm_m13), 64);
    nm_n(nm_tot[10]);
    nm_s(bufaddr(nm_m14), 64);
    nm_n(nm_tot[11]);
    nm_s(bufaddr(nm_m12), 64);
    nm_n(nm_n2);
    nm_s(bufaddr(nm_m17), 64);
    nm_n(nm_n3);
    nm_s(bufaddr(nm_m9), 64);
    nm_n(nm_tot[4]);
    nm_s(bufaddr(nm_m10), 64);
    nm_n(nm_tot[5]);
    nm_s(bufaddr(nm_m15), 64);
    nm_n(nm_tot[14]);
    nm_s(bufaddr(nm_m16), 64);
    nm_n(nm_tot[15]);
    nm_c(10);
    nm_emit();
    let ms = wsub(nm_ms(), t0);
    nm_s(bufaddr(nm_m1), 64);
    nm_n(props);
    nm_s(bufaddr(nm_m2), 64);
    nm_n(nm_tot[8]);
    nm_s(bufaddr(nm_m3), 64);
    nm_n(wadd(wadd(p1c, rs), nm_tot[10]));
    nm_c(44);
    nm_c(32);
    nm_n(ms / 1000);
    nm_c(46);
    nm_n((ms / 100) % 10);
    nm_c(32);
    nm_c(115);
    nm_c(10);
    nm_emit();
    if fails != 0 || nm_n2 != 0 {
        return 1;
    }
    return 0;
}
@kinds("a test or tool driver: compares its NM_ kinds as numbers");
