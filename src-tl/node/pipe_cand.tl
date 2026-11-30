// node/pipe_cand.tl: our own proposals made durable before we vote for them
// (PIPE_PROPOSE=1 validators: scripts/node-devnet/build-validator.sh links it
// after node/pipe.tl and the store's pipe_st_*.tl, before node/pipe_glue.tl;
// never into the shipped STATE_FILES=full validator).
//
// The bug it closes. The block store (JOURNAL.blocks, net/bstore.tl) holds
// finalized blocks only, while the voter journals its notarize vote for its
// own proposal (consensus/simplex.tl: persist before broadcast) as soon as
// node_propose returns. A validator SIGKILLed between that vote and the
// block's finalization restarts at the block below it (vg_store_replay)
// with a journal that re-forms the notarization of a block nobody holds: a
// lone validator then proposes on it in every later view (PrNoBlock.NoParent, 201)
// forever, as tests/node/pipe_devnet step 4 found with the pipelined
// propose's zero cadence. So vgl_vt_node_propose (node/pipe_glue.tl) gives
// a proposal to the voter only after ppc_keep appended the block's bytes to
// JOURNAL.cand and fdatasync'd them (ppc_voted is @after(ppc_keep): a
// proposal returned before it is kept does not compile, 132), and the first
// vgl_vt_node_propose after a start (ppc_init) feeds every block the file
// holds above the committed tip to the node (node_block) and verifies its
// execution on its parent (vt_node_certify), so the notarized block the
// journal names is held, verified and served again; a call that restored
// one declines (PPC_E_RESTORED) and the voter asks again, now with the
// parent known to node_propose's epoch checks.
//
// A proposal that was not kept is declined, never voted: ppc_keep returns
// a PpcKept (1 kept, 0 not) and ppc_voted takes it with @pre(k == 1), so
// the glue must check it (72 otherwise: bugrev/cand_keep_unchecked). A
// failed append (a short or failed write, or a file that had to be emptied
// first and was not) is cut back to the last whole record and declined
// (PPC_E_UNKEPT): the voter
// asks again on its next step, and a disk that filled up for a moment
// costs a view, not a vote for a block a restart could not serve. What
// leaves the file's contents unknown stops the validator (vd_die 65), as
// the vote journal does after its fdatasync (drivers/sx_validator.tl
// journal_persist, 42): a failed fdatasync (the kernel may have dropped
// the dirty pages and cleared the error, so a later fdatasync could
// succeed with this record's bytes lost and every later record behind a
// torn one), a failed cut (the torn record stays and hides every later one
// from the restore), and a file or directory that cannot be opened or
// synced at the start (the directory is fsync'd once after the open, so a
// created JOURNAL.cand's entry is durable before its first record is).
//
// JOURNAL.cand (JOURNAL: the validator's journal path, argv 6; no file
// without one), O_APPEND, one record per proposal (little-endian words):
//   0 magic PPC_MAGIC   8 block length   16 block number   24 digest[32]
//   56 FNV-1a 64 of header bytes 0..56 (net/bstore.tl bs_fnv); then the
//   block's bytes (its RLP, as broadcast). A torn tail (a short header or
//   body, a bad magic or checksum) is cut at the start (ftruncate), and a
//   failed append is cut at once. The body is not summed: node_block checks
//   keccak(header) == digest and vt_node_certify every root, so a damaged
//   body is never voted on.
// The file is emptied before a record is appended when every block it
// holds is at or below the committed tip (finalized: in JOURNAL.blocks), so
// a lone validator keeps one or two records; it never grows past PPC_FMAX
// bytes (then it is emptied first: only a validator whose proposals went
// unfinalized that long loses older ones).
// Prints "node: candidates <records> restored <verified> above <tip> cut
// <bytes>" at the start when the file held any, and "node: candidates fail
// <code>" when it cannot be opened, read or written (a proposal not kept
// is declined; see above for the failures that stop the validator).
//
// Test knob (tests/node/pipe_devnet step 4 at fixed points): with
// TL_PIPE_DIE=<h> and TL_PIPE_DIE_AT=<p>, armed only when JOURNAL.cand was
// empty or absent at the start (a first run: the restart that follows
// finds a record and runs on), ppc_die(p, h) SIGKILLs the validator's
// process group ("node: candidates die <p> <h>" first) at point p:
//   1 block h proposed, not kept yet (no notarize vote for it anywhere)
//   2 block h kept, not returned to the voter (kept, not voted)
//   3 at pp_st_attach(h) (node/pipe.tl pp_attach, just before it, so on
//     every store backend: STATE_FILES=full's fake and disk2, whose sealer
//     may still be rooting h): the pipelined block h's root being attached
//   4 the next proposal's call on parent h while h is not finalized
//     (notarized and voted, not finalized: TL_PIPE_TS ahead of the clock
//     keeps h's certification waiting)
// and TL_PIPE_FAIL=<h> (armed the same way) fails the first append of
// block h as a short write would: its header written, its body not, then
// the failure path (the torn record cut, the proposal declined; the voter's
// next ask keeps it). tests/node/pipe_devnet KEEP_FAIL=<h> checks that.

@deterministic;

const PPC_HDR = 64;
const PPC_MAGIC = 3550048448483970132;   // "TLPCAND1" little-endian
const PPC_BMAX = 8388608;                // net/bstore.tl BS_BMAX (node/propose.tl PR_CAP)
const PPC_FMAX = 33554432;               // the file's bytes at most
const PPC_E_RESTORED = 97;               // vt_propose_code: candidates restored in this call, ask again
const PPC_E_UNKEPT = 96;                 // vt_propose_code: the proposal could not be kept, declined

var ppc_ready: u64;
var ppc_fd: u64;                         // JOURNAL.cand (O_WRONLY | O_CREAT | O_APPEND); 0 none
var ppc_size: u64;                       // its bytes
var ppc_top: u64;                        // the highest block number it holds, 0 none
var ppc_path: [u8; 4112];                // JOURNAL.cand, 0-terminated
var ppc_dir: [u8; 4112];                 // its directory ("." when none), 0-terminated
var ppc_hdr: [u8; 64];                   // the record ppc_keep appends
var ppc_rhdr: [u8; 64];                  // the record ppc_restore reads
var ppc_n_keep: u64;                     // records appended
var ppc_n_rec: u64;                      // records found at the start
var ppc_n_rest: u64;                     // of them, above the tip and verified
var ppc_n_fail: u64;
var ppc_m: [u8; 16] = " candidates ";
var ppc_m_r: [u8; 16] = " restored ";
var ppc_m_a: [u8; 8] = " above ";
var ppc_m_c: [u8; 8] = " cut ";
var ppc_m_f: [u8; 8] = "fail ";
var ppc_m_d: [u8; 8] = "die ";
var ppc_die_h: u64;                      // TL_PIPE_DIE (armed), 0 off
var ppc_die_p: u64;                      // TL_PIPE_DIE_AT
var ppc_k_dh: [u8; 16] = "TL_PIPE_DIE=";
var ppc_k_dp: [u8; 16] = "TL_PIPE_DIE_AT=";
var ppc_fail_h: u64;                     // TL_PIPE_FAIL (armed), 0 off
var ppc_k_df: [u8; 16] = "TL_PIPE_FAIL=";

// World seam (tl0c/det.tl): the process group's kill.
world pipe_cand_os { spawn: ppc_kill_group; }
@trusted("kill(2): SIGKILL of the caller's process group (pid 0); no memory argument") fn ppc_kill_group() -> u64 {
    return syscall6(62, 0, 9, 0, 0, 0, 0);
}

// The test knob's kill at point p for block num (see above).
fn ppc_die(p: u64, num: u64) -> u64 {
    if ppc_die_h == 0 || ppc_die_p != p || num != ppc_die_h {
        return 0;
    }
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(ppc_m), 16);
    vga_puts(bufaddr(ppc_m_d), 8);
    put_num(p);
    put(' ');
    put_num(num);
    put(10);
    flush();
    ppc_kill_group();
    return 0;
}

fn ppc_say_fail(code: u64) -> u64 {
    ppc_n_fail = wadd(ppc_n_fail, 1);
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(ppc_m), 16);
    vga_puts(bufaddr(ppc_m_f), 8);
    put_num(code);
    put(10);
    flush();
    return 0;
}

// A failure that leaves JOURNAL.cand's contents unknown (see the header):
// the validator stops.
fn ppc_stop(code: u64) -> ! {
    ppc_say_fail(code);
    vd_die(65);
    return 0;
}

unitless ppc_cut.off "the byte length JOURNAL.cand is cut back to (ppc_size or the end of its last whole record), a file size passed to bs_sys_trunc, not a block, log or record offset";

// JOURNAL.cand cut to off bytes, or the validator stops: a torn record
// left in place would hide every record appended after it.
fn ppc_cut(off: u64, code: u64) -> u64 {
    if sk_bad(bs_sys_trunc(ppc_fd, off)) {
        ppc_stop(code);
    }
    ppc_size = off;
    return 0;
}

// The directory of ppc_path (its first n bytes) into ppc_dir, "." when it
// names none; then that directory fsync'd, or the validator stops.
fn ppc_sync_dir(n: u64) -> u64 {
    let sl = 4096;               // none
    let i = 0;
    while i < n && i < 4096 fuel 4096 {
        let c = ppc_path[i];
        ppc_dir[i] = c;
        if c == 47 {
            sl = i;
        }
        i = i + 1;
    }
    if sl == 4096 {
        ppc_dir[0] = 46;
        ppc_dir[1] = 0;
    } else if sl == 0 {
        ppc_dir[1] = 0;
    } else if sl < 4096 {
        ppc_dir[sl] = 0;
    }
    // O_RDONLY | O_DIRECTORY
    let dfd = sys_open(bufaddr(ppc_dir), 65536, 0);
    if sk_bad(dfd) {
        ppc_stop(9);
        return 0;
    }
    // fdatasync of a directory fd flushes its entries, as fsync does
    if sk_bad(dkx_fdatasync(dfd)) {
        sys_close(dfd);
        ppc_stop(9);
        return 0;
    }
    sys_close(dfd);
    return 0;
}

// Opens JOURNAL.cand and restores what it holds, once per process: 1 when
// this call restored a block (the caller declines this proposal), else 0.
fn ppc_init() -> u64 {
    if ppc_ready == 1 {
        return 0;
    }
    ppc_ready = 1;
    let jb = bufaddr(vd_jbuf);
    let n = ep_strlen(jb, VD_JCAP);
    if n == 0 || n > 4096 {
        return 0;
    }
    let i = 0;
    while i < n && i < 4096 fuel 4096 {
        ppc_path[i] = load8(jb + i);
        i = i + 1;
    }
    if i > 4096 {
        return 0;
    }
    // ".cand"
    ppc_path[i] = 46;
    ppc_path[i + 1] = 99;
    ppc_path[i + 2] = 97;
    ppc_path[i + 3] = 110;
    ppc_path[i + 4] = 100;
    ppc_path[i + 5] = 0;
    // O_WRONLY | O_CREAT | O_APPEND, 0644
    let fd = sys_open(bufaddr(ppc_path), 1089, 420);
    if slt(fd, 0) == 1 {
        ppc_stop(1);
        return 0;
    }
    ppc_fd = fd;
    // the file's entry durable (it may have been created just now) before
    // any record in it is
    ppc_sync_dir(i);
    let r = ppc_restore();
    if ppc_size == 0 && ppc_n_rec == 0 {
        ppc_die_h = imp_env(bufaddr(ppc_k_dh), 12, 0);
        ppc_die_p = imp_env(bufaddr(ppc_k_dp), 15, 0);
        ppc_fail_h = imp_env(bufaddr(ppc_k_df), 13, 0);
    }
    return r;
}

// The records of JOURNAL.cand, read once at the start: each block above the
// committed tip fed to the node and verified on its parent; a torn tail cut.
fn ppc_restore() -> u64 {
    let sz = bs_sys_end(ppc_fd);
    if sk_bad(sz) {
        ppc_say_fail(2);
        return 0;
    }
    ppc_size = sz;
    if sz == 0 {
        return 0;
    }
    if sz > PPC_FMAX {
        // never written this large: start empty
        ppc_cut(0, 3);
        return 0;
    }
    // read in order: each header into ppc_rhdr, each body into the
    // proposer's block buffer (node/propose.tl pr_buf, PR_CAP bytes, free
    // before this call's build; node_block copies it into a slot): no
    // allocation at run time (tl0 safety 61)
    let rfd = sys_open(bufaddr(ppc_path), 0, 0);
    if slt(rfd, 0) == 1 {
        ppc_say_fail(4);
        return 0;
    }
    let n = sz;
    let bb = pp_xbytes(PPC_BMAX);
    let h = bufaddr(ppc_rhdr);
    let off = 0;
    let k = 0;
    while k < 1048576 fuel 1048576 {
        k = k + 1;
        if off > n {
            break;
        }
        let rem = n - off;
        if rem < PPC_HDR {
            break;
        }
        if sk_read_exact(rfd, h, PPC_HDR, 0) != 0 {
            break;
        }
        if mem_ld64(h, 8, 0) != PPC_MAGIC || bs_fnv(BS_FNV0, h, 56) != mem_ld64(h, 8, 7) {
            break;
        }
        let bl = mem_ld64(h, 8, 1);
        let num = mem_ld64(h, 8, 2);
        if bl == 0 || bl > PPC_BMAX || bl > rem - PPC_HDR {
            break;
        }
        let b = mem_sl(bb, PPC_BMAX, 0, bl);
        if sk_read_exact(rfd, b, bl, 0) != 0 {
            break;
        }
        ppc_n_rec = wadd(ppc_n_rec, 1);
        if num > ppc_top {
            ppc_top = num;
        }
        if vt_have_tip == 1 && num > vt_tip_num {
            let d = mem_sl(h, PPC_HDR, 24, 32);
            node_block(d, b, bl);
            vt_node_certify(d);
            let s = vt_find(d);
            if s < VT_N && vt_st[s] == VtSt.Valid {
                ppc_n_rest = wadd(ppc_n_rest, 1);
            }
        }
        off = wadd(off, wadd(PPC_HDR, bl));
    }
    sys_close(rfd);
    let cut = 0;
    if off < n {
        cut = n - off;
        ppc_cut(off, 5);
    }
    vga_puts(bufaddr(vg_m_node), 16);
    vga_puts(bufaddr(ppc_m), 16);
    put_num(ppc_n_rec);
    vga_puts(bufaddr(ppc_m_r), 16);
    put_num(ppc_n_rest);
    vga_puts(bufaddr(ppc_m_a), 8);
    put_num(vt_tip_num);
    vga_puts(bufaddr(ppc_m_c), 8);
    put_num(cut);
    put(10);
    flush();
    if ppc_n_rest > 0 {
        return 1;
    }
    return 0;
}

// Our proposal out (its candidate slot's bytes) appended to JOURNAL.cand and
// made durable, before the voter journals its notarize vote for it: what a
// restarted validator's journal voted for, it holds. 1 kept (or no
// journal: a validator without one journals no vote either), 0 not kept
// (the caller declines the proposal: vt_propose_code PPC_E_UNKEPT).
unit PpcKept = ppc_keep;
@span(out, 32) fn ppc_keep(out: u64) -> PpcKept {
    if ppc_fd == 0 {
        return 1;
    }
    vt_propose_code = PPC_E_UNKEPT;
    let s = vt_find(out);
    if s >= VT_N {
        return 0;
    }
    let bl = vt_len[s];
    let num = vt_num[s];
    ppc_die(1, num);
    if bl == 0 || bl > PPC_BMAX {
        return 0;
    }
    let rec = wadd(PPC_HDR, bl);
    if (ppc_top != 0 && vt_have_tip == 1 && ppc_top <= vt_tip_num) || wadd(ppc_size, rec) > PPC_FMAX {
        // every record the block store holds durable before the kept
        // copies go (ppc_drop is @after(bs_durable): the blocks at or below
        // the tip are in JOURNAL.blocks, and on disk, before JOURNAL.cand
        // forgets them)
        let dr = bs_durable();
        if sk_bad(dr) {
            ppc_stop(11);
        }
        if ppc_drop() == 0 {
            return 0;
        }
    }
    let h = bufaddr(ppc_hdr);
    mem_st64(h, 8, 0, PPC_MAGIC);
    mem_st64(h, 8, 1, bl);
    mem_st64(h, 8, 2, num);
    mem_copy(mem_sl(h, PPC_HDR, 24, 32), out, 32);
    mem_st64(h, 8, 7, bs_fnv(BS_FNV0, h, 56));
    let wf = 0;
    if sys_write_all(ppc_fd, h, PPC_HDR) != 0 {
        wf = 1;
    } else if ppc_fail_h != 0 && num == ppc_fail_h {
        // the test knob: this append fails once, its body not written
        ppc_fail_h = 0;
        wf = 1;
    } else if sys_write_all(ppc_fd, vt_rawb(s, bl), bl) != 0 {
        wf = 1;
    }
    if wf == 1 {
        // a part written is cut, so the next record is not behind a torn one
        ppc_say_fail(7);
        ppc_cut(ppc_size, 10);
        return 0;
    }
    if sk_bad(dkx_fdatasync(ppc_fd)) {
        ppc_stop(8);
        return 0;
    }
    ppc_size = wadd(ppc_size, rec);
    if num > ppc_top {
        ppc_top = num;
    }
    ppc_n_keep = wadd(ppc_n_keep, 1);
    ppc_die(2, num);
    vt_propose_code = 0;
    return 1;
}

// JOURNAL.cand emptied (1), or left as it was (0: nothing appended yet, a
// failed emptying is reported and the proposal declined); only after the
// block store is durable (net/bstore.tl bs_durable).
@after(bs_durable) fn ppc_drop() -> u64 {
    if sk_bad(bs_sys_trunc(ppc_fd, 0)) {
        ppc_say_fail(6);
        return 0;
    }
    ppc_size = 0;
    ppc_top = 0;
    return 1;
}

// vgl_vt_node_propose's "proposed" (1): only after ppc_keep kept it, with
// its result: a proposal not kept is declined (k 0 does not reach here).
@after(ppc_keep) @pre(k == 1) @total fn ppc_voted(k: PpcKept) -> u64 {
    return 1;
}
