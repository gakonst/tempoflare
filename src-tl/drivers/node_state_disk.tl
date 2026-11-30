// STATE_FILES=full against the disk stores (disk2: node/state_disk2.tl,
// disk3: node/state_disk3.tl): the overlay workload of
// drivers/node_state_full.tl, built once per mode
// (tests/node/state_disk/build.sh); tests/node/state_disk2/run.sh and
// state_disk3/run.sh diff the runs.
//
//   node_state_disk <steps> <seed> 0 <full-root period> <store> [print]
//     < genesis lines
//     loads the genesis lines, then the store as the node input's F line
//     does (prestate_load_file: full mode loads a state-bloat dump into the
//     tables, the disk modes open a datadir v2 store imported from it),
//     then runs the workload: node_state_full's writes
//     plus reads (sload, exists, has_storage, code) folded into a running
//     checksum, and destroys. print 1: an "R <tag> <step> <root> <sum>"
//     line at every root check and a "C <block> <root>" line at every
//     commit (the store's root after it in disk mode).
//   [nonce] [ring slots]: nonce 1 (2: and destroys of the precompile,
//     which no chain makes, among the workload's) adds the expiring-nonce precompile's check_and_mark to a
//     quarter of the blocks (d_nonce_op: seen[ring[i]] and ring[i] of a
//     slot passed, seen[new hash], ring[ptr] and seen[ring[ptr]] read into
//     the checksum, then the mark written and the pointer moved on), over
//     the ring and seen slots the store holds (tests/node/state_disk3's
//     nonce dump: a ring that came round, its pointer 0); 0 (the default)
//     draws nothing more, so the other runs' streams stay as they were.
//   [pipe] (argument 9): 1 runs the pipeline phase as the pipelined validator does
//     (pp_st_defer, pp_st_attach, pp_st_drop: d_pipe_phase below).
//   [nokill] (argument 10): 1 destroys nothing in the random phase either (a datadir
//     without slot preimages cannot destroy a stored account with storage).
//   [stray] (argument 11): k > 0 adds roots out of turn to the pipeline phase:
//     at every k-th block a root of the next block open over the pending
//     one (an "R y" line) and at the one after, a root at the pending
//     block itself (ovl_open of it, "R w"), both before the pending
//     block's attach, so the store settles it early (0: none, the default).
//   [wrap] (argument 12): w > 0 runs the nonce op in every block, the
//     pointer wrapping at w as a pre-T11 ring's wraps at 300,000, with
//     w * 5 / 8 + 1 marks per block (fewer than w: one block never laps
//     the ring; several between two syncs do). 0 (the default): one mark,
//     the pointer never wraps.
//   [ahead] [marks] [hint] (arguments 13-15): ahead k > 0 reads, before a
//     nonce op's marks, ring[p] to ring[p + marks + k - 1] (the pointer
//     wrapping at the wrap argument, else at 3,000,000), as xe's ring fill
//     reads a whole block's ring slots ahead of the pointer (xe/xe_x3.tl
//     x3_ring_need, past the nonce feeder's window); hint 0 offers each
//     read its index as xe's does (the build's d_ring_rd: disk3 sets
//     node/handler_ft.tl's hd_ringh/hd_ringk around it, xe/xe_nst_d3.tl
//     xn_ring_rd), 1 the next index instead (the canary: check mode must
//     stop at it), 2 none (the tables' own prediction). marks m > 0: m
//     marks a block in place of the wrap argument's rule. 0 (the default):
//     nothing more is read or drawn. With print 1, an "N <reads that went
//     past the ring's last index>" line at the end.
// Same summary line and exit status as node_state_full.
// The node/iface.tl seam's results (a state backend, the precompile
// dispatch): node/iface.tl declares them, and a program that links a
// stub in its place declares the same enum.
enum IfRes {
    Ok,
    Unavailable,
    Invalid,
    NotPrecompile,
}
var if_nonce: u64;
var if_rec: u64;          // node/iface.tl's, which store/state.tl writes
var if_code: u64;
var if_shint: u64;
var if_code_len: u64;

const SD_OV = 1024;
const SD_OV_LAST = 1023;    // SD_OV - 1
var d_root: [u8; 32768];  // 32 per overlay slot: root recorded at seal
var d_dig: [u8; 32768];   // 32 per overlay slot
var d_live: [u8; SD_OV];
var d_head_root: [u8; 32];
var d_tmp: [u8; 512];
var d_rng: u64;
var d_bad: u64;
var d_checks: u64;
var d_sealed: u64;
var d_aborted: u64;
var d_dropped: u64;
var d_committed: u64;
var d_switches: u64;
var d_writes: u64;
var d_ts: [u8; 16];
var d_open_us: u64;        // time in ovl_open (positioning) and ovl_commit
var d_seal_us: u64;        // time in ovl_seal
var d_addrs: u64;         // 20 per address pool entry (the d3 fronts read it; 0 until main sets it)
const D_NADDR = 256;
const D_NGS = 512;
const D_ADDRB = 5120;         // 20 * D_NADDR: d_addrs's bytes (rt_alloc's span)
const D_GSB = 26624;          // 52 * D_NGS: d_gs's bytes
var d_words: [u8; 250] = "state_full genesis_accounts=| genesis_slots=| genesis_root=| load_us=| root_us=|state_full overlays steps=| sealed=| aborted=| dropped=| committed=| switches=| records=| applied=| checks=| mismatches=| canary=| us=| open_commit_us=| seal_us=|";
var d_cps: [u64; 4];
var d_full: u64;          // state_root_full every d_full checked steps (0: never)
var d_print: u64;
var d_sum: u64;
var d_gs: u64;            // 52 per genesis slot: address, slot (the d3 fronts read it)
@capacity(D_NGS, drop) var d_gsn: u64;
var d_kempty: [u8; 32];   // keccak(""), the code hash of an account without code
var d_lasta: [u8; 32];    // the last genesis A line's address
var d_nokill: u64;        // 1: d_block destroys nothing (the pipeline phase)
var d_stray: u64;         // argument 11: roots out of turn every k-th pipeline block
var d_sr: [u8; 32];
var d_nonce: u64;         // 1: d_nonce_op in a quarter of the blocks
var d_nk: u64;            // ring slots the dump holds (the pointer's start)
var d_nwrap: u64;         // argument 12: the pointer wraps at it (0: never)
var d_nahead: u64;        // argument 13: ring slots read past a nonce op's marks (0: none)
var d_nmarks: u64;        // argument 14: marks a nonce op makes (0: the wrap argument's rule)
var d_nhint: u64;         // argument 15: 0 the index offered, 1 the next one (canary), 2 none
var d_nrw: u64;           // ahead reads that went past the ring's last index to ring[0]
var d_naddr: [u8; 32] = "NONCE";
var d_nb: [u8; 512];
var d_pipe: u64;          // argument 9: the pipeline phase pipelined (d_pipe_phase)


@total fn d_rand() -> u64 {
    let x = d_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    d_rng = x;
    return x;
}

fn d_now_us() -> u64 {
    syscall6(228, 1, bufaddr(d_ts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(d_ts)), 1000000), load64(bufaddr(d_ts) + 8) / 1000);
}

// Address pool entry i (i < D_NADDR at every call: i % D_NADDR is i).
@span(return, 20) fn d_addr(i: u64) -> u64 {
    if d_addrs == 0 {
        rt_fatal(96);
        return bufaddr(d_tmp);
    }
    let q = i % D_NADDR;
    return d_addrs + 20 * q;
}

// Genesis slot entry i (i < D_NGS at every call).
@span(return, 52) fn d_gsp(i: u64) -> u64 {
    if d_gs == 0 {
        rt_fatal(96);
        return bufaddr(d_tmp);
    }
    let q = i % D_NGS;
    return d_gs + 52 * q;
}

// The address a d_block operation works on: genesis slot gi's address
// (gi < D_NGS) or pool entry ai.
@span(return, 20) fn d_op_addr(ai: u64, gi: u64) -> u64 {
    if gi < D_NGS {
        return d_gsp(gi);
    }
    return d_addr(ai);
}

// Overlay slot p's digest := block n, tag t (the rest zero).
fn d_set_dig(p: u64, n: u64, t: u64) -> u64 {
    let sd = d_ov_dig(p);
    d_word(sd, 32);
    store64(sd, n);
    store64(sd + 8, t);
    return 0;
}

// Overlay slot p's digest and root (p < SD_OV at every call).
@span(return, 32) fn d_ov_dig(p: u64) -> u64 {
    let q = p % SD_OV;
    return bufaddr(d_dig) + 32 * q;
}

@span(return, 32) fn d_ov_root(p: u64) -> u64 {
    let q = p % SD_OV;
    return bufaddr(d_root) + 32 * q;
}

// The code state_code left in if_code and if_code_len.
@trusted("if_code holds if_code_len bytes once state_code returned IfRes.Ok (the backend sets them together); read only right after that call") @span(return, n) fn d_code(n: u64) -> u64 {
    return if_code;
}

@span(p, n) @pre(n <= 64) fn d_word(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        store8(p + i, 0);
        i = i + 1;
    }
    return 0;
}

fn d_arg_num(k: u64, dflt: u64) -> u64 {
    if argc() <= k {
        return dflt;
    }
    let a = sys_argv(k);
    let v = 0;
    let i = 0;
    while i < 20 fuel 20 {
        let c = load8(a + i);
        if c < '0' || c > '9' {
            break;
        }
        v = wadd(wmul(v, 10), c - '0');
        i = i + 1;
    }
    return v;
}

fn d_fail(tag: u64, step: u64) -> u64 {
    if d_bad < 8 {
        put('M');
        put(' ');
        put(tag);
        put(' ');
        put_num(step);
        put('\n');
        flush();
    }
    d_bad = wadd(d_bad, 1);
    return 0;
}

@span(p, n) @pre(n <= 64) fn d_hex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        let b = load8(p + i);
        let hi = b >> 4;
        let lo = b & 15;
        if hi < 10 { put('0' + hi); } else { put('a' + hi - 10); }
        if lo < 10 { put('0' + lo); } else { put('a' + lo - 10); }
        i = i + 1;
    }
    return 0;
}

@span(p, n) @pre(n <= 33554432) fn d_fold(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 33554432 {
        d_sum = wmul(d_sum ^ load8(p + i), 0x100000001B3);
        i = i + 1;
    }
    return 0;
}

// The current root against want32 (incremental and from scratch).
@span(want32, 32) fn d_check(want32: u64, tag: u64, step: u64) -> u64 {
    let r = bufaddr(d_tmp) + 64;
    state_root(r);
    d_checks = wadd(d_checks, 1);
    if d_print == 1 {
        put('R');
        put(' ');
        put(tag);
        put(' ');
        put_num(step);
        put(' ');
        d_hex(r, 32);
        put(' ');
        put_num(d_sum);
        put('\n');
    }
    if st_eq(r, want32, 32) == 0 {
        d_fail(tag, step);
    }
    if st_fetch == 0 && d_full > 0 && step % d_full == 0 && step > 0 {
        state_root_full(r);
        if st_eq(r, want32, 32) == 0 {
            d_fail('F', step);
        }
    }
    return 0;
}

// An "R <tag> <step> <root> <sum>" line for a root the pipeline attached
// (made while the next block executed), as d_check prints a checked one.
@span(r, 32) fn d_rline(r: u64, tag: u64, step: u64) -> u64 {
    d_checks = wadd(d_checks, 1);
    if d_print == 1 {
        put('R');
        put(' ');
        put(tag);
        put(' ');
        put_num(step);
        put(' ');
        d_hex(r, 32);
        put(' ');
        put_num(d_sum);
        put('\n');
    }
    return 0;
}

// The pipeline phase as the pipelined validator runs it (W3; disk2:
// node/state_disk2_pipe.tl; full and disk: the test build's fake, which
// roots at pp_st_defer): each block executed on the newest sealed one,
// its root deferred with the block open (pp_st_defer), provisionally
// sealed, the proposer's rewind (ovl_home); the next block executed over
// it before its root is attached (pp_st_attach), then that block deferred
// in turn; the oldest committed once two are sealed (a finalization under
// the waiting layer); now and then a block rooted at once instead, or the
// pending block given up (pp_st_drop, ovl_drop) and another built on the
// same parent; the sealer killed once (d_pipe_kill). Every root an R line,
// every commit a C line (disk2 checks the store's root against it).
fn d_pipe_phase(steps: u64) -> u64 {
    let q0 = 0;
    let qn = 0;
    let pk = 0;
    let pend = SD_OV;
    let pnum = 0;
    let prooted = 0;
    let it = 0;
    while pk < 48 && it < 200 fuel 200 {
        it = it + 1;
        let par = SD_OV;
        if qn > 0 {
            par = wadd(q0, qn - 1) % 4;
        }
        if ovl_open(d_parent_dig(par)) != IfRes.Ok {
            d_fail('o', pk);
        }
        let num = wadd(wadd(steps, 10), pk);
        let proot = d_parent_root(par);
        if pend != SD_OV {
            // the parent's root is not known yet (as the full fake has it,
            // whether or not the store deferred it)
            proot = 0;
        }
        if state_begin_block(num, proot) != IfRes.Ok {
            d_fail('b', pk);
        }
        d_block(num);
        if d_stray > 0 && pend != SD_OV && pk % d_stray == 0 {
            // a root out of turn over the pending block
            state_root(bufaddr(d_sr));
            d_rline(bufaddr(d_sr), 'y', num);
        }
        if pend != SD_OV {
            if prooted == 0 && pp_st_attach(pnum, d_ov_root(pend)) != 0 {
                d_fail('t', pk);
            }
            d_rline(d_ov_root(pend), 'z', pnum);
            pend = SD_OV;
        }
        let slot = wadd(q0, qn) % 4;
        d_set_dig(slot, num, 0x919E);
        let defer = 1;
        if d_rand() % 8 == 0 {
            defer = 0;
        }
        let prc = 1;
        if defer == 1 {
            prc = pp_st_defer(num);
            if prc != 0 && d_print == 1 {
                // "Q <block> <code>": not deferred (rooted at once)
                put('Q');
                put(' ');
                put_num(num);
                put(' ');
                put_num(prc);
                put('\n');
            }
        }
        if prc == 0 {
            pend = slot;
            pnum = num;
            prooted = 0;
        } else if defer == 1 {
            // not deferred (a wipe, no sealer): rooted now, its line where
            // a deferred one's goes
            state_root(d_ov_root(slot));
            pend = slot;
            pnum = num;
            prooted = 1;
        } else {
            state_root(d_ov_root(slot));
            d_rline(d_ov_root(slot), 'z', num);
        }
        if ovl_seal(d_ov_dig(slot)) != IfRes.Ok {
            d_fail('s', pk);
        }
        if ovl_home() != IfRes.Ok {
            d_fail('h', pk);
        }
        if d_stray > 0 && pend != SD_OV && pk % d_stray == 1 {
            // a root out of turn at the pending block, before its attach
            if ovl_open(d_ov_dig(pend)) != IfRes.Ok {
                d_fail('w', pk);
            }
            state_root(bufaddr(d_sr));
            d_rline(bufaddr(d_sr), 'w', num);
            ovl_home();
        }
        qn = wadd(qn, 1);
        if pend != SD_OV && d_rand() % 7 == 0 {
            // given up: another block on the same parent instead
            if pp_st_drop(pnum) != 0 {
                d_fail('d', pk);
            }
            if ovl_drop(d_ov_dig(pend)) != IfRes.Ok {
                d_fail('D', pk);
            }
            pend = SD_OV;
            qn = wsub(qn, 1);
        } else {
            let cq = 0;
            while cq < 8 && qn >= 2 && q0 != pend fuel 8 {
                cq = cq + 1;
                if ovl_commit(d_ov_dig(q0)) != IfRes.Ok {
                    d_fail('c', pk);
                }
                st_cp32(bufaddr(d_head_root), d_ov_root(q0));
                d_commit_print(d_root_num(q0));
                q0 = (q0 + 1) % 4;
                qn = qn - 1;
            }
            pk = wadd(pk, 1);
        }
        if pk == 20 {
            d_pipe_kill();
        }
    }
    if pend != SD_OV {
        if prooted == 0 && pp_st_attach(pnum, d_ov_root(pend)) != 0 {
            d_fail('t', 48);
        }
        d_rline(d_ov_root(pend), 'z', pnum);
    }
    let cq = 0;
    while cq < 8 && qn > 0 fuel 8 {
        cq = cq + 1;
        if ovl_commit(d_ov_dig(q0)) != IfRes.Ok {
            d_fail('c', 48);
        }
        st_cp32(bufaddr(d_head_root), d_ov_root(q0));
        d_commit_print(d_root_num(q0));
        q0 = (q0 + 1) % 4;
        qn = qn - 1;
    }
    d_pipe_stat();
    return 0;
}

// The block number a pipeline slot's digest carries.
fn d_root_num(slot: u64) -> u64 {
    return load64(d_ov_dig(slot));
}

// A random live overlay slot, or SD_OV for the committed head.
fn d_pick() -> u64 {
    let n = 0;
    let i = 0;
    while i < SD_OV fuel SD_OV {
        n = wadd(n, d_live[i]);
        i = i + 1;
    }
    if n > SD_OV {
        n = SD_OV;
    }
    let k = d_rand() % (n + 1);
    i = 0;
    while i < SD_OV fuel SD_OV {
        if d_live[i] == 1 {
            if k == 0 {
                return i;
            }
            k = k - 1;
        }
        i = i + 1;
    }
    return SD_OV;
}

fn d_live_n() -> u64 {
    let n = 0;
    let i = 0;
    while i < SD_OV fuel SD_OV {
        n = wadd(n, d_live[i]);
        i = i + 1;
    }
    return n;
}

// Random writes of one candidate block.
// The big-endian 32-byte word at p := v.
@span(p, 32) fn d_be(p: u64, v: u64) -> u64 {
    d_word(p, 32);
    let i = 0;
    while i < 8 fuel 8 {
        store8(p + 24 + i, (v >> (8 * (7 - i))) & 255);
        i = i + 1;
    }
    return 0;
}

@span(p, 32) fn d_unbe(p: u64) -> u64 {
    let v = 0;
    let i = 24;
    while i < 32 fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

// keccak(a32 . b) into out: ring slots (b 2), seen slots (b 1).
@span(a, 32, out, 32) fn d_nslot(a: u64, b: u64, out: u64) -> u64 {
    let k = bufaddr(d_nb) + 384;
    st_cp32(k, a);
    d_be(k + 32, b);
    st_keccak256(k, 64, out);
    return 0;
}

// node/pc_lg_nonce.tl's check_and_mark, as state reads and writes: the
// expiring-nonce ring (ring[i] at keccak(i . 2)), the seen set (seen[h] at
// keccak(h . 1)) and the pointer (slot 3) of the precompile, which only
// moves on (by one, from 0: the dump's ring has come round, every ring[i]
// below d_nk holds a hash whose seen slot is set). First reads of what an
// RPC or a later block reads: seen[ring[i]] and ring[i] at a random i
// already passed, then the mark of a fresh hash at the pointer.
fn d_nonce_op(step: u64) -> u64 {
    let b = bufaddr(d_nb);
    let n = bufaddr(d_naddr);
    let s3 = b;
    d_be(s3, 3);
    state_sload(n, s3, b + 32);
    d_fold(b + 32, 32);
    let p = d_unbe(b + 32);
    if p > 0 {
        d_be(b + 96, d_rand() % p);
        d_nslot(b + 96, 2, b + 128);
        state_sload(n, b + 128, b + 64);
        d_fold(b + 64, 32);
        d_nslot(b + 64, 1, b + 160);
        state_sload(n, b + 160, b + 192);
        d_fold(b + 192, 32);
    }
    let m = 1;
    if d_nwrap > 0 {
        m = wadd(wmul(d_nwrap, 5) / 8, 1);
    }
    if d_nmarks > 0 {
        m = d_nmarks;
    }
    if d_nahead > 0 {
        d_nonce_ahead(p, wadd(m, d_nahead));
    }
    let r = 0;
    while r < m && r < 65536 fuel 65536 {
        let h = b + 64;
        store64(h, d_rand());
        store64(h + 8, d_rand());
        store64(h + 16, d_rand());
        store64(h + 24, d_rand());
        d_nslot(h, 1, b + 160);
        // noted as a seen slot, as selection and the handler's mark note theirs
        // (node/handler.tl hd_seen_note; the build's d_seen_note)
        d_seen_note(b + 160);
        state_sload(n, b + 160, b + 192);
        d_fold(b + 192, 32);
        // ring[p] and the seen slot of the hash it held
        d_be(b + 96, p);
        d_nslot(b + 96, 2, b + 128);
        state_sload(n, b + 128, b + 224);
        d_fold(b + 224, 32);
        if (load64(b + 224) | load64(b + 232) | load64(b + 240) | load64(b + 248)) != 0 {
            d_nslot(b + 224, 1, b + 256);
            state_sload(n, b + 256, b + 288);
            d_fold(b + 288, 32);
            d_word(b + 288, 32);
            state_sstore(n, b + 256, b + 288);
        }
        state_sstore(n, b + 128, h);
        d_be(b + 288, wadd(step, 1000));
        state_sstore(n, b + 160, b + 288);
        p = wadd(p, 1);
        if d_nwrap > 0 && p >= d_nwrap {
            p = 0;
        }
        r = r + 1;
    }
    d_be(b + 288, p);
    state_sstore(n, s3, b + 288);
    return 0;
}

// The ring's capacity as the driver wraps the pointer (the wrap argument,
// else the T11 ring's 3,000,000).
fn d_ncap() -> u64 {
    if d_nwrap > 0 {
        return d_nwrap;
    }
    return 3000000;
}

// ring[p] to ring[p + k - 1] read into the checksum, each with an index
// offered (argument 15) as xe's ring fill offers its own.
fn d_nonce_ahead(p0: u64, k: u64) -> u64 {
    let b = bufaddr(d_nb);
    let n = bufaddr(d_naddr);
    let cap = d_ncap();
    let i = p0;
    let j = 0;
    while j < k && j < 65536 fuel 65536 {
        if i >= cap {
            i = 0;
            d_nrw = wadd(d_nrw, 1);
        }
        d_be(b + 320, i);
        d_nslot(b + 320, 2, b + 352);
        let h = wadd(i, 1);
        if d_nhint == 1 {
            // the canary: the next index, its raw slot not this one's
            h = wadd(i, 2);
            if h > cap {
                h = 1;
            }
        } else if d_nhint >= 2 {
            h = 0;
        }
        d_ring_rd(h, n, b + 352, b + 448);
        d_fold(b + 448, 32);
        i = wadd(i, 1);
        j = j + 1;
    }
    return 0;
}

fn d_block(step: u64) -> u64 {
    if d_nonce != 0 && (d_nwrap > 0 || d_rand() % 4 == 0) {
        d_nonce_op(step);
    }
    let ops = 1 + d_rand() % 24;
    let depth = 0;
    let o = 0;
    while o < ops fuel 64 {
        let ai = d_rand() % D_NADDR;
        let gi = D_NGS;
        let w = bufaddr(d_tmp) + 128;
        let k = d_rand() % 15;
        if k >= 10 && d_gsn > 0 && d_rand() % 2 == 0 {
            // a slot the store has (a genesis S line)
            gi = d_rand() % d_gsn;
            st_cp32(w + 32, d_gsp(gi) + 20);
        } else {
            d_word(w + 32, 32);
            store64(w + 32, d_rand() % 64);
        }
        let a = d_op_addr(ai, gi);
        if k < 4 {
            d_word(w, 32);
            store64(w + 24, d_rand() % 3);
            state_sstore(a, w + 32, w);
        } else if k == 10 || k == 11 {
            if k == 11 {
                d_word(w, 32);
                store64(w + 24, d_rand() % 3);
                state_sstore(a, w + 32, w);
            }
            state_sload(a, w + 32, w + 64);
            d_fold(w + 64, 32);
        } else if k == 12 {
            let ex = state_exists(a);
            let hs = state_has_storage(a);
            store64(w + 64, wadd(wmul(ex, 2), hs));
            d_fold(w + 64, 8);
            state_account(a, w + 64, w + 96);
            d_fold(w + 64, 64);
            store64(w + 64, if_nonce);
            d_fold(w + 64, 8);
            @ignore("code it cannot read adds nothing to the fold") if state_code(w + 96) == IfRes.Ok {
                let cl = if_code_len;
                if cl <= 33554432 {
                    d_fold(d_code(cl), cl);
                }
            }
        } else if k == 13 {
            // (never the Nonce precompile while its ring runs: no chain
            // destroys a precompile)
            if d_rand() % 3 == 0 && d_nokill == 0 && (d_nonce != 1 || load64(a) != 0x45434e4f4e || load64(a + 8) != 0) {
                state_destroy(a);
            }
        } else if k == 14 {
            d_word(w, 32);
            store64(w + 24, d_rand());
            state_set_account(a, 1 + d_rand() % 5, w, bufaddr(d_kempty));
        } else if k < 7 {
            d_word(w, 32);
            store64(w + 24, d_rand());
            state_set_account(a, d_rand() % 5, w, bufaddr(d_kempty));
        } else if k == 7 {
            store64(w, d_rand());
            store64(w + 8, step);
            state_set_code(a, w, 1 + d_rand() % 16);
        } else if k == 8 && depth < 4 {
            d_cps[depth] = state_checkpoint();
            depth = depth + 1;
        } else if depth > 0 {
            depth = depth - 1;
            if d_rand() % 2 == 0 {
                state_revert(d_cps[depth]);
            }
        }
        d_writes = wadd(d_writes, 1);
        o = o + 1;
    }
    return 0;
}

// "C <block> <root>": after a commit, the head's root (disk mode: the
// store's own root, eng_root, which must be the head's).
fn d_commit_print(b: u64) -> u64 {
    if st_fetch == 1 {
        let r = bufaddr(d_tmp) + 448;
        eng_root(r);
        if st_eq(r, bufaddr(d_head_root), 32) == 0 {
            d_fail('W', b);
        }
    }
    if d_print == 1 {
        put('C');
        put(' ');
        put_num(b);
        put(' ');
        d_hex(bufaddr(d_head_root), 32);
        put('\n');
        flush();
    }
    return 0;
}

// The parent's root and digest: the committed head (p SD_OV; ovl_open
// takes 0 for it) or overlay slot p's.
@span(return, 32) fn d_parent_root(p: u64) -> u64 {
    if p >= SD_OV {
        return bufaddr(d_head_root);
    }
    return d_ov_root(p);
}

fn d_parent_dig(p: u64) -> u64 {
    if p >= SD_OV {
        return 0;
    }
    return d_ov_dig(p);
}

fn main() -> u64 {
    read_in();
    tmp = rt_alloc(64);
    let pa = rt_alloc(64);
    let pb = rt_alloc(64);
    let pc = rt_alloc(1048576);
    let steps = d_arg_num(1, 2000);
    if steps >= 10000000 {
        exit(2);
    }
    d_rng = 0x9E3779B97F4A7C15 ^ d_arg_num(2, 1);
    sf_canary = d_arg_num(3, 0);
    d_full = d_arg_num(4, 16);
    d_print = d_arg_num(6, 0);
    d_nonce = d_arg_num(7, 0);
    d_nk = d_arg_num(8, 0);
    d_pipe = d_arg_num(9, 0);
    d_nokill = d_arg_num(10, 0);
    d_stray = d_arg_num(11, 0);
    d_nwrap = d_arg_num(12, 0);
    d_nahead = d_arg_num(13, 0);
    d_nmarks = d_arg_num(14, 0);
    d_nhint = d_arg_num(15, 0);
    d_addrs = rt_alloc(D_ADDRB);
    d_gs = rt_alloc(D_GSB);
    prestate_reset();
    st_keccak256(bufaddr(d_kempty), 0, bufaddr(d_kempty));
    let t0 = d_now_us();
    let ga = 0;
    let gs = 0;
    let nl = 0;
    while nl < 100000000 fuel 100000000 {
        nl = nl + 1;
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        if tag == 'A' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            let nonce = get_dec();
            let cl = get_hex(pc, 1048576);
            prestate_account(pa, pb, nonce, pc, cl);
            rlp_copy(bufaddr(d_lasta), pa, 20);
            if ga < D_NADDR / 2 {
                rlp_copy(d_addr(ga), pa, 20);
            }
            ga = wadd(ga, 1);
        } else if tag == 'S' {
            get_hex(pa, 64);
            get_hex(pb, 64);
            get_hex(pc, 1048576);
            prestate_slot(pa, pb, pc);
            if d_gsn < D_NGS {
                let g = d_gsp(d_gsn);
                rlp_copy(g, pa, 20);
                rlp_copy(g + 20, pb, 32);
                d_gsn = d_gsn + 1;
            }
            gs = wadd(gs, 1);
        } else {
            skip_line();
        }
    }
    if argc() > 5 {
        let e = prestate_load_file(sys_argv(5));
        if e != 0 {
            put_num(e);
            put('\n');
            flush();
            exit(3);
        }
    }
    prestate_reset();
    let t1 = d_now_us();
    state_root(bufaddr(d_head_root));
    let t2 = d_now_us();
    if st_fetch == 0 {
        state_root_full(bufaddr(d_tmp));
        if st_eq(bufaddr(d_tmp), bufaddr(d_head_root), 32) == 0 {
            d_fail('G', 0);
        }
    }
    if d_print == 1 {
        put('G');
        put(' ');
        d_hex(bufaddr(d_head_root), 32);
        put('\n');
        // "E <exists> <has storage>" of the last genesis A line's account
        // (a run-genesis-only account must not be in a disk store's state)
        put('E');
        put(' ');
        put_num(state_exists(bufaddr(d_lasta)));
        put(' ');
        put_num(state_has_storage(bufaddr(d_lasta)));
        put('\n');
    }
    let i = ga;
    if i > D_NADDR / 2 {
        i = D_NADDR / 2;
    }
    while i < D_NADDR fuel D_NADDR {
        d_word(d_addr(i), 20);
        store64(d_addr(i), 0xC0FFEE + i);
        i = i + 1;
    }
    d_word(bufaddr(d_tmp) + 256, 32);
    ovl_head(bufaddr(d_tmp) + 256);
    let t3 = d_now_us();
    let s = 1;
    while s <= steps fuel 10000000 {
        let k = d_rand() % 16;
        if k < 11 {
            if d_live_n() < SD_OV - 1 {
                let p = d_pick();
                let a0 = sf_stats_applied();
                let ta = d_now_us();
                if ovl_open(d_parent_dig(p)) != IfRes.Ok {
                    d_fail('O', s);
                }
                d_open_us = wadd(d_open_us, wsub(d_now_us(), ta));
                if sf_stats_applied() != a0 {
                    d_switches = wadd(d_switches, 1);
                }
                d_check(d_parent_root(p), 'P', s);
                // reads at the position before the block opens (the pending
                // blocks below it, no open one)
                let ha = d_addr(d_rand() % D_NADDR);
                store64(bufaddr(d_tmp) + 200, wadd(wmul(state_exists(ha), 2), state_has_storage(ha)));
                d_fold(bufaddr(d_tmp) + 200, 8);
                if state_begin_block(s, d_parent_root(p)) != IfRes.Ok {
                    d_fail('B', s);
                }
                // disk3's forked build child (src-tl/tests/d3c_front.tl,
                // TL_D3C_T=1) executes it and its write set is loaded here
                // instead (1); 0: executed here (full mode: always); 2: this
                // is the child, which leaves its write set and exits
                let kd = d_kid(s);
                if kd != 1 {
                    d_block(s);
                    if kd == 2 {
                        d_kid_end(s);
                    }
                }
                if d_rand() % 8 == 0 {
                    ovl_drop(0);
                    d_aborted = wadd(d_aborted, 1);
                    d_check(d_parent_root(p), 'A', s);
                } else {
                    let slot = 0;
                    while slot < SD_OV_LAST && d_live[slot] == 1 fuel SD_OV {
                        slot = slot + 1;
                    }
                    d_set_dig(slot, s, 0x5EA1);
                    state_root(d_ov_root(slot));
                    let tb = d_now_us();
                    if ovl_seal(d_ov_dig(slot)) != IfRes.Ok {
                        d_fail('S', s);
                    }
                    d_seal_us = wadd(d_seal_us, wsub(d_now_us(), tb));
                    d_live[slot] = 1;
                    d_sealed = wadd(d_sealed, 1);
                    d_check(d_ov_root(slot), 'Z', s);
                }
            }
        } else if k < 13 {
            let p = d_pick();
            if p < SD_OV {
                if ovl_drop(d_ov_dig(p)) != IfRes.Ok {
                    d_fail('D', s);
                }
                // mirror: p and its descendants (by asking the state)
                let j = 0;
                while j < SD_OV fuel SD_OV {
                    if d_live[j] == 1 && ovl_has(d_ov_dig(j)) == 0 {
                        d_live[j] = 0;
                    }
                    j = j + 1;
                }
                if d_live[p] == 1 {
                    d_fail('d', s);
                }
                d_dropped = wadd(d_dropped, 1);
            }
        } else {
            let p = d_pick();
            if p < SD_OV {
                let tc = d_now_us();
                if ovl_commit(d_ov_dig(p)) != IfRes.Ok {
                    d_fail('C', s);
                }
                d_open_us = wadd(d_open_us, wsub(d_now_us(), tc));
                st_cp32(bufaddr(d_head_root), d_ov_root(p));
                d_commit_print(s);
                d_live[p] = 0;
                let j = 0;
                while j < SD_OV fuel SD_OV {
                    if d_live[j] == 1 && ovl_has(d_ov_dig(j)) == 0 {
                        d_live[j] = 0;
                    }
                    j = j + 1;
                }
                d_check(bufaddr(d_head_root), 'H', s);
                d_committed = wadd(d_committed, 1);
            }
        }
        s = s + 1;
    }
    // revisit every live overlay, then drop them all
    let j = 0;
    while j < SD_OV fuel SD_OV {
        if d_live[j] == 1 {
            ovl_open(d_ov_dig(j));
            d_check(d_ov_root(j), 'R', 0);
            ovl_drop(0);
        }
        j = j + 1;
    }
    j = 0;
    while j < SD_OV fuel SD_OV {
        if d_live[j] == 1 && ovl_has(d_ov_dig(j)) == 1 {
            ovl_drop(d_ov_dig(j));
        }
        d_live[j] = 0;
        j = j + 1;
    }
    ovl_open(0);
    ovl_drop(0);
    d_check(bufaddr(d_head_root), 'E', 0);
    // the validator's pipeline: each block built on the newest sealed one (no
    // destroys: a wipe is never kept), home after each seal as the proposer
    // goes,
    // the oldest committed once two are sealed (a block built before its
    // parent finalized: STATE_FILES=disk2 roots it once, docs/DISK_NODE.md
    // 4.1); then the rest committed
    let q0 = 0;
    let qn = 0;
    let pk = 0;
    let kf0 = eng_kept_fast();
    d_nokill = 1;
    if d_pipe == 1 {
        d_pipe_phase(steps);
        pk = 48;
    }
    while pk < 48 fuel 48 {
        let par = SD_OV;
        if qn > 0 {
            par = wadd(q0, qn - 1) % 4;
        }
        if ovl_open(d_parent_dig(par)) != IfRes.Ok {
            d_fail('o', pk);
        }
        let num = wadd(wadd(steps, 10), pk);
        if state_begin_block(num, d_parent_root(par)) != IfRes.Ok {
            d_fail('b', pk);
        }
        d_block(num);
        let slot = wadd(q0, qn) % 4;
        d_set_dig(slot, num, 0x919E);
        state_root(d_ov_root(slot));
        if ovl_seal(d_ov_dig(slot)) != IfRes.Ok {
            d_fail('s', pk);
        }
        d_check(d_ov_root(slot), 'z', pk);
        // the proposer's rewind after sealing (voter.tl vt_rewind): home,
        // every record of the sealed blocks written back
        if ovl_home() != IfRes.Ok {
            d_fail('h', pk);
        }
        qn = wadd(qn, 1);
        let left = 0;
        if pk == 47 {
            left = 1;
        }
        let cq = 0;
        while cq < 8 && (qn >= 2 || (left == 1 && qn > 0)) fuel 8 {
            cq = cq + 1;
            if ovl_commit(d_ov_dig(q0)) != IfRes.Ok {
                d_fail('c', pk);
            }
            st_cp32(bufaddr(d_head_root), d_ov_root(q0));
            d_commit_print(num);
            q0 = (q0 + 1) % 4;
            qn = wsub(qn, 1);
        }
        pk = pk + 1;
    }
    d_nokill = 0;
    ovl_open(0);
    ovl_drop(0);
    d_check(bufaddr(d_head_root), 'e', 0);
    // "K <n>": how many of those blocks the store finalized from a kept
    // root (disk2; 0 elsewhere)
    if d_print == 1 {
        put('K');
        put(' ');
        put_num(wsub(eng_kept_fast(), kf0));
        put('\n');
    }
    // stacked blocks (the voter's path): three pending blocks, each on
    // the previous one's root, aborted together; the same writes replayed
    // give the same roots and are committed together
    let st = rt_alloc(96);
    let r2 = rt_alloc(96);
    let seed = d_rng;
    let round = 0;
    while round < 2 fuel 2 {
        d_rng = seed;
        let b = 0;
        while b < 3 fuel 3 {
            let par = bufaddr(d_head_root);
            if b > 0 {
                par = st + 32 * (b - 1);
            }
            if state_begin_block(wadd(wadd(steps, 1), b), par) != IfRes.Ok {
                d_fail('b', b);
            }
            d_block(wadd(wadd(steps, 1), b));
            if round == 0 {
                state_root(st + 32 * b);
            } else {
                state_root(r2 + 32 * b);
                if st_eq(r2 + 32 * b, st + 32 * b, 32) == 0 {
                    d_fail('r', b);
                }
            }
            b = b + 1;
        }
        if round == 0 {
            state_abort();
            d_check(bufaddr(d_head_root), 'a', 0);
        } else {
            state_commit();
            st_cp32(bufaddr(d_head_root), st + 64);
            d_commit_print(wadd(steps, 3));
            d_check(bufaddr(d_head_root), 'c', 0);
        }
        round = round + 1;
    }
    // one block past tl-store's old journal cap (524288 records, which
    // blocks of a few thousand transactions reached on a devnet at 400
    // tx/s): 1048576 writes over 8 accounts' 4096 slots, sealed as an
    // overlay; home gives the head's root again, the overlay reopened
    // gives the block's, and committed it is the head
    let bd = rt_alloc(64);
    let br = rt_alloc(32);
    store64(bd, 0x6b636f6c62676962);
    store64(bd + 8, steps);
    ovl_open(0);
    if state_begin_block(wadd(steps, 4), bufaddr(d_head_root)) != IfRes.Ok {
        d_fail('B', 0);
    }
    let w = bufaddr(d_tmp) + 128;
    let i = 0;
    while i < 1048576 fuel 2097152 {
        st_zero32(w);
        st_zero32(w + 32);
        store64(w, i + 1);
        store64(w + 32, i % 4096);
        state_sstore(d_addr(i % 8), w + 32, w);
        i = i + 1;
    }
    state_root(br);
    if ovl_seal(bd) != IfRes.Ok {
        d_fail('S', 0);
    }
    ovl_home();
    d_check(bufaddr(d_head_root), 'H', 0);
    ovl_open(bd);
    d_check(br, 'O', 0);
    if ovl_commit(bd) != IfRes.Ok {
        d_fail('C', 0);
    }
    st_cp32(bufaddr(d_head_root), br);
    d_commit_print(wadd(steps, 4));
    d_check(bufaddr(d_head_root), 'K', 0);
    let t4 = d_now_us();
    // "N <reads past the ring's last index>" (the ahead argument)
    if d_print == 1 && d_nahead > 0 {
        put('N');
        put(' ');
        put_num(d_nrw);
        put('
');
    }
    put_w(0);
    put_num(ga);
    put_w(1);
    put_num(gs);
    put_w(2);
    put_hex(bufaddr(d_tmp), 32);
    put_w(3);
    put_num(wsub(t1, t0));
    put_w(4);
    put_num(wsub(t2, t1));
    put('\n');
    put_w(5);
    put_num(steps);
    put_w(6);
    put_num(d_sealed);
    put_w(7);
    put_num(d_aborted);
    put_w(8);
    put_num(d_dropped);
    put_w(9);
    put_num(d_committed);
    put_w(10);
    put_num(d_switches);
    put_w(11);
    put_num(sf_stats_records());
    put_w(12);
    put_num(sf_stats_applied());
    put_w(13);
    put_num(d_checks);
    put_w(14);
    put_num(d_bad);
    put_w(15);
    put_num(sf_canary);
    put_w(16);
    put_num(wsub(t4, t3));
    put_w(17);
    put_num(d_open_us);
    put_w(18);
    put_num(d_seal_us);
    put('\n');
    flush();
    if d_bad > 0 {
        exit(1);
    }
    return 0;
}

// Word k of d_words ('|' separated).
fn put_w(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 250 fuel 4096 {
        if d_words[i] == '|' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 250 && d_words[i] != '|' fuel 4096 {
        put(d_words[i]);
        i = i + 1;
    }
    return 0;
}
