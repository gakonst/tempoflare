// refck_d3xe.tl: a bounded refinement checker for disk3's xe seam
// (src-tl/node/state_disk3_xe.tl: d3_block_ws, its xc_block and xc_undo,
// the d3_r3_range / d3_xe_close / d3_xe_root stream into r3, d3_commit to
// the stager node/state_disk3_stx.tl, d3_xe_drop), against a reference
// state machine over abstract maps (refck_xecold.tl's alphabet: account
// groups ABAL/ANONCE/ACH, then ACC whenever the commitment is nonzero or
// changes, removals, DEL, slot writes), rooted from scratch by
// refck_root.tl (rr_).
//
// The engine's state: xe's key table and write-set ring (src-tl/xe/xe_st.tl,
// with the old values: the undo log), the seam's pending blocks (digest,
// parent, range, close) and where r3 stands (d3e_r3pos), r3's tries (one
// forked worker or more), the record table (entries filled and marked
// xe-owned, handed back) and datadir v2 behind the stager (a forked
// process). The reference state: the committed map, a tree of pending
// blocks (each its parent and its map) and the position r3 stands on.
//
// abs(engine), checked after every block step (xsk_abs):
//   r3     r3's root at its position, forced by a close (d3_xe_close,
//          d3_xe_root) unless the step's own close gave it: rr_ root of
//          the position's map
//   store  every universe key read back through the seam's read path
//          (d3_read: the record table's entry, or the store at the committed
//          head for a key xe holds) against the committed map, and the
//          stager's store root (d3_store_root: every committed block
//          staged) against rr_ root of the committed map
//   blocks every reference pending block found by its digest (d3e_find),
//          its range (d3_ws_of) and parent (d3e_par) the reference's, no
//          other pending block, and d3e_r3pos the position
//   ring   every pending block's map rebuilt from the committed map and the
//          ring entries of the seam's own path to it (d3e_par, d3e_off,
//          d3e_n: DEL, groups, ACC, slots) against the reference's map
//   owned  the record table's xe-owned entries (d3_xe_stat 10) are the keys
//          the checker holds
// Every fill (xc_fill of a key before its first write) is a read checked
// against the committed map.
//
// Block steps (the letters):
//   A(c)  a block of content c on the position: L's range (DEL, the group,
//         the slot write; old values the parent's), streamed into r3 (a
//         prefix by d3_r3_range as the split mode says, the rest by
//         xc_block), closed and rooted (its root rr_'s of the new map), then
//         registered (d3_block_ws); the position moves to it
//   J(c)  the same block closed and rooted, then rejected: xc_undo of its
//         range without d3_block_ws (the d71f2a8e path); the position stays
//   U     a fork switch back: xc_undo of the position's range; the position
//         moves to its parent (the block stays pending)
//   R0 R1 a fork switch forward: xc_block of the oldest (R0) or newest (R1,
//         with two or more) pending child's range; the position moves there
//   C     d3_commit of the head's child on the path to the position (blocks
//         not under it dropped, its children the head's)
//   X     d3_xe_drop of the newest pending child of the position (off the
//         path) and its descendants
// A content (refck_xecold's): one account action (none; group of field
// state f; removing group; DEL + group f; DEL + removing group) and one slot
// write (none; key k := value v). Out of the contract (not a letter there):
// a slot write to an account the block leaves absent, and a removing group
// without DEL of an account with storage (an account with storage leaves
// with a DEL, docs/engine/state_iface.md section 3).
//
// Modes (W: r3's forked workers, at least 1: the stager runs only with
// forked r3; CAN: canary; SPLIT: 0 xc_block whole, 1 the account part by
// d3_r3_range first, 2 all of it by d3_r3_range, 3 by content c % 3, 4 the
// account part first even when it is empty; BASE: the map every sequence
// starts from, 0 empty, 1 account 0 in f1 with slot 0 = 1, account 1 in f2
// (a nonzero commitment) with its slot 0 = 2; NA accounts, NS slots each,
// NV slot values, NF field states besides absent; EMPTY 1: content 0, a
// block with no writes, is a letter too, else it is left out: see mode 4):
//   refck_d3xe 0 D W CAN SPLIT NA NS NV NF BASE [EMPTY]   exhaustive: every
//         sequence of D letters (each prefix valid) replayed from BASE (the
//         engine drained back to BASE after each: undo to the head, drop
//         the rest, a restore block committed when the committed map moved,
//         every key handed back, the ring released), checked after every
//         step; with every A letter valid while fewer than 12 blocks are
//         pending, every valid sequence of at most D letters is a prefix of
//         one replayed
//   refck_d3xe 1 SEED W CAN STEPS NA NS NV NF BASE  random letters
//         (tested), drained every 64 steps
//   refck_d3xe 2 W CAN GAPMAX                       schedule families
//         (xsk_fam)
//   refck_d3xe 4 W NOPOS                            an open finding: empty
//         ranges (xsk_empty_finding); it rejects until the seam tells
//         pending blocks with empty ranges apart
//
// CAN (each must be rejected): 1 abs reads every committed commitment as
// zero; 2 L drops the ACC of a group whose nonzero commitment did not
// change (the old "ACC only when changed" rule); 3 xc_undo is handed a
// range without its first entry; 4 the seam's own TL_D3E_CAN=4 (an undo of
// a range no pending block holds streams none of its old values); 5 a
// wrong reference (a rejected block's writes kept); 6 a wrong abs (the
// ring part reads every pending block as the committed map).
//
// A rejection prints one line and exits 1:
//   refck_d3xe: REJECT phase=P what=W key=K step=N seq=L,L,...
// Success prints the counts and exits 0; a run that misses a case its mode
// must cover exits 3.

// What node/state_disk3.tl needs that this build does not link
// (tests/node/state_disk/build.sh's stubs, as refck_pipe_d3.tl).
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
var if_rec: u64;
var if_code: u64;
var if_shint: u64;
var if_code_len: u64;
fn sf_exec_full() -> u64 { return 0; }
var if_nohist: u64;
var if_root_here: u64;
var if_par_veto: u64;
fn imp_env(key: u64, klen: u64, def: u64) -> u64 { return def; }
@span(a, n, b, n) @pre(n <= 512) fn st_eq(a: u64, b: u64, n: u64) -> u64 { return mem_eq(a, b, n); }
@span(p, 32) fn st_zero32(p: u64) -> u64 { store64(p, 0); store64(p + 8, 0); store64(p + 16, 0); store64(p + 24, 0); return 0; }

const XSK_AMAX = 3;
const XSK_KMAX = 6;
const XSK_PM = 12;                 // pending blocks at most
const XSK_HEAD = 12;               // the committed head as a position
const XSK_DMAX = 8;
const XSK_CODES = 262144;
const XSK_BAD = 18446744073709551615;
const XSK_KCAP = 1024;
const XSK_WCAP = 4096;

const XP_GEN = 0;
const XP_APPLY = 1;
const XP_REJECT = 2;
const XP_UNDO = 3;
const XP_REDO = 4;
const XP_COMMIT = 5;
const XP_DROP = 6;
const XP_DRAIN = 7;

var xsk_na: u64;
var xsk_ns: u64;
var xsk_nv: u64;
var xsk_nf: u64;
var xsk_can: u64;
var xsk_split: u64;
var xsk_empty: u64;                // 1: content 0 (an empty range) is a letter (an open finding)
var xsk_nopos: u64;                // 1: abs leaves d3e_r3pos out (mode 4)
var xsk_base: u64;                 // the base map's code
var xsk_nacc: u64;
var xsk_nslot: u64;
var xsk_nsig: u64;
var xsk_nops: u64;
var xsk_rng: u64;

var xsk_addr: [u8; 64];
var xsk_slot: [u8; 64];
var xsk_ka: [u64; 3];
var xsk_ks: [u64; 6];
var xsk_kidx: [u64; 1024];         // kid -> 1 + account index, or 101 + slot index
var xsk_fnon: [u64; 4];
var xsk_fbal: [u64; 4];
var xsk_fch: [u8; 128];
var xsk_fcc: [u8; 128];
var xsk_z: [u8; 32];
var xsk_kempty: [u8; 32];
var xsk_w: [u8; 32];
var xsk_old: [u8; 32];
var xsk_got: [u8; 32];
var xsk_exp: [u8; 32];
var xsk_r: [u8; 32];
var xsk_rd: [u8; 128];
var xsk_rg: [u8; 16];

// the reference's root of each map (by its code), from scratch, once
var xsk_rc: [u8; 8388608];
var xsk_rcv: [u64; 262144];
var xsk_nstates: u64;

// decoded maps: d and t
var xsk_dst: [u64; 3];
var xsk_dsv: [u64; 6];
var xsk_tst: [u64; 3];
var xsk_tsv: [u64; 6];

// a decoded content
var xsk_ak: u64;                   // 0 none, 1 group, 2 removing group, 3 DEL + group, 4 DEL + removing group
var xsk_aa: u64;
var xsk_af: u64;
var xsk_sk: u64;                   // slot key, XSK_BAD: none
var xsk_sv: u64;

// the reference state: committed map, pending blocks, position
var xsk_cm: u64;
var xsk_bl: [u64; 12];             // 1: pending
var xsk_bp: [u64; 12];             // parent (XSK_HEAD: the head)
var xsk_bm: [u64; 12];             // its map
var xsk_boff: [u64; 12];           // its range
var xsk_bnn: [u64; 12];
var xsk_bord: [u64; 12];           // creation order
var xsk_pos: u64;
var xsk_ord: u64;
// a saved copy (sequence validation)
var xsk_scm: u64;
var xsk_sbl: [u64; 12];
var xsk_sbp: [u64; 12];
var xsk_sbm: [u64; 12];
var xsk_sbord: [u64; 12];
var xsk_spos: u64;
var xsk_sord: u64;

// the engine side
var xsk_dig: [u8; 384];            // block i's digest (32 bytes each)
var xsk_hdig: [u8; 32];            // the committed head's digest
var xsk_uid: u64;                  // digests
var xsk_num: u64;                  // block numbers
var xsk_held: [u64; 1024];         // kids xe holds (filled, xe-owned)
var xsk_nheld: u64;
var xsk_eoff: u64;                 // the last range emitted
var xsk_en: u64;
var xsk_efirst: u64;               // its entries before the slot write

// the search
var xsk_seq: [u64; 8];
var xsk_d: u64;
var xsk_dn: u64;                   // letters of the current sequence done
var xsk_walk: u64;
var xsk_lastop: u64;

// counts
var xsk_nstep: u64;
var xsk_nseq: u64;
var xsk_napply: u64;
var xsk_nrej: u64;
var xsk_nrejdelp: u64;             // rejected blocks with a DEL on a pending parent
var xsk_nrejdelh: u64;             // ... on the head
var xsk_nundo: u64;
var xsk_nundodel: u64;             // undone ranges with a DEL
var xsk_nredo: u64;
var xsk_ncommit: u64;
var xsk_ndrop: u64;
var xsk_ndrain: u64;
var xsk_nrestore: u64;
var xsk_nnoacc: u64;               // groups without ACC over a nonzero committed commitment
var xsk_nfill: u64;
var xsk_nrel: u64;
var xsk_nabs: u64;

var xsk_m_head: [u8; 32] = "refck_d3xe: REJECT phase=";
var xsk_m_ph: [u8; 64] = "gen apply reject undo redo commit drop drain ";
var xsk_m_fill: [u8; 16] = "fill";
var xsk_m_root: [u8; 16] = "root";
var xsk_m_jroot: [u8; 16] = "jroot";
var xsk_m_r3: [u8; 16] = "r3root";
var xsk_m_cm: [u8; 16] = "abs.committed";
var xsk_m_sr: [u8; 16] = "abs.storeroot";
var xsk_m_pend: [u8; 16] = "abs.pending";
var xsk_m_pos: [u8; 16] = "abs.r3pos";
var xsk_m_ring: [u8; 16] = "abs.ring";
var xsk_m_own: [u8; 16] = "abs.owned";
var xsk_m_xcb: [u8; 16] = "xc_block";
var xsk_m_xcu: [u8; 16] = "xc_undo";
var xsk_m_wr: [u8; 16] = "ring.full";
var xsk_m_rel: [u8; 16] = "release";
var xsk_m_ok: [u8; 32] = "refck_d3xe: ok mode=";

@trusted("refinement checker: prints the NUL-terminated message at p (at most 64 bytes)") fn xsk_puts(p: u64) -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        let c = load8(p + i);
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

@trusted("refinement checker: the phase's word out of xsk_m_ph") fn xsk_phase(ph: u64) -> u64 {
    let p = bufaddr(xsk_m_ph);
    let k = 0;
    let i = 0;
    while i < 64 fuel 64 {
        let c = load8(p + i);
        if c == 0 {
            break;
        }
        if c == ' ' {
            k = k + 1;
        } else if k == ph {
            put(c);
        }
        i = i + 1;
    }
    return 0;
}

@trusted("refinement checker: prints a word and a number") fn xsk_kv(c1: u64, c2: u64, c3: u64, v: u64) -> u64 {
    put(' ');
    put(c1);
    if c2 != 0 {
        put(c2);
    }
    if c3 != 0 {
        put(c3);
    }
    put('=');
    put_num(v);
    return 0;
}

@trusted("refinement checker: reads the sequence's letters up to xsk_dn") fn xsk_fail(ph: u64, what: u64, key: u64) -> ! {
    flush();
    xsk_puts(bufaddr(xsk_m_head));
    xsk_phase(ph);
    put(' '); put('w'); put('h'); put('a'); put('t'); put('=');
    xsk_puts(what);
    put(' '); put('k'); put('e'); put('y'); put('=');
    put_num(key);
    put(' '); put('s'); put('t'); put('e'); put('p'); put('=');
    put_num(xsk_nstep);
    put(' '); put('s'); put('e'); put('q'); put('=');
    if xsk_walk == 1 {
        put('w'); put('a'); put('l'); put('k'); put(':');
        put_num(xsk_lastop);
    } else {
        let i = 0;
        while i < xsk_dn && i < XSK_DMAX fuel 8 {
            if i > 0 {
                put(',');
            }
            put_num(xsk_seq[i]);
            i = i + 1;
        }
    }
    put(10);
    flush();
    xsk_cleanup();
    exit(1);
    return 0;
}

@trusted("refinement checker: 32-byte compare of its own buffers") fn xsk_eq(a: u64, b: u64) -> u64 {
    if load64(a) == load64(b) && load64(a + 8) == load64(b + 8) && load64(a + 16) == load64(b + 16) && load64(a + 24) == load64(b + 24) {
        return 1;
    }
    return 0;
}

@trusted("refinement checker: 32-byte zero test") fn xsk_zero(a: u64) -> u64 {
    if (load64(a) | load64(a + 8) | load64(a + 16) | load64(a + 24)) == 0 {
        return 1;
    }
    return 0;
}

@trusted("refinement checker: 32-byte copy") fn xsk_cp(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    store64(d + 8, load64(s + 8));
    store64(d + 16, load64(s + 16));
    store64(d + 24, load64(s + 24));
    return 0;
}

// out := v as a 32-byte big-endian word.
@trusted("refinement checker: writes 32 bytes at out") fn xsk_word(out: u64, v: u64) -> u64 {
    store64(out, 0);
    store64(out + 8, 0);
    store64(out + 16, 0);
    store64(out + 24, bswap(v));
    return 0;
}

// The small value of a 32-byte word (its low 8 bytes), XSK_BAD when its high
// bytes are not zero.
@trusted("refinement checker: reads 32 bytes at p") fn xsk_unword(p: u64) -> u64 {
    if (load64(p) | load64(p + 8) | load64(p + 16)) != 0 {
        return XSK_BAD;
    }
    return bswap(load64(p + 24));
}

@trusted("refinement checker: xorshift over its own word") fn xsk_rand() -> u64 {
    let x = xsk_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    xsk_rng = x;
    return x;
}

@trusted("refinement checker driver") fn xsk_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return xsk_rand() % n;
}

// ---- the reference: maps as codes ----

@trusted("refinement checker: a < XSK_AMAX, k < XSK_KMAX") fn xsk_dec(c: u64) -> u64 {
    let a = 0;
    while a < XSK_AMAX fuel 3 {
        xsk_dst[a] = (c >> (2 * a)) & 3;
        a = a + 1;
    }
    let k = 0;
    while k < XSK_KMAX fuel 6 {
        xsk_dsv[k] = (c >> (6 + 2 * k)) & 3;
        k = k + 1;
    }
    return 0;
}

@trusted("refinement checker: a < XSK_AMAX, k < XSK_KMAX") fn xsk_dect(c: u64) -> u64 {
    let a = 0;
    while a < XSK_AMAX fuel 3 {
        xsk_tst[a] = (c >> (2 * a)) & 3;
        a = a + 1;
    }
    let k = 0;
    while k < XSK_KMAX fuel 6 {
        xsk_tsv[k] = (c >> (6 + 2 * k)) & 3;
        k = k + 1;
    }
    return 0;
}

@trusted("refinement checker: a < XSK_AMAX, k < XSK_KMAX") fn xsk_enc() -> u64 {
    let c = 0;
    let a = 0;
    while a < XSK_AMAX fuel 3 {
        c = c | ((xsk_dst[a] & 3) << (2 * a));
        a = a + 1;
    }
    let k = 0;
    while k < XSK_KMAX fuel 6 {
        c = c | ((xsk_dsv[k] & 3) << (6 + 2 * k));
        k = k + 1;
    }
    return c;
}

@trusted("refinement checker: a < XSK_AMAX") fn xsk_ap(a: u64) -> u64 { return bufaddr(xsk_addr) + 20 * a; }
@trusted("refinement checker: s < 2") fn xsk_spp(s: u64) -> u64 { return bufaddr(xsk_slot) + 32 * s; }
@trusted("refinement checker: f < 4") fn xsk_chp(f: u64) -> u64 { return bufaddr(xsk_fch) + 32 * f; }
@trusted("refinement checker: f < 4") fn xsk_ccp(f: u64) -> u64 { return bufaddr(xsk_fcc) + 32 * f; }
@trusted("refinement checker: i < XSK_PM") fn xsk_dp(i: u64) -> u64 { return bufaddr(xsk_dig) + 32 * i; }

// Field kind of field state f (0: absent, every field zero) into out.
@trusted("refinement checker: f < 4, out 32 bytes") fn xsk_fexp(f: u64, kind: u64, out: u64) -> u64 {
    if f == 0 {
        return xsk_word(out, 0);
    }
    if kind == XsKind.ABal {
        return xsk_word(out, xsk_fbal[f]);
    }
    if kind == XsKind.ANonce {
        return xsk_word(out, xsk_fnon[f]);
    }
    if kind == XsKind.ACh {
        return xsk_cp(out, xsk_chp(f));
    }
    if kind == XsKind.Acc {
        return xsk_cp(out, xsk_ccp(f));
    }
    return xsk_word(out, 0);
}

// rr_'s root of map c (from scratch, once per map).
@trusted("refinement checker: c < XSK_CODES, out 32 bytes") fn xsk_root(c: u64, out: u64) -> u64 {
    if c >= XSK_CODES {
        return pf_halt(70);
    }
    let p = bufaddr(xsk_rc) + 32 * c;
    if xsk_rcv[c] == 1 {
        return xsk_cp(out, p);
    }
    xsk_dect(c);
    rr_reset();
    let a = 0;
    while a < xsk_na && a < XSK_AMAX fuel 3 {
        let f = xsk_tst[a];
        if f != 0 {
            xsk_word(bufaddr(xsk_w), xsk_fbal[f]);
            rr_account(xsk_ap(a), xsk_fnon[f], bufaddr(xsk_w), xsk_chp(f), xsk_ccp(f));
            let s = 0;
            while s < xsk_ns && s < 2 fuel 2 {
                let v = xsk_tsv[a * xsk_ns + s];
                if v != 0 {
                    xsk_word(bufaddr(xsk_w), v);
                    rr_slot(xsk_ap(a), xsk_spp(s), bufaddr(xsk_w));
                }
                s = s + 1;
            }
        }
        a = a + 1;
    }
    rr_root(p);
    xsk_rcv[c] = 1;
    xsk_nstates = xsk_nstates + 1;
    return xsk_cp(out, p);
}

// Content o decoded into xsk_ak, xsk_aa, xsk_af, xsk_sk, xsk_sv.
@trusted("refinement checker: o < xsk_nsig") fn xsk_opdec(o: u64) -> u64 {
    let ac = o / xsk_nslot;
    let sc = o % xsk_nslot;
    xsk_ak = 0;
    xsk_aa = 0;
    xsk_af = 0;
    if ac != 0 {
        let x = ac - 1;
        let w = 2 * xsk_nf + 2;
        xsk_aa = x / w;
        let y = x % w;
        if y < xsk_nf {
            xsk_ak = 1;
            xsk_af = y + 1;
        } else if y == xsk_nf {
            xsk_ak = 2;
        } else if y < 2 * xsk_nf + 1 {
            xsk_ak = 3;
            xsk_af = y - xsk_nf;
        } else {
            xsk_ak = 4;
        }
    }
    xsk_sk = XSK_BAD;
    xsk_sv = 0;
    if sc != 0 {
        xsk_sk = (sc - 1) / xsk_nv;
        xsk_sv = (sc - 1) % xsk_nv;
    }
    return 0;
}

// The content index of (account action, account, field state, slot key,
// value); k XSK_BAD: no slot write.
@trusted("refinement checker driver") fn xsk_opidx(ak: u64, a: u64, f: u64, k: u64, v: u64) -> u64 {
    let ac = 0;
    let w = wadd(wmul(2, xsk_nf), 2);
    if ak == 1 {
        ac = wadd(wadd(1, wmul(a, w)), wsub(f, 1));
    } else if ak == 2 {
        ac = wadd(wadd(1, wmul(a, w)), xsk_nf);
    } else if ak == 3 {
        ac = wadd(wadd(1, wmul(a, w)), wadd(xsk_nf, f));
    } else if ak == 4 {
        ac = wadd(wadd(1, wmul(a, w)), wadd(wmul(2, xsk_nf), 1));
    }
    let sc = 0;
    if k != XSK_BAD {
        sc = wadd(wadd(1, wmul(k, xsk_nv)), v);
    }
    return wadd(wmul(ac, xsk_nslot), sc);
}

// 1 when account a has a nonzero slot in the decoded map d.
@trusted("refinement checker: a < XSK_AMAX") fn xsk_hasst(a: u64) -> u64 {
    let s = 0;
    while s < xsk_ns && s < 2 fuel 2 {
        if xsk_dsv[a * xsk_ns + s] != 0 {
            return 1;
        }
        s = s + 1;
    }
    return 0;
}

// The reference block: content o (xsk_opdec(o) done) on map c: the new map,
// or XSK_BAD when the content is outside the contract there (a slot write
// to an account the block leaves absent; a removing group without DEL of
// an account with storage).
@trusted("refinement checker: indexes below the scope") fn xsk_refapply(c: u64) -> u64 {
    xsk_dec(c);
    if xsk_ak != 0 {
        let a = xsk_aa;
        if xsk_ak == 2 && xsk_hasst(a) == 1 {
            return XSK_BAD;
        }
        if xsk_ak == 2 || xsk_ak == 3 || xsk_ak == 4 {
            let s = 0;
            while s < xsk_ns && s < 2 fuel 2 {
                xsk_dsv[a * xsk_ns + s] = 0;
                s = s + 1;
            }
        }
        if xsk_ak == 1 || xsk_ak == 3 {
            xsk_dst[a] = xsk_af;
        } else {
            xsk_dst[a] = 0;
        }
    }
    if xsk_sk != XSK_BAD {
        let a = xsk_sk / xsk_ns;
        if xsk_dst[a] == 0 {
            return XSK_BAD;
        }
        xsk_dsv[xsk_sk] = xsk_sv;
    }
    return xsk_enc();
}

var xsk_mk: [u64; 12];

// ---- the reference tree ----

@trusted("refinement checker: pos below XSK_PM or the head") fn xsk_pmap() -> u64 {
    if xsk_pos >= XSK_PM {
        return xsk_cm;
    }
    return xsk_bm[xsk_pos];
}

@trusted("refinement checker: the block table") fn xsk_alive() -> u64 {
    let n = 0;
    let i = 0;
    while i < XSK_PM fuel 12 {
        n = n + xsk_bl[i];
        i = i + 1;
    }
    return n;
}

@trusted("refinement checker: the block table") fn xsk_alloc() -> u64 {
    let i = 0;
    while i < XSK_PM fuel 12 {
        if xsk_bl[i] == 0 {
            return i;
        }
        i = i + 1;
    }
    return XSK_BAD;
}

// Pending children of p (a block or the head): how many.
@trusted("refinement checker: the block table") fn xsk_nchild(p: u64) -> u64 {
    let n = 0;
    let i = 0;
    while i < XSK_PM fuel 12 {
        if xsk_bl[i] == 1 && xsk_bp[i] == p {
            n = n + 1;
        }
        i = i + 1;
    }
    return n;
}

// The oldest (newest 0) or newest (newest 1) pending child of p, XSK_BAD.
@trusted("refinement checker: the block table") fn xsk_child(p: u64, newest: u64) -> u64 {
    let best = XSK_BAD;
    let i = 0;
    while i < XSK_PM fuel 12 {
        if xsk_bl[i] == 1 && xsk_bp[i] == p {
            if best == XSK_BAD || (newest == 1 && xsk_bord[i] > xsk_bord[best]) || (newest == 0 && xsk_bord[i] < xsk_bord[best]) {
                best = i;
            }
        }
        i = i + 1;
    }
    return best;
}

// 1 when block i is x or under it.
@trusted("refinement checker: the block table") fn xsk_under(i: u64, x: u64) -> u64 {
    let c = i;
    let n = 0;
    while c < XSK_PM && n < 16 fuel 16 {
        if c == x {
            return 1;
        }
        c = xsk_bp[c];
        n = n + 1;
    }
    return 0;
}

// The head's child on the path to the position (XSK_BAD at the head).
@trusted("refinement checker: the block table") fn xsk_pathroot() -> u64 {
    let c = xsk_pos;
    let n = 0;
    while c < XSK_PM && n < 16 fuel 16 {
        if xsk_bp[c] >= XSK_PM {
            return c;
        }
        c = xsk_bp[c];
        n = n + 1;
    }
    return XSK_BAD;
}

@trusted("refinement checker: the block table") fn xsk_save() -> u64 {
    xsk_scm = xsk_cm;
    xsk_spos = xsk_pos;
    xsk_sord = xsk_ord;
    let i = 0;
    while i < XSK_PM fuel 12 {
        xsk_sbl[i] = xsk_bl[i];
        xsk_sbp[i] = xsk_bp[i];
        xsk_sbm[i] = xsk_bm[i];
        xsk_sbord[i] = xsk_bord[i];
        i = i + 1;
    }
    return 0;
}

@trusted("refinement checker: the block table") fn xsk_restore() -> u64 {
    xsk_cm = xsk_scm;
    xsk_pos = xsk_spos;
    xsk_ord = xsk_sord;
    let i = 0;
    while i < XSK_PM fuel 12 {
        xsk_bl[i] = xsk_sbl[i];
        xsk_bp[i] = xsk_sbp[i];
        xsk_bm[i] = xsk_sbm[i];
        xsk_bord[i] = xsk_sbord[i];
        i = i + 1;
    }
    return 0;
}

// Letters: A(c) c, J(c) nsig + c, then U, R0, R1, C, X.
@trusted("refinement checker driver") fn xsk_lU() -> u64 { return wmul(2, xsk_nsig); }

// The reference step's validity: the new position's map, or XSK_BAD when
// letter o does not apply here.
@trusted("refinement checker: the block table") fn xsk_ref(o: u64) -> u64 {
    let u = xsk_lU();
    if o < u {
        let c = o % xsk_nsig;
        if o < xsk_nsig && xsk_alive() >= XSK_PM {
            return XSK_BAD;
        }
        if c == 0 && xsk_empty == 0 {
            return XSK_BAD;
        }
        xsk_opdec(c);
        let post = xsk_refapply(xsk_pmap());
        if post == XSK_BAD || o < xsk_nsig {
            return post;
        }
        // J: the position's map stays (canary 5: the rejected writes kept)
        if xsk_can == 5 {
            return post;
        }
        return xsk_pmap();
    }
    if o == u || o == u + 3 {
        if xsk_pos >= XSK_PM {
            return XSK_BAD;
        }
        if o == u {
            if xsk_bp[xsk_pos] >= XSK_PM {
                return xsk_cm;
            }
            return xsk_bm[xsk_bp[xsk_pos]];
        }
        return xsk_pmap();
    }
    let nc = xsk_nchild(xsk_pos);
    if o == u + 1 || o == u + 4 {
        if nc == 0 {
            return XSK_BAD;
        }
        if o == u + 1 {
            return xsk_bm[xsk_child(xsk_pos, 0)];
        }
        return xsk_pmap();
    }
    if o == u + 2 {
        if nc < 2 {
            return XSK_BAD;
        }
        return xsk_bm[xsk_child(xsk_pos, 1)];
    }
    return XSK_BAD;
}

// The reference step itself (o valid here).
@trusted("refinement checker: the block table") fn xsk_ref_do(o: u64) -> u64 {
    let u = xsk_lU();
    if o < xsk_nsig {
        xsk_opdec(o);
        let post = xsk_refapply(xsk_pmap());
        let i = xsk_alloc();
        if i >= XSK_PM {
            return pf_halt(71);
        }
        xsk_bl[i] = 1;
        xsk_bp[i] = xsk_pos;
        xsk_bm[i] = post;
        xsk_bord[i] = xsk_ord;
        xsk_ord = xsk_ord + 1;
        xsk_pos = i;
        return 0;
    }
    if o < u {
        if xsk_can == 5 {
            xsk_opdec(o - xsk_nsig);
            let post2 = xsk_refapply(xsk_pmap());
            if xsk_pos < XSK_PM {
                xsk_bm[xsk_pos] = post2;
            } else {
                xsk_cm = post2;
            }
        }
        return 0;
    }
    if o == u {
        xsk_pos = xsk_bp[xsk_pos];
        return 0;
    }
    if o == u + 1 {
        xsk_pos = xsk_child(xsk_pos, 0);
        return 0;
    }
    if o == u + 2 {
        xsk_pos = xsk_child(xsk_pos, 1);
        return 0;
    }
    if o == u + 3 {
        let y = xsk_pathroot();
        xsk_cm = xsk_bm[y];
        let i = 0;
        while i < XSK_PM fuel 12 {
            if xsk_bl[i] == 1 && xsk_under(i, y) == 0 {
                xsk_bl[i] = 0;
            }
            i = i + 1;
        }
        i = 0;
        while i < XSK_PM fuel 12 {
            if xsk_bl[i] == 1 && xsk_bp[i] == y {
                xsk_bp[i] = XSK_HEAD;
            }
            i = i + 1;
        }
        xsk_bl[y] = 0;
        if xsk_pos == y {
            xsk_pos = XSK_HEAD;
        }
        return 0;
    }
    let x = xsk_child(xsk_pos, 1);
    let j = 0;
    while j < XSK_PM fuel 12 {
        xsk_mk[j] = 0;
        if xsk_bl[j] == 1 && xsk_under(j, x) == 1 {
            xsk_mk[j] = 1;
        }
        j = j + 1;
    }
    j = 0;
    while j < XSK_PM fuel 12 {
        if xsk_mk[j] == 1 {
            xsk_bl[j] = 0;
        }
        j = j + 1;
    }
    return 0;
}

// ---- the engine side: keys xe holds ----

// Account a held by xe (filled and marked when not yet): each field's fill
// is a read, checked against the committed map (t, decoded by the caller).
@trusted("refinement checker: xc_fill into its own buffers") fn xsk_hold_acct(a: u64, ph: u64) -> u64 {
    let kid = xsk_ka[a];
    if xsk_held[kid] == 1 {
        return 0;
    }
    let o = xs_own(40);
    let kind = XsKind.ABal;
    while kind <= XsKind.Acc fuel 4 {
        let r = xc_fill(o, kid, kind, bufaddr(xsk_got));
        xsk_fexp(xsk_tst[a], kind, bufaddr(xsk_exp));
        if r != IfRes.Ok || xsk_eq(bufaddr(xsk_got), bufaddr(xsk_exp)) == 0 {
            xsk_fail(ph, bufaddr(xsk_m_fill), 100 + 10 * a + kind);
        }
        kind = XsKind(kind + 1);
    }
    xsk_held[kid] = 1;
    xsk_nheld = xsk_nheld + 1;
    xsk_nfill = xsk_nfill + 1;
    return 0;
}

@trusted("refinement checker: xc_fill into its own buffers") fn xsk_hold_slot(k: u64, ph: u64) -> u64 {
    let kid = xsk_ks[k];
    if xsk_held[kid] == 1 {
        return 0;
    }
    let o = xs_own(41);
    let r = xc_fill(o, kid, XsKind.Slot, bufaddr(xsk_got));
    xsk_word(bufaddr(xsk_exp), xsk_tsv[k]);
    if r != IfRes.Ok || xsk_eq(bufaddr(xsk_got), bufaddr(xsk_exp)) == 0 {
        xsk_fail(ph, bufaddr(xsk_m_fill), 200 + k);
    }
    xsk_held[kid] = 1;
    xsk_nheld = xsk_nheld + 1;
    xsk_nfill = xsk_nfill + 1;
    return 0;
}

// Every key xe holds handed back with its committed value (the committed
// map is the stager's: every commit finalized, the watermark published).
@trusted("refinement checker: d3_release* of its own buffers") fn xsk_release_all() -> u64 {
    xsk_dect(xsk_cm);
    let a = 0;
    while a < xsk_na && a < XSK_AMAX fuel 3 {
        let kid = xsk_ka[a];
        if xsk_held[kid] == 1 {
            let f = xsk_tst[a];
            if f == 0 {
                d3_release_acct(kid, 0, 0, bufaddr(xsk_z), bufaddr(xsk_z), bufaddr(xsk_z));
            } else {
                xsk_word(bufaddr(xsk_w), xsk_fbal[f]);
                d3_release_acct(kid, 1, xsk_fnon[f], bufaddr(xsk_w), xsk_chp(f), xsk_ccp(f));
            }
            xsk_held[kid] = 0;
            xsk_nheld = xsk_nheld - 1;
            xsk_nrel = xsk_nrel + 1;
        }
        a = a + 1;
    }
    let k = 0;
    while k < xsk_na * xsk_ns && k < XSK_KMAX fuel 6 {
        let kid = xsk_ks[k];
        if xsk_held[kid] == 1 {
            xsk_word(bufaddr(xsk_w), xsk_tsv[k]);
            d3_release(kid, bufaddr(xsk_w));
            xsk_held[kid] = 0;
            xsk_nheld = xsk_nheld - 1;
            xsk_nrel = xsk_nrel + 1;
        }
        k = k + 1;
    }
    return 0;
}

// ---- emitters ----

// L's range for content c (xsk_opdec done) on parent map p: the DEL, the
// account group (ACC whenever the commitment is nonzero or changes), the
// slot write; old values the parent's; every key filled (held) first.
// xsk_eoff, xsk_en, xsk_efirst.
@trusted("refinement checker: writes the ring through xw_put") fn xsk_emit(pc: u64, num: u64, ph: u64) -> u64 {
    xsk_dect(xsk_cm);
    if xsk_ak != 0 {
        xsk_hold_acct(xsk_aa, ph);
    }
    if xsk_sk != XSK_BAD {
        xsk_hold_slot(xsk_sk, ph);
    }
    xsk_dec(pc);
    let o = xs_own(42);
    let w = xw_begin(o, num);
    if w == 0 {
        xsk_fail(ph, bufaddr(xsk_m_wr), num);
        return 0;
    }
    let off = xw_off();
    if xsk_ak != 0 {
        let a = xsk_aa;
        let kid = xsk_ka[a];
        let f0 = xsk_dst[a];
        if xsk_ak == 3 || xsk_ak == 4 {
            xw_put(w, kid, XsKind.Del, bufaddr(xsk_z), bufaddr(xsk_z));
        }
        let nf = 0;
        if xsk_ak == 1 || xsk_ak == 3 {
            nf = xsk_af;
        }
        let kind = XsKind.ABal;
        while kind <= XsKind.ACh fuel 3 {
            xsk_fexp(nf, kind, bufaddr(xsk_w));
            xsk_fexp(f0, kind, bufaddr(xsk_old));
            xw_put(w, kid, kind, bufaddr(xsk_w), bufaddr(xsk_old));
            kind = XsKind(kind + 1);
        }
        xsk_fexp(nf, XsKind.Acc, bufaddr(xsk_w));
        xsk_fexp(f0, XsKind.Acc, bufaddr(xsk_old));
        let acc = 0;
        if xsk_zero(bufaddr(xsk_w)) == 0 || xsk_eq(bufaddr(xsk_w), bufaddr(xsk_old)) == 0 {
            acc = 1;
        }
        if xsk_can == 2 && nf != 0 && xsk_eq(bufaddr(xsk_w), bufaddr(xsk_old)) == 1 {
            acc = 0;
        }
        if acc == 1 {
            xw_put(w, kid, XsKind.Acc, bufaddr(xsk_w), bufaddr(xsk_old));
        } else if xsk_tst[a] != 0 && xsk_zero(xsk_ccp(xsk_tst[a])) == 0 && nf != 0 {
            // a group without ACC while the committed commitment is nonzero
            xsk_nnoacc = xsk_nnoacc + 1;
        }
    }
    xsk_efirst = wsub(xw_head(), off);
    if xsk_sk != XSK_BAD {
        let kid = xsk_ks[xsk_sk];
        xsk_word(bufaddr(xsk_w), xsk_sv);
        xsk_word(bufaddr(xsk_old), xsk_dsv[xsk_sk]);
        xw_put(w, kid, XsKind.Slot, bufaddr(xsk_w), bufaddr(xsk_old));
    }
    xsk_en = xw_end(w);
    xsk_eoff = off;
    return 0;
}

// A block taking map from to map to, as L would emit it: an account that
// goes absent with storage as DEL and a removing group, one that goes
// absent as a removing group, a changed account as its group (ACC by the
// rule), then every slot that differs where the account exists after.
@trusted("refinement checker: writes the ring through xw_put") fn xsk_emit_diff(from: u64, to: u64, num: u64, ph: u64) -> u64 {
    xsk_dec(from);
    xsk_dect(xsk_cm);
    let a = 0;
    while a < xsk_na && a < XSK_AMAX fuel 3 {
        if xsk_dst[a] != ((to >> (2 * a)) & 3) || a == 0 {
            xsk_hold_acct(a, ph);
        }
        let s = 0;
        while s < xsk_ns && s < 2 fuel 2 {
            let k = a * xsk_ns + s;
            if xsk_dsv[k] != ((to >> (6 + 2 * k)) & 3) && ((to >> (2 * a)) & 3) != 0 {
                xsk_hold_slot(k, ph);
            }
            s = s + 1;
        }
        a = a + 1;
    }
    xsk_dect(to);
    let o = xs_own(43);
    let w = xw_begin(o, num);
    if w == 0 {
        xsk_fail(ph, bufaddr(xsk_m_wr), num);
        return 0;
    }
    let off = xw_off();
    a = 0;
    while a < xsk_na && a < XSK_AMAX fuel 3 {
        let fs = xsk_dst[a];
        let ts = xsk_tst[a];
        let kid = xsk_ka[a];
        if fs != ts {
            if ts == 0 && xsk_hasst(a) == 1 {
                xw_put(w, kid, XsKind.Del, bufaddr(xsk_z), bufaddr(xsk_z));
            }
            let kind = XsKind.ABal;
            while kind <= XsKind.ACh fuel 3 {
                xsk_fexp(ts, kind, bufaddr(xsk_w));
                xsk_fexp(fs, kind, bufaddr(xsk_old));
                xw_put(w, kid, kind, bufaddr(xsk_w), bufaddr(xsk_old));
                kind = XsKind(kind + 1);
            }
            xsk_fexp(ts, XsKind.Acc, bufaddr(xsk_w));
            xsk_fexp(fs, XsKind.Acc, bufaddr(xsk_old));
            if xsk_zero(bufaddr(xsk_w)) == 0 || xsk_eq(bufaddr(xsk_w), bufaddr(xsk_old)) == 0 {
                xw_put(w, kid, XsKind.Acc, bufaddr(xsk_w), bufaddr(xsk_old));
            }
        }
        a = a + 1;
    }
    xsk_efirst = wsub(xw_head(), off);
    let k = 0;
    while k < xsk_na * xsk_ns && k < XSK_KMAX fuel 6 {
        let a2 = k / xsk_ns;
        if xsk_tst[a2] != 0 && xsk_dsv[k] != xsk_tsv[k] {
            xsk_word(bufaddr(xsk_w), xsk_tsv[k]);
            xsk_word(bufaddr(xsk_old), xsk_dsv[k]);
            xw_put(w, xsk_ks[k], XsKind.Slot, bufaddr(xsk_w), bufaddr(xsk_old));
        }
        k = k + 1;
    }
    if wsub(xw_head(), off) == 0 {
        // nothing differs: account 0's group at its state (a range is never
        // empty: see xsk_empty)
        let f = xsk_tst[0];
        let kind = XsKind.ABal;
        while kind <= XsKind.ACh fuel 3 {
            xsk_fexp(f, kind, bufaddr(xsk_w));
            xw_put(w, xsk_ka[0], kind, bufaddr(xsk_w), bufaddr(xsk_w));
            kind = XsKind(kind + 1);
        }
        xsk_fexp(f, XsKind.Acc, bufaddr(xsk_w));
        if xsk_zero(bufaddr(xsk_w)) == 0 {
            xw_put(w, xsk_ka[0], XsKind.Acc, bufaddr(xsk_w), bufaddr(xsk_w));
        }
        xsk_efirst = wsub(xw_head(), off);
    }
    xsk_en = xw_end(w);
    xsk_eoff = off;
    return 0;
}

// The emitted range into r3: a prefix by d3_r3_range as the split mode
// says (s: 0 none, 1 the account part, 2 all of it), the rest by xc_block.
@trusted("refinement checker driver") fn xsk_stream(s: u64, ph: u64) -> u64 {
    if s == 1 && xsk_efirst > 0 {
        d3_r3_range(xsk_eoff, xsk_efirst);
    }
    if s == 4 {
        // the account part as the first slice even when it is empty
        d3_r3_range(xsk_eoff, xsk_efirst);
    }
    if s == 2 && xsk_en > 0 {
        d3_r3_range(xsk_eoff, xsk_en);
    }
    if xc_block(xs_own(44), xsk_eoff, xsk_en) != IfRes.Ok {
        xsk_fail(ph, bufaddr(xsk_m_xcb), xsk_eoff);
    }
    return 0;
}

// r3 closed and rooted: the root into out.
@trusted("refinement checker driver") fn xsk_closeroot(num: u64, out: u64) -> u64 {
    let bn = d3_xe_close(num);
    d3_xe_root(bn, out);
    return bn;
}

// 1 when the range [off, off + n) holds a DEL.
@trusted("refinement checker: reads the ring") fn xsk_hasdel(off: u64, n: u64) -> u64 {
    let j = 0;
    while j < n fuel 4096 {
        if (xw_kind(wadd(off, j)) & 255) == XsKind.Del {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// ---- abs ----

// Pending block x's map (the seam's slot x): the committed map with the
// ranges of the seam's path to x applied oldest first, read from the ring;
// XSK_BAD when an entry is no map's (a field set no field state has, a
// value outside the universe).
@trusted("refinement checker: reads the ring and the seam's pending table") fn xsk_ringmap(x: u64) -> u64 {
    if xsk_can == 6 {
        return xsk_cm;
    }
    let np = 0;
    let c = x;
    while c < D3E_OV && np < 16 fuel 16 {
        xsk_pp[np] = c;
        np = np + 1;
        c = d3e_par[c];
    }
    if c < D3E_OV {
        return XSK_BAD;
    }
    xsk_dec(xsk_cm);
    let j = np;
    while j > 0 fuel 16 {
        j = j - 1;
        let b = xsk_pp[j];
        let off = d3e_off[b];
        let end = wadd(off, d3e_n[b]);
        let i = off;
        while i < end fuel 4096 {
            let kid = xw_kid(i);
            let kind = xw_kind(i) & 255;
            if kid >= XSK_KCAP {
                return XSK_BAD;
            }
            let idx = xsk_kidx[kid];
            if kind == XsKind.Slot {
                if idx < 101 || idx >= 101 + XSK_KMAX {
                    return XSK_BAD;
                }
                let v = xsk_unword(xw_val(i));
                if v >= xsk_nv {
                    return XSK_BAD;
                }
                xsk_dsv[idx - 101] = v;
                i = wadd(i, 1);
            } else {
                if idx == 0 || idx > XSK_AMAX {
                    return XSK_BAD;
                }
                let a = idx - 1;
                let t = 1;
                let gone = 0;
                if kind == XsKind.Del {
                    gone = 1;
                } else if kind == XsKind.ABal {
                    if wadd(i, 3) > end || xw_kid(wadd(i, 1)) != kid || (xw_kind(wadd(i, 1)) & 255) != XsKind.ANonce || xw_kid(wadd(i, 2)) != kid || (xw_kind(wadd(i, 2)) & 255) != XsKind.ACh {
                        return XSK_BAD;
                    }
                    t = 3;
                    xsk_word(bufaddr(xsk_exp), 0);
                    if wadd(i, 3) < end && xw_kid(wadd(i, 3)) == kid && (xw_kind(wadd(i, 3)) & 255) == XsKind.Acc {
                        xsk_cp(bufaddr(xsk_exp), xw_val(wadd(i, 3)));
                        t = 4;
                    }
                    if xsk_zero(xw_val(wadd(i, 2))) == 1 {
                        gone = 1;
                    } else {
                        let non = xsk_unword(xw_val(wadd(i, 1)));
                        let bal = xsk_unword(xw_val(i));
                        let f = 1;
                        let hit = 0;
                        while f <= xsk_nf && f < 4 fuel 3 {
                            if xsk_fnon[f] == non && xsk_fbal[f] == bal && xsk_eq(xw_val(wadd(i, 2)), xsk_chp(f)) == 1 && xsk_eq(bufaddr(xsk_exp), xsk_ccp(f)) == 1 {
                                hit = f;
                            }
                            f = f + 1;
                        }
                        if hit == 0 {
                            return XSK_BAD;
                        }
                        xsk_dst[a] = hit;
                    }
                } else {
                    return XSK_BAD;
                }
                if gone == 1 {
                    xsk_dst[a] = 0;
                    let s = 0;
                    while s < xsk_ns && s < 2 fuel 2 {
                        xsk_dsv[a * xsk_ns + s] = 0;
                        s = s + 1;
                    }
                }
                i = wadd(i, t);
            }
        }
    }
    return xsk_enc();
}

// The seam's slot of reference block i (or the head: D3E_NONE - 1).
@trusted("refinement checker: digests in its own table") fn xsk_slotof(i: u64) -> u64 {
    if i >= XSK_PM {
        return D3E_NONE - 1;
    }
    return d3e_find(xsk_dp(i));
}

// abs(engine) against the reference state (r3known 1: the step's own close
// gave r3's root at the position already).
@trusted("refinement checker: indexes below the scope") fn xsk_abs(ph: u64, r3known: u64) -> u64 {
    xsk_nabs = xsk_nabs + 1;
    // r3 at its position
    if r3known == 0 {
        xsk_closeroot(0, bufaddr(xsk_r));
        xsk_root(xsk_pmap(), bufaddr(xsk_exp));
        if xsk_eq(bufaddr(xsk_r), bufaddr(xsk_exp)) == 0 {
            xsk_fail(ph, bufaddr(xsk_m_r3), xsk_pos);
        }
    }
    // the committed state through the read path, the stager's root
    xsk_dect(xsk_cm);
    let rd = bufaddr(xsk_rd);
    let a = 0;
    while a < xsk_na && a < XSK_AMAX fuel 3 {
        d3_read(xsk_ka[a], rd, 128);
        let f = xsk_tst[a];
        let ex = load64(rd);
        let ok = 1;
        if f == 0 {
            if ex != 0 {
                ok = 0;
            }
        } else {
            if xsk_can == 1 {
                xsk_word(rd + 80, 0);
            }
            xsk_word(bufaddr(xsk_w), xsk_fbal[f]);
            if ex != 1 || load64(rd + 8) != xsk_fnon[f] || xsk_eq(rd + 16, bufaddr(xsk_w)) == 0 || xsk_eq(rd + 48, xsk_chp(f)) == 0 || xsk_eq(rd + 80, xsk_ccp(f)) == 0 {
                ok = 0;
            }
        }
        if ok == 0 {
            xsk_fail(ph, bufaddr(xsk_m_cm), 100 + a);
        }
        a = a + 1;
    }
    let k = 0;
    while k < xsk_na * xsk_ns && k < XSK_KMAX fuel 6 {
        d3_read(xsk_ks[k], rd, 128);
        xsk_word(bufaddr(xsk_w), xsk_tsv[k]);
        if xsk_eq(rd, bufaddr(xsk_w)) == 0 {
            xsk_fail(ph, bufaddr(xsk_m_cm), 200 + k);
        }
        k = k + 1;
    }
    d3_store_root(bufaddr(xsk_r));
    xsk_root(xsk_cm, bufaddr(xsk_exp));
    if xsk_eq(bufaddr(xsk_r), bufaddr(xsk_exp)) == 0 {
        xsk_fail(ph, bufaddr(xsk_m_sr), xsk_cm);
    }
    // the pending blocks: digest, range, parent; nothing else; the position
    let n = 0;
    let i = 0;
    while i < XSK_PM fuel 12 {
        if xsk_bl[i] == 1 {
            n = n + 1;
            let x = d3e_find(xsk_dp(i));
            if x >= D3E_OV || d3e_st[x] != 1 {
                xsk_fail(ph, bufaddr(xsk_m_pend), i);
            }
            if d3_ws_of(xsk_dp(i), bufaddr(xsk_rg)) != 0 || load64(bufaddr(xsk_rg)) != xsk_boff[i] || load64(bufaddr(xsk_rg) + 8) != xsk_bnn[i] {
                xsk_fail(ph, bufaddr(xsk_m_pend), 20 + i);
            }
            let want = D3E_NONE;
            if xsk_bp[i] < XSK_PM {
                want = d3e_find(xsk_dp(xsk_bp[i]));
            }
            if d3e_par[x] != want {
                xsk_fail(ph, bufaddr(xsk_m_pend), 40 + i);
            }
            // its map through the seam's path and the ring
            if xsk_ringmap(x) != xsk_bm[i] {
                xsk_fail(ph, bufaddr(xsk_m_ring), i);
            }
        }
        i = i + 1;
    }
    let m = 0;
    let x2 = 0;
    while x2 < D3E_OV fuel 1040 {
        if d3e_st[x2] == 1 {
            m = m + 1;
        }
        x2 = x2 + 1;
    }
    if m != n {
        xsk_fail(ph, bufaddr(xsk_m_pend), 99);
    }
    if xsk_nopos == 0 && d3e_r3pos != xsk_slotof(xsk_pos) {
        xsk_fail(ph, bufaddr(xsk_m_pos), xsk_pos);
    }
    if d3_xe_stat(10) != xsk_nheld {
        xsk_fail(ph, bufaddr(xsk_m_own), d3_xe_stat(10));
    }
    return 0;
}
var xsk_pp: [u64; 16];

// ---- steps ----

// Between steps, as L: the idle (the stager's view, eviction), the
// watermark published.
@trusted("refinement checker driver") fn xsk_idle() -> u64 {
    d3_xe_idle();
    xs_set_committed(xs_own(45), d3_xe_committed());
    return 0;
}

// An emitted range (xsk_eoff, xsk_en) applied on the position as a new
// block of map post: streamed, closed and rooted (rr_'s root of post),
// registered; the reference takes it (letter o, or XSK_BAD: a block the
// drain made).
@trusted("refinement checker driver") fn xsk_apply_emitted(post: u64, num: u64, s: u64, ph: u64, o: u64) -> u64 {
    xsk_stream(s, ph);
    xsk_closeroot(num, bufaddr(xsk_r));
    xsk_root(post, bufaddr(xsk_exp));
    if xsk_eq(bufaddr(xsk_r), bufaddr(xsk_exp)) == 0 {
        xsk_fail(ph, bufaddr(xsk_m_root), post);
    }
    let i = xsk_alloc();
    if i >= XSK_PM {
        return pf_halt(71);
    }
    xsk_uid = xsk_uid + 1;
    let d = xsk_dp(i);
    store64(d, xsk_uid);
    store64(d + 8, 0x5EA1D3E);
    store64(d + 16, xsk_uid ^ 0xA5A5);
    store64(d + 24, 7);
    let pd = bufaddr(xsk_hdig);
    if xsk_pos < XSK_PM {
        pd = xsk_dp(xsk_pos);
    }
    d3_block_ws(d, pd, xsk_eoff, xsk_en);
    if o == XSK_BAD {
        xsk_bl[i] = 1;
        xsk_bp[i] = xsk_pos;
        xsk_bm[i] = post;
        xsk_bord[i] = xsk_ord;
        xsk_ord = xsk_ord + 1;
        xsk_pos = i;
    } else {
        xsk_ref_do(o);
    }
    xsk_boff[i] = xsk_eoff;
    xsk_bnn[i] = xsk_en;
    xsk_napply = xsk_napply + 1;
    return 0;
}

@trusted("refinement checker driver") fn xsk_split_of(c: u64) -> u64 {
    if xsk_split == 3 {
        return c % 3;
    }
    return xsk_split;
}

// The undo of range [off, off + n) (canary 3: without its first entry).
@trusted("refinement checker driver") fn xsk_undo_range(off: u64, n: u64, ph: u64) -> u64 {
    let o2 = off;
    let n2 = n;
    if xsk_can == 3 && n2 > 0 {
        o2 = wadd(o2, 1);
        n2 = n2 - 1;
    }
    if xc_undo(xs_own(46), o2, n2) != IfRes.Ok {
        xsk_fail(ph, bufaddr(xsk_m_xcu), off);
    }
    return 0;
}

// Letter o (valid here) on the engine and the reference, then abs.
@trusted("refinement checker driver") fn xsk_step(o: u64, ph0: u64) -> u64 {
    xsk_lastop = o;
    xsk_nstep = wadd(xsk_nstep, 1);
    let u = xsk_lU();
    if o < xsk_nsig {
        let ph = XP_APPLY;
        if ph0 != XP_GEN {
            ph = ph0;
        }
        xsk_opdec(o);
        let post = xsk_refapply(xsk_pmap());
        xsk_opdec(o);
        xsk_num = xsk_num + 1;
        xsk_emit(xsk_pmap(), xsk_num, ph);
        xsk_apply_emitted(post, xsk_num, xsk_split_of(o), ph, o);
        xsk_idle();
        return xsk_abs(ph, 1);
    }
    if o < u {
        let c = o - xsk_nsig;
        xsk_opdec(c);
        let post = xsk_refapply(xsk_pmap());
        xsk_opdec(c);
        xsk_num = xsk_num + 1;
        xsk_emit(xsk_pmap(), xsk_num, XP_REJECT);
        if xsk_ak == 3 || xsk_ak == 4 {
            if xsk_pos < XSK_PM {
                xsk_nrejdelp = xsk_nrejdelp + 1;
            } else {
                xsk_nrejdelh = xsk_nrejdelh + 1;
            }
        }
        xsk_stream(xsk_split_of(c), XP_REJECT);
        xsk_closeroot(xsk_num, bufaddr(xsk_r));
        xsk_root(post, bufaddr(xsk_exp));
        if xsk_eq(bufaddr(xsk_r), bufaddr(xsk_exp)) == 0 {
            xsk_fail(XP_REJECT, bufaddr(xsk_m_jroot), post);
        }
        xsk_undo_range(xsk_eoff, xsk_en, XP_REJECT);
        xsk_ref_do(o);
        xsk_nrej = xsk_nrej + 1;
        xsk_idle();
        return xsk_abs(XP_REJECT, 0);
    }
    let ph = ph0;
    if o == u {
        if ph == XP_GEN {
            ph = XP_UNDO;
        }
        let x = xsk_pos;
        if xsk_hasdel(xsk_boff[x], xsk_bnn[x]) == 1 {
            xsk_nundodel = xsk_nundodel + 1;
        }
        xsk_undo_range(xsk_boff[x], xsk_bnn[x], ph);
        xsk_ref_do(o);
        xsk_nundo = xsk_nundo + 1;
    } else if o == u + 1 || o == u + 2 {
        if ph == XP_GEN {
            ph = XP_REDO;
        }
        let y = xsk_child(xsk_pos, o - u - 1);
        if xc_block(xs_own(47), xsk_boff[y], xsk_bnn[y]) != IfRes.Ok {
            xsk_fail(ph, bufaddr(xsk_m_xcb), y);
        }
        xsk_ref_do(o);
        xsk_nredo = xsk_nredo + 1;
    } else if o == u + 3 {
        if ph == XP_GEN {
            ph = XP_COMMIT;
        }
        let y = xsk_pathroot();
        d3_commit(xsk_dp(y));
        xsk_cp(bufaddr(xsk_hdig), xsk_dp(y));
        xsk_ref_do(o);
        xsk_ncommit = xsk_ncommit + 1;
    } else {
        if ph == XP_GEN {
            ph = XP_DROP;
        }
        let y = xsk_child(xsk_pos, 1);
        d3_xe_drop(xsk_dp(y));
        xsk_ref_do(o);
        xsk_ndrop = xsk_ndrop + 1;
    }
    xsk_idle();
    return xsk_abs(ph, 0);
}

// Back to the base map: r3 undone to the head, every pending block dropped,
// a restore block committed when the committed map moved (or force), every
// key handed back, the ring released. Each step checked.
@trusted("refinement checker driver") fn xsk_drain(force: u64) -> u64 {
    let u = xsk_lU();
    while xsk_pos < XSK_PM fuel 16 {
        xsk_step(u, XP_DRAIN);
    }
    while xsk_nchild(XSK_HEAD) > 0 fuel 16 {
        xsk_step(u + 4, XP_DRAIN);
    }
    if xsk_cm != xsk_base || force == 1 {
        xsk_num = xsk_num + 1;
        xsk_emit_diff(xsk_cm, xsk_base, xsk_num, XP_DRAIN);
        xsk_apply_emitted(xsk_base, xsk_num, 0, XP_DRAIN, XSK_BAD);
        xsk_idle();
        xsk_abs(XP_DRAIN, 1);
        xsk_step(u + 3, XP_DRAIN);
        xsk_nrestore = xsk_nrestore + 1;
    }
    // every commit finalized (abs read the stager's root), the watermark
    // published: the keys handed back, the ring released
    xs_set_committed(xs_own(48), d3_xe_committed());
    xsk_release_all();
    if xw_release(xs_own(49), xw_head()) != 0 {
        xsk_fail(XP_DRAIN, bufaddr(xsk_m_rel), xw_head());
    }
    xsk_idle();
    xsk_abs(XP_DRAIN, 0);
    xsk_ndrain = xsk_ndrain + 1;
    return 0;
}

// ---- the store: knobs, datadir ----

var xsd_mark: [u8; 16] = "REFCK_D3XE_X=";
var xsd_exe: [u8; 16] = "/proc/self/exe";
var xsd_shm: [u8; 16] = "/dev/shm";
var xsd_env: [u8; 512];
var xsd_envp: [u8; 128];
var xsd_av: [u8; 256];
var xsd_path: [u8; 4096];
var xsd_wal: [u8; 4096];
var xsd_made: u64;
var xsd_txt: [u8; 256] = "TL_D3_STX=1|TL_D3_R3=1|TL_D3_R3_WARM=0|REFCK_D3XE_X=1|TL_D3_R3_W=|TL_D3E_CAN=|/refck_d3xe_|.v2|/tmp|.wal|refck_d3xe: no store|";

// Segment id of xsd_txt appended at p: the new end.
@trusted("test driver: writes at most 64 bytes at p, inside the caller's buffer") fn xsd_cat(p: u64, id: u64) -> u64 {
    let seg = 0;
    let i = 0;
    let q = p;
    while i < 256 fuel 256 {
        let c = xsd_txt[i];
        if c == 0 {
            break;
        }
        if c == '|' {
            seg = seg + 1;
            if seg > id {
                break;
            }
        } else if seg == id {
            store8(q, c);
            q = q + 1;
        }
        i = i + 1;
    }
    return q;
}

@trusted("test driver: writes at most 20 digits at p") fn xsd_num(p: u64, v: u64) -> u64 {
    let d = 1;
    while d <= v / 10 fuel 20 {
        d = d * 10;
    }
    let q = p;
    let x = v;
    while d > 0 fuel 20 {
        store8(q, '0' + (x / d) % 10);
        q = q + 1;
        d = d / 10;
    }
    return q;
}

// Executes itself again with the store's knobs in the environment (once:
// REFCK_D3XE_X=1 marks the second run): the stager and r3 with W forked
// workers, and for canary 4 the seam's TL_D3E_CAN=4.
@trusted("raw syscall: execve(2) of /proc/self/exe with argv copies (sys_argv) and an envp of NUL-terminated strings in its own buffers, both 0-terminated arrays") fn xsd_env_exec(workers: u64, ecan: u64) -> u64 {
    if d3_env_num(bufaddr(xsd_mark), 13, 0, 0) == 1 {
        return 0;
    }
    let e = bufaddr(xsd_env);
    let ep = bufaddr(xsd_envp);
    let n = 0;
    let id = 0;
    while id < 6 fuel 6 {
        if id < 5 || ecan != 0 {
            store64(ep + 8 * n, e);
            n = n + 1;
            e = xsd_cat(e, id);
            if id == 4 {
                e = xsd_num(e, workers);
            } else if id == 5 {
                e = xsd_num(e, ecan);
            }
            store8(e, 0);
            e = e + 1;
        }
        id = id + 1;
    }
    store64(ep + 8 * n, 0);
    let av = bufaddr(xsd_av);
    let i = 0;
    while i < argc() && i < 30 fuel 30 {
        store64(av + 8 * i, sys_argv(i));
        i = i + 1;
    }
    store64(av + 8 * i, 0);
    syscall6(59, bufaddr(xsd_exe), av, ep, 0, 0, 0);
    exit(3);
    return 0;
}

var xsd_sfs: [u8; 128];

// 1 when /dev/shm has 1 GiB free (statfs(2): f_bsize @8, f_bavail @32):
// a long run's datadir outgrows a small one.
@trusted("raw syscall: statfs(2) of /dev/shm into its own 128-byte xsd_sfs") fn xsd_shm_ok() -> u64 {
    let b = bufaddr(xsd_sfs);
    if syscall6(137, bufaddr(xsd_shm), b, 0, 0, 0, 0) != 0 {
        return 0;
    }
    let bs = load64(b + 8);
    let av = load64(b + 32);
    if bs == 0 || av < 1073741824 / bs {
        return 0;
    }
    return 1;
}

// A fresh empty datadir v2 (slot preimages kept), opened as the node's F
// line: in /dev/shm when it has room, else /tmp.
@trusted("raw syscall: access(2) of /dev/shm; the datadir path built in its own 4096-byte xsd_path") fn xsd_setup() -> u64 {
    let p = bufaddr(xsd_path);
    let q = p;
    if syscall6(21, bufaddr(xsd_shm), 0, 0, 0, 0, 0) == 0 && xsd_shm_ok() == 1 {
        let i = 0;
        while i < 8 fuel 8 {
            store8(q, xsd_shm[i]);
            q = q + 1;
            i = i + 1;
        }
    } else {
        q = xsd_cat(q, 8);
    }
    q = xsd_cat(q, 6);
    q = xsd_num(q, d3_getpid());
    q = xsd_cat(q, 7);
    store8(q, 0);
    let w = bufaddr(xsd_wal);
    let i = 0;
    while i < 4000 && load8(p + i) != 0 fuel 4000 {
        store8(w + i, load8(p + i));
        i = i + 1;
    }
    let we = xsd_cat(w + i, 9);
    store8(we, 0);
    syscall6(87, p, 0, 0, 0, 0, 0);
    syscall6(87, w, 0, 0, 0, 0, 0);
    // a WAL ring of 8 MiB, not v2's 1 GiB
    v2w_config(0, 0, 8388608);
    if v2w_create(p, 1) != 0 {
        xsd_fail();
    }
    v2w_close();
    xsd_made = 1;
    if prestate_load_file(p) != 0 {
        xsd_fail();
    }
    prestate_reset();
    return 0;
}

@trusted("test driver: writes the message into its own 512-byte xsd_env") fn xsd_fail() -> ! {
    let e = xsd_cat(bufaddr(xsd_env), 10);
    store8(e, 0);
    let i = 0;
    while i < 64 && xsd_env[i] != 0 fuel 64 {
        put(xsd_env[i]);
        i = i + 1;
    }
    put(10);
    flush();
    xsk_cleanup();
    exit(3);
    return 0;
}

// The datadir removed.
@trusted("raw syscalls: unlink(2) of the paths in its own buffers") fn xsk_cleanup() -> u64 {
    if xsd_made == 1 {
        syscall6(87, bufaddr(xsd_path), 0, 0, 0, 0, 0);
        syscall6(87, bufaddr(xsd_wal), 0, 0, 0, 0, 0);
    }
    return 0;
}

// ---- setup ----

// The universe (fixed addresses and slots), its field states, xe's key
// table and ring (before the store opens: its stager and r3's workers fork
// there), the seam attached.
@trusted("refinement checker: the universe's fixed tables") fn xsk_setup() -> u64 {
    xsk_rng = 0x9E3779B97F4A7C15;
    let i = 0;
    while i < 64 fuel 64 {
        xsk_addr[i] = xsk_rand() & 255;
        xsk_slot[i] = xsk_rand() & 255;
        i = i + 1;
    }
    st_keccak256(bufaddr(xsk_z), 0, bufaddr(xsk_kempty));
    // field states: 1 (balance 1, nonce 1, no code, no commitment), 2
    // (balance 2, nonce 2, code, commitment c1), 3 (as 1 with commitment c2)
    xsk_fnon[1] = 1;
    xsk_fbal[1] = 1;
    xsk_fnon[2] = 2;
    xsk_fbal[2] = 2;
    xsk_fnon[3] = 1;
    xsk_fbal[3] = 1;
    xsk_cp(xsk_chp(1), bufaddr(xsk_kempty));
    xsk_cp(xsk_chp(3), bufaddr(xsk_kempty));
    i = 0;
    while i < 32 fuel 32 {
        xsk_fch[64 + i] = xsk_rand() & 255;
        i = i + 1;
    }
    xsk_word(xsk_ccp(2), 193);
    xsk_word(xsk_ccp(3), 194);
    xsk_nacc = 1 + xsk_na * (2 * xsk_nf + 2);
    xsk_nslot = 1 + xsk_na * xsk_ns * xsk_nv;
    xsk_nsig = xsk_nacc * xsk_nslot;
    xsk_nops = 2 * xsk_nsig + 5;
    if xs_plan(XSK_KCAP, XSK_WCAP) != 0 || xm_open(XO_POP) != 0 || xs_open(XSK_KCAP, XSK_WCAP) != 0 {
        return 1;
    }
    let o = xs_own(30);
    let a = 0;
    while a < xsk_na && a < XSK_AMAX fuel 3 {
        xsk_ka[a] = xk_intern(o, xsk_ap(a), bufaddr(xsk_z), XsKind.ABal);
        if xsk_ka[a] == 0 || xsk_ka[a] >= XSK_KCAP {
            return 1;
        }
        xsk_kidx[xsk_ka[a]] = 1 + a;
        let s = 0;
        while s < xsk_ns && s < 2 fuel 2 {
            let k = a * xsk_ns + s;
            xsk_ks[k] = xk_intern(o, xsk_ap(a), xsk_spp(s), XsKind.Slot);
            if xsk_ks[k] == 0 || xsk_ks[k] >= XSK_KCAP {
                return 1;
            }
            xsk_kidx[xsk_ks[k]] = 101 + k;
            s = s + 1;
        }
        a = a + 1;
    }
    xk_hseal(o);
    d3_xe_attach();
    i = 0;
    while i < XSK_PM fuel 12 {
        xsk_bl[i] = 0;
        xsk_bp[i] = XSK_HEAD;
        i = i + 1;
    }
    xsk_pos = XSK_HEAD;
    return 0;
}

// The base map's code (BASE 1: account 0 in f1 with slot 0 = 1, account 1
// in f2 or the last state with its slot 0 = 2 or 1).
@trusted("refinement checker: the universe's fixed tables") fn xsk_mkbase(sel: u64) -> u64 {
    xsk_dec(0);
    if sel == 1 {
        xsk_dst[0] = 1;
        if xsk_nv > 1 {
            xsk_dsv[0] = 1;
        }
        if xsk_na > 1 {
            let f = 2;
            if xsk_nf < 2 {
                f = xsk_nf;
            }
            xsk_dst[1] = f;
            if xsk_nv > 2 {
                xsk_dsv[xsk_ns] = 2;
            } else if xsk_nv > 1 {
                xsk_dsv[xsk_ns] = 1;
            }
        }
    }
    return xsk_enc();
}

// ---- the search ----

// The next sequence after bumping position p: 1 when none is left.
@trusted("refinement checker: positions below xsk_d") fn xsk_bump(p0: u64) -> u64 {
    let p = p0;
    let j = p + 1;
    while j < xsk_d && j < XSK_DMAX fuel 8 {
        xsk_seq[j] = 0;
        j = j + 1;
    }
    xsk_seq[p] = xsk_seq[p] + 1;
    while xsk_seq[p] >= xsk_nops fuel 8 {
        xsk_seq[p] = 0;
        if p == 0 {
            return 1;
        }
        p = p - 1;
        xsk_seq[p] = xsk_seq[p] + 1;
    }
    return 0;
}

// Every sequence of D letters whose every prefix is valid, replayed from
// the base map with every step checked, the engine drained after.
@trusted("refinement checker: depth below XSK_DMAX") fn xsk_exhaust(depth: u64) -> u64 {
    xsk_d = depth;
    let j = 0;
    while j < XSK_DMAX fuel 8 {
        xsk_seq[j] = 0;
        j = j + 1;
    }
    let it = 0;
    while it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        // the reference alone first: the first letter that does not apply
        xsk_save();
        let k = 0;
        while k < depth && k < XSK_DMAX fuel 8 {
            if xsk_ref(xsk_seq[k]) == XSK_BAD {
                break;
            }
            xsk_ref_do(xsk_seq[k]);
            k = k + 1;
        }
        xsk_restore();
        if k < depth {
            if xsk_bump(k) == 1 {
                break;
            }
            continue;
        }
        xsk_dn = 0;
        k = 0;
        while k < depth && k < XSK_DMAX fuel 8 {
            xsk_dn = k + 1;
            xsk_step(xsk_seq[k], XP_GEN);
            k = k + 1;
        }
        xsk_nseq = xsk_nseq + 1;
        xsk_drain((xsk_nseq & 63) == 0);
        if xsk_bump(depth - 1) == 1 {
            break;
        }
    }
    return 0;
}

// Random letters (tested): A and J of random contents most often; drained
// every 64 steps.
@trusted("refinement checker driver") fn xsk_walk_run(steps: u64) -> u64 {
    xsk_walk = 1;
    let u = xsk_lU();
    let i = 0;
    while i < steps && i < 100000000 fuel 100000000 {
        let t = 0;
        while t < 64 fuel 64 {
            let x = xsk_below(16);
            let o = 0;
            if x < 5 {
                o = u + x;
            } else if x < 8 {
                o = xsk_nsig + xsk_below(xsk_nsig);
            } else {
                o = xsk_below(xsk_nsig);
            }
            if xsk_ref(o) != XSK_BAD {
                xsk_step(o, XP_GEN);
                break;
            }
            t = t + 1;
        }
        i = i + 1;
        if i % 64 == 0 {
            xsk_drain((i / 64) % 4 == 0);
        }
    }
    xsk_drain(1);
    return 0;
}

// Letter o, when it applies (families).
@trusted("refinement checker driver") fn xsk_do(o: u64) -> u64 {
    xsk_lastop = o;
    if xsk_ref(o) == XSK_BAD {
        return 1;
    }
    xsk_step(o, XP_GEN);
    return 0;
}

var xsk_gap: [u64; 12];

// Families: (1) k blocks applied, undone, re-applied, undone (k <= 8),
// destroys among them; (2) k pending blocks writing account 0's slots,
// then rejected blocks destroying account 0 on the tip (the rebuild walks
// the k blocks), a block on the tip, the path committed; (3) siblings: a
// block, undone, another, undone, a third, the first re-applied and
// committed (the others dropped by the commit); (4) a slot of account 0
// written again g blocks (and closes) later, every block committed, for g
// around r3's 8-bit close number, up to GAPMAX.
@trusted("refinement checker driver") fn xsk_fam(gapmax: u64) -> u64 {
    xsk_walk = 1;
    let u = xsk_lU();
    let k = 1;
    while k <= 8 fuel 8 {
        let j = 0;
        while j < k fuel 8 {
            let kind = 1;
            if j % 3 == 1 {
                kind = 3;
            }
            xsk_do(xsk_opidx(kind, 0, 1 + j % xsk_nf, j % xsk_ns, 1 + j % (xsk_nv - 1)));
            j = j + 1;
        }
        j = 0;
        while j < k fuel 8 {
            xsk_do(u);
            j = j + 1;
        }
        j = 0;
        while j < k fuel 8 {
            xsk_do(u + 1);
            j = j + 1;
        }
        j = 0;
        while j < k fuel 8 {
            xsk_do(u);
            j = j + 1;
        }
        xsk_drain(0);
        k = k + 1;
    }
    k = 1;
    while k <= 6 fuel 6 {
        let j = 0;
        while j < k fuel 6 {
            xsk_do(xsk_opidx(1, 0, 1 + j % xsk_nf, j % xsk_ns, 1 + j % (xsk_nv - 1)));
            j = j + 1;
        }
        xsk_do(xsk_nsig + xsk_opidx(4, 0, 0, XSK_BAD, 0));
        xsk_do(xsk_nsig + xsk_opidx(3, 0, 1, XSK_BAD, 0));
        xsk_do(xsk_opidx(0, 0, 0, 0, 1));
        j = 0;
        while j <= k fuel 7 {
            xsk_do(u + 3);
            j = j + 1;
        }
        xsk_drain(0);
        k = k + 1;
    }
    xsk_do(xsk_opidx(1, 0, 1, 0, 1));
    xsk_do(u);
    xsk_do(xsk_opidx(3, 0, xsk_nf, XSK_BAD, 0));
    xsk_do(u);
    xsk_do(xsk_opidx(4, 0, 0, XSK_BAD, 0));
    xsk_do(u);
    xsk_do(u + 1);
    xsk_do(u + 3);
    xsk_drain(0);
    xsk_gap[0] = 1;
    xsk_gap[1] = 2;
    xsk_gap[2] = 3;
    xsk_gap[3] = 127;
    xsk_gap[4] = 128;
    xsk_gap[5] = 254;
    xsk_gap[6] = 255;
    xsk_gap[7] = 256;
    xsk_gap[8] = 257;
    xsk_gap[9] = 511;
    xsk_gap[10] = 512;
    xsk_gap[11] = 513;
    let gi = 0;
    while gi < 12 fuel 12 {
        let g = xsk_gap[gi];
        if g <= gapmax {
            xsk_do(xsk_opidx(1, 0, 1, 0, 1 + gi % (xsk_nv - 1)));
            xsk_do(u + 3);
            let j = 1;
            while j < g && j < 1024 fuel 1024 {
                xsk_do(xsk_opidx(0, 0, 0, xsk_ns * (xsk_na - 1), 1 + j % (xsk_nv - 1)));
                xsk_do(u + 3);
                j = j + 1;
            }
            xsk_do(xsk_opidx(0, 0, 0, 0, xsk_nv - 1 - gi % (xsk_nv - 1)));
            xsk_do(u + 3);
            xsk_drain(1);
        }
        gi = gi + 1;
    }
    return 0;
}

// Mode 4, an open finding: the seam tells pending blocks apart by their
// range's first ring index (d3e_of_range), so a block with an empty range
// shares it with the next block made anywhere before the ring moves. Here
// block B writes account 0's slot, E (empty) goes on B, both are undone,
// N goes on the head at E's index and is undone: the undo takes E for N
// and leaves d3e_r3pos at E's parent B while r3 stands on the head; a
// rejected block on the head that destroys account 0 is then rebuilt at B
// (B's slot) and r3's root is wrong. With NOPOS 1 abs leaves d3e_r3pos out,
// so the rejection is that root.
@trusted("refinement checker driver") fn xsk_empty_finding() -> u64 {
    xsk_walk = 1;
    let u = xsk_lU();
    xsk_do(xsk_opidx(0, 0, 0, 0, 0));
    xsk_do(0);
    xsk_do(u);
    xsk_do(u);
    xsk_do(xsk_opidx(1, 1, 1, XSK_BAD, 0));
    xsk_do(u);
    xsk_do(xsk_nsig + xsk_opidx(4, 0, 0, XSK_BAD, 0));
    xsk_drain(1);
    return 0;
}

@trusted("refinement checker driver") fn xsk_argn(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = sys_argv_raw(i);
    if n == 0 || n > 20 {
        return d;
    }
    let v = 0;
    let j = 0;
    while j < n fuel 20 {
        let c = load8(bufaddr(sys_arg) + j);
        if c < '0' || c > '9' {
            return d;
        }
        v = v * 10 + (c - '0');
        j = j + 1;
    }
    return v;
}

@trusted("refinement checker driver") fn xsk_say(c1: u64, c2: u64, v: u64) -> u64 {
    put(' ');
    put(c1);
    if c2 != 0 {
        put(c2);
    }
    put('=');
    put_num(v);
    return 0;
}

fn main() -> u64 {
    let mode = xsk_argn(1, 0);
    let depth = 2;
    let workers = 1;
    let steps = 0;
    let seed = 1;
    let gapmax = 3;
    xsk_split = 3;
    xsk_na = 2;
    xsk_ns = 1;
    xsk_nv = 2;
    xsk_nf = 2;
    let base = 0;
    if mode == 0 {
        depth = xsk_argn(2, 2);
        workers = xsk_argn(3, 1);
        xsk_can = xsk_argn(4, 0);
        xsk_split = xsk_argn(5, 3);
        xsk_na = xsk_argn(6, 2);
        xsk_ns = xsk_argn(7, 1);
        xsk_nv = xsk_argn(8, 2);
        xsk_nf = xsk_argn(9, 2);
        base = xsk_argn(10, 0);
        xsk_empty = xsk_argn(11, 0);
    } else if mode == 1 {
        seed = xsk_argn(2, 1);
        workers = xsk_argn(3, 1);
        xsk_can = xsk_argn(4, 0);
        steps = xsk_argn(5, 1000);
        xsk_na = xsk_argn(6, 2);
        xsk_ns = xsk_argn(7, 2);
        xsk_nv = xsk_argn(8, 3);
        xsk_nf = xsk_argn(9, 3);
        base = xsk_argn(10, 1);
    } else if mode == 4 {
        workers = xsk_argn(2, 1);
        xsk_nopos = xsk_argn(3, 0);
        xsk_empty = 1;
        base = 1;
    } else {
        workers = xsk_argn(2, 1);
        xsk_can = xsk_argn(3, 0);
        gapmax = xsk_argn(4, 3);
        xsk_ns = 2;
        xsk_nv = 3;
        xsk_nf = 3;
        base = 1;
    }
    if depth < 1 || depth > XSK_DMAX || workers < 1 || workers > 4 || xsk_na < 1 || xsk_na > XSK_AMAX || xsk_ns < 1 || xsk_ns > 2 || xsk_nv < 2 || xsk_nv > 4 || xsk_nf < 1 || xsk_nf > 3 || xsk_split > 4 || base > 1 {
        return pf_halt(2);
    }
    let ecan = 0;
    if xsk_can == 4 {
        ecan = 4;
    }
    xsd_env_exec(workers, ecan);
    if xsk_setup() != 0 {
        return pf_halt(2);
    }
    xsd_setup();
    xsk_dec(0);
    xsk_cm = 0;
    d3_xe_head(bufaddr(xsk_hdig), 0);
    xs_set_committed(xs_own(31), 0);
    xsk_base = xsk_mkbase(base);
    xsk_drain(1);
    if mode == 0 {
        xsk_exhaust(depth);
    } else if mode == 1 {
        xsk_rng = wadd(wmul(seed, 2654435761), 12345);
        xsk_walk_run(steps);
    } else if mode == 4 {
        xsk_empty_finding();
    } else {
        xsk_fam(gapmax);
    }
    xsk_drain(1);
    let rb = d3_xe_stat(9);
    let wp = d3_xe_stat(8);
    xsk_cleanup();
    xsk_puts(bufaddr(xsk_m_ok));
    put_num(mode);
    xsk_say('D', 0, depth);
    xsk_say('U', 0, xsk_nops);
    xsk_say('s', 'q', xsk_nseq);
    xsk_say('s', 't', xsk_nstep);
    xsk_say('m', 'p', xsk_nstates);
    xsk_say('a', 'p', xsk_napply);
    xsk_say('r', 'j', xsk_nrej);
    xsk_say('j', 'p', xsk_nrejdelp);
    xsk_say('j', 'h', xsk_nrejdelh);
    xsk_say('u', 'n', xsk_nundo);
    xsk_say('u', 'd', xsk_nundodel);
    xsk_say('r', 'e', xsk_nredo);
    xsk_say('c', 'm', xsk_ncommit);
    xsk_say('d', 'r', xsk_ndrop);
    xsk_say('d', 'n', xsk_ndrain);
    xsk_say('r', 's', xsk_nrestore);
    xsk_say('n', 'a', xsk_nnoacc);
    xsk_say('r', 'b', rb);
    xsk_say('w', 'p', wp);
    xsk_say('f', 'l', xsk_nfill);
    xsk_say('r', 'l', xsk_nrel);
    xsk_say('a', 'b', xsk_nabs);
    put(10);
    flush();
    // coverage: an exhaustive run of depth 2 or more meets rejected blocks
    // that destroy on a pending parent and rebuilds; a family run and a walk
    // meet them too
    if mode == 4 {
        return 0;
    }
    if (mode != 0 || depth >= 2) && (xsk_nrejdelp == 0 || rb == 0 || xsk_ncommit == 0 || xsk_nundo == 0) {
        return 3;
    }
    if (mode != 0 || depth >= 3) && xsk_nredo == 0 {
        return 3;
    }
    return 0;
}
@kinds("a test or tool driver: compares its XP_ kinds as numbers");
