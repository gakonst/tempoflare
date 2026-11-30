// refck_xecold.tl: a bounded refinement checker for xe's cold tier over the
// node's in-memory store (src-tl/xe/xe_cold_mem.tl: xc_fill, xc_block,
// xc_undo, xc_put) and for r3 fed the same write-set ranges
// (src-tl/xe/xe_r3.tl: xr3_block, xr3_part), against a reference state
// machine that applies a block's semantic writes (docs/engine/state_iface.md
// section 3) to an abstract map, rooted from scratch by refck_root.tl (rr_).
//
// The engine's state: store/state.tl's tables and tries, xe's key table
// (src-tl/xe/xe_st.tl), the write-set ring with its old values (the undo
// log) for every pending range, and r3's tries. The reference state: a
// small map (each account absent or one of NF field states, each slot one
// of NV values) plus the stack of pending blocks (each block's map before
// it) and the stack of undone blocks a fork switch may re-apply.
//
// abs(engine) = for every key of the universe, the value read back through
// the cold tier's own read path (xc_fill of every account field ABAL,
// ANONCE, ACH, ACC and every slot, and bk_state_exists), the store's root
// (state_root) and r3's root (r3_root of its last close); the pending
// ranges' undo logs are part of the state and are checked through the steps
// that read them (xc_undo against the pre-block map, then xc_block of the
// undone range against the post-block map).
//
// Block steps (each checked right after: abs == the reference's map and
// both roots == rr_'s root of the map; every xc_fill the emitter makes is a
// read checked against the map before the block):
//   apply b: L emits b's range (DEL first, then the account group ABAL,
//            ANONCE, ACH, then ACC whenever the commitment is nonzero or
//            changes, then the slot write; old values from xc_fill), r3
//            takes it (a prefix cut at a record boundary the op picks as
//            an xr3_part piece when the range follows the last one r3
//            took, the rest by xr3_block; r3_close, r3_root) and the cold
//            tier applies it (xc_block)
//   U:       a fork switch undoes the newest pending range (xc_undo); a
//            range with a DEL must be refused (IfRes.Invalid) and the state
//            must not change; r3 takes the reverse diff as a block
//   Re:      the newest undone range applied again (xc_block of a copy at
//            the ring's head, and xr3_block of the same copy)
// A pending block older than the window P commits (its range released).
//
// Modes:
//   refck_xecold 0 D CANARY [NA NS NV NF]   exhaustive: every sequence of
//                 at most D steps from genesis over the whole alphabet
//                 (every block content x U x Re), each one checked; the DFS
//                 backtracks the store through its journal (state_checkpoint
//                 / state_revert: one store block holds the whole search),
//                 the ring by putting the node's pending and undone ranges
//                 back at its head, and r3 by a reverse-diff block (checked
//                 too)
//   refck_xecold 1 SEED CANARY [STEPS R P]  random walk (tested): each step
//                 its own store block (st_begin_any .. st_commit_one), r3
//                 with R workers (0: inline), window P
//   refck_xecold 2 R CANARY                 schedule families: a key written
//                 again 1..513 closes later (r3's 8-bit close number in a
//                 leaf's header comes round at 256), and k blocks applied,
//                 undone, re-applied and undone again for k up to 8
//
// CANARY (each must be rejected): 1 xc_block skips a range's last entry; 2
// xc_undo skips a range's first entry; 3 abs reads every commitment as
// zero; 4 L drops the ACC of a removing group (only an undo shows it); 5 r3
// is posted a range without its last entry; 6 L drops the ACC of a group
// whose nonzero commitment did not change (the old "ACC only when changed"
// rule: r3 then takes commitment zero).
//
// A rejection prints one line:
//   refck_xecold: REJECT phase=P what=W key=K step=N path=OPS
// and exits 1. Success prints the counts and exits 0; a run whose
// coverage misses a case it must cover exits 3.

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

const RK_AMAX = 3;
const RK_KMAX = 6;
const RK_DMAX = 8;
const RK_PM = 16;
const RK_POOL = 65536;
const RK_GMAX = 8192;
const RK_CODES = 262144;
const RK_BAD = 18446744073709551615;
const RK_KCAP = 1024;
const RK_WCAP = 4096;

// phases
const PH_GEN = 0;
const PH_APPLY = 1;
const PH_UNDO = 2;
const PH_REDO = 3;
const PH_REFUSE = 4;
const PH_BACK = 5;

var rk_na: u64;
var rk_ns: u64;
var rk_nv: u64;
var rk_nf: u64;
var rk_P: u64;
var rk_can: u64;
var rk_nacc: u64;      // account actions
var rk_nslot: u64;     // slot actions
var rk_nsig: u64;      // block contents
var rk_nops: u64;      // + U, Re

var rk_rng: [u8; 8];
var rk_addr: [u8; 64];
var rk_slot: [u8; 64];
var rk_ka: [u64; 3];
var rk_ks: [u64; 6];
var rk_fnon: [u64; 4];
var rk_fbal: [u64; 4];
var rk_fch: [u8; 128];
var rk_fcc: [u8; 128];
var rk_z: [u8; 32];
var rk_w: [u8; 32];
var rk_old: [u8; 32];
var rk_got: [u8; 32];
var rk_exp: [u8; 32];
var rk_r3r: [u8; 32];
var rk_sr: [u8; 32];
var rk_bal: [u8; 32];
var rk_ch: [u8; 32];

// the reference's root of each map (by its code), from scratch, once
var rk_rc: [u8; 8388608];
var rk_rcv: [u64; 262144];
var rk_nstates: u64;

// decoded maps: the current (d) and a second (t)
var rk_dst: [u64; 3];
var rk_dsv: [u64; 6];
var rk_tst: [u64; 3];
var rk_tsv: [u64; 6];

// a decoded op
var rk_ak: u64;        // 0 none, 1 group, 2 removing group, 3 DEL + group, 4 DEL + removing group
var rk_aa: u64;
var rk_af: u64;
var rk_sk: u64;        // slot key, RK_BAD: none
var rk_sv: u64;

// the engine side
var rk_code: u64;      // the reference's map
var rk_bn: u64;        // r3's next close
var rk_pend: [u64; 16];
var rk_np: u64;
var rk_redo: [u64; 16];
var rk_nr: u64;

// ranges: entries in the pool, then per range its start, count, ring
// offset, the map before and after, a DEL in it, undoable
var rk_pkk: [u64; 65536];
var rk_pv: [u8; 2097152];
var rk_po: [u8; 2097152];
var rk_pn: u64;
var rk_gs: [u64; 8192];
var rk_gc: [u64; 8192];
var rk_goff: [u64; 8192];
var rk_gpre: [u64; 8192];
var rk_gpost: [u64; 8192];
var rk_gdel: [u64; 8192];
var rk_gund: [u64; 8192];
@capacity(RK_GMAX, trusted) var rk_gn: u64;
// walk mode's pool compaction scratch
var rk_tkk: [u64; 65536];
var rk_tv: [u8; 2097152];
var rk_to: [u8; 2097152];

// the search's frames
var rk_fc: [u64; 8];
var rk_fcp: [u64; 8];
var rk_fpn: [u64; 8];
var rk_fgn: [u64; 8];
var rk_fp: [u64; 128];
var rk_fnp: [u64; 8];
var rk_fr: [u64; 128];
var rk_fnr: [u64; 8];
var rk_fop: [u64; 8];
var rk_d: u64;
var rk_walk: u64;
var rk_lastop: u64;

// counts
var rk_nstep: u64;
var rk_napply: u64;
var rk_nundo: u64;
var rk_nredo: u64;
var rk_nref: u64;
var rk_nrefdirty: u64;
var rk_nback: u64;
var rk_naccrm: u64;    // ranges with an ACC after a removing group
var rk_ndel: u64;      // ranges with a DEL then writes of the same owner
var rk_ncommit: u64;
var rk_nr3: u64;
var rk_nparts: u64;
var rk_r3end: u64;       // where the last range r3 took ends      // apply ranges posted to r3 in two pieces

var rk_m_head: [u8; 32] = "refck_xecold: REJECT phase=";
var rk_m_ph: [u8; 48] = "gen apply undo redo refuse backtrack ";
var rk_m_fill: [u8; 16] = "fill";
var rk_m_exists: [u8; 16] = "abs.exists";
var rk_m_field: [u8; 16] = "abs.account";
var rk_m_slotv: [u8; 16] = "abs.slot";
var rk_m_root: [u8; 16] = "root";
var rk_m_r3: [u8; 16] = "r3root";
var rk_m_r3e: [u8; 16] = "r3error";
var rk_m_xr3: [u8; 16] = "xr3_block";
var rk_m_xr3p: [u8; 16] = "xr3_part";
var rk_m_xcb: [u8; 16] = "xc_block";
var rk_m_xcu: [u8; 16] = "xc_undo";
var rk_m_ref: [u8; 32] = "refuse.accepted";
var rk_m_part: [u8; 32] = "refuse.partial";
var rk_m_ring: [u8; 16] = "ring";
var rk_m_jr: [u8; 16] = "journal";
var rk_m_rel: [u8; 16] = "release";

@span(addr20, 20) fn bk_state_exists(addr20: u64) -> u64 {
    let a = st_aget(addr20);
    if a == 0 {
        return 0;
    }
    return load64(st_ar(a) + ST_A_EXISTS);
}

@trusted("refinement checker: prints the NUL-terminated message at p (at most 64 bytes)") fn rk_puts(p: u64) -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        let c = load8(p + i);
        if c == 0 {
            break;
        }
        mv_put(c);
        i = i + 1;
    }
    return 0;
}

@trusted("refinement checker: the phase's word out of rk_m_ph") fn rk_phase(ph: u64) -> u64 {
    let p = bufaddr(rk_m_ph);
    let k = 0;
    let i = 0;
    while i < 48 fuel 48 {
        let c = load8(p + i);
        if c == 0 {
            break;
        }
        if c == ' ' {
            k = k + 1;
        } else if k == ph {
            mv_put(c);
        }
        i = i + 1;
    }
    return 0;
}

@trusted("refinement checker: reads the frames' ops up to rk_d") fn rk_fail(ph: u64, what: u64, key: u64) -> ! {
    rk_puts(bufaddr(rk_m_head));
    rk_phase(ph);
    mv_put(' '); mv_put('w'); mv_put('h'); mv_put('a'); mv_put('t'); mv_put('=');
    rk_puts(what);
    mv_put(' '); mv_put('k'); mv_put('e'); mv_put('y'); mv_put('=');
    mv_num(key);
    mv_put(' '); mv_put('s'); mv_put('t'); mv_put('e'); mv_put('p'); mv_put('=');
    mv_num(rk_nstep);
    mv_put(' '); mv_put('p'); mv_put('a'); mv_put('t'); mv_put('h'); mv_put('=');
    if rk_walk == 1 {
        mv_put('w'); mv_put('a'); mv_put('l'); mv_put('k'); mv_put(':');
        mv_num(rk_lastop);
    } else {
        let i = 0;
        while i <= rk_d && i < RK_DMAX fuel 8 {
            if i > 0 {
                mv_put(',');
            }
            mv_num(rk_fop[i]);
            i = i + 1;
        }
    }
    mv_put(10);
    mv_flush();
    exit(1);
    return 0;
}

@trusted("refinement checker: 32-byte compare of its own buffers") fn rk_eq(a: u64, b: u64) -> u64 {
    if load64(a) == load64(b) && load64(a + 8) == load64(b + 8) && load64(a + 16) == load64(b + 16) && load64(a + 24) == load64(b + 24) {
        return 1;
    }
    return 0;
}

@trusted("refinement checker: 32-byte zero test") fn rk_zero(a: u64) -> u64 {
    if (load64(a) | load64(a + 8) | load64(a + 16) | load64(a + 24)) == 0 {
        return 1;
    }
    return 0;
}

// ---- the reference: maps as codes ----

@trusted("refinement checker: a < RK_AMAX, k < RK_KMAX") fn rk_dec(c: u64) -> u64 {
    let a = 0;
    while a < RK_AMAX fuel 3 {
        rk_dst[a] = (c >> (2 * a)) & 3;
        a = a + 1;
    }
    let k = 0;
    while k < RK_KMAX fuel 6 {
        rk_dsv[k] = (c >> (6 + 2 * k)) & 3;
        k = k + 1;
    }
    return 0;
}

@trusted("refinement checker: a < RK_AMAX, k < RK_KMAX") fn rk_dect(c: u64) -> u64 {
    let a = 0;
    while a < RK_AMAX fuel 3 {
        rk_tst[a] = (c >> (2 * a)) & 3;
        a = a + 1;
    }
    let k = 0;
    while k < RK_KMAX fuel 6 {
        rk_tsv[k] = (c >> (6 + 2 * k)) & 3;
        k = k + 1;
    }
    return 0;
}

@trusted("refinement checker: a < RK_AMAX, k < RK_KMAX") fn rk_enc() -> u64 {
    let c = 0;
    let a = 0;
    while a < RK_AMAX fuel 3 {
        c = c | ((rk_dst[a] & 3) << (2 * a));
        a = a + 1;
    }
    let k = 0;
    while k < RK_KMAX fuel 6 {
        c = c | ((rk_dsv[k] & 3) << (6 + 2 * k));
        k = k + 1;
    }
    return c;
}

@trusted("refinement checker: a < RK_AMAX") fn rk_ap(a: u64) -> u64 { return bufaddr(rk_addr) + 20 * a; }
@trusted("refinement checker: s < 2") fn rk_spp(s: u64) -> u64 { return bufaddr(rk_slot) + 32 * s; }
@trusted("refinement checker: f < 4") fn rk_chp(f: u64) -> u64 { return bufaddr(rk_fch) + 32 * f; }
@trusted("refinement checker: f < 4") fn rk_ccp(f: u64) -> u64 { return bufaddr(rk_fcc) + 32 * f; }

// Field kind of field state f (0: absent, every field zero) into out.
@trusted("refinement checker: f < 4, out 32 bytes") fn rk_fexp(f: u64, kind: u64, out: u64) -> u64 {
    if f == 0 {
        return xs_zero32(out);
    }
    if kind == XsKind.ABal {
        return xc_word(out, rk_fbal[f]);
    }
    if kind == XsKind.ANonce {
        return xc_word(out, rk_fnon[f]);
    }
    if kind == XsKind.ACh {
        return xs_cp32(out, rk_chp(f));
    }
    if kind == XsKind.Acc {
        return xs_cp32(out, rk_ccp(f));
    }
    return xs_zero32(out);
}

// rr_'s root of map c (from scratch, once per map).
@trusted("refinement checker: c < RK_CODES, out 32 bytes") fn rk_root(c: u64, out: u64) -> u64 {
    if c >= RK_CODES {
        return pf_halt(70);
    }
    let p = bufaddr(rk_rc) + 32 * c;
    if rk_rcv[c] == 1 {
        return xs_cp32(out, p);
    }
    rk_dec(c);
    rr_reset();
    let a = 0;
    while a < rk_na && a < RK_AMAX fuel 3 {
        let f = rk_dst[a];
        if f != 0 {
            xc_word(bufaddr(rk_bal), rk_fbal[f]);
            rr_account(rk_ap(a), rk_fnon[f], bufaddr(rk_bal), rk_chp(f), rk_ccp(f));
            let s = 0;
            while s < rk_ns && s < 2 fuel 2 {
                let v = rk_dsv[a * rk_ns + s];
                if v != 0 {
                    xc_word(bufaddr(rk_w), v);
                    rr_slot(rk_ap(a), rk_spp(s), bufaddr(rk_w));
                }
                s = s + 1;
            }
        }
        a = a + 1;
    }
    rr_root(p);
    rk_rcv[c] = 1;
    rk_nstates = rk_nstates + 1;
    return xs_cp32(out, p);
}

// Op o decoded into rk_ak, rk_aa, rk_af, rk_sk, rk_sv.
@trusted("refinement checker: o < rk_nsig") fn rk_opdec(o: u64) -> u64 {
    let ac = o / rk_nslot;
    let sc = o % rk_nslot;
    rk_ak = 0;
    rk_aa = 0;
    rk_af = 0;
    if ac != 0 {
        let x = ac - 1;
        let w = 2 * rk_nf + 2;
        rk_aa = x / w;
        let y = x % w;
        if y < rk_nf {
            rk_ak = 1;
            rk_af = y + 1;
        } else if y == rk_nf {
            rk_ak = 2;
        } else if y < 2 * rk_nf + 1 {
            rk_ak = 3;
            rk_af = y - rk_nf;
        } else {
            rk_ak = 4;
        }
    }
    rk_sk = RK_BAD;
    rk_sv = 0;
    if sc != 0 {
        rk_sk = (sc - 1) / rk_nv;
        rk_sv = (sc - 1) % rk_nv;
    }
    return 0;
}

// The op index of (account action, account, field state, slot key, value);
// k RK_BAD: no slot write.
@trusted("refinement checker driver") fn rk_opidx(ak: u64, a: u64, f: u64, k: u64, v: u64) -> u64 {
    let ac = 0;
    let w = wadd(wmul(2, rk_nf), 2);
    if ak == 1 {
        ac = wadd(wadd(1, wmul(a, w)), wsub(f, 1));
    } else if ak == 2 {
        ac = wadd(wadd(1, wmul(a, w)), rk_nf);
    } else if ak == 3 {
        ac = wadd(wadd(1, wmul(a, w)), wadd(rk_nf, f));
    } else if ak == 4 {
        ac = wadd(wadd(1, wmul(a, w)), wadd(wmul(2, rk_nf), 1));
    }
    let sc = 0;
    if k != RK_BAD {
        sc = wadd(wadd(1, wmul(k, rk_nv)), v);
    }
    return wadd(wmul(ac, rk_nslot), sc);
}

// 1 when account a has a nonzero slot in the decoded map.
@trusted("refinement checker: a < RK_AMAX") fn rk_hasst(a: u64) -> u64 {
    let s = 0;
    while s < rk_ns && s < 2 fuel 2 {
        if rk_dsv[a * rk_ns + s] != 0 {
            return 1;
        }
        s = s + 1;
    }
    return 0;
}

// The reference step: block content o on map c (rk_opdec(o) done): the
// new map, or RK_BAD when the block breaks the emitter's contract (a slot
// write to an account the block leaves absent).
@trusted("refinement checker: indexes below the scope") fn rk_refapply(c: u64) -> u64 {
    rk_dec(c);
    if rk_ak != 0 {
        let a = rk_aa;
        if rk_ak == 2 || rk_ak == 3 || rk_ak == 4 {
            let s = 0;
            while s < rk_ns && s < 2 fuel 2 {
                rk_dsv[a * rk_ns + s] = 0;
                s = s + 1;
            }
        }
        if rk_ak == 1 || rk_ak == 3 {
            rk_dst[a] = rk_af;
        } else {
            rk_dst[a] = 0;
        }
    }
    if rk_sk != RK_BAD {
        let a = rk_sk / rk_ns;
        if rk_dst[a] == 0 {
            return RK_BAD;
        }
        rk_dsv[rk_sk] = rk_sv;
    }
    return rk_enc();
}

// ---- the engine: abs, checked ----

// xc_fill of (kid, kind), checked against field state f's word (account)
// or slot value v; the old value lands in rk_old. 1 when it differs.
@trusted("refinement checker: xc_fill into its own buffers") fn rk_fill(kid: u64, kind: u64, f: u64, v: u64, ph: u64, key: u64, quiet: u64) -> u64 {
    let o = xs_own(20);
    let r = xc_fill(o, kid, XsKind(kind), bufaddr(rk_old));
    if kind == XsKind.Slot {
        xc_word(bufaddr(rk_exp), v);
    } else {
        rk_fexp(f, kind, bufaddr(rk_exp));
    }
    let got = bufaddr(rk_old);
    if rk_can == 3 && kind == XsKind.Acc {
        // canary 3: an abstraction that reads every commitment as zero
        xs_zero32(bufaddr(rk_got));
        got = bufaddr(rk_got);
    }
    if r != IfRes.Ok || rk_eq(got, bufaddr(rk_exp)) == 0 {
        if quiet == 0 {
            rk_fail(ph, bufaddr(rk_m_fill), key);
        }
        return 1;
    }
    return 0;
}

// abs(engine) against map c: every account's existence and fields, every
// slot, the store's root. The mismatches (quiet 1), else the first one
// rejects.
@trusted("refinement checker: indexes below the scope") fn xck_abs(c: u64, ph: u64, quiet: u64) -> u64 {
    rk_dec(c);
    let bad = 0;
    let a = 0;
    while a < rk_na && a < RK_AMAX fuel 3 {
        let f = rk_dst[a];
        let ex = 0;
        if f != 0 {
            ex = 1;
        }
        if bk_state_exists(rk_ap(a)) != ex {
            if quiet == 0 {
                rk_fail(ph, bufaddr(rk_m_exists), a);
            }
            bad = bad + 1;
        }
        let kind = XsKind.ABal;
        while kind <= XsKind.Acc fuel 4 {
            if rk_fill(rk_ka[a], kind, f, 0, ph, 100 + 10 * a + kind, 1) != 0 {
                if quiet == 0 {
                    rk_fail(ph, bufaddr(rk_m_field), 100 + 10 * a + kind);
                }
                bad = bad + 1;
            }
            kind = XsKind(kind + 1);
        }
        let s = 0;
        while s < rk_ns && s < 2 fuel 2 {
            let k = a * rk_ns + s;
            if rk_fill(rk_ks[k], XsKind.Slot, 0, rk_dsv[k], ph, 200 + k, 1) != 0 {
                if quiet == 0 {
                    rk_fail(ph, bufaddr(rk_m_slotv), 200 + k);
                }
                bad = bad + 1;
            }
            s = s + 1;
        }
        a = a + 1;
    }
    state_root(bufaddr(rk_sr));
    rk_root(c, bufaddr(rk_exp));
    if rk_eq(bufaddr(rk_sr), bufaddr(rk_exp)) == 0 {
        if quiet == 0 {
            rk_fail(ph, bufaddr(rk_m_root), c);
        }
        bad = bad + 1;
    }
    return bad;
}

// ---- ranges ----

// The range [off, off + n) just written, kept in the pool: its id.
@trusted("refinement checker: pool and range tables bounded (halts when full)") fn rk_keep(off: u64, n: u64, pre: u64, post: u64, del: u64, und: u64) -> u64 {
    if rk_pn + n > RK_POOL || rk_gn >= RK_GMAX {
        return pf_halt(71);
    }
    let g = rk_gn;
    rk_gs[g] = rk_pn;
    rk_gc[g] = n;
    rk_goff[g] = off;
    rk_gpre[g] = pre;
    rk_gpost[g] = post;
    rk_gdel[g] = del;
    rk_gund[g] = und;
    let j = 0;
    while j < n fuel 4096 {
        let i = wadd(off, j);
        let q = rk_pn + j;
        rk_pkk[q] = xw_kid(i) | (xw_kind(i) << 32);
        xs_cp32(bufaddr(rk_pv) + 32 * q, xw_val(i));
        xs_cp32(bufaddr(rk_po) + 32 * q, xw_oldp(i));
        j = j + 1;
    }
    rk_pn = rk_pn + n;
    rk_gn = rk_gn + 1;
    return g;
}

// Range g put back at the ring's head (its entries and old values as
// kept): its offset moves there.
@trusted("refinement checker: range g's entries in the pool") fn rk_remat(g: u64) -> u64 {
    let o = xs_own(21);
    let w = xw_begin(o, rk_bn);
    if w == 0 {
        rk_fail(PH_BACK, bufaddr(rk_m_ring), g);
        return 0;
    }
    let off = xw_off();
    let n = rk_gc[g];
    let j = 0;
    while j < n fuel 4096 {
        let q = rk_gs[g] + j;
        let kk = rk_pkk[q];
        if xw_put(w, kk & 4294967295, XsKind(kk >> 32), bufaddr(rk_pv) + 32 * q, bufaddr(rk_po) + 32 * q) != 0 {
            xw_end(w);
            rk_fail(PH_BACK, bufaddr(rk_m_ring), g);
            return 0;
        }
        j = j + 1;
    }
    xw_end(w);
    rk_goff[g] = off;
    return 0;
}

// Release the ring up to the lowest live range (pending or undone), else
// its head.
@trusted("refinement checker: pending and undone stacks below RK_PM") fn rk_tail() -> u64 {
    let lo = xw_head();
    let i = 0;
    while i < rk_np && i < RK_PM fuel 16 {
        if rk_goff[rk_pend[i]] < lo {
            lo = rk_goff[rk_pend[i]];
        }
        i = i + 1;
    }
    i = 0;
    while i < rk_nr && i < RK_PM fuel 16 {
        if rk_goff[rk_redo[i]] < lo {
            lo = rk_goff[rk_redo[i]];
        }
        i = i + 1;
    }
    if lo < xw_tail() {
        return 0;
    }
    let o = xs_own(22);
    if xw_release(o, lo) != 0 {
        rk_fail(PH_BACK, bufaddr(rk_m_rel), lo);
    }
    return 0;
}

// ---- emitters ----

// L's range for block content (rk_opdec done) on the current map: the DEL,
// the account group (ACC whenever the commitment is nonzero or changes),
// the slot write; every old value from xc_fill, each one checked. Its id.
@trusted("refinement checker: writes the ring through xw_put") fn rk_emit(post: u64) -> u64 {
    let pre = rk_code;
    rk_dec(pre);
    let o = xs_own(23);
    let w = xw_begin(o, rk_bn);
    if w == 0 {
        rk_fail(PH_APPLY, bufaddr(rk_m_ring), 0);
        return 0;
    }
    let off = xw_off();
    let del = 0;
    let und = 1;
    let accrm = 0;
    if rk_ak != 0 {
        let a = rk_aa;
        let kid = rk_ka[a];
        let f0 = rk_dst[a];
        if rk_ak == 3 || rk_ak == 4 {
            xc_fill(o, kid, XsKind.Del, bufaddr(rk_old));
            xw_put(w, kid, XsKind.Del, bufaddr(rk_z), bufaddr(rk_old));
            del = 1;
            und = 0;
        }
        if rk_ak == 2 && rk_hasst(a) == 1 {
            // a removing group wipes the storage, which the undo log does
            // not hold: no undo of it
            und = 0;
        }
        let nf = 0;
        if rk_ak == 1 || rk_ak == 3 {
            nf = rk_af;
        }
        let kind = XsKind.ABal;
        while kind <= XsKind.ACh fuel 3 {
            rk_fill(kid, kind, f0, 0, PH_APPLY, 100 + 10 * a + kind, 0);
            rk_fexp(nf, kind, bufaddr(rk_w));
            xw_put(w, kid, kind, bufaddr(rk_w), bufaddr(rk_old));
            kind = XsKind(kind + 1);
        }
        rk_fill(kid, XsKind.Acc, f0, 0, PH_APPLY, 100 + 10 * a + XsKind.Acc, 0);
        rk_fexp(nf, XsKind.Acc, bufaddr(rk_w));
        let acc = 0;
        if rk_zero(bufaddr(rk_w)) == 0 || rk_eq(bufaddr(rk_w), bufaddr(rk_old)) == 0 {
            acc = 1;
        }
        if rk_can == 4 && nf == 0 {
            acc = 0;
        }
        if rk_can == 6 && nf != 0 && rk_eq(bufaddr(rk_w), bufaddr(rk_old)) == 1 {
            acc = 0;
        }
        if acc == 1 {
            xw_put(w, kid, XsKind.Acc, bufaddr(rk_w), bufaddr(rk_old));
            if nf == 0 {
                accrm = 1;
            }
        }
    }
    if rk_sk != RK_BAD {
        let kid = rk_ks[rk_sk];
        rk_fill(kid, XsKind.Slot, 0, rk_dsv[rk_sk], PH_APPLY, 200 + rk_sk, 0);
        xc_word(bufaddr(rk_w), rk_sv);
        xw_put(w, kid, XsKind.Slot, bufaddr(rk_w), bufaddr(rk_old));
        if del == 1 && rk_sk / rk_ns == rk_aa {
            rk_ndel = rk_ndel + 1;
        }
    }
    let n = xw_end(w);
    rk_naccrm = rk_naccrm + accrm;
    return rk_keep(off, n, pre, post, del, und);
}

// A block taking map from to map to, as L would emit it (old values zero:
// r3 and xc_block read none): an account that goes absent with storage as
// DEL and a removing group, one that goes absent as a removing group, a
// changed account as its group, then every slot that differs.
@trusted("refinement checker: writes the ring through xw_put") fn rk_diff(from: u64, to: u64) -> u64 {
    rk_dec(from);
    rk_dect(to);
    let o = xs_own(24);
    let w = xw_begin(o, rk_bn);
    if w == 0 {
        rk_fail(PH_BACK, bufaddr(rk_m_ring), 1);
        return 0;
    }
    let off = xw_off();
    let a = 0;
    while a < rk_na && a < RK_AMAX fuel 3 {
        let fs = rk_dst[a];
        let ts = rk_tst[a];
        let kid = rk_ka[a];
        if fs != ts {
            if ts == 0 && rk_hasst(a) == 1 {
                xw_put(w, kid, XsKind.Del, bufaddr(rk_z), bufaddr(rk_z));
            }
            let kind = XsKind.ABal;
            while kind <= XsKind.ACh fuel 3 {
                rk_fexp(ts, kind, bufaddr(rk_w));
                xw_put(w, kid, kind, bufaddr(rk_w), bufaddr(rk_z));
                kind = XsKind(kind + 1);
            }
            rk_fexp(ts, XsKind.Acc, bufaddr(rk_w));
            rk_fexp(fs, XsKind.Acc, bufaddr(rk_old));
            if rk_zero(bufaddr(rk_w)) == 0 || rk_eq(bufaddr(rk_w), bufaddr(rk_old)) == 0 {
                xw_put(w, kid, XsKind.Acc, bufaddr(rk_w), bufaddr(rk_old));
            }
        }
        a = a + 1;
    }
    let k = 0;
    while k < rk_na * rk_ns && k < RK_KMAX fuel 6 {
        let a2 = k / rk_ns;
        if rk_tst[a2] != 0 && rk_dsv[k] != rk_tsv[k] {
            xc_word(bufaddr(rk_w), rk_tsv[k]);
            xw_put(w, rk_ks[k], XsKind.Slot, bufaddr(rk_w), bufaddr(rk_z));
        }
        k = k + 1;
    }
    let n = xw_end(w);
    return rk_keep(off, n, from, to, 0, 0);
}

// r3 takes range g (xr3_block, r3_close, r3_root): its root must be rr_'s
// of map c.
@trusted("refinement checker: range g") fn xck_r3(g: u64, c: u64, ph: u64) -> u64 {
    let p = r3_prod(25);
    let n = rk_gc[g];
    if rk_can == 5 && ph == PH_APPLY && n > 0 {
        n = n - 1;
    }
    let off = rk_goff[g];
    if ph == PH_APPLY && n > 1 && off == rk_r3end {
        // (only when the range follows the last one r3 took: pieces go in
        // ring order; a range after one the search put back goes whole)
        // a prefix of the range goes out first as a piece (xr3_part: L's
        // phase-A slices), cut at a record boundary the op picks, then the
        // rest at the close (xr3_block)
        let nb = 0;
        let i = 0;
        while i < n fuel 4096 {
            let t = xr3_span(wadd(off, i), wadd(off, n));
            if t == 0 {
                break;
            }
            i = i + t;
            if i < n {
                nb = nb + 1;
            }
        }
        if nb > 0 {
            let want = 1 + rk_lastop % (nb + 1);
            let cut = 0;
            let seen = 0;
            i = 0;
            while i < n && seen < want fuel 4096 {
                let t = xr3_span(wadd(off, i), wadd(off, n));
                if t == 0 {
                    break;
                }
                i = i + t;
                seen = seen + 1;
                cut = i;
            }
            if cut < n && seen == want {
                if xr3_part(p, off, wadd(off, cut)) != 0 {
                    rk_fail(ph, bufaddr(rk_m_xr3p), g);
                }
                rk_nparts = rk_nparts + 1;
            }
        }
    }
    if xr3_block(p, off, n) != 0 {
        rk_fail(ph, bufaddr(rk_m_xr3), g);
    }
    rk_r3end = wadd(off, n);
    r3_close(p, rk_bn);
    let e = r3_root(rk_bn, bufaddr(rk_r3r));
    rk_bn = rk_bn + 1;
    rk_nr3 = rk_nr3 + 1;
    if e != 0 {
        rk_fail(ph, bufaddr(rk_m_r3e), e);
    }
    rk_root(c, bufaddr(rk_exp));
    if rk_eq(bufaddr(rk_r3r), bufaddr(rk_exp)) == 0 {
        rk_fail(ph, bufaddr(rk_m_r3), c);
    }
    return 0;
}

// ---- steps ----

@trusted("refinement checker: stacks below RK_PM") fn rk_commit_old() -> u64 {
    while rk_np > rk_P && rk_np > 0 fuel 16 {
        let i = 0;
        while i + 1 < rk_np && i + 1 < RK_PM fuel 16 {
            rk_pend[i] = rk_pend[i + 1];
            i = i + 1;
        }
        rk_np = rk_np - 1;
        rk_ncommit = rk_ncommit + 1;
    }
    return 0;
}

// The next state of op o on the current state, or RK_BAD when o does not
// apply there (U: no pending range, or the newest one wiped storage
// without a DEL; Re: no undone range). U of a range with a DEL is a refusal
// step: the state stays.
@trusted("refinement checker: stacks below RK_PM") fn xck_ref(o: u64) -> u64 {
    if o < rk_nsig {
        rk_opdec(o);
        return rk_refapply(rk_code);
    }
    if o == rk_nsig {
        if rk_np == 0 {
            return RK_BAD;
        }
        let g = rk_pend[rk_np - 1];
        if rk_gdel[g] == 1 {
            return rk_code;
        }
        if rk_gund[g] == 0 {
            return RK_BAD;
        }
        return rk_gpre[g];
    }
    if rk_nr == 0 {
        return RK_BAD;
    }
    return rk_gpost[rk_redo[rk_nr - 1]];
}

@trusted("refinement checker: stacks below RK_PM") fn rk_apply(o: u64, post: u64) -> u64 {
    rk_opdec(o);
    let g = rk_emit(post);
    xck_r3(g, post, PH_APPLY);
    let n = rk_gc[g];
    if rk_can == 1 && n > 0 {
        n = n - 1;
    }
    let ow = xs_own(26);
    if xc_block(ow, rk_goff[g], n) != IfRes.Ok {
        rk_fail(PH_APPLY, bufaddr(rk_m_xcb), g);
    }
    xck_abs(post, PH_APPLY, 0);
    rk_pend[rk_np] = g;
    rk_np = rk_np + 1;
    rk_nr = 0;
    rk_code = post;
    rk_commit_old();
    rk_napply = rk_napply + 1;
    return 0;
}

@trusted("refinement checker: stacks below RK_PM") fn rk_undo() -> u64 {
    let g = rk_pend[rk_np - 1];
    let ow = xs_own(27);
    if rk_gdel[g] == 1 {
        // the stub keeps no versions: a range with a DEL is refused, and
        // a refusal must leave the state as it was
        let cp = state_checkpoint();
        let r = xc_undo(ow, rk_goff[g], rk_gc[g]);
        if r == IfRes.Ok {
            rk_fail(PH_REFUSE, bufaddr(rk_m_ref), g);
        }
        if xck_abs(rk_code, PH_REFUSE, 1) != 0 {
            rk_nrefdirty = rk_nrefdirty + 1;
            if rk_can == 7 {
                rk_fail(PH_REFUSE, bufaddr(rk_m_part), g);
            }
        }
        if state_revert(cp) != IfRes.Ok {
            rk_fail(PH_REFUSE, bufaddr(rk_m_jr), cp);
        }
        xck_abs(rk_code, PH_REFUSE, 0);
        rk_nref = rk_nref + 1;
        return 0;
    }
    let off = rk_goff[g];
    let n = rk_gc[g];
    if rk_can == 2 && n > 0 {
        off = wadd(off, 1);
        n = n - 1;
    }
    if xc_undo(ow, off, n) != IfRes.Ok {
        rk_fail(PH_UNDO, bufaddr(rk_m_xcu), g);
    }
    let pre = rk_gpre[g];
    xck_abs(pre, PH_UNDO, 0);
    let d = rk_diff(rk_code, pre);
    xck_r3(d, pre, PH_UNDO);
    rk_np = rk_np - 1;
    rk_redo[rk_nr] = g;
    rk_nr = rk_nr + 1;
    rk_code = pre;
    rk_nundo = rk_nundo + 1;
    return 0;
}

@trusted("refinement checker: stacks below RK_PM") fn rk_redo1() -> u64 {
    let g = rk_redo[rk_nr - 1];
    rk_remat(g);
    let post = rk_gpost[g];
    xck_r3(g, post, PH_REDO);
    let ow = xs_own(28);
    if xc_block(ow, rk_goff[g], rk_gc[g]) != IfRes.Ok {
        rk_fail(PH_REDO, bufaddr(rk_m_xcb), g);
    }
    xck_abs(post, PH_REDO, 0);
    rk_nr = rk_nr - 1;
    rk_pend[rk_np] = g;
    rk_np = rk_np + 1;
    rk_code = post;
    rk_commit_old();
    rk_nredo = rk_nredo + 1;
    return 0;
}

@trusted("refinement checker driver") fn rk_step(o: u64, post: u64) -> u64 {
    rk_lastop = o;
    rk_nstep = wadd(rk_nstep, 1);
    if o < rk_nsig {
        return rk_apply(o, post);
    }
    if o == rk_nsig {
        return rk_undo();
    }
    return rk_redo1();
}

// ---- the search ----

@trusted("refinement checker: d < RK_DMAX, stacks below RK_PM") fn rk_save(d: u64) -> u64 {
    rk_fc[d] = rk_code;
    rk_fcp[d] = state_checkpoint();
    rk_fpn[d] = rk_pn;
    rk_fgn[d] = rk_gn;
    let i = 0;
    while i < rk_np && i < RK_PM fuel 16 {
        rk_fp[d * RK_PM + i] = rk_pend[i];
        i = i + 1;
    }
    rk_fnp[d] = rk_np;
    i = 0;
    while i < rk_nr && i < RK_PM fuel 16 {
        rk_fr[d * RK_PM + i] = rk_redo[i];
        i = i + 1;
    }
    rk_fnr[d] = rk_nr;
    return 0;
}

// Back to frame d: the store through its journal, r3 through a block from
// the current map to the frame's (checked), the ring by putting the
// frame's pending and undone ranges back at its head; then abs is checked.
@trusted("refinement checker: d < RK_DMAX, stacks below RK_PM") fn rk_restore(d: u64) -> u64 {
    if state_revert(rk_fcp[d]) != IfRes.Ok {
        rk_fail(PH_BACK, bufaddr(rk_m_jr), d);
    }
    rk_pn = rk_fpn[d];
    rk_gn = rk_fgn[d];
    rk_np = rk_fnp[d];
    rk_nr = rk_fnr[d];
    let i = 0;
    while i < rk_np && i < RK_PM fuel 16 {
        rk_pend[i] = rk_fp[d * RK_PM + i];
        rk_remat(rk_pend[i]);
        i = i + 1;
    }
    i = 0;
    while i < rk_nr && i < RK_PM fuel 16 {
        rk_redo[i] = rk_fr[d * RK_PM + i];
        rk_remat(rk_redo[i]);
        i = i + 1;
    }
    // r3 last: its reverse block then ends where the next range starts
    if rk_code != rk_fc[d] {
        let g = rk_diff(rk_code, rk_fc[d]);
        xck_r3(g, rk_fc[d], PH_BACK);
        rk_pn = rk_fpn[d];
        rk_gn = rk_fgn[d];
    }
    rk_code = rk_fc[d];
    rk_tail();
    xck_abs(rk_code, PH_BACK, 0);
    rk_nback = rk_nback + 1;
    return 0;
}

@trusted("refinement checker: depth below RK_DMAX") fn rk_dfs(depth: u64) -> u64 {
    let d = 0;
    rk_save(0);
    rk_fop[0] = 0;
    let it = 0;
    while it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        rk_d = d;
        if rk_fop[d] >= rk_nops {
            if d == 0 {
                break;
            }
            d = d - 1;
            rk_d = d;
            rk_restore(d);
            rk_fop[d] = rk_fop[d] + 1;
            continue;
        }
        let o = rk_fop[d];
        let post = xck_ref(o);
        if post == RK_BAD {
            rk_fop[d] = o + 1;
            continue;
        }
        rk_step(o, post);
        if d + 1 < depth {
            d = d + 1;
            rk_save(d);
            rk_fop[d] = 0;
            continue;
        }
        rk_restore(d);
        rk_fop[d] = o + 1;
    }
    return 0;
}

// ---- walk mode ----

// Keep only the live ranges (pending, undone) in the pool.
@trusted("refinement checker: pool and range tables") fn rk_gc_pool() -> u64 {
    if rk_pn < RK_POOL / 2 && rk_gn < RK_GMAX / 2 {
        return 0;
    }
    let np = 0;
    let ng = 0;
    let i = 0;
    while i < rk_np + rk_nr && i < 2 * RK_PM fuel 32 {
        let g = 0;
        if i < rk_np {
            g = rk_pend[i];
        } else {
            g = rk_redo[i - rk_np];
        }
        let j = 0;
        while j < rk_gc[g] fuel 4096 {
            let q = rk_gs[g] + j;
            rk_tkk[np + j] = rk_pkk[q];
            xs_cp32(bufaddr(rk_tv) + 32 * (np + j), bufaddr(rk_pv) + 32 * q);
            xs_cp32(bufaddr(rk_to) + 32 * (np + j), bufaddr(rk_po) + 32 * q);
            j = j + 1;
        }
        // the new range ng: its tables at RK_GMAX / 2 + ng first
        let h = RK_GMAX / 2 + ng;
        rk_gs[h] = np;
        rk_gc[h] = rk_gc[g];
        rk_goff[h] = rk_goff[g];
        rk_gpre[h] = rk_gpre[g];
        rk_gpost[h] = rk_gpost[g];
        rk_gdel[h] = rk_gdel[g];
        rk_gund[h] = rk_gund[g];
        np = np + rk_gc[g];
        if i < rk_np {
            rk_pend[i] = ng;
        } else {
            rk_redo[i - rk_np] = ng;
        }
        ng = ng + 1;
        i = i + 1;
    }
    let q = 0;
    while q < np fuel 65536 {
        rk_pkk[q] = rk_tkk[q];
        xs_cp32(bufaddr(rk_pv) + 32 * q, bufaddr(rk_tv) + 32 * q);
        xs_cp32(bufaddr(rk_po) + 32 * q, bufaddr(rk_to) + 32 * q);
        q = q + 1;
    }
    let g2 = 0;
    while g2 < ng fuel 32 {
        let h = RK_GMAX / 2 + g2;
        rk_gs[g2] = rk_gs[h];
        rk_gc[g2] = rk_gc[h];
        rk_goff[g2] = rk_goff[h];
        rk_gpre[g2] = rk_gpre[h];
        rk_gpost[g2] = rk_gpost[h];
        rk_gdel[g2] = rk_gdel[h];
        rk_gund[g2] = rk_gund[h];
        g2 = g2 + 1;
    }
    rk_pn = np;
    rk_gn = ng;
    return 0;
}

// One step in its own store block; 1 when o does not apply here.
@trusted("refinement checker driver") fn rk_do(o: u64) -> u64 {
    let post = xck_ref(o);
    if post == RK_BAD {
        return 1;
    }
    st_begin_any(rk_bn);
    rk_step(o, post);
    st_commit_one();
    rk_tail();
    rk_gc_pool();
    return 0;
}

@trusted("refinement checker driver") fn rk_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return kvr_below(bufaddr(rk_rng), n);
}

@trusted("refinement checker driver") fn rk_walk_run(steps: u64) -> u64 {
    let i = 0;
    while i < steps && i < 100000000 fuel 100000000 {
        let t = 0;
        while t < 64 fuel 64 {
            let x = rk_below(16);
            let o = 0;
            if x == 0 {
                o = rk_nsig;
            } else if x == 1 {
                o = wadd(rk_nsig, 1);
            } else {
                o = rk_below(wadd(rk_nsig, 1));
            }
            if rk_do(o) == 0 {
                break;
            }
            t = t + 1;
        }
        i = i + 1;
    }
    return 0;
}

// The families: a key written again g closes later, for g around r3's
// 8-bit close number; k blocks applied, undone, re-applied, undone.
@trusted("refinement checker driver") fn rk_fam() -> u64 {
    var_gaps_init();
    let gi = 0;
    while gi < 12 fuel 12 {
        let g = rk_gap[gi];
        // a slot of account 0 (always present in this family), then g - 1
        // writes of its other slot, then the first slot again
        rk_do(rk_opidx(0, 0, 0, 0, wadd(1, gi % 2)));
        let j = 1;
        while j < g && j < 1024 fuel 1024 {
            rk_do(rk_opidx(0, 0, 0, 1, wadd(1, j % 2)));
            j = j + 1;
        }
        rk_do(rk_opidx(0, 0, 0, 0, wsub(2, gi % 2)));
        // the same for account 1's group: its commitment set, then again
        rk_do(rk_opidx(1, 1, 2, RK_BAD, 0));
        j = 1;
        while j < g && j < 1024 fuel 1024 {
            rk_do(rk_opidx(0, 0, 0, 1, wadd(1, j % 2)));
            j = j + 1;
        }
        rk_do(rk_opidx(1, 1, 3, RK_BAD, 0));
        rk_do(rk_opidx(2, 1, 0, RK_BAD, 0));
        rk_do(rk_opidx(1, 1, 2, RK_BAD, 0));
        gi = gi + 1;
    }
    let k = 1;
    while k <= 8 fuel 8 {
        let j = 0;
        let made = 0;
        let t = 0;
        while made < k && t < 4096 fuel 4096 {
            let o = (wadd(wmul(k, 37), wmul(t, 101))) % rk_nsig;
            rk_opdec(o);
            t = t + 1;
            if rk_ak == 3 || rk_ak == 4 {
                continue;
            }
            if rk_do(o) == 0 {
                made = made + 1;
            }
        }
        j = 0;
        while j < k fuel 8 {
            rk_do(rk_nsig);
            j = j + 1;
        }
        j = 0;
        while j < k fuel 8 {
            rk_do(wadd(rk_nsig, 1));
            j = j + 1;
        }
        j = 0;
        while j < k fuel 8 {
            rk_do(rk_nsig);
            j = j + 1;
        }
        k = k + 1;
    }
    return 0;
}

var rk_gap: [u64; 12];
@trusted("refinement checker: fills its 12 gaps") fn var_gaps_init() -> u64 {
    rk_gap[0] = 1;
    rk_gap[1] = 2;
    rk_gap[2] = 3;
    rk_gap[3] = 127;
    rk_gap[4] = 128;
    rk_gap[5] = 254;
    rk_gap[6] = 255;
    rk_gap[7] = 256;
    rk_gap[8] = 257;
    rk_gap[9] = 511;
    rk_gap[10] = 512;
    rk_gap[11] = 513;
    return 0;
}

// ---- setup ----

@trusted("refinement checker: the universe's fixed tables") fn rk_setup(seed: u64) -> u64 {
    kvr_seed(bufaddr(rk_rng), seed);
    let i = 0;
    while i < 64 fuel 64 {
        rk_addr[i] = kvr_next(bufaddr(rk_rng)) & 255;
        rk_slot[i] = kvr_next(bufaddr(rk_rng)) & 255;
        i = i + 1;
    }
    // field states: 1 (balance 1, nonce 1, no code, no commitment),
    // 2 (balance 2, nonce 2, code, commitment c1), 3 (as 1 with commitment c2)
    rk_fnon[1] = 1;
    rk_fbal[1] = 1;
    rk_fnon[2] = 2;
    rk_fbal[2] = 2;
    rk_fnon[3] = 1;
    rk_fbal[3] = 1;
    xs_cp32(rk_chp(1), bufaddr(st_keb));
    xs_cp32(rk_chp(3), bufaddr(st_keb));
    i = 0;
    while i < 32 fuel 32 {
        rk_fch[64 + i] = kvr_next(bufaddr(rk_rng)) & 255;
        i = i + 1;
    }
    xc_word(rk_ccp(2), 193);
    xc_word(rk_ccp(3), 194);
    rk_nacc = 1 + rk_na * (2 * rk_nf + 2);
    rk_nslot = 1 + rk_na * rk_ns * rk_nv;
    rk_nsig = rk_nacc * rk_nslot;
    rk_nops = rk_nsig + 2;
    if xs_plan(RK_KCAP, RK_WCAP) != 0 || xm_open(XO_POP) != 0 || xs_open(RK_KCAP, RK_WCAP) != 0 {
        return 1;
    }
    let o = xs_own(30);
    let a = 0;
    while a < rk_na && a < RK_AMAX fuel 3 {
        rk_ka[a] = xk_intern(o, rk_ap(a), bufaddr(rk_z), XsKind.ABal);
        if rk_ka[a] == 0 {
            return 1;
        }
        let s = 0;
        while s < rk_ns && s < 2 fuel 2 {
            rk_ks[a * rk_ns + s] = xk_intern(o, rk_ap(a), rk_spp(s), XsKind.Slot);
            if rk_ks[a * rk_ns + s] == 0 {
                return 1;
            }
            s = s + 1;
        }
        a = a + 1;
    }
    xk_hseal(o);
    return 0;
}

// Genesis: account 0 in field state 1 with its slot 0 = 1, account 1 in
// field state 2 (a commitment, no storage), any third account absent; as
// one block through both r3 and xc_block, checked.
@trusted("refinement checker: genesis map") fn rk_genesis() -> u64 {
    rk_dec(0);
    rk_dst[0] = 1;
    rk_dsv[0] = 1;
    if rk_na > 1 {
        rk_dst[1] = 2;
    }
    let gc = rk_enc();
    st_begin_any(0);
    let g = rk_diff(0, gc);
    xck_r3(g, gc, PH_GEN);
    let ow = xs_own(31);
    if xc_block(ow, rk_goff[g], rk_gc[g]) != IfRes.Ok {
        rk_fail(PH_GEN, bufaddr(rk_m_xcb), g);
    }
    xck_abs(gc, PH_GEN, 0);
    st_commit_one();
    rk_code = gc;
    rk_pn = 0;
    rk_gn = 0;
    rk_tail();
    return 0;
}

@trusted("refinement checker driver") fn rk_line(mode: u64, a: u64) -> u64 {
    mv_put('r'); mv_put('e'); mv_put('f'); mv_put('c'); mv_put('k'); mv_put(' ');
    mv_put('m'); mv_put('o'); mv_put('d'); mv_put('e'); mv_put('='); mv_num(mode);
    mv_put(' '); mv_put('D'); mv_put('/'); mv_put('s'); mv_put('e'); mv_put('e'); mv_put('d'); mv_put('='); mv_num(a);
    mv_put(' '); mv_put('n'); mv_put('a'); mv_put('='); mv_num(rk_na);
    mv_put(' '); mv_put('n'); mv_put('s'); mv_put('='); mv_num(rk_ns);
    mv_put(' '); mv_put('n'); mv_put('v'); mv_put('='); mv_num(rk_nv);
    mv_put(' '); mv_put('n'); mv_put('f'); mv_put('='); mv_num(rk_nf);
    mv_put(' '); mv_put('o'); mv_put('p'); mv_put('s'); mv_put('='); mv_num(rk_nops);
    mv_put(' '); mv_put('s'); mv_put('t'); mv_put('e'); mv_put('p'); mv_put('s'); mv_put('='); mv_num(rk_nstep);
    mv_put(' '); mv_put('a'); mv_put('p'); mv_put('p'); mv_put('l'); mv_put('y'); mv_put('='); mv_num(rk_napply);
    mv_put(' '); mv_put('u'); mv_put('n'); mv_put('d'); mv_put('o'); mv_put('='); mv_num(rk_nundo);
    mv_put(' '); mv_put('r'); mv_put('e'); mv_put('d'); mv_put('o'); mv_put('='); mv_num(rk_nredo);
    mv_put(' '); mv_put('r'); mv_put('e'); mv_put('f'); mv_put('u'); mv_put('s'); mv_put('e'); mv_put('d'); mv_put('='); mv_num(rk_nref);
    mv_put(' '); mv_put('r'); mv_put('e'); mv_put('f'); mv_put('_'); mv_put('d'); mv_put('i'); mv_put('r'); mv_put('t'); mv_put('y'); mv_put('='); mv_num(rk_nrefdirty);
    mv_put(' '); mv_put('b'); mv_put('a'); mv_put('c'); mv_put('k'); mv_put('='); mv_num(rk_nback);
    mv_put(' '); mv_put('c'); mv_put('o'); mv_put('m'); mv_put('m'); mv_put('i'); mv_put('t'); mv_put('='); mv_num(rk_ncommit);
    mv_put(' '); mv_put('a'); mv_put('c'); mv_put('c'); mv_put('_'); mv_put('r'); mv_put('m'); mv_put('='); mv_num(rk_naccrm);
    mv_put(' '); mv_put('d'); mv_put('e'); mv_put('l'); mv_put('_'); mv_put('w'); mv_put('='); mv_num(rk_ndel);
    mv_put(' '); mv_put('r'); mv_put('3'); mv_put('_'); mv_put('c'); mv_put('l'); mv_put('o'); mv_put('s'); mv_put('e'); mv_put('s'); mv_put('='); mv_num(rk_nr3);
    mv_put(' '); mv_put('m'); mv_put('a'); mv_put('p'); mv_put('s'); mv_put('='); mv_num(rk_nstates);
    mv_put(' '); mv_put('p'); mv_put('a'); mv_put('r'); mv_put('t'); mv_put('s'); mv_put('='); mv_num(rk_nparts);
    mv_put(10);
    return 0;
}

@trusted("refinement checker driver") fn main() -> u64 {
    let mode = mv_argnum(1, 0);
    let a2 = mv_argnum(2, 2);
    rk_can = mv_argnum(3, 0);
    rk_na = 2;
    rk_ns = 2;
    rk_nv = 3;
    rk_nf = 3;
    rk_P = 4;
    let steps = 0;
    let r = 0;
    if mode == 0 {
        rk_na = mv_argnum(4, 2);
        rk_ns = mv_argnum(5, 2);
        rk_nv = mv_argnum(6, 3);
        rk_nf = mv_argnum(7, 3);
        if a2 == 0 || a2 >= RK_DMAX {
            a2 = 2;
        }
    } else if mode == 1 {
        steps = mv_argnum(4, 2000);
        r = mv_argnum(5, 0);
        rk_P = mv_argnum(6, 3);
        rk_walk = 1;
    } else {
        r = a2;
        rk_P = 12;
        rk_walk = 1;
    }
    if rk_na == 0 || rk_na > 3 || rk_ns == 0 || rk_ns > 2 || rk_nv < 2 || rk_nv > 3 || rk_nf == 0 || rk_nf > 3 || rk_P == 0 || rk_P > 12 || r > 16 {
        return 2;
    }
    keccak_use_jit();
    st_config(256, 4096, 4, 4096);
    st_init();
    let seed = 1;
    if mode == 1 {
        seed = a2;
    }
    if rk_setup(seed) != 0 {
        return 2;
    }
    if xr3_attach(xs_own(32)) != 0 {
        return 2;
    }
    r3_config(0, 0);
    let inl = 0;
    if r == 0 {
        inl = 1;
        r = 1;
    }
    if r3_start(r, inl, 0) != 0 {
        return 2;
    }
    rk_bn = 1;
    rk_genesis();
    if mode == 0 {
        st_begin_any(rk_bn);
        rk_dfs(a2);
    } else if mode == 1 {
        rk_walk_run(steps);
    } else {
        rk_fam();
    }
    rk_line(mode, a2);
    mv_flush();
    // coverage: the cases the bound claims must occur
    if mode == 0 && (rk_napply == 0 || rk_naccrm == 0 || rk_ndel == 0 || rk_nparts == 0) {
        return 3;
    }
    if mode == 0 && a2 >= 2 && (rk_nundo == 0 || rk_nref == 0) {
        return 3;
    }
    if mode == 0 && a2 >= 3 && rk_nredo == 0 {
        return 3;
    }
    if mode != 0 && (rk_nundo == 0 || rk_nredo == 0) {
        return 3;
    }
    if rk_can != 0 {
        // a canary that ran clean
        return 4;
    }
    return 0;
}
@kinds("a test or tool driver: compares its PH_ kinds as numbers");
