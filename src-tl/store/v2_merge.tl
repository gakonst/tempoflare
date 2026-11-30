// v2_merge.tl: datadir v2's merger (docs/DISK_NODE.md 7, M2), prefix v2m_.
// The delta layers (store/v2_delta.tl), collapsed into one staged batch
// (a key written in many blocks is written once), become pages copy-on-write
// as store/v2.tl's commit makes them; then the pages are fsynced and the
// superblock flips to the new index, naming the WAL position after the
// last merged block (store/v2_wal.tl). Typed by the Merge session, so a
// flip before the pages' sync or a merge applied twice does not compile.
//
// The tries were promoted, deepened or dropped when each block was applied
// (v2_wal.tl v2b_apply), so the merge writes pages, TT pages, index chunks
// and the meta chain only. Its root over the pages and the collapsed batch
// must be the newest layer's: a merge that would make another state halts.
// On a real file it runs in a forked process (the section below).

@deterministic;

session Merge {
    -> Planned by v2m_plan;
    Planned -> Written by v2m_write;
    Planned -> by v2m_cancel;
    Written -> Synced by v2m_sync;
    Synced -> Flipped by v2m_flip;
    Flipped -> by v2m_done;
}

var v2m_rc: u64;
var v2m_merges: u64;
var v2m_root: [u8; 32];
var v2m_tmp: [u8; 136];

// Every layer staged as one batch over the pages (the overlay off), and
// its root checked against the committed one.
fn v2m_plan() -> Planned {
    if v2_isopen == 0 {
        v2m_rc = 12;
        return 0;
    }
    if v2_nsa != 0 || v2_nss != 0 || v2_ncs != 0 {
        v2m_rc = 6;
        return 0;
    }
    v2l_off = 1;
    let n = v2l_fcount();
    let l = 0;
    while l < n && l < V2L_LCAP fuel V2L_LCAP {
        let na = v2l_na(l);
        let a = 0;
        while a < na && a < V2_SACAP fuel V2_SACAP {
            let e = v2l_ae(l, a);
            let op = pf_r64(e, V2L_AE, 208);
            let addr = mpt_sl(e, V2L_AE, 176, 20);
            if (op & V2_OP_WIPE) != 0 {
                if v2_del_account(addr) != 0 {
                    v2m_rc = 9;
                    return 0;
                }
            }
            if (op & V2_OP_PUT) != 0 {
                let o = bufaddr(v2m_tmp);
                v2_ar_out(mpt_sl(e, V2L_AE, 0, PF_AR), o);
                if v2_put_account(addr, load64(o), mpt_sl(o, 136, 8, 32), mpt_sl(o, 136, 40, 32), mpt_sl(o, 136, 104, 32)) != 0 {
                    v2m_rc = 9;
                    return 0;
                }
            } else if v2_sa_get(addr) == V2_NONE {
                v2m_rc = 9;
                return 0;
            }
            if v2f_use == 1 {
                v2f_note(mpt_sl(e, V2L_AE, 0, PF_AR));
            }
            a = a + 1;
        }
        let ns = v2l_ns(l);
        let s = 0;
        while s < ns && s < V2_SSCAP fuel V2_SSCAP {
            let r = v2l_se(l, s);
            let ai = v2_sa_find(r);
            if ai == V2_NONE {
                return v2_halt(V2_HALT + 22);
            }
            if v2_put_slot_h(ai, mpt_sl(r, V2_SSE, 32, 32), mpt_sl(r, V2_SSE, 96, 32), mpt_sl(r, V2_SSE, 64, 32)) != 0 {
                v2m_rc = 9;
                return 0;
            }
            s = s + 1;
        }
        let nc = v2l_nc(l);
        let c = 0;
        while c < nc && c < V2_CSCAP fuel V2_CSCAP {
            let ce = v2l_ce(l, c);
            let len = pf_r64(ce, V2L_CE, 32);
            if v2_put_code(ce, v2l_at(pf_r64(ce, V2L_CE, 40), len), len) != 0 {
                v2m_rc = 9;
                return 0;
            }
            c = c + 1;
        }
        l = l + 1;
    }
    let rc = v2_root_pending(bufaddr(v2m_root));
    if rc != 0 {
        v2m_rc = rc;
        return 0;
    }
    if v2_eq32(bufaddr(v2m_root), bufaddr(v2_root_c)) == 0 {
        // the layers do not make the committed state: never write it
        flush();
        return v2_halt(V2_HALT + 23);
    }
    return 1;
}

fn v2m_cancel(p: Planned) -> u64 {
    v2_abort();
    v2l_off = 0;
    return 0;
}

// The batch as pages, TT pages, index chunks and the meta chain (not yet
// durable).
fn v2m_write(p: Planned) -> Written {
    let rc = v2_commit_data(v2g_mk);
    if rc != 0 {
        v2m_rc = rc;
        return 0;
    }
    v2_meta_build();
    v2_meta_write();
    return 1;
}

fn v2m_sync(w: Written) -> Synced {
    if v2_canary != 1 && v2w_canary != 4 {
        if v2d_sync() != 0 {
            return v2_halt(78);
        }
    }
    return 1;
}

// The other superblock, naming the new index and the WAL after the merged
// blocks, durable.
fn v2m_flip(s: Synced) -> Flipped {
    if v2w_canary != 3 {
        v2_wal_lw = v2w_pos;
        v2_wal_seq = v2w_seq;
    }
    let g = wadd(v2_gen, 1);
    v2_sb_write(g);
    if v2d_sync() != 0 {
        return v2_halt(78);
    }
    v2_gen = g;
    return 1;
}

// The pages the old superblock named free, the batch and the layers gone.
fn v2m_done(f: Flipped) -> u64 {
    v2_free_pending();
    v2_nbkt = 0;
    v2_pending = 0;
    v2_abort();
    v2l_reset();
    v2m_merges = wadd(v2m_merges, 1);
    return 0;
}

// Every layer merged into pages: 0, 6 (writes staged), 9, 12, or a
// commit's code.
fn v2m_merge() -> u64 {
    if v2l_fcount() == 0 {
        return 0;
    }
    if v2g_on == 1 {
        // given finalizations (store/v2_wal.tl): every merge, in-line ones
        // too (a close's, v2m_start's), drops the wiped owners' tries
        return v2m_merge_g(0);
    }
    let p = v2m_plan();
    if p == 0 {
        v2_abort();
        v2l_off = 0;
        return v2m_rc;
    }
    let w = v2m_write(p);
    if w == 0 {
        v2_abort();
        v2l_off = 0;
        return v2m_rc;
    }
    let s = v2m_sync(w);
    if s == 0 {
        return 2;
    }
    let f = v2m_flip(s);
    if f == 0 {
        return 2;
    }
    return v2m_done(f);
}


// --- the forked merger (docs/DISK_NODE.md 7) ------------------------------------
// On a real file (v2wd_can_fork 1) a merge runs in a forked process while
// the node goes on finalizing blocks into newer layers: the child has the
// parent's state at the fork (a copy-on-write image), merges every layer it
// has into pages written only at pages the durable superblock does not
// name (the free list at the fork: nothing else allocates pages, since the
// block path no longer writes any), fsyncs, flips the superblock and exits.
// The parent's reads keep the old index meanwhile, whose pages the child
// never writes. Once the child is gone with status 0 the parent adopts the
// new superblock at a block boundary (v2m_adopt): it reloads the index, the
// codes and the meta chain from it, takes each TT page id of a trie it still
// has unchanged since the fork (TT dirty flags are cleared at the fork, so a
// page dirtied since is rewritten by the next merge), drops the merged
// layers and recomputes the free list. On the simulated device (one
// process's memory) merges run in-line, as before.
//
// The child's pid is parked in v2m_job between blocks (session V2MJob: a
// job is reaped, adopted or killed exactly once). A finalize starts a merge
// at v2w_k layers, half the layer budget or a quarter of the ring; while one
// runs, a finalize waits for it only past 4 v2w_k layers, the whole budget
// or half the ring (v2m_stalls counts those waits).
//
// Page reuse and reader epochs (docs/DISK_NODE.md 6.1). A process forked
// from the node keeps the index of the superblock generation the node had
// adopted then, and reads its pages. Before forking a reader the node
// reserves it a slot in a shared epoch table (v2e_reserve: the slot holds
// that generation); the reader takes it (v2e_take, session V2Pin) and gives
// it back when it reads no more (v2e_unpin); the node releases the slot once
// the reader is reaped (v2e_release). A page the new superblock no longer
// names is retired, tagged with the generation that last named it, and
// joins the free list only once every pinned reader holds a later one. Each
// slot word has one writer at a time (the node before the fork, the reader
// after; x86 TSO), so no atomics are needed.

session V2MJob {
    -> MjLive by v2m_fork;
    MjLive -> by v2m_park;
    -> MjLive by v2m_unpark;
    MjLive: v2m_exited;
    MjLive -> by v2m_reap;
    MjLive -> by v2m_kill;
    parks v2m_job;
    drain v2m_abort;
    outlives;
}

session V2Pin {
    -> Pinned by v2e_take;
    Pinned -> by v2e_unpin;
}

const V2E_SLOTS = 64;
const V2E_TB = 4096;              // 0 adoptions | 64 + 16 i: epoch (gen + 1) | state
const V2M_RTCAP = 67108864;       // retired pages: pid | tag << 32
const V2M_RTB = 536870912;
const V2M_BMB = 67108864;         // a byte per page (8 * V2_PSET pages)

var v2m_job: [u64; 1];
var v2m_busy: u64;                // 1: a job is parked
var v2m_pid: u64;                 // its process
var v2m_kfork: u64;               // the layers it merges
var v2m_gfork: u64;               // v2_gen at its fork
var v2m_rst: u64;                 // its status once v2m_exited saw it end
var v2m_rt: u64;                  // V2M_RTB
@range(67108865) var v2m_nrt: u64;
var v2m_b: u64;                   // V2M_BMB
var v2m_tm: u64;                  // V2_TCAP bytes: tries matched by the adoption
var v2m_own: [u8; 32];
var v2m_sb: [u8; 4096];
var v2e_tab: u64;                 // V2E_TB, shared with forked readers
var v2e_rgen: u64;                // in a reader: the generation its index is
var v2e_pend: u64;                // in a reader: its view's pending layer id + 1
var v2e_pendb: u64;
var v2e_advances: u64;
var v2e_canary: u64;              // 1: an advance keeps the index of the old generation (must be caught)
var v2e_finonly: u64;             // in a reader: 1 its view takes the finalized layers only (disk3's mempool process, node/state_disk3_rd.tl)
// counters
var v2m_forks: u64;
var v2m_adopts: u64;
var v2m_stalls: u64;
var v2m_retired: u64;

var v2m_ready: u64;

@once fn v2m_init() -> u64 {
    if v2m_ready == 1 {
        return 0;
    }
    v2m_rt = mpt_block(V2M_RTB, 1);
    v2m_b = mpt_block(V2M_BMB, 1);
    v2m_tm = mpt_block(V2_TCAP, 1);
    v2m_rst = V2WD_RUN;
    v2m_ready = 1;
    return 0;
}

// --- reader epochs ---------------------------------------------------------------

// The shared epoch table (v2w_open, before anything forks).
fn v2e_init() -> u64 {
    if v2e_tab == 0 {
        v2e_tab = v2wd_shm(V2E_TB);
    }
    return 0;
}

@span(return, 16) fn v2e_sp(i: u64) -> u64 {
    if v2e_tab == 0 || i >= V2E_SLOTS {
        exit(V2_HALT);
    }
    return mpt_sl(v2e_tab, V2E_TB, 64 + i * 16, 16);
}

// A slot for a reader about to be forked, pinned at the node's generation
// (the index the reader will inherit): its id + 1, or 0 when all are taken.
fn v2e_reserve() -> u64 {
    v2e_init();
    let i = 0;
    while i < V2E_SLOTS fuel V2E_SLOTS {
        let s = v2e_sp(i);
        if pf_r64(s, 16, 8) == 0 {
            pf_w64(s, 16, 0, wadd(v2_gen, 1));
            pf_w64(s, 16, 8, 1);
            // and the delta layers it will inherit (store/v2_delta.tl)
            v2l_pin_set(i, wadd(v2l_oldest(), 1), 0);
            return i + 1;
        }
        i = i + 1;
    }
    return 0;
}

// In the reader: its reserved slot (id + 1 from v2e_reserve), pinned.
fn v2e_take(slot: u64) -> Pinned {
    if slot == 0 || slot > V2E_SLOTS {
        return 0;
    }
    if pf_r64(v2e_sp(slot - 1), 16, 0) == 0 {
        return 0;
    }
    // this process holds the layer pin now: a pin whose process is gone is
    // cleared by the node
    v2l_pin_set(slot - 1, v2l_pin(slot - 1), v2l_getpid());
    v2e_rgen = v2_gen;
    return slot;
}

// In a reader that holds slot until it dies (the node clears a pin whose
// process is gone): 1 when the slot was reserved for it, else 0.
fn v2e_hold(slot: u64) -> u64 {
    if slot == 0 || slot > V2E_SLOTS {
        return 0;
    }
    if pf_r64(v2e_sp(slot - 1), 16, 0) == 0 {
        return 0;
    }
    v2l_pin_set(slot - 1, v2l_pin(slot - 1), v2l_getpid());
    v2e_rgen = v2_gen;
    return 1;
}

// In the reader: it reads no more pages.
fn v2e_unpin(p: Pinned) -> u64 {
    if p >= 1 && p <= V2E_SLOTS {
        pf_w64(v2e_sp(p - 1), 16, 0, 0);
        v2l_pin_set(p - 1, 0, 0);
    }
    return 0;
}

// In the node, once the reader is reaped.
fn v2e_release(slot: u64) -> u64 {
    if slot >= 1 && slot <= V2E_SLOTS && v2e_tab != 0 {
        let s = v2e_sp(slot - 1);
        pf_w64(s, 16, 0, 0);
        pf_w64(s, 16, 8, 0);
        v2l_pin_set(slot - 1, 0, 0);
    }
    return 0;
}

// In a reader holding slot (v2e_reserve's id + 1, taken): its view moved
// to the node's newest one, published under store/v2_delta.tl's seqlock.
// It pins the view's oldest layer and its superblock generation first (the
// node frees nothing a pin holds), then loads that generation's index when
// it changed (v2_rd_load) and takes the view's layers as its own. A torn or
// changing view, or a page freed before the pin was seen, is tried again.
// 0, or 1 when no view was taken in V2E_TRIES tries.
const V2E_TRIES = 256;

fn v2e_advance(slot: u64) -> u64 {
    return v2e_advance_lim(slot, V2_NONE);
}

// v2e_advance with the view's layers taken only below id lim: a layer of
// id lim or newer (and every one above it) is left out, as a sealer
// (node/sealer2.tl) takes the node's kept chain under the layer it roots.
fn v2e_advance_lim(slot: u64, lim: u64) -> u64 {
    if slot == 0 || slot > V2E_SLOTS {
        return 1;
    }
    let i = slot - 1;
    let me = v2l_getpid();
    let t = 0;
    while t < V2E_TRIES fuel V2E_TRIES {
        t = t + 1;
        let s1 = v2l_view_seq();
        if (s1 & 1) == 1 {
            v2wd_nap(50);
        } else {
            let g = v2l_view_word(1);
            let n = v2l_view_below(v2l_view_word(2), lim);
            let fin = v2l_view_word(3);
            if fin > n {
                fin = n;
            }
            let o = v2l_view_word(6);
            v2l_pin_set(i, wadd(o, 1), me);
            pf_w64(v2e_sp(i), 16, 0, wadd(g, 1));
            let ok = 1;
            if g != v2e_rgen && v2e_canary != 1 {
                if v2_rd_load(g) != 0 {
                    ok = 0;
                    v2e_rgen = V2_NONE;
                } else {
                    v2e_rgen = g;
                }
            }
            let vn = n;
            if v2e_finonly == 1 {
                vn = fin;
            }
            if ok == 1 && v2l_view_set(vn, fin) == 0 && v2l_view_seq() == s1 {
                v2e_pend = v2l_view_word(4);
                v2e_pendb = v2l_view_word(5);
                v2e_advances = wadd(v2e_advances, 1);
                return 0;
            }
        }
    }
    return 1;
}

// In a reader that reads the pages alone (a slot from v2e_reserve_gen: r3's
// workers under given roots, store/v3_r3p.tl): its view moved to the
// node's newest generation, pinned before it is loaded (v2_rd_load: the
// index, meta chain and tries), no layer taken. A torn or changing view, or
// a page freed before the pin was seen, is tried again. 0, or 1 when no
// generation was taken in V2E_TRIES tries.
fn v2e_advance_gen(slot: u64) -> u64 {
    if slot == 0 || slot > V2E_SLOTS {
        return 1;
    }
    let i = slot - 1;
    let t = 0;
    while t < V2E_TRIES fuel V2E_TRIES {
        t = t + 1;
        let s1 = v2l_view_seq();
        if (s1 & 1) == 1 {
            v2wd_nap(50);
        } else {
            let g = v2l_view_word(1);
            pf_w64(v2e_sp(i), 16, 0, wadd(g, 1));
            if v2l_view_seq() == s1 {
                if g == v2e_rgen {
                    return 0;
                }
                if v2_rd_load(g) == 0 {
                    v2e_rgen = g;
                    v2e_advances = wadd(v2e_advances, 1);
                    return 0;
                }
                v2e_rgen = V2_NONE;
            }
        }
    }
    return 1;
}

// The view a reader holds (after v2e_advance) into out: 0 its superblock
// generation | 8 layers | 16 finalized ones | 24 the pending layer's id + 1
// (0: none; read it with store/v2_delta.tl's v2l_id_* accessors) | 32 its
// block | 40 the newest layer's block (the superblock's when none).
@span(out, 48) fn v2e_view(out: u64) -> u64 {
    pf_w64(out, 48, 0, v2_gen);
    pf_w64(out, 48, 8, v2l_count());
    pf_w64(out, 48, 16, v2l_fcount());
    pf_w64(out, 48, 24, v2e_pend);
    pf_w64(out, 48, 32, v2e_pendb);
    let b = v2_blk;
    let n = v2l_count();
    if n > 0 {
        b = v2l_block(n - 1);
    }
    pf_w64(out, 48, 40, b);
    return 0;
}

// The oldest generation a pinned reader holds, or g when none is older.
fn v2e_min(g: u64) -> u64 {
    if v2e_tab == 0 {
        return g;
    }
    let m = g;
    let i = 0;
    while i < V2E_SLOTS fuel V2E_SLOTS {
        let s = v2e_sp(i);
        let e = pf_r64(s, 16, 0);
        if pf_r64(s, 16, 8) == 1 && e != 0 && e - 1 < m {
            m = e - 1;
        }
        i = i + 1;
    }
    return m;
}

// Adoptions so far (readers in tests wait on it).
fn v2e_adoptions() -> u64 {
    if v2e_tab == 0 {
        return 0;
    }
    return pf_r64(v2e_tab, V2E_TB, 0);
}

// --- the job ---------------------------------------------------------------------

// In the child: the merge, then exit with its code (never returns).
fn v2m_child(ppid: u64) -> ! {
    v2wd_pdeath(ppid);
    // the kept (unfinalized) segments are this copy's to undo: the merge
    // roots the finalized state
    v2_seg_clear();
    let rc = 0;
    if v2g_jx == 1 {
        // given finalizations: the node takes this merge's summaries
        rc = v2m_merge_g(1);
    } else {
        rc = v2m_merge();
    }
    return v2wd_exit(rc);
}

@after(v2r_ah_wait) fn v2m_fork() -> MjLive {
    flush();
    let ppid = v2wd_getpid();
    let pid = v2wd_fork();
    if pid == 0 {
        v2m_child(ppid);
        return 0;
    }
    v2m_pid = pid;
    return pid;
}

fn v2m_park(c: MjLive) -> u64 {
    v2m_job[0] = c;
    return 0;
}

fn v2m_unpark(i: u64) -> MjLive {
    if i >= 1 {
        return 0;
    }
    let c = v2m_job[i];
    v2m_job[i] = 0;
    return c;
}

// 1 once the child has ended (its status kept for v2m_reap).
fn v2m_exited(c: MjLive) -> u64 {
    if v2m_rst != V2WD_RUN {
        return 1;
    }
    let st = v2wd_wait(v2m_pid, 1);
    if st == V2WD_RUN {
        return 0;
    }
    v2m_rst = st;
    return 1;
}

// The child's exit status, waiting for it.
fn v2m_reap(c: MjLive) -> u64 {
    if v2m_rst == V2WD_RUN {
        v2m_rst = v2wd_wait(v2m_pid, 0);
    }
    let st = v2m_rst;
    v2m_rst = V2WD_RUN;
    return st;
}

fn v2m_kill(c: MjLive) -> u64 {
    if v2m_rst == V2WD_RUN {
        v2wd_kill(v2m_pid);
        v2wd_wait(v2m_pid, 0);
    }
    v2m_rst = V2WD_RUN;
    return 0;
}

fn v2m_abort(code: u64) -> ! {
    let i = 0;
    while i < 1 fuel 1 {
        let c = v2m_unpark(i);
        if c != 0 {
            v2m_kill(c);
        }
        i = i + 1;
    }
    v2m_busy = 0;
    return v2_halt(code);
}

// Every live trie's TT pages clean: the child writes the dirty ones. Only
// in the parent after the fork (a child forked after it would write none
// of the pages changed since the last merge: 132 before v2m_fork).
@after(v2m_fork) fn v2m_tt_clean() -> u64 {
    let t = 0;
    while t < v2_ntr && t < V2_TCAP fuel V2_TCAP {
        let r = v2_trp(t);
        if pf_r64(r, V2_TRE, 80) == 1 {
            let ttn = pf_r64(r, V2_TRE, 64);
            let j = 0;
            while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
                pf_w64(v2_ttp(t, j), 16, 8, 0);
                j = j + 1;
            }
        }
        t = t + 1;
    }
    return 0;
}

// A merge of every layer, forked when the device allows: 0, or a code.
fn v2m_start() -> u64 {
    if v2l_fcount() == 0 || v2m_busy == 1 {
        return 0;
    }
    if v2wd_can_fork() == 0 {
        return v2m_merge();
    }
    v2m_init();
    // root-ahead rounds (store/v2_root.tl) read pages the free list may now
    // hold, planned over an index an adoption replaced: all answered first
    v2r_ah_wait();
    v2m_kfork = v2l_fcount();
    v2m_gfork = v2_gen;
    v2g_jx = v2g_on;
    v2m_rst = V2WD_RUN;
    let c = v2m_fork();
    if c == 0 {
        return 0;
    }
    v2m_tt_clean();
    v2_npf = 0;
    v2m_park(c);
    v2m_busy = 1;
    v2m_forks = wadd(v2m_forks, 1);
    return 0;
}

// The parked job, if it has ended (block 1: waiting for it), reaped and
// adopted: 0, or adoption's code. A job that failed stops the node with
// its status (its merge could not be made durable).
fn v2m_poll(block: u64) -> u64 {
    if v2m_busy == 0 {
        return 0;
    }
    let c = v2m_unpark(0);
    if c == 0 {
        v2m_busy = 0;
        return 0;
    }
    if block == 0 && v2m_exited(c) == 0 {
        v2m_park(c);
        return 0;
    }
    let st = v2m_reap(c);
    v2m_busy = 0;
    if st != 0 {
        flush();
        return v2_halt(st);
    }
    let ra = v2m_adopt();
    if ra == 0 && v2g_jx == 1 {
        return v2g_adopt();
    }
    return ra;
}

// The parked job killed (a close that writes nothing): what it made
// durable, if anything, recovery finds.
fn v2m_stop() -> u64 {
    if v2m_busy == 0 {
        return 0;
    }
    let c = v2m_unpark(0);
    v2m_busy = 0;
    if c != 0 {
        v2m_kill(c);
    }
    return 0;
}

// After each finalize: start, wait for or adopt merges (see above).
fn v2m_after() -> u64 {
    if v2wd_can_fork() == 0 {
        // in-line: only with no kept layer above (it would undo theirs)
        if v2l_count() == v2l_fcount() && (v2l_fcount() >= v2w_kk() || v2l_bytes() > v2w_bud() || v2w_live() > v2w_size / 2) {
            return v2m_merge();
        }
        return 0;
    }
    let rc = v2m_poll(0);
    if rc != 0 {
        return rc;
    }
    if v2m_busy == 1 {
        let k4 = wmul(v2w_kk(), 4);
        if k4 > V2L_LCAP - 8 {
            k4 = V2L_LCAP - 8;
        }
        if v2l_fcount() >= k4 || v2l_bytes() > v2w_bud() || v2w_live() > v2w_size / 2 {
            v2m_stalls = wadd(v2m_stalls, 1);
            let rc2 = v2m_poll(1);
            if rc2 != 0 {
                return rc2;
            }
        }
    }
    if v2m_busy == 0 && (v2l_fcount() >= v2w_kk() || v2l_bytes() > v2w_bud() / 2 || v2w_live() > v2w_size / 4) {
        return v2m_start();
    }
    return 0;
}

// --- adoption ----------------------------------------------------------------------

fn v2m_bget(p: u64) -> u64 {
    if v2m_b == 0 || p >= V2M_BMB {
        exit(V2_HALT);
    }
    return load8(v2m_b + p);
}

fn v2m_bset(p: u64, v: u64) -> u64 {
    if v2m_b == 0 || p >= V2M_BMB {
        exit(V2_HALT);
    }
    store8(v2m_b + p, v & 255);
    return 0;
}

// 1 when page p is marked in v2_pset (named by the adopted superblock).
fn v2m_named(p: u64) -> u64 {
    if v2_pset == 0 || p >= 8 * V2_PSET {
        exit(V2_HALT);
    }
    return (load8(v2_pset + p / 8) >> (p % 8)) & 1;
}

fn v2m_rt_get(i: u64) -> u64 {
    if v2m_rt == 0 || i >= V2M_RTCAP {
        exit(V2_HALT);
    }
    return pf_r64(v2m_rt, V2M_RTB, i * 8);
}

fn v2m_rt_put(i: u64, w: u64) -> u64 {
    if v2m_rt == 0 || i >= V2M_RTCAP {
        exit(V2_HALT);
    }
    return pf_w64(v2m_rt, V2M_RTB, i * 8, w);
}

fn v2m_fl_push(p: u64) -> u64 {
    if v2_nfl >= V2_FLCAP {
        return v2_halt(V2_HALT + 2);
    }
    v2_plw(0, v2_nfl, p);
    v2_nfl = v2_nfl + 1;
    return 0;
}

// The free list from the adopted superblock's page set (v2_pset), the free
// list at the fork and the retired pages: gold is the generation the fork
// had, emin the oldest one a pinned reader holds.
fn v2m_free(gold: u64, emin: u64) -> u64 {
    let np = v2_np;
    if np > V2M_BMB || np > 8 * V2_PSET {
        return 2;
    }
    let i = 0;
    while i < v2_nfl && i < V2_FLCAP fuel V2_FLCAP {
        v2m_bset(v2_pl(0, i), 1);
        i = i + 1;
    }
    // retired pages: 2 kept, 3 released
    let nr = 0;
    let j = 0;
    while j < v2m_nrt && j < V2M_RTCAP fuel V2M_RTCAP {
        let w = v2m_rt_get(j);
        let p = w & 0xFFFFFFFF;
        let tag = w >> 32;
        if p < np && v2m_named(p) == 0 {
            if tag < emin || v2w_canary == 5 {
                v2m_bset(p, 3);
            } else {
                v2m_bset(p, 2);
                v2m_rt_put(nr, w);
                nr = wadd(nr, 1);
            }
        }
        j = j + 1;
    }
    v2_nfl = 0;
    let k = np;
    let it = 0;
    while k > 2 && it < V2M_BMB fuel V2M_BMB {
        it = it + 1;
        k = k - 1;
        let b = v2m_bget(k);
        if v2m_named(k) == 0 {
            if b == 1 || b == 3 {
                v2m_fl_push(k);
            } else if b == 0 {
                // named by the superblock the fork had
                if gold < emin || v2w_canary == 5 {
                    v2m_fl_push(k);
                } else {
                    if nr >= V2M_RTCAP {
                        return v2_halt(V2_HALT + 2);
                    }
                    v2m_rt_put(nr, k | (gold << 32));
                    nr = wadd(nr, 1);
                    v2m_retired = wadd(v2m_retired, 1);
                }
            }
        }
        v2m_bset(k, 0);
    }
    v2m_bset(0, 0);
    v2m_bset(1, 0);
    if nr > V2M_RTCAP {
        return v2_halt(V2_HALT + 2);
    }
    v2m_nrt = nr;
    return 0;
}

// The meta stream of the adopted superblock (v2_mb) taken in: the index,
// the codes, the TT page ids of the tries kept since the fork; every page
// it names marked in v2_pset. 0, or 2 corrupt.
fn v2m_parse() -> u64 {
    v2_mrp = 0;
    if v2_mr8() != 0x324154454D3256 || v2_mr8() != V2_FMT {
        return 2;
    }
    v2_mr8();
    let nfa = v2_mr8();
    let nfs = v2_mr8();
    let ntr = v2_mr8();
    let ncd = v2_mr8();
    let ncp = v2_mr8();
    let metan = v2_mr8();
    if nfa > V2X_DCAP || nfs > V2X_DCAP || ntr > V2_TCAP || ntr == 0 || ncd > V2_CCAP || ncp > V2_CPCAP || metan > 256 {
        return 2;
    }
    if v2_np > 8 * V2_PSET || v2_pset == 0 || v2m_tm == 0 {
        return 2;
    }
    pf_zero(v2_pset, V2_PSET);
    pf_zero(v2m_tm, V2_TCAP);
    let bad = v2_mark(0) | v2_mark(1);
    v2x_reset();
    let x = 0;
    while x < 2 fuel 2 {
        let nc = nfa;
        if x == 1 {
            nc = nfs;
        }
        let ci = 0;
        while ci < nc && ci < V2X_DCAP fuel V2X_DCAP {
            let k1 = v2_mr8();
            let k2 = v2_mr8();
            let w = v2_mr8();
            v2x_load_dir(x, ci, k1, k2, w & 0xFFFFFFFF, w >> 32);
            ci = ci + 1;
        }
        x = x + 1;
    }
    let own = bufaddr(v2m_own);
    v2g_nnew = 0;
    let t = 0;
    while t < ntr && t < V2_TCAP fuel V2_TCAP {
        let off0 = v2_mrp;
        v2_mr32(own);
        let d = v2_mr8();
        let kind = v2_mr8();
        let ttn = v2_mr8();
        if d > V2_DMAX || kind > 1 || ttn > V2_TTCAP {
            return 2;
        }
        let tp = V2_NONE;
        if kind == 1 {
            tp = 0;
        } else {
            tp = v2_trie_find(own);
        }
        if tp != V2_NONE {
            let r = v2_trp(tp);
            if pf_r64(r, V2_TRE, 80) != 1 || v2_tr_d(r) != d || pf_r64(r, V2_TRE, 64) != ttn || pf_r64(r, V2_TRE, 40) != kind {
                tp = V2_NONE;
            }
        }
        if tp != V2_NONE && kind == 0 && v2g_jx == 1 && v2g_mk_has(own) == 1 {
            // made again by the merge: its summaries are not the node's
            tp = V2_NONE;
        }
        if tp != V2_NONE && tp < V2_TCAP {
            store8(v2m_tm + tp, 1);
        }
        if tp == V2_NONE && v2g_jx == 1 && d >= 1 {
            // a trie the merge made or deepened (given roots): loaded at
            // the adoption from these TT pages (v2g_load_new)
            let nn = v2g_nnew;
            if nn >= 4096 {
                return 2;
            }
            v2g_newo[nn] = off0;
            v2g_nnew = nn + 1;
        }
        let j = 0;
        while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
            let w2 = v2_mr8();
            bad = bad | v2_mark(w2 & 0xFFFFFFFF);
            if tp != V2_NONE && v2w_canary != 6 {
                let e = v2_ttp(tp, j);
                pf_w32(e, 16, 0, w2 & 0xFFFFFFFF);
                pf_w32(e, 16, 4, w2 >> 32);
            }
            j = j + 1;
        }
        t = t + 1;
    }
    let c = 0;
    while c < ncd && c < V2_CCAP fuel V2_CCAP {
        let ce = v2_cdp(c);
        v2_mr32(ce);
        pf_w64(ce, V2_CE, 32, v2_mr8());
        pf_w64(ce, V2_CE, 40, v2_mr8());
        c = c + 1;
    }
    v2_ncd = ncd;
    if v2_cp == 0 || v2_mpl == 0 {
        exit(V2_HALT);
    }
    let p = 0;
    while p < ncp && p < V2_CPCAP fuel V2_CPCAP {
        let w3 = v2_mr8();
        pf_w64(v2_cp, V2_CPB, p * 8, w3);
        bad = bad | v2_mark(w3 & 0xFFFFFFFF);
        p = p + 1;
    }
    v2_cphw = ncp;
    let m = 0;
    while m < 32 fuel 32 {
        v2_mr8();
        m = m + 1;
    }
    if v2_bad != 0 || v2_mrp != v2_mbn {
        return 2;
    }
    let q = 0;
    while q < v2_nmpl && q < 1048576 fuel 1048576 {
        bad = bad | v2_mark(pf_r32(v2_mpl, 4194304, 4 * q));
        q = q + 1;
    }
    // the index chunks, read and checked, and the data pages they name
    let x2 = 0;
    while x2 < 2 fuel 2 {
        let nc2 = v2x_nchunks(x2);
        let ci2 = 0;
        while ci2 < nc2 && ci2 < V2X_DCAP fuel V2X_DCAP {
            let de = v2x_de(x2, ci2);
            let pg = v2_pgb(4);
            let cp = pf_r32(de, V2X_DE, 24);
            if v2_pget(cp, pf_r32(de, V2X_DE, 28), PageKind.Ix, pg) == 0 {
                return 2;
            }
            if v2x_load_chunk(x2, ci2, pg) != 0 {
                return 2;
            }
            bad = bad | v2_mark(cp);
            let cpg = v2x_cpage(x2, ci2);
            let n = v2x_dn(v2x_de(x2, ci2));
            let i = 0;
            while i < n && i < V2X_ICAP fuel V2X_ICAP {
                bad = bad | v2_mark(v2x_pid(v2x_ent(cpg, i)));
                i = i + 1;
            }
            ci2 = ci2 + 1;
        }
        x2 = x2 + 1;
    }
    if bad != 0 {
        return 2;
    }
    // the tries made, rebuilt or deepened since the fork: every TT page
    // rewritten by the next merge
    let t2 = 0;
    while t2 < v2_ntr && t2 < V2_TCAP fuel V2_TCAP {
        let r2 = v2_trp(t2);
        if pf_r64(r2, V2_TRE, 80) == 1 && load8(v2m_tm + t2) == 0 {
            let ttn2 = pf_r64(r2, V2_TRE, 64);
            let j2 = 0;
            while j2 < ttn2 && j2 < V2_TTCAP fuel V2_TTCAP {
                let e2 = v2_ttp(t2, j2);
                pf_w32(e2, 16, 0, 0);
                pf_w32(e2, 16, 4, 0);
                pf_w64(e2, 16, 8, 1);
                j2 = j2 + 1;
            }
        }
        t2 = t2 + 1;
    }
    return 0;
}

// The superblock the reaped child flipped to, adopted (see the section's
// header): 0, or 4 when it is not there or does not parse. Only after the
// child is reaped (v2m_reap): a child still running may not have flipped
// the superblock, or be writing its pages (132 otherwise).
@after(v2m_reap) fn v2m_adopt() -> u64 {
    let g = wadd(v2m_gfork, 1);
    let sb = bufaddr(v2m_sb);
    if v2d_read((g % 2) * 4096, sb, 4096) != 0 || v2_sb_ok(sb) == 0 {
        v2_corrupt(2);
        return 4;
    }
    if pf_r64(sb, 4096, 16) != g || pf_r64(sb, 4096, 136) != v2_wal_id {
        v2_corrupt(2);
        return 4;
    }
    if v2_load_chain(sb) != 0 || v2m_parse() != 0 {
        v2_corrupt(2);
        return 4;
    }
    let emin = v2e_min(g);
    if v2m_free(v2m_gfork, emin) != 0 {
        v2_corrupt(2);
        return 4;
    }
    v2_gen = g;
    v2_wal_lw = pf_r64(sb, 4096, 120);
    v2_wal_seq = pf_r64(sb, 4096, 128);
    v2_npf = 0;
    v2l_drop(v2m_kfork);
    v2l_publish();
    v2m_merges = wadd(v2m_merges, 1);
    v2m_adopts = wadd(v2m_adopts, 1);
    if v2e_tab != 0 {
        pf_w64(v2e_tab, V2E_TB, 0, wadd(pf_r64(v2e_tab, V2E_TB, 0), 1));
    }
    if v2_bad != 0 {
        return 2;
    }
    return 0;
}

// Counters: 0 forks, 1 adoptions, 2 stalls, 3 pages retired, 4 retired now.
@total fn v2m_stat(i: u64) -> u64 {
    if i == 0 {
        return v2m_forks;
    }
    if i == 1 {
        return v2m_adopts;
    }
    if i == 2 {
        return v2m_stalls;
    }
    if i == 3 {
        return v2m_retired;
    }
    return v2m_nrt;
}


// --- given roots: the merge's summaries for the node (store/v2_wal.tl) ------------
// With given finalizations (v2_finalize_given) the node's summaries describe
// the superblock, not the newest layer, so a forked merge's root changes
// are the node's next summaries: the child writes them into the shared
// export (v2g_xb) after its root check and before the commit keeps them,
// and the adoption applies them (v2g_adopt), so the node's summaries then
// describe the superblock the child flipped to. An export (V2G_HDR): 0
// magic | 8 summaries | 16 v2_acct_n | 24 the generation it flips to | 32
// v2_blk | 40 v2_root_c; then each summary as v2_seg_export writes them
// (V2K_SE: trie, level, index, owner, summary), a LEAF whose value is
// loaded followed by its V2_VE value bytes (one not loaded is imported not
// loaded: v2_lazy reads it from the pages, which then hold the state).

// The summaries the merge's root changed into the export: its bytes, or 0
// when it does not fit.
// The tries the merge made or made again (v2_commit_tries: new records at
// or past the count before its commit), in the export's last V2G_MKB
// bytes: a count, then each owner (32 bytes); the account trie, deepened in
// place, shows by its depth. The adoption loads each from its TT pages even
// where the node holds a trie of that owner at that depth (an owner wiped
// and grown again in one merge).
const V2G_MKB = 4194304;
const V2G_MKCAP = 131071;         // (V2G_MKB - 32) / 32

@total fn v2g_mk_off() -> Off {
    return V2G_XB - V2G_MKB;
}

// After the child's commit: the storage tries made at index nt0 or past.
// 0, or 18 when they do not fit.
fn v2g_mk_export(nt0: u64) -> u64 {
    if v2g_xb == 0 {
        return 0;
    }
    let base = v2g_mk_off();
    let n = 0;
    let t = nt0;
    while t < v2_ntr && t < V2_TCAP fuel V2_TCAP {
        let r = v2_trp(t);
        if pf_r64(r, V2_TRE, 80) == 1 && pf_r64(r, V2_TRE, 40) == 0 {
            if n >= V2G_MKCAP {
                return 18;
            }
            rlp_copy_from(v2g_xb, V2G_XB, base + 32 + 32 * n, r, V2_TRE, 0, 32);
            n = n + 1;
        }
        t = t + 1;
    }
    pf_w64(v2g_xb, V2G_XB, base, n);
    return 0;
}

// Owner (32 bytes) in the export's made list (a forked merge's).
@span(own, 32) fn v2g_mk_has(own: u64) -> u64 {
    if v2g_xb == 0 || v2g_canary == 7 {
        return 0;
    }
    let base = v2g_mk_off();
    let n = pf_r64(v2g_xb, V2G_XB, base);
    let i = 0;
    while i < n && i < V2G_MKCAP fuel 131071 {
        if v2_eq32(mpt_sl(v2g_xb, V2G_XB, base + 32 + 32 * i, 32), own) == 1 {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

fn v2g_export() -> u64 {
    if v2g_xb == 0 {
        return 0;
    }
    let o = V2G_HDR;
    let n = 0;
    let j = v2_ubn;
    while j < v2_nun && j < V2_UCAP fuel V2_UCAP {
        let u = v2_up(j);
        let t = pf_r64(u, V2_UE, 0);
        let s = v2_sp(t, pf_r64(u, V2_UE, 8), pf_r64(u, V2_UE, 16));
        if o > V2G_XB - V2G_MKB - V2K_SE - V2_VE {
            return 0;
        }
        let w = mpt_sl(v2g_xb, V2G_XB, o, V2K_SE);
        rlp_copy_from(w, V2K_SE, 0, u, V2_UE, 0, 24);
        rlp_copy_from(w, V2K_SE, 24, v2_trp(t), V2_TRE, 0, 32);
        v2_s_cp(mpt_sl(w, V2K_SE, 56, V2_SE), s);
        o = o + V2K_SE;
        if v2_s_kind(s) == V2Kind.Leaf && pf_r8(s, V2_SE, 66) == 1 {
            rlp_copy_from(mpt_sl(v2g_xb, V2G_XB, o, V2_VE), V2_VE, 0, v2_vp(pf_r64(s, V2_SE, 72)), V2_VE, 0, V2_VE);
            o = o + V2_VE;
        }
        n = n + 1;
        j = j + 1;
    }
    let hd = mpt_sl(v2g_xb, V2G_XB, 0, V2G_HDR);
    pf_zero(hd, V2G_HDR);
    pf_w64(hd, V2G_HDR, 8, n);
    pf_w64(hd, V2G_HDR, 16, v2_acct_n);
    pf_w64(hd, V2G_HDR, 24, wadd(v2_gen, 1));
    pf_w64(hd, V2G_HDR, 32, v2_blk);
    rlp_copy_from(hd, V2G_HDR, 40, bufaddr(v2_root_c), 32, 0, 32);
    pf_w64(hd, V2G_HDR, 72, v2f_mi);
    pf_w64(hd, V2G_HDR, 80, v2f_mc);
    pf_w64(hd, V2G_HDR, 0, V2G_MAGIC);
    v2g_exports = wadd(v2g_exports, 1);
    return o;
}

// The export's summaries applied over this process's tries (undo 1: with
// undo records, as v2_root_pending makes them; 0: permanent); summaries
// of a trie dropped since the export's fork are skipped. 0, or 4 when
// there is no export.
fn v2g_import(undo: u64) -> u64 {
    if v2g_xb == 0 || pf_r64(v2g_xb, V2G_XB, 0) != V2G_MAGIC {
        return 4;
    }
    let n = pf_r64(v2g_xb, V2G_XB, 8);
    if n > V2_UCAP {
        return 4;
    }
    let un = 0;
    if undo == 1 {
        un = 1;
    }
    v2_undo_on = un;
    let s = bufaddr(v2g_s);
    let o = V2G_HDR;
    let j = 0;
    while j < n && j < V2_UCAP fuel V2_UCAP {
        if o > V2G_XB - V2K_SE - V2_VE {
            return 4;
        }
        let e = mpt_sl(v2g_xb, V2G_XB, o, V2K_SE);
        o = o + V2K_SE;
        let t = pf_r64(e, V2K_SE, 0);
        let k = pf_r64(e, V2K_SE, 8);
        let i = pf_r64(e, V2K_SE, 16);
        let es = mpt_sl(e, V2K_SE, 56, V2_SE);
        let val = 0;
        if v2_s_kind(es) == V2Kind.Leaf && pf_r8(es, V2_SE, 66) == 1 {
            val = 1;
        }
        let ok = 0;
        if t < v2_ntr && t < V2_TCAP {
            let r = v2_trp(t);
            let d = v2_tr_d(r);
            if pf_r64(r, V2_TRE, 80) == 1 && k <= d && d <= V2_DMAX && i < v2_p16(k) && v2_eq32(r, mpt_sl(e, V2K_SE, 24, 32)) == 1 {
                ok = 1;
            }
        }
        if ok == 1 {
            v2_s_cp(s, es);
            if val == 1 {
                let vi = v2_valloc();
                rlp_copy_from(v2_vp(vi), V2_VE, 0, mpt_sl(v2g_xb, V2G_XB, o, V2_VE), V2_VE, 0, V2_VE);
                pf_w64(s, V2_SE, 72, vi);
            } else if v2_s_kind(s) == V2Kind.Leaf {
                pf_w64(s, V2_SE, 72, 0);
            }
            let old = v2_sp(t, k, i);
            if un == 0 && v2_s_kind(old) == V2Kind.Leaf && pf_r8(old, V2_SE, 66) != 1 {
                // a LEAF not loaded holds no value slot to free
                pf_w8(old, V2_SE, 64, V2Kind.Empty);
            }
            v2_lv_put(t, k, i, s);
            v2g_isums = wadd(v2g_isums, 1);
        } else {
            v2g_iskip = wadd(v2g_iskip, 1);
        }
        if val == 1 {
            o = o + V2_VE;
        }
        j = j + 1;
    }
    v2_acct_n = pf_r64(v2g_xb, V2G_XB, 16);
    v2g_imports = wadd(v2g_imports, 1);
    return 0;
}

// v2m_merge for given finalizations: child 1 (the forked merger) exports
// its summary changes for the node; in-line, tests (v2g_xk) export them,
// undo them and import them again (canary 1 skips the import). 0, or
// v2m_merge's codes, or 18 when the export does not fit.
fn v2m_merge_g(child: u64) -> u64 {
    if v2l_fcount() == 0 {
        return 0;
    }
    v2g_flat_begin();
    let fb = v2f_fb;
    let p = v2m_plan();
    v2f_use = 0;
    v2f_chk = 0;
    if p == 0 {
        v2_abort();
        v2l_off = 0;
        return v2m_rc;
    }
    // an owner the merged batch wipes is rooted whole (v2_owner_root): a
    // trie made for it after the wipe (by a recovery's replay) would keep
    // the summaries of the block it was made at, so it goes
    v2g_drop_wiped();
    if child == 1 || v2g_xk == 1 {
        if v2g_export() == 0 {
            v2m_cancel(p);
            return 18;
        }
        if child == 0 {
            v2_undo();
            if v2g_canary != 1 && v2g_import(1) != 0 {
                v2m_cancel(p);
                return 18;
            }
        }
    }
    // the commit makes and deepens tries from this root's counts, as each
    // finalization did before given roots (the node then loads them at the
    // adoption: v2g_load_new), so no trie stays whole or shallow while it
    // grows and the merge's own root stays as cheap as the tries allow
    if v2g_canary != 5 {
        v2g_mk = 1;
    }
    let nt0 = v2_ntr;
    if v2g_xb != 0 {
        pf_w64(v2g_xb, V2G_XB, v2g_mk_off(), 0);
    }
    let w = v2m_write(p);
    v2g_mk = 0;
    if w == 0 {
        v2_abort();
        v2l_off = 0;
        return v2m_rc;
    }

    let s = v2m_sync(w);
    if s == 0 {
        return 2;
    }
    let f = v2m_flip(s);
    if f == 0 {
        return 2;
    }
    let rc = v2m_done(f);
    if rc == 0 && child == 0 && v2f_n != 0 {
        // in-line: every finalized layer merged, so no record is needed
        v2f_keep_after(fb);
    }
    if rc == 0 && child == 1 && v2g_mk_export(nt0) != 0 {
        // the adoption could not tell the tries made: the child fails, so
        // the node halts and its reopen loads the superblock whole
        return 18;
    }
    return rc;
}

// After v2m_adopt, for a job forked with given finalizations: its export
// (of the generation adopted) applied, so the summaries describe the new
// superblock. 0, or 4.
@after(v2m_adopt) fn v2g_adopt() -> u64 {
    if v2g_xb == 0 || pf_r64(v2g_xb, V2G_XB, 0) != V2G_MAGIC || pf_r64(v2g_xb, V2G_XB, 24) != v2_gen {
        v2_corrupt(2);
        return 4;
    }
    if v2g_canary != 1 {
        let rc = v2g_import(0);
        if rc != 0 {
            v2_corrupt(2);
            return rc;
        }
    }
    pf_w64(v2g_xb, V2G_XB, 0, 0);
    // the merger's bucket records counted here; records of the blocks it
    // merged are needed no more
    v2f_inst = wadd(v2f_inst, pf_r64(v2g_xb, V2G_XB, 72));
    v2f_cmps = wadd(v2f_cmps, pf_r64(v2g_xb, V2G_XB, 80));
    v2f_keep_after(pf_r64(v2g_xb, V2G_XB, 32));
    // the storage tries the child dropped (owners its batch wiped:
    // v2m_merge_g): this process made none since the fork, so a live one
    // the adopted superblock does not name is one of them
    if v2m_tm == 0 {
        exit(V2_HALT);
    }
    let t = 1;
    while t < v2_ntr && t < V2_TCAP fuel V2_TCAP {
        let r = v2_trp(t);
        if pf_r64(r, V2_TRE, 80) == 1 && pf_r64(r, V2_TRE, 40) == 0 && load8(v2m_tm + t) == 0 {
            v2_trie_drop(t);
            v2g_drops = wadd(v2g_drops, 1);
        }
        t = t + 1;
    }
    let rc2 = 0;
    if v2g_canary != 6 {
        rc2 = v2g_load_new();
    }
    // every TT page those drops (and the account trie's reset) let go was
    // the old superblock's, which the child already retired: none is freed
    // again
    v2_npf = 0;
    if rc2 != 0 {
        v2_corrupt(2);
        return 4;
    }
    return 0;
}

// The tries the adopted superblock names that this process lacks or holds
// at another depth (the merge made or deepened them: v2m_merge_g), each
// made here at the superblock's depth over its TT pages, as an open loads
// them (v2_load_pages): the buckets from the pages, the levels above
// recomputed. The account trie (kind 1) is reset in place. 0, or 2.
fn v2g_load_new() -> u64 {
    let own = bufaddr(v2m_own);
    let q = 0;
    while q < v2g_nnew && q < 4096 fuel 4096 {
        v2_mrp = v2g_newo[q];
        v2_mr32(own);
        let d = v2_mr8();
        let kind = v2_mr8();
        let ttn = v2_mr8();
        if d < 1 || d > V2_DMAX || kind > 1 || ttn != (v2_p16(d) + V2_TPP - 1) / V2_TPP {
            return 2;
        }
        let t = 0;
        if kind == 1 {
            if v2g_acct_reset(d) != 0 {
                return 2;
            }
        } else {
            let old = v2_trie_find(own);
            if old != V2_NONE {
                v2_trie_drop(old);
            }
            t = v2_trie_new(own, 0, d);
        }
        let j = 0;
        while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
            let w2 = v2_mr8();
            let e = v2_ttp(t, j);
            pf_w32(e, 16, 0, w2 & 0xFFFFFFFF);
            pf_w32(e, 16, 4, w2 >> 32);
            pf_w64(e, 16, 8, 0);
            j = j + 1;
        }
        if v2g_tt_load(t) != 0 {
            return 2;
        }
        v2g_loads = wadd(v2g_loads, 1);
        q = q + 1;
    }
    v2g_nnew = 0;
    return 0;
}

// Trie t's buckets read from its TT pages and its upper levels rebuilt
// over the pages alone (v2_load_pages for one trie). 0, or 2.
fn v2g_tt_load(t: u64) -> u64 {
    let r = v2_trp(t);
    let d2 = v2_tr_d(r);
    let ttn = pf_r64(r, V2_TRE, 64);
    let nb = v2_p16(d2);
    let j = 0;
    while j < ttn && j < V2_TTCAP fuel V2_TTCAP {
        let e = v2_ttp(t, j);
        let pg2 = v2_pgb(4);
        if v2_pget(pf_r32(e, 16, 0), pf_r32(e, 16, 4), PageKind.Tt, pg2) == 0 {
            return 2;
        }
        let i = 0;
        let b0 = j * V2_TPP;
        while i < V2_TPP && b0 + i < nb fuel V2_TPP {
            if v2_tt_dec(t, d2, b0 + i, mpt_sl(pg2, 4096, PF_HDR + i * V2_TE, V2_TE)) != 0 {
                return 2;
            }
            i = i + 1;
        }
        j = j + 1;
    }
    // the levels above are the superblock's: a bucket whose summary needs
    // its leaves (v2_lazy) reads the pages alone, not the delta layers of
    // the blocks after it
    let off = v2l_off;
    v2l_off = 1;
    v2_fix_up(t);
    v2l_off = off;
    return v2_bad;
}

// The account trie's record (t = 0) made again at depth d over fresh
// summaries, its old TT pages not freed (the child that deepened it retired
// them): v2_acct_trie_rebuild's record without its fill. 0, or 2.
fn v2g_acct_reset(d: u64) -> u64 {
    let r = v2_trp(0);
    let ents = v2_lbase(d + 1);
    let ttn2 = (v2_p16(d) + V2_TPP - 1) / V2_TPP;
    let bytes = ents * V2_SE;
    if v2_lvhw > V2_LVB || bytes > V2_LVB - v2_lvhw || v2_tthw > V2_TTCAP || ttn2 > V2_TTCAP - v2_tthw {
        return 2;
    }
    if v2_lv == 0 {
        exit(V2_HALT);
    }
    pf_w64(r, V2_TRE, 32, d);
    pf_w64(r, V2_TRE, 48, v2_lvhw);
    pf_w64(r, V2_TRE, 56, ents);
    pf_w64(r, V2_TRE, 64, ttn2);
    pf_w64(r, V2_TRE, 72, v2_tthw);
    pf_zero(mpt_sl(v2_lv, V2_LVB, v2_lvhw, bytes), bytes);
    let nh = v2_lvhw + bytes;
    let nt = v2_tthw + ttn2;
    if nh > V2_LVB || nt > V2_TTCAP {
        return 2;
    }
    v2_lvhw = nh;
    v2_tthw = nt;
    return 0;
}

// Tests: every live trie no deeper-bound than a merge leaves it: its level-0
// count at most 4 v2_bk() per bucket (or V2_DMAX), and the account trie
// split once it holds more than 2 v2_bk() accounts. 1 when it holds.
fn v2g_depth_ok() -> u64 {
    let t = 0;
    while t < v2_ntr && t < V2_TCAP fuel V2_TCAP {
        let r = v2_trp(t);
        let d = v2_tr_d(r);
        if pf_r64(r, V2_TRE, 80) == 1 && d >= 1 && d < V2_DMAX {
            let cnt = v2_s_cnt(v2_sp(t, 0, 0));
            if cnt / v2_p16(d) > 4 * v2_bk() {
                return 0;
            }
        }
        t = t + 1;
    }
    let d0 = v2_tr_d(v2_trp(0));
    if d0 == 0 && v2_acct_n > 2 * v2_bk() {
        return 0;
    }
    return 1;
}



// --- bucket records (store/v2_root.tl's v2f_ section) ---------------------------
// r3's per-bucket summaries of a finalized block (V2F_RE records): taken
// here before the block's finalization, kept by it, installed by the
// merges in place of rebuilding the buckets from their leaves (see
// v2_root.tl). v2g_selfcheck 1 (every test driver) rebuilds and checks
// at every merge; 0 every TL_V2_RECHECK-th (default 16, at most 64) and a
// sample of the buckets in the merges between (v2f_samp); 2 (tests of the
// install path) none.
var v2g_selfcheck: u64;

// Block's records (n bytes of V2F_RE-byte records at buf), for its next
// finalization (v2_finalize_given, or v2_finalize_kept of that block),
// called right before it; they replace any records an earlier call left
// pending. A record whose owner has no trie, or whose D is not its trie's
// depth, is dropped (counted: v2f_stat 3). 0, or 9 (n not a whole number
// of records, more than V2F_PCAP of them, or a record out of range:
// nothing pending), 12 (not open).
@span(buf, n) fn v2g_buckets(block: u64, buf: u64, n: u64) -> u64 {
    if v2_isopen == 0 || v2w_on == 0 {
        return 12;
    }
    v2f_init();
    v2f_np = 0;
    v2f_pblk = block;
    let k = n / V2F_RE;
    if n % V2F_RE != 0 || k > V2F_PCAP {
        return 9;
    }
    let i = 0;
    while i < k && i < V2F_PCAP fuel V2F_PCAP {
        let rc = v2f_take(block, mpt_sl(buf, n, i * V2F_RE, V2F_RE));
        if rc == 2 {
            v2f_np = 0;
            return 9;
        }
        i = i + 1;
    }
    if v2f_canary == 1 {
        // canary: the records count before their block is final
        v2f_flush(block);
    }
    return 0;
}

// The map's record of every bucket the newest finalized layer (block's)
// touched dropped, then block's pending records kept: a bucket's record is
// the newest finalized block's that touched it, or there is none.
fn v2g_bk_final(block: u64) -> u64 {
    let nf = v2l_fcount();
    if v2f_n != 0 && nf > 0 {
        v2f_ps_build(block);
        let l = nf - 1;
        let d0 = v2_tr_d(v2_trp(0));
        if d0 >= 1 && d0 <= V2_DMAX {
            let na = v2l_na(l);
            let a = 0;
            while a < na && a < V2_SACAP fuel V2_SACAP {
                v2f_kill_np(v2_k8(mpt_sl(v2l_ae(l, a), V2L_AE, 0, 8)) >> (64 - 4 * d0));
                a = a + 1;
            }
        }
        let ns = v2l_ns(l);
        let s = 0;
        let t = V2_NONE;
        let sh = 64;
        let own = bufaddr(v2m_own);
        let lk = 0;
        v2_zero32(own);
        while s < ns && s < V2_SSCAP fuel V2_SSCAP {
            let r = v2l_se(l, s);
            if s == 0 || v2_eq32(r, own) == 0 {
                v2_cp32(own, mpt_sl(r, V2_SSE, 0, 32));
                t = v2_trie_find(own);
                sh = 64;
                if t != V2_NONE && t < V2_TCAP {
                    let d = v2_tr_d(v2_trp(t));
                    if d >= 1 && d <= V2_DMAX {
                        sh = 64 - 4 * d;
                    }
                }
            }
            if sh < 64 && t < V2_TCAP {
                // the slots are in (owner, hashed key) order: a bucket's
                // run of them is killed once
                let key = (t << 24) | (v2_k8(mpt_sl(r, V2_SSE, 32, 8)) >> sh);
                if s == 0 || key != lk {
                    v2f_kill_np(key);
                    lk = key;
                }
            }
            s = s + 1;
        }
    }
    v2f_flush(block);
    return 0;
}

// A given-roots merge's root takes the records of its blocks (its newest:
// the newest finalized layer's), checking them by rebuilding every dirty
// bucket when it is a self-check merge.
fn v2g_flat_begin() -> u64 {
    v2f_use = 0;
    v2f_chk = 0;
    v2f_mi = 0;
    v2f_mc = 0;
    let nf = v2l_fcount();
    if nf == 0 {
        return 0;
    }
    v2f_fb = v2l_block(nf - 1);
    if v2f_n == 0 {
        return 0;
    }
    v2f_use = 1;
    v2f_merge_start();
    let every = v2f_recheck();
    v2f_sampoff = 0;
    if v2g_selfcheck == 2 {
        v2f_sampoff = 1;
    }
    if v2g_selfcheck != 2 && (v2g_selfcheck == 1 || every <= 1 || wadd(v2_gen, 1) % every == 0) {
        v2f_chk = 1;
    }
    return 0;
}


// v2e_reserve for a reader that reads the pages alone (r3's workers under
// given roots, store/v3_r3p.tl): only the generation is pinned, so the
// delta ring reuses the layers' bytes as if it did not exist.
fn v2e_reserve_gen() -> u64 {
    let slot = v2e_reserve();
    if slot != 0 {
        v2l_pin_set(slot - 1, 0, 0);
    }
    return slot;
}

unitless v2e_view "writes the engine's counters into out (a snapshot) and returns 0; not a consensus view";
