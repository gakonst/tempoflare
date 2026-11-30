// state_disk2_rd.tl: STATE_FILES=disk2's forked readers (prefix sd2r_),
// docs/DISK_NODE.md 9.5, 9.6. A process forked from the node that reads
// the store and never writes it (the split mempool process, TL_SPLITVAL:
// node/spv.tl sets st_fork_rd 3 in it). node/state_disk2.tl switches it
// to reader mode at its first st_back: it lists nothing, plans no
// root-ahead, and reads the store through the functions below. The node
// reserves its reader slot at open (sd2_rslot, when TL_SPLITVAL=1), so its
// pins hold the pages and the delta layers it is forked with; the reader
// takes the slot and moves its view to the node's newest one
// (store/v2_merge.tl v2e_advance) at its start and at every adoption after
// (a merge the node took over), so the node can free what older views
// held. A read that met a page freed under a race reads again after an
// advance. The view lags the node's by up to a merge: the reader's
// tables hold every key a block wrote since the open (their copy at the
// fork, or a write set the mirror stream replays), so the store is asked
// only for keys no block wrote since, which every view since the open
// holds. Exit 98: no slot, or a read that met a freed page SD2R_TRIES
// times in a row.
//
// Checked: the store reads keep the spans store/v2.tl declares.

@deterministic;

const SD2R_TRIES = 8;

var sd2r_on: u64;                 // 1: this process is a reader
var sd2r_again: u64;              // reads run again after an advance
var sd2r_slot_id: u64;            // the reader slot it holds (v2e_reserve's id + 1)
var sd2r_adopt: u64;              // the node's adoptions at its last advance
// counters: advances, ns in them, and of them those a read made (sd2r_begin)
var sd2r_n_adv: u64;
var sd2r_ns_adv: u64;
var sd2r_n_radv: u64;
var sd2r_ns_radv: u64;

@total fn sd2r_is() -> u64 {
    return sd2r_on;
}

@total fn sd2r_agains() -> u64 {
    return sd2r_again;
}

// The view moved to the node's newest: exit 98 when it cannot be.
fn sd2r_advance() -> u64 {
    let t0 = r3s_now();
    sd2r_adopt = v2e_adoptions();
    if v2e_advance(sd2r_slot_id) != 0 {
        exit(98);
    }
    sd2r_n_adv = wadd(sd2r_n_adv, 1);
    sd2r_ns_adv = wadd(sd2r_ns_adv, wsub(r3s_now(), t0));
    return 0;
}

// The adoptions the view has not followed yet (0: it is current).
fn sd2r_behind() -> u64 {
    if sd2r_on != 1 {
        return 0;
    }
    return wsub(v2e_adoptions(), sd2r_adopt);
}

// This process becomes a reader over the slot the node reserved for it.
fn sd2r_start(slot: u64) -> u64 {
    sd2r_on = 1;
    v2_rd_on();
    v2_rd_index_only();
    if slot == 0 || v2e_hold(slot) == 0 {
        exit(98);
    }
    sd2r_slot_id = slot;
    return sd2r_advance();
}

// Before a read (or an iteration) that may meet a freed page; a reader
// moves its view on once the node adopted a merge since its last move.
fn sd2r_begin() -> u64 {
    if sd2r_on == 1 {
        if v2e_adoptions() != sd2r_adopt && sd2r_ready() == 1 {
            let n0 = sd2r_ns_adv;
            sd2r_advance();
            sd2r_n_radv = wadd(sd2r_n_radv, 1);
            sd2r_ns_radv = wadd(sd2r_ns_radv, wsub(sd2r_ns_adv, n0));
        }
        v2_rd_clear();
    }
    return 0;
}

// 1 when a read may move the view on now (store/v2.tl's shared index: the
// owner handled the newest generation, it is off, or SD2R_SXW ns passed
// since the first read that waited); 0 keeps the view, pinned, a while.
const SD2R_SXW = 250000000;
var sd2r_sxt0: u64;
fn sd2r_ready() -> u64 {
    if v2sx_view_ready() == 1 {
        sd2r_sxt0 = 0;
        return 1;
    }
    let now = r3s_now();
    if sd2r_sxt0 == 0 {
        sd2r_sxt0 = now;
        return 0;
    }
    if wsub(now, sd2r_sxt0) > SD2R_SXW {
        sd2r_sxt0 = 0;
        return 1;
    }
    return 0;
}

// Counters: 0 advances, 1 their us, 2 those a read made, 3 their us.
@total fn sd2r_stat(i: u64) -> u64 {
    if i == 0 {
        return sd2r_n_adv;
    }
    if i == 1 {
        return sd2r_ns_adv / 1000;
    }
    if i == 2 {
        return sd2r_n_radv;
    }
    return sd2r_ns_radv / 1000;
}

// After it, the t-th try (from 0): 1 when it met a freed page and must run
// again (after an advance), else 0; exit 98 past SD2R_TRIES.
fn sd2r_retry(t: u64) -> u64 {
    if sd2r_on == 0 || v2_rd_bad() == 0 {
        return 0;
    }
    if t >= SD2R_TRIES - 1 {
        exit(98);
    }
    sd2r_again = wadd(sd2r_again, 1);
    sd2r_advance();
    v2_rd_clear();
    return 1;
}

@span(addr, 20, dst, 136) fn sd2r_account(addr: u64, dst: u64) -> u64 {
    let t = 0;
    while t < SD2R_TRIES fuel SD2R_TRIES {
        sd2r_begin();
        let r = v2_account(addr, dst);
        if sd2r_retry(t) == 0 {
            return r;
        }
        t = t + 1;
    }
    exit(98);
    return 0;
}

@span(addr, 20, slot, 32, out, 32) fn sd2r_slot(addr: u64, slot: u64, out: u64) -> u64 {
    let t = 0;
    while t < SD2R_TRIES fuel SD2R_TRIES {
        sd2r_begin();
        let r = v2_slot(addr, slot, out);
        if sd2r_retry(t) == 0 {
            return r;
        }
        t = t + 1;
    }
    exit(98);
    return 0;
}

@span(hash, 32, dst, cap) fn sd2r_code(hash: CodeHash, dst: u64, cap: u64) -> u64 {
    let t = 0;
    while t < SD2R_TRIES fuel SD2R_TRIES {
        sd2r_begin();
        let r = v2_code(hash, dst, cap);
        if sd2r_retry(t) == 0 {
            return r;
        }
        t = t + 1;
    }
    exit(98);
    return 0;
}
