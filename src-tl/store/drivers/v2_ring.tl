// v2_ring.tl: datadir v2's WAL ring guard (store/v2_wal.tl v2b_log) over
// simdisk (tests/store/v2_ring.sh). The ring is 1 MiB (the simulated
// device's last 2 MiB + 4 KiB: two mirrored halves and the header page),
// merges run only past half the ring (v2w_config: k and the layer budget
// out of reach), and each block puts one account and the slots that make
// its record the size the scenario names. Each scenario finalizes its
// blocks in order:
//   - a record that would reach the live records (the ring wrapped or not,
//     the record wrapping to 0 or not, low water 0, nothing live) must be
//     refused (v2_finalize 9) at exactly the scenario's block, and no other;
//   - every record placed must not overlap a record not merged yet (the
//     driver's own list of records and the superblock's WAL seq);
//   - after a power loss (sd_crash) the reopen (WAL recovery) must be at the
//     last acknowledged block with every slot as the model has it, and one
//     more block must finalize.
// The last scenario runs 80 blocks of 16-208 KiB records through many
// wraps and merges and must refuse none.
// Usage: v2_ring [SCENARIO [VERBOSE]] (SCENARIO 1-7, 0: all in one process;
// tests/store/v2_ring.sh runs each in its own). The last line is
// "v2_ring scenarios=N fail=F"; exit 0 when F is 0.

const VR_SIM = 67108864;
const VR_RESV = 2101248;          // 2 MiB + 4 KiB: a ring (v2w_size) of 1 MiB
const VR_NK = 8192;               // slot keys
const VR_NE = 128;                // records in the driver's list
const VR_NS = 8;                  // scenarios

var vr_addr: [u8; 32];
var vr_key: [u8; 32];
var vr_val: [u8; 32];
var vr_out: [u8; 32];
var vr_bal: [u8; 32];
var vr_cc: [u8; 32];
var vr_path: [u8; 4096];
var vr_last: [u64; 8192];         // the block that last wrote each key (0: none)
var vr_es: [u64; 128];            // records not merged: start, end, seq, block
var vr_ee: [u64; 128];
var vr_eq: [u64; 128];
var vr_eb: [u64; 128];
@capacity(VR_NE, drop) var vr_ne: u64;
var vr_sz: [u64; 128];            // the scenario's record sizes (KiB)
var vr_nb: u64;
var vr_refuse: u64;               // the block whose record must be refused (0: none)
var vr_fail: u64;
var vr_verbose: u64;
var vr_words: [u8; 284] = "v2_ring scen=| block=| FAIL not refused rc=| FAIL refused early rc=| FAIL overwrote live block=| FAIL reopen rc=| FAIL opened at block=| acked=| FAIL slot=| refused=| ok|v2_ring scenarios=| fail=| at=| n=| lw=| pos=| FAIL next block rc=| FAIL record bytes=| live=| power loss, reopen|";

fn vr_say(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 284 && w < k fuel 284 {
        if vr_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 284 && vr_words[i] != '|' fuel 284 {
        put(vr_words[i]);
        i = i + 1;
    }
    return 0;
}

fn vr_bad(sc: u64, b: u64, k: u64, v: u64) -> u64 {
    vr_fail = wadd(vr_fail, 1);
    vr_say(0);
    put_num(sc);
    vr_say(1);
    put_num(b);
    vr_say(k);
    put_num(v);
    vr_say(15);
    put_num(v2_wal_lw);
    vr_say(16);
    put_num(v2w_pos);
    put(10);
    flush();
    return 0;
}

// The slot key k and the value block b writes there.
fn vr_kv(k: u64, b: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(bufaddr(vr_key) + i, 0);
        store8(bufaddr(vr_val) + i, 0);
        i = i + 1;
    }
    store8(bufaddr(vr_key) + 29, 7);
    store8(bufaddr(vr_key) + 30, (k >> 8) & 255);
    store8(bufaddr(vr_key) + 31, k & 255);
    store64(bufaddr(vr_val), b);
    store64(bufaddr(vr_val) + 8, k);
    store8(bufaddr(vr_val) + 31, 1);
    return 0;
}

// Block b: the account and the slots whose record is kib KiB (header 512,
// one account 176, a slot 104, the meta 256, padded to 512), finalized.
fn vr_block(b: u64, kib: u64) -> u64 {
    let ns = 0;
    if kib >= 1 && kib <= 1024 {
        ns = (kib * 1024 - 944) / 104;
    }
    store64(bufaddr(vr_bal), b);
    let rc = v2_put_account(bufaddr(vr_addr), b, bufaddr(vr_bal), bufaddr(v2_kempty), bufaddr(vr_cc));
    if rc != 0 {
        return wadd(1000, rc);
    }
    let k = 0;
    while k < ns && k < VR_NK fuel 8192 {
        vr_kv(k, b);
        rc = v2_put_slot(bufaddr(vr_addr), bufaddr(vr_key), bufaddr(vr_val));
        if rc != 0 {
            return wadd(2000, rc);
        }
        k = k + 1;
    }
    rc = v2_finalize(b);
    if rc == 0 {
        k = 0;
        while k < ns && k < VR_NK fuel 8192 {
            vr_last[k] = b;
            k = k + 1;
        }
    }
    return rc;
}

// Records the superblock covers (seq below its WAL seq) leave the list.
fn vr_prune() -> u64 {
    let i = 0;
    let j = 0;
    while i < vr_ne && i < VR_NE fuel 128 {
        if vr_eq[i] >= v2_wal_seq && j < VR_NE {
            vr_es[j] = vr_es[i];
            vr_ee[j] = vr_ee[i];
            vr_eq[j] = vr_eq[i];
            vr_eb[j] = vr_eb[i];
            j = j + 1;
        }
        i = i + 1;
    }
    vr_ne = j;
    return 0;
}

fn vr_scen(sc: u64) -> u64 {
    vr_refuse = 0;
    vr_nb = 0;
    if sc == 1 {
        // merged at 600K (low water 600K), then 600K-900K live; the next
        // wraps to 0 and ends at the low water exactly: pos == low water
        // reads as empty, and the block after overwrites 600K-900K
        vr_nb = 5;
        vr_refuse = 4;
        vr_sz[0] = 300;
        vr_sz[1] = 300;
        vr_sz[2] = 300;
        vr_sz[3] = 600;
        vr_sz[4] = 100;
    } else if sc == 2 {
        // low water 0 with live records: a record that wraps to 0 over them
        vr_nb = 3;
        vr_refuse = 2;
        vr_sz[0] = 300;
        vr_sz[1] = 800;
        vr_sz[2] = 100;
    } else if sc == 3 {
        // nothing live (merged at 600K): a record that wraps past the old
        // low water starts the ring again at 0 with the low water (before,
        // pos ended above the low water, the live bytes undercounted, and
        // a later wrap overwrote the record)
        vr_nb = 5;
        vr_refuse = 0;
        vr_sz[0] = 300;
        vr_sz[1] = 300;
        vr_sz[2] = 700;
        vr_sz[3] = 100;
        vr_sz[4] = 300;
    } else if sc == 4 {
        // the ring wrapped (pos 200K, low water 800K): a record that does
        // not wrap and ends at the low water exactly
        vr_nb = 6;
        vr_refuse = 5;
        vr_sz[0] = 400;
        vr_sz[1] = 400;
        vr_sz[2] = 100;
        vr_sz[3] = 200;
        vr_sz[4] = 600;
        vr_sz[5] = 100;
    } else if sc == 5 {
        // the ring wrapped (pos 400K, low water 1000K): a record that wraps
        // to 0 again, over 0-400K, shorter than the low water
        vr_nb = 5;
        vr_refuse = 4;
        vr_sz[0] = 500;
        vr_sz[1] = 500;
        vr_sz[2] = 400;
        vr_sz[3] = 700;
        vr_sz[4] = 100;
    } else if sc == 6 {
        // the ring wrapped: a record that does not wrap and ends past the
        // low water (refused before as well)
        vr_nb = 5;
        vr_refuse = 5;
        vr_sz[0] = 400;
        vr_sz[1] = 400;
        vr_sz[2] = 100;
        vr_sz[3] = 200;
        vr_sz[4] = 700;
    } else if sc == 8 {
        // records of over half the ring (as tests/store/crashmc.sh's wrap
        // kind): each merged before the next, which wraps with nothing
        // live and starts the ring again at 0 (before, the second ended
        // at the low water and the third overwrote it)
        vr_nb = 6;
        let i = 0;
        while i < 6 fuel 6 {
            vr_sz[i] = 590;
            i = i + 1;
        }
    } else {
        // normal running (7): 80 blocks of 16-208 KiB, merges past half the
        // ring, many wraps, none refused
        vr_nb = 80;
        let i = 0;
        while i < 80 fuel 80 {
            vr_sz[i] = 16 + (i * 37 + 11) % 13 * 16;
            i = i + 1;
        }
    }
    return 0;
}

fn vr_run(sc: u64) -> u64 {
    vr_scen(sc);
    sd_init(VR_SIM, sc);
    v2wd_reserve(VR_RESV);
    v2w_config(1000000, 1073741824, 0);
    vr_path[0] = 0;
    let rc = v2w_create(bufaddr(vr_path), 0);
    if rc != 0 {
        vr_bad(sc, 0, 5, rc);
        return 0;
    }
    let i = 0;
    while i < VR_NK fuel 8192 {
        vr_last[i] = 0;
        i = i + 1;
    }
    vr_ne = 0;
    let acked = 0;
    let refused = 0;
    let b = 1;
    while b <= vr_nb && b <= 128 fuel 128 {
        vr_prune();
        let bytes0 = v2w_bytes;
        let seq = v2w_seq;
        let kib = vr_sz[b - 1];
        rc = vr_block(b, kib);
        if rc != 0 {
            if b == vr_refuse && rc == 9 {
                refused = b;
            } else {
                vr_bad(sc, b, 3, rc);
            }
            break;
        }
        if b == vr_refuse {
            vr_bad(sc, b, 2, 0);
        }
        acked = b;
        let n = wsub(v2w_bytes, bytes0);
        let at = wsub(v2w_pos, n);
        if n != kib * 1024 {
            vr_bad(sc, b, 18, n);
        }
        if vr_verbose == 1 {
            vr_say(0);
            put_num(sc);
            vr_say(1);
            put_num(b);
            vr_say(13);
            put_num(at);
            vr_say(14);
            put_num(n);
            vr_say(15);
            put_num(v2_wal_lw);
            vr_say(16);
            put_num(v2w_pos);
            vr_say(19);
            put_num(v2w_live());
            put(10);
            flush();
        }
        i = 0;
        while i < vr_ne && i < VR_NE fuel 128 {
            if at < vr_ee[i] && vr_es[i] < wadd(at, n) {
                vr_bad(sc, b, 4, vr_eb[i]);
            }
            i = i + 1;
        }
        if vr_ne < VR_NE {
            vr_es[vr_ne] = at;
            vr_ee[vr_ne] = wadd(at, n);
            vr_eq[vr_ne] = seq;
            vr_eb[vr_ne] = b;
            vr_ne = vr_ne + 1;
        }
        b = b + 1;
    }
    // power loss, then WAL recovery (a record it finds damaged, such as one
    // a later record overwrote, stops the run: exit 94, V2_CORRUPT)
    vr_say(0);
    put_num(sc);
    vr_say(7);
    put_num(acked);
    vr_say(20);
    put(10);
    flush();
    sd_crash();
    v2w_drop();
    rc = v2w_open(bufaddr(vr_path));
    if rc != 0 {
        vr_bad(sc, acked, 5, rc);
        return 0;
    }
    if v2_block() != acked {
        vr_bad(sc, acked, 6, v2_block());
    }
    let k = 0;
    let sbad = 0;
    while k < VR_NK fuel 8192 {
        vr_kv(k, vr_last[k]);
        let found = v2_slot(bufaddr(vr_addr), bufaddr(vr_key), bufaddr(vr_out));
        let ok = 1;
        if vr_last[k] == 0 {
            if found != 0 {
                ok = 0;
            }
        } else if found == 0 {
            ok = 0;
        } else {
            let j = 0;
            while j < 32 fuel 32 {
                if load8(bufaddr(vr_out) + j) != load8(bufaddr(vr_val) + j) {
                    ok = 0;
                }
                j = j + 1;
            }
        }
        if ok == 0 && sbad == 0 {
            sbad = 1;
            vr_bad(sc, acked, 8, k);
        }
        k = k + 1;
    }
    rc = vr_block(wadd(v2_block(), 1), 16);
    if rc != 0 {
        vr_bad(sc, v2_block(), 17, rc);
    }
    v2w_drop();
    vr_say(0);
    put_num(sc);
    vr_say(7);
    put_num(acked);
    vr_say(9);
    put_num(refused);
    vr_say(10);
    put(10);
    flush();
    return 0;
}

fn main() -> u64 {
    let only = mv_argnum(1, 0);
    vr_verbose = mv_argnum(2, 0);
    mm_init();
    store8(bufaddr(vr_addr), 0x5A);
    store8(bufaddr(vr_addr) + 19, 0x17);
    let sc = 1;
    let ran = 0;
    while sc <= VR_NS fuel 8 {
        if only == 0 || only == sc {
            vr_run(sc);
            ran = wadd(ran, 1);
        }
        sc = sc + 1;
    }
    vr_say(11);
    put_num(ran);
    vr_say(12);
    put_num(vr_fail);
    put(10);
    flush();
    if vr_fail != 0 {
        return 1;
    }
    return 0;
}
