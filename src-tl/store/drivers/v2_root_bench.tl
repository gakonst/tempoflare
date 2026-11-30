// v2_root_bench.tl: the state root of datadir v2 (store/v2.tl,
// store/v2_root.tl) per block over a real datadir, read-only (every block
// is staged, rooted and aborted).
//
//   v2_root_bench PATH BLOCKS SLOTS ACCTS R SEED [REF [AHEAD [SPIN_US]]]
//
// Opens PATH (a state.v2 an import made), takes every owner whose trie has
// buckets (D >= 1), weighted by its leaves (a random holder of txgen's
// tokens, or a ring slot), and up to 65,536 accounts without storage.
// Each block stages SLOTS new or changed slots (random raw keys into the
// weighted owners, nonzero values) and ACCTS account updates (nonce + 1),
// then times v2_root_pending with R root workers (REF 1: v2.tl's serial
// roots), and aborts. Prints one line per block (its root, ms) and a
// summary: "v2_root_bench blocks= slots= accts= R= ms_med= ms_mean=
// ms_p90= ms_min= jobs= first_root=". The same SEED stages the same blocks,
// so every R and REF must print the same roots.

const VB_OCAP = 4096;
const VB_ACAP = 65536;
const VB_BCAP = 4096;

var vb_rng: u64;
var vb_ts: [u8; 16];
var vb_arg: [u8; 4096];
var vb_path: [u8; 4096];
var vb_addr: [u8; 20];
var vb_acct: [u8; 136];
var vb_hk: [u8; 32];
var vb_slot: [u8; 32];
var vb_val: [u8; 32];
var vb_root: [u8; 32];
var vb_first: [u8; 32];
var vb_oaddr: [u8; 81920];        // VB_OCAP owners' addresses
var vb_ow: [u64; 4096];           // cumulative leaves
@range(4097) var vb_no: u64;
var vb_aaddr: [u8; 1310720];      // VB_ACAP accounts' addresses
@range(65537) var vb_na: u64;
var vb_ms: [Micros; 4096];
var vb_ah: u64;                   // argument 8: root-ahead (each put noted, planned every 256)
var vb_spin: u64;                 // argument 9: µs the parent spends between plans           // per-block µs
var vb_words: [u8; 300] = "v2_root_bench blocks=| slots=| accts=| R=| ms_med=| ms_mean=| ms_p90=| ms_min=| jobs=| owners=| leaves=| eoas=| first_root=| open_ms=|w0_ms share,build,apply,keccak,msgs,plan,v2r_roots=|ahead rounds=| jobs=| hits=| misses=| plan_ms=|";

@trusted("raw syscall: clock_gettime(CLOCK_MONOTONIC) into its own 16-byte vb_ts; microseconds") fn vb_now() -> u64 {
    syscall6(228, 1, bufaddr(vb_ts), 0, 0, 0, 0);
    return load64(bufaddr(vb_ts)) * 1000000 + load64(bufaddr(vb_ts) + 8) / 1000;
}

@trusted("the argv intrinsic: at most cap <= 4000 bytes of argument i into the 4096-byte vb_arg; its length") fn vb_argv(i: u64, cap: u64) -> u64 {
    if cap > 4000 {
        return 0;
    }
    return argv(i, vb_arg, 0, cap);
}

fn vb_word(k: u64) -> u64 {
    let i = 0;
    let w = 0;
    while i < 300 && w < k fuel 300 {
        if vb_words[i] == '|' {
            w = w + 1;
        }
        i = i + 1;
    }
    while i < 300 && vb_words[i] != '|' fuel 300 {
        put(vb_words[i]);
        i = i + 1;
    }
    return 0;
}

fn vb_r() -> u64 {
    let x = vb_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    vb_rng = x;
    return x;
}

// Argument i as a decimal (d when missing).
fn vb_num(i: u64, d: u64) -> u64 {
    if argc() <= i {
        return d;
    }
    let n = vb_argv(i, 64);
    let v = 0;
    let j = 0;
    while j < n && j < 64 fuel 64 {
        let c = vb_arg[j];
        if c >= '0' && c <= '9' && v < 100000000000 {
            v = v * 10 + c - '0';
        }
        j = j + 1;
    }
    return v;
}

@span(p, 32) fn vb_hex(p: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let b = load8(p + i);
        let hi = b >> 4;
        let lo = b & 15;
        if hi < 10 {
            put('0' + hi);
        } else {
            put('a' + hi - 10);
        }
        if lo < 10 {
            put('0' + lo);
        } else {
            put('a' + lo - 10);
        }
        i = i + 1;
    }
    return 0;
}

// The owners with buckets (by leaves) and the accounts without storage.
fn vb_scan() -> u64 {
    v2_accounts_iter();
    let tot = 0;
    let it = 0;
    while v2_next_account(bufaddr(vb_addr), bufaddr(vb_acct)) == 1 && it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        let sr = mpt_sl(bufaddr(vb_acct), 136, 72, 32);
        if v2_eq32(sr, bufaddr(v2_eroot)) == 1 {
            if vb_na < VB_ACAP {
                rlp_copy_from(bufaddr(vb_aaddr), 1310720, vb_na * 20, bufaddr(vb_addr), 20, 0, 20);
                vb_na = vb_na + 1;
            }
        } else {
            st_keccak256(bufaddr(vb_addr), 20, bufaddr(vb_hk));
            let t = v2_trie_find(bufaddr(vb_hk));
            if t != V2_NONE && vb_no < VB_OCAP {
                let n = v2_s_cnt(v2_sp(t, 0, 0));
                tot = wadd(tot, n);
                rlp_copy_from(bufaddr(vb_oaddr), 81920, vb_no * 20, bufaddr(vb_addr), 20, 0, 20);
                vb_ow[vb_no] = tot;
                vb_no = vb_no + 1;
            }
        }
    }
    return tot;
}

// An owner, by leaves.
fn vb_owner(tot: u64) -> u64 {
    if tot == 0 || vb_no == 0 {
        return 0;
    }
    let x = vb_r() % tot;
    let lo = 0;
    let hi = vb_no;
    let it = 0;
    while lo < hi && it < 64 fuel 64 {
        it = it + 1;
        let mid = wadd(lo, wsub(hi, lo) / 2);
        if mid >= VB_OCAP {
            return 0;
        }
        if vb_ow[mid] <= x {
            lo = wadd(mid, 1);
        } else {
            hi = mid;
        }
    }
    if lo >= vb_no {
        return vb_no - 1;
    }
    return lo;
}

fn vb_rand32(p: u64, lz: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if i < lz {
            vb_slot[i] = 0;
        } else {
            vb_slot[i] = vb_r() & 255;
        }
        i = i + 1;
    }
    rlp_copy_from(p, 32, 0, bufaddr(vb_slot), 32, 0, 32);
    return 0;
}

// One block staged: slots into weighted owners, account nonces + 1.
fn vb_block(tot: u64, slots: u64, accts: u64) -> u64 {
    if vb_ah == 1 {
        v2r_ah_clear();
    }
    let k = 0;
    while k < slots && vb_no > 0 && k < 4194304 fuel 4194304 {
        let o = vb_owner(tot);
        rlp_copy_from(bufaddr(vb_addr), 20, 0, bufaddr(vb_oaddr), 81920, o * 20, 20);
        vb_rand32(bufaddr(vb_val), 29);
        vb_val[31] = vb_val[31] | 1;
        vb_rand32(bufaddr(vb_root), 0);
        if v2_put_slot(bufaddr(vb_addr), bufaddr(vb_root), bufaddr(vb_val)) != 0 {
            return 1;
        }
        k = k + 1;
        if vb_ah == 1 {
            // root-ahead: noted, planned every 256 puts after "executing"
            // vb_spin µs (the parent busy, as the node's thread is)
            v2r_ah_note(k, bufaddr(vb_addr), bufaddr(vb_root), bufaddr(vb_val));
            if k % 256 == 0 {
                v2r_ah_go();
                let ts = vb_now();
                let it = 0;
                while wsub(vb_now(), ts) < vb_spin && it < 1000000000 fuel 1000000000 {
                    it = it + 1;
                }
            }
        }
    }
    if vb_ah == 1 {
        v2r_ah_go();
    }
    let a = 0;
    while a < accts && vb_na > 0 && a < 262144 fuel 262144 {
        let i = vb_r() % vb_na;
        rlp_copy_from(bufaddr(vb_addr), 20, 0, bufaddr(vb_aaddr), 1310720, i * 20, 20);
        if v2_account(bufaddr(vb_addr), bufaddr(vb_acct)) == 1 {
            let ac = bufaddr(vb_acct);
            let nonce = pf_r64(ac, 136, 0);
            if v2_put_account(bufaddr(vb_addr), wadd(nonce, 1), mpt_sl(ac, 136, 8, 32), mpt_sl(ac, 136, 40, 32), mpt_sl(ac, 136, 104, 32)) != 0 {
                return 1;
            }
        }
        a = a + 1;
    }
    return 0;
}

fn main() -> u64 {
    if argc() < 2 {
        return 2;
    }
    let pn = vb_argv(1, 4000);
    if pn >= 4096 {
        return 2;
    }
    rlp_copy_from(bufaddr(vb_path), 4096, 0, bufaddr(vb_arg), 4096, 0, pn);
    vb_path[pn] = 0;
    let blocks = vb_num(2, 20);
    let slots = vb_num(3, 4000);
    let accts = vb_num(4, 700);
    let r = vb_num(5, 1);
    vb_rng = wadd(wmul(vb_num(6, 1), 2654435761), 12345);
    let rf = vb_num(7, 0);
    vb_ah = vb_num(8, 0);
    vb_spin = vb_num(9, 0);
    if vb_ah == 1 {
        v2r_ah_config(1);
    }
    if blocks > VB_BCAP {
        blocks = VB_BCAP;
    }
    hash_use_jit();
    v2r_config(r, 0);
    v2r_use_ref(rf, 0);
    let t0 = vb_now();
    let rc = v2_open(bufaddr(vb_path));
    let open_ms = wsub(vb_now(), t0) / 1000;
    if rc != 0 {
        put_num(rc);
        put(10);
        flush();
        return 3;
    }
    let tot = vb_scan();
    let j0 = v2r_stat(1);
    let b = 0;
    while b < blocks && b < VB_BCAP fuel VB_BCAP {
        if vb_block(tot, slots, accts) != 0 {
            return 4;
        }
        let t1 = vb_now();
        let prc = v2_root_pending(bufaddr(vb_root));
        let dt = wsub(vb_now(), t1);
        v2_abort();
        if prc != 0 {
            return 5;
        }
        vb_ms[b] = dt;
        if b == 0 {
            rlp_copy_from(bufaddr(vb_first), 32, 0, bufaddr(vb_root), 32, 0, 32);
        }
        put('b');
        put(' ');
        put_num(b);
        put(' ');
        vb_hex(bufaddr(vb_root));
        put(' ');
        put_num(dt);
        put(10);
        b = b + 1;
    }
    // sorted (insertion sort: blocks <= VB_BCAP)
    let i = 1;
    let sum = 0;
    if blocks > 0 {
        sum = vb_ms[0];
    }
    while i < blocks && i < VB_BCAP fuel VB_BCAP {
        let v = vb_ms[i];
        sum = wadd(sum, v);
        let j = i;
        while j > 0 && j < VB_BCAP && vb_ms[j - 1] > v fuel VB_BCAP {
            vb_ms[j] = vb_ms[j - 1];
            j = j - 1;
        }
        if j < VB_BCAP {
            vb_ms[j] = v;
        }
        i = i + 1;
    }
    vb_word(0);
    put_num(blocks);
    vb_word(1);
    put_num(slots);
    vb_word(2);
    put_num(accts);
    vb_word(3);
    put_num(r);
    if rf == 1 {
        put('s');
    }
    if blocks > 0 && blocks <= VB_BCAP {
        vb_word(4);
        put_num(vb_ms[blocks / 2] / 1000);
        put('.');
        put_num((vb_ms[blocks / 2] % 1000) / 100);
        vb_word(5);
        put_num(sum / blocks / 1000);
        put('.');
        put_num((sum / blocks % 1000) / 100);
        vb_word(6);
        put_num(vb_ms[(blocks * 9) / 10] / 1000);
        vb_word(7);
        put_num(vb_ms[0] / 1000);
        put('.');
        put_num((vb_ms[0] % 1000) / 100);
    }
    vb_word(8);
    put_num(wsub(v2r_stat(1), j0));
    vb_word(9);
    put_num(vb_no);
    vb_word(10);
    put_num(tot);
    vb_word(11);
    put_num(vb_na);
    vb_word(12);
    vb_hex(bufaddr(vb_first));
    vb_word(13);
    put_num(open_ms);
    put(10);
    // this process's (worker 0's) ms: shares, of them building, applying,
    // keccak256_many, and the messages it hashed
    vb_word(14);
    put_num(v2r_stat(5) / 1000000);
    put(' ');
    put_num(v2r_stat(7) / 1000000);
    put(' ');
    put_num(v2r_stat(8) / 1000000);
    put(' ');
    put_num(v2r_stat(9) / 1000000);
    put(' ');
    put_num(v2r_stat(10));
    put(' ');
    put_num(v2r_stat(6) / 1000000);
    put(' ');
    put_num(v2r_stat(11) / 1000000);
    put(10);
    if vb_ah == 1 {
        vb_word(15);
        put_num(v2r_stat(12));
        vb_word(16);
        put_num(v2r_stat(13));
        vb_word(17);
        put_num(v2r_stat(14));
        vb_word(18);
        put_num(v2r_stat(15));
        vb_word(19);
        put_num(v2r_stat(16) / 1000000);
        put(10);
    }
    flush();
    v2_close();
    return 0;
}

