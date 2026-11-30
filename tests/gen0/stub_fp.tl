// gen0 footprint tests' stub node (tests/gen0/fp.sh, fz.tl): storage of
// (20-byte account, 32-byte slot) -> word in a table, every access logged,
// whole-table snapshots. hd_map and hd_map2 are keccak256's Solidity
// layout (node/keccak.tl), so a slot is the node's.

// The node's step status (node/pc.tl's PcStatus), which the generated
// module and these stubs return.
enum PcStatus { Ok, Rev, Oog, Uns, NotPc, }

const FZ_CAP = 1024;
const FZ_LOG = 512;
const FZ_SNAP = 4;
var t_acct: [u8; 20];
var fz_acc: [u8; 20480];
var fz_key: [u8; 32768];
var fz_val: [u8; 32768];
@capacity(FZ_CAP, fatal) var fz_n: u64;
// the access log: entry, 1 for a write
var fz_le: [u64; 512];
var fz_lw: [u64; 512];
@capacity(FZ_LOG, drop) var fz_nl: u64;
var fz_lov: u64;
// snapshots
var fz_sacc: [u8; 81920];
var fz_skey: [u8; 131072];
var fz_sval: [u8; 131072];
var fz_sn: [u64; 4];
var fz_mb: [u8; 64];

fn nd_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

@total @span(a, n) @pre(n <= 1024) fn hd_zero(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1024 {
        store8(a + i, 0);
        i = i + 1;
    }
    return 0;
}

@total @span(d, n, s, n) @pre(n <= 1024) fn hd_copy(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1024 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

// A copy of any length (the snapshots).
fn fz_bcopy(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

fn hd_eq(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        if load8(a + i) != load8(b + i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn hd_iszero(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1048576 {
        if load8(a + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@total @span(out32, 32) fn hd_u64_32(out32: u64, v: u64) -> u64 {
    hd_zero(out32, 32);
    let i = 0;
    while i < 8 fuel 8 {
        store8(out32 + 31 - i, (v >> (8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

// keccak256(pad32(key[0..klen]) || pad32(slot)), as node/handler.tl
fn hd_map(out32: u64, key: u64, klen: u64, slot: u64) -> u64 {
    let b = bufaddr(fz_mb);
    hd_zero(b, 64);
    hd_copy(b + 32 - klen, key, klen);
    hd_u64_32(b + 32, slot);
    keccak256(b, 64, out32);
    return 0;
}

// keccak256(pad32(key[0..klen]) || base32)
fn hd_map2(out32: u64, key: u64, klen: u64, base32: u64) -> u64 {
    let b = bufaddr(fz_mb);
    hd_zero(b, 64);
    hd_copy(b + 32 - klen, key, klen);
    hd_copy(b + 32, base32, 32);
    keccak256(b, 64, out32);
    return 0;
}

// The entry of (a20, k32), made (zero) when new.
fn fz_ent(a20: u64, k32: u64) -> u64 {
    let i = 0;
    while i < fz_n fuel 1024 {
        if hd_eq(bufaddr(fz_acc) + 20 * i, a20, 20) == 1 && hd_eq(bufaddr(fz_key) + 32 * i, k32, 32) == 1 {
            return i;
        }
        i = i + 1;
    }
    if fz_n >= FZ_CAP {
        put_num(fz_n);
        flush();
        exit(94);
    }
    hd_copy(bufaddr(fz_acc) + 20 * fz_n, a20, 20);
    hd_copy(bufaddr(fz_key) + 32 * fz_n, k32, 32);
    hd_zero(bufaddr(fz_val) + 32 * fz_n, 32);
    fz_n = fz_n + 1;
    return fz_n - 1;
}

fn fz_note(e: u64, w: u64) -> u64 {
    if fz_nl >= FZ_LOG {
        fz_lov = 1;
        return 0;
    }
    fz_le[fz_nl] = e;
    fz_lw[fz_nl] = w;
    fz_nl = fz_nl + 1;
    return 0;
}

fn hd_sload(a20: u64, k32: u64, out32: u64) -> u64 {
    let e = fz_ent(a20, k32);
    fz_note(e, 0);
    hd_copy(out32, bufaddr(fz_val) + 32 * e, 32);
    return 0;
}

fn hd_peek(a20: u64, k32: u64, out32: u64) -> u64 {
    return hd_sload(a20, k32, out32);
}

fn hd_sstore(a20: u64, k32: u64, v32: u64) -> u64 {
    let e = fz_ent(a20, k32);
    fz_note(e, 1);
    hd_copy(bufaddr(fz_val) + 32 * e, v32, 32);
    return 0;
}

fn np_sload(a20: u64, k32: u64, out32: u64) -> PcStatus {
    hd_sload(a20, k32, out32);
    return PcStatus.Ok;
}

fn np_sstore(a20: u64, k32: u64, v32: u64) -> PcStatus {
    hd_sstore(a20, k32, v32);
    return PcStatus.Ok;
}

fn np_group_load(a20: u64, k32: u64) -> PcStatus {
    fz_note(fz_ent(a20, k32), 0);
    return PcStatus.Ok;
}

// Snapshot k := the table.
fn fz_save(k: u64) -> u64 {
    fz_bcopy(bufaddr(fz_sacc) + 20480 * k, bufaddr(fz_acc), 20 * fz_n);
    fz_bcopy(bufaddr(fz_skey) + 32768 * k, bufaddr(fz_key), 32 * fz_n);
    fz_bcopy(bufaddr(fz_sval) + 32768 * k, bufaddr(fz_val), 32 * fz_n);
    fz_sn[k] = fz_n;
    return 0;
}

fn fz_load(k: u64) -> u64 {
    fz_n = fz_sn[k];
    fz_bcopy(bufaddr(fz_acc), bufaddr(fz_sacc) + 20480 * k, 20 * fz_n);
    fz_bcopy(bufaddr(fz_key), bufaddr(fz_skey) + 32768 * k, 32 * fz_n);
    fz_bcopy(bufaddr(fz_val), bufaddr(fz_sval) + 32768 * k, 32 * fz_n);
    return 0;
}

// The word of (a20, k32) in snapshot k, zero when absent.
fn fz_sget(k: u64, a20: u64, k32: u64) -> u64 {
    let i = 0;
    while i < fz_sn[k] fuel 1024 {
        if hd_eq(bufaddr(fz_sacc) + 20480 * k + 20 * i, a20, 20) == 1 && hd_eq(bufaddr(fz_skey) + 32768 * k + 32 * i, k32, 32) == 1 {
            return bufaddr(fz_sval) + 32768 * k + 32 * i;
        }
        i = i + 1;
    }
    return bufaddr(fz_mb);
}

// 1 when every word of snapshot j is snapshot k's (absent: zero) and back.
fn fz_same1(j: u64, k: u64) -> u64 {
    let i = 0;
    while i < fz_sn[j] fuel 1024 {
        hd_zero(bufaddr(fz_mb), 64);
        let w = fz_sget(k, bufaddr(fz_sacc) + 20480 * j + 20 * i, bufaddr(fz_skey) + 32768 * j + 32 * i);
        if hd_eq(w, bufaddr(fz_sval) + 32768 * j + 32 * i, 32) == 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn fz_same(j: u64, k: u64) -> u64 {
    return fz_same1(j, k) && fz_same1(k, j);
}

// Node hosts the test programs bind: hb (fp.tl) loads and stores through
// them, bad[a] is false.
fn t_ld(a20: u64, sl: u64, out: u64) -> PcStatus {
    return np_sload(a20, sl, out);
}

fn t_st(a20: u64, sl: u64, v: u64) -> PcStatus {
    return np_sstore(a20, sl, v);
}

fn t_bad(k0: u64) -> PcStatus {
    return PcStatus.Ok;
}
@legacy;
