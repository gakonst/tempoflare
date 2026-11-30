// datadir.tl: tempolang's datadir v1 (Store Format 2, design
// /home/hand/design/DATADIR.md, thread a2afb516) over the disk engine's API
// (store/eng.tl, prefix eng_, thread 528f4af6). Prefix dd_. It never touches
// the engine's tables: everything goes through eng_*.
//
// What it owns:
//   - genesis.sh lines (src-tl/node/genesis.sh G -) on stdin -> the engine's
//     bulk load, with the alloc-only state root computed from the genesis
//     alone (store/state_root.tl);
//   - the TEMPOSB v1 state-bloat dump reader (crates/state-bloat/src/format.rs
//     rules), validated by a header walk (pread, 40 bytes per block) before
//     the store is touched, then streamed with 16 MiB reads;
//   - Rust tempo's import semantics (crates/state-bloat/src/import.rs): every
//     dump address must be a genesis account, zero values are skipped, the
//     genesis storage is fed after the dump (so a genesis slot wins over a
//     the numerically larger value wins a key that both the genesis and the
//     dump hold (RUST_SEMANTICS.md 3.1: reth's ETL merge keeps the larger
//     CompactU256), done here with a hash table of the genesis slots; equal
//     keys inside the dump are the engine's bulk dedupe (eng_bulk_finish
//     keeps the larger value of equal keys, #759), and the
//     block-0 header keeps the alloc-only root;
//   - regenesis (bin/tempo/src/regenesis.rs): each synced account's account
//     and whole storage replaced by the new genesis's, O(changes);
//   - reth's 'db state --format json' output (storage v2, hashed state:
//     hashed slot keys in hashed order), byte for byte;
//   - the Meta bytes handed to the engine (DD_META_LEN):
//       0 "TLDDMET1" | 8 format (2) | 16 chain id | 24 alloc-only root (32)
//       | 56 dump entries imported (non-zero) | 64 dump pairs | 72 dump bytes
//       | 80 flags (1 bloat imported, 2 regenesis synced accounts)
//       | 88 genesis accounts | 96 genesis slots; integers u64 big-endian
//       (node/store_load.tl sizes the state tables from 56, 88 and 96). The full
//       (alloc + bloat) root is the engine's eng_root.
// Build after rt.tl, crypto/keccak*.tl, rlp.tl, store/mpt.tl,
// store/state_root.tl and the engine (store/eng.tl and its deps).

@deterministic;

const DD_FORMAT = 2;
const DD_META_LEN = 104;
const DD_IN_CAP = 1073741824;
const DD_CODE_CAP = 16777216;
const DD_SET_CAP = 1048576;
const DD_SET_BYTES = 33554432;   // DD_SET_CAP entries of 32 bytes
const DD_RBUF = 16777216;
const DD_ADDRS = 100;          // regenesis's most accounts
const DD_ITER_MAX = 4294967296;  // a store walk's most entries (dd_iter_end)
const DD_GEN_SET = 1;
const DD_GEN_SR = 2;
const DD_GEN_BULK = 4;
const DD_GEN_GS = 8;
const DD_GS_E = 96;          // used 8 | addr 24 | slot 32 | value 32
const DD_GS_MAXE = 4294967296;  // the slot table's largest capacity

var dd_ready: u64;
var dd_in: u64;              // 0 or DD_IN_CAP bytes (dd_inp)
@range(DD_IN_CAP) var dd_in_len: Len;
@range(DD_IN_CAP) var dd_ip: u64;
var dd_code: u64;            // 0 or DD_CODE_CAP bytes (dd_codep)
var dd_set: u64;             // 0 or DD_SET_BYTES (dd_setp)
@range(DD_SET_CAP) var dd_set_n: u64;
var dd_a: [u8; 32];
var dd_b: [u8; 32];
var dd_s: [u8; 32];
var dd_v: [u8; 32];
var dd_h: [u8; 32];
var dd_cur: [u8; 32];
var dd_acc: [u8; 160];
var dd_k: [u8; 32];
var dd_hk: [u8; 32];
var dd_meta: [u8; 256];      // ENG_MMAX, what eng_meta may write
var dd_aroot: [u8; 32];
var dd_root: [u8; 32];
var dd_x: [u8; 8192];
var dd_kempty: [u8; 32];
var dd_ts: [u8; 16];
var dd_e: [u8; 2048];
@range(DD_IN_CAP) var dd_tks: u64;             // the last token: dd_in[dd_tks..dd_tke)
@range(DD_IN_CAP) var dd_tke: u64;
@range(DD_CODE_CAP) var dd_cl: u64;              // dd_parse_a's code length
var dd_blocks: u64;          // dd_sb_validate's block count
var dd_chain: u64;
var dd_gaccts: u64;
var dd_gslots: u64;
var dd_t0: u64;
var dd_gs: u64;              // 0 or dd_gs_cap entries (dd_gse)
@range(DD_GS_MAXE) var dd_gs_cap: u64;
@range(DD_GS_MAXE) var dd_gs_n: u64;
var dd_gs_hits: u64;

var dd_msgs: [u8; 1100] = "cannot read stdin|genesis lines: storage of an address that is not the account before it|cannot open state dump|truncated state dump header|invalid state dump magic|unsupported state dump version|unsupported state dump flags|empty state dump block|truncated state dump entry|empty state dump|state bloat references account missing from genesis:|store open failed, rc|store holds an incomplete import (rerun init-from-binary-dump)|genesis account is missing from --chain alloc:|bad hex|store meta missing or not Store Format 2|malformed line|warning: synced account state root differs from --chain genesis state root|bad argument|";

fn dd_init() -> u64 {
    if dd_ready == 1 {
        return 0;
    }
    sr_init();
    dd_code = mpt_block(DD_CODE_CAP, 1);
    dd_set = mpt_block(DD_SET_BYTES, 1);
    st_keccak256(bufaddr(dd_x), 0, bufaddr(dd_kempty));
    dd_ready = 1;
    return 0;
}

// ---- the mapped tables ----

@span(return, DD_IN_CAP) fn dd_inp() -> u64 {
    if dd_in == 0 {
        exit(70);
    }
    return dd_in;
}

// The input byte at p (the mapping is zero past dd_in_len).
fn dd_ch(p: u64) -> u64 {
    if dd_in == 0 || p >= DD_IN_CAP {
        exit(70);
    }
    return load8(dd_in + p);
}

@span(return, DD_CODE_CAP) fn dd_codep() -> u64 {
    if dd_code == 0 {
        exit(70);
    }
    return dd_code;
}

// Entry i of the genesis account set (halts past DD_SET_CAP).
@span(return, 32) @pre(i < DD_SET_CAP) fn dd_sete(i: u64) -> u64 {
    if dd_set == 0 {
        exit(70);
    }
    return mpt_sl(dd_set, DD_SET_BYTES, i * 32, 32);
}

// Entry i of the genesis slot table: dd_gs_alloc maps dd_gs_cap entries.
@trusted("dd_gs maps dd_gs_cap entries of DD_GS_E bytes (dd_gs_alloc); i < dd_gs_cap is checked (halts otherwise)") @span(return, DD_GS_E) fn dd_gse(i: u64) -> u64 {
    if dd_gs == 0 || i >= dd_gs_cap {
        exit(70);
    }
    return dd_gs + i * DD_GS_E;
}

// ---- small helpers ----

@span(a, n, b, n) fn dd_cmp(a: u64, b: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4294967296 {
        let x = load8(a + i);
        let y = load8(b + i);
        if x < y {
            return 1;
        }
        if x > y {
            return 2;
        }
        i = i + 1;
    }
    return 0;
}

@span(p, n) fn dd_hash(p: u64, n: u64) -> u64 {
    let h = 14695981039346656037;
    let i = 0;
    while i < n fuel 4294967296 {
        h = wmul(h ^ load8(p + i), 1099511628211);
        i = i + 1;
    }
    return h ^ (h >> 29);
}

@span(p, 8) fn dd_be64(p: u64, v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        store8(p + i, (v >> (56 - 8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

@span(p, 8) fn dd_get_be64(p: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = (v << 8) | load8(p + i);
        i = i + 1;
    }
    return v;
}

// The datadir tool's OS seam: the monotonic clock (timings only), stderr
// messages before exit, and stdin reads.
world datadir_os { clock: dd_now_ms; out: dd_emsg, dd_enl, dd_ehex, dd_fail_num; disk: dd_sys_read; }
@trusted("raw syscall: clock_gettime(CLOCK_MONOTONIC) into its own 16-byte dd_ts") fn dd_now_ms() -> Millis {
    syscall6(228, 1, bufaddr(dd_ts), 0, 0, 0, 0);
    return wadd(wmul(load64(bufaddr(dd_ts)), 1000), load64(bufaddr(dd_ts) + 8) / 1000000);
}

// ---- messages (stderr) ----

@total fn dd_emsg(k: u64) -> u64 {
    let base = bufaddr(dd_msgs);
    let i = 0;
    let c = 0;
    while c < k && i < 1100 fuel 1100 {
        if load8(base + i) == '|' {
            c = c + 1;
        }
        i = i + 1;
    }
    let j = i;
    while j < 1100 && load8(base + j) != '|' fuel 1100 {
        j = j + 1;
    }
    if j < i {
        return 0;
    }
    syscall6(1, 2, bufaddr(dd_pfx), 12, 0, 0, 0);
    syscall6(1, 2, base + i, j - i, 0, 0, 0);
    return 0;
}

var dd_pfx: [u8; 16] = "tl-datadir: \n";

@total fn dd_enl() -> u64 {
    syscall6(1, 2, bufaddr(dd_pfx) + 12, 1, 0, 0, 0);
    return 0;
}

@halts("halt primitive: stops the process") fn dd_fail(k: u64, code: u64) -> ! {
    flush();
    dd_emsg(k);
    dd_enl();
    exit(code);
    return 0;
}

var dd_hexd: [u8; 16] = "0123456789abcdef";

@span(p, n) @pre(n <= 32) fn dd_ehex(p: u64, n: u64) -> u64 {
    let i = 0;
    store8(bufaddr(dd_e), ' ');
    store8(bufaddr(dd_e) + 1, '0');
    store8(bufaddr(dd_e) + 2, 'x');
    while i < n && i < 1000 fuel 1000 {
        store8(bufaddr(dd_e) + 3 + 2 * i, dd_hexd[load8(p + i) >> 4]);
        store8(bufaddr(dd_e) + 4 + 2 * i, dd_hexd[load8(p + i) & 15]);
        i = i + 1;
    }
    syscall6(1, 2, bufaddr(dd_e), 3 + 2 * i, 0, 0, 0);
    return 0;
}

@span(p, n) @pre(n <= 32) fn dd_fail_hex(k: u64, p: u64, n: u64, code: u64) -> ! {
    flush();
    dd_emsg(k);
    dd_ehex(p, n);
    dd_enl();
    exit(code);
    return 0;
}

fn dd_fail_num(k: u64, v: u64, code: u64) -> ! {
    flush();
    dd_emsg(k);
    store8(bufaddr(dd_x), ' ');
    let n = 0;
    let x = v;
    let i = 0;
    while i < 20 fuel 20 {
        store8(bufaddr(dd_x) + 40 - i, '0' + x % 10);
        x = x / 10;
        i = i + 1;
        if x == 0 {
            break;
        }
    }
    syscall6(1, 2, bufaddr(dd_x), 1, 0, 0, 0);
    syscall6(1, 2, bufaddr(dd_x) + 41 - i, i, 0, 0, 0);
    dd_enl();
    exit(code);
    return n;
}

// ---- stdout ----

// A walk that stopped at DD_ITER_MAX entries halts rather than print a
// partial listing.
fn dd_iter_end(k: u64) -> u64 {
    if k >= DD_ITER_MAX {
        exit(60);
    }
    return 0;
}

@span(p, n) @pre(n <= DD_CODE_CAP) fn dd_put_hex(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel DD_CODE_CAP {
        put(dd_hexd[load8(p + i) >> 4]);
        put(dd_hexd[load8(p + i) & 15]);
        i = i + 1;
    }
    return 0;
}

@span(p, n) @pre(n <= DD_CODE_CAP) fn dd_put0x(p: u64, n: u64) -> u64 {
    put('0');
    put('x');
    return dd_put_hex(p, n);
}

@total fn dd_put_ms(ms: Millis) -> u64 {
    put_num(ms / 1000);
    put('.');
    put('0' + (ms / 100) % 10);
    put('0' + (ms / 10) % 10);
    put('0' + ms % 10);
    return 0;
}

// '~' prints as a double quote
fn dd_say(tab: u64, cap: u64, k: u64) -> u64 {
    let i = 0;
    let c = 0;
    while c < k && i < cap fuel 65536 {
        if load8(tab + i) == '|' {
            c = c + 1;
        }
        i = i + 1;
    }
    while i < cap && load8(tab + i) != '|' fuel 65536 {
        let ch = load8(tab + i);
        if ch == '~' {
            put(34);
        } else {
            put(ch);
        }
        i = i + 1;
    }
    return 0;
}

var dd_kw: [u8; 400] = " accounts=| slots=| chain=| alloc_root=| root=| seconds=| blocks=| pairs=| entries=| bytes=| entries_per_s=| peak_rss_kib=| synced=| format=| flags=| meta_accounts=| genesis_slots=| genesis_collisions=|";

fn dd_kv(k: u64) -> u64 {
    return dd_say(bufaddr(dd_kw), 400, k);
}

// ---- stdin: genesis.sh lines ----

@trusted("raw syscall: read(fd) of at most n bytes into the n-byte span p") @span(p, n) fn dd_sys_read(fd: u64, p: u64, n: u64) -> u64 {
    return syscall6(0, fd, p, n, 0, 0, 0);
}

fn dd_read_stdin() -> u64 {
    dd_in = mpt_block(DD_IN_CAP, 1);
    dd_in_len = 0;
    let k = 0;
    while k < 1073741824 fuel 1073741825 {
        k = k + 1;
        let have = dd_in_len;
        let room = DD_IN_CAP - have;
        let r = dd_sys_read(0, mpt_sl(dd_inp(), DD_IN_CAP, have, room), room);
        if r == 0 {
            break;
        }
        if slt(r, 0) == 1 {
            if r != wsub(0, 4) {
                dd_fail(0, 2);
            }
        } else {
            if r >= room {
                dd_fail(0, 2);
            }
            dd_in_len = DD_IN_CAP - (room - r);
        }
    }
    return dd_in_len;
}

@total fn dd_hexv(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 16;
}

fn dd_sp() -> u64 {
    let p = dd_ip;
    let e = dd_in_len;
    while p < e && dd_ch(p) == ' ' fuel DD_IN_CAP {
        p = p + 1;
    }
    dd_ip = p;
    return 0;
}

fn dd_eol() -> u64 {
    let p = dd_ip;
    let e = dd_in_len;
    while p < e && dd_ch(p) != '\n' fuel DD_IN_CAP {
        p = p + 1;
    }
    if p < e {
        p = p + 1;
    }
    dd_ip = p;
    return 0;
}

// The token at ip, past any 0x: dd_in[dd_tks..dd_tke).
fn dd_tok() -> u64 {
    dd_sp();
    let p = dd_ip;
    let e = dd_in_len;
    if p + 1 < e && dd_ch(p) == '0' && dd_ch(p + 1) == 'x' {
        p = p + 2;
    }
    let s = p;
    while p < e fuel DD_IN_CAP {
        let c = dd_ch(p);
        if c == ' ' || c == '\n' {
            break;
        }
        p = p + 1;
    }
    if p < s {
        exit(70);
    }
    dd_ip = p;
    dd_tks = s;
    dd_tke = p;
    return p - s;
}

// Hex digits src[s..e) right-aligned into dst[0..n) (zero padded).
@span(src, e, dst, n) @pre(n <= 32 && e <= DD_IN_CAP) fn dd_hex_fixed(src: u64, s: u64, e: u64, dst: u64, n: u64) -> u64 {
    if s > e || e - s > 2 * n {
        dd_fail(14, 5);
    }
    eng_z(dst, n);
    let d = e - s;
    let t = mpt_sl(src, e, s, d);
    let nb = (d + 1) / 2;
    if nb > n {
        dd_fail(14, 5);
    }
    // an odd count: the first digit alone is the low nibble of byte j
    let j = n - nb;
    let i = 0;
    let it = 0;
    while it < 64 && i < d fuel 64 {
        it = it + 1;
        let hi = 0;
        let lo = 0;
        if (d - i) % 2 == 1 {
            lo = dd_hexv(load8(t + i));
            i = i + 1;
        } else {
            let q = mpt_sl(t, d, i, 2);
            hi = dd_hexv(load8(q));
            lo = dd_hexv(load8(q + 1));
            i = i + 2;
        }
        if hi > 15 || lo > 15 {
            dd_fail(14, 5);
        }
        if j >= n {
            exit(70);
        }
        store8(dst + j, hi * 16 + lo);
        j = j + 1;
    }
    return 0;
}

@span(dst, n) @pre(n <= 32) fn dd_tok_fixed(dst: u64, n: u64) -> u64 {
    dd_tok();
    return dd_hex_fixed(dd_inp(), dd_tks, dd_tke, dst, n);
}

@span(dst, cap) @pre(cap <= DD_CODE_CAP) fn dd_tok_bytes(dst: u64, cap: u64) -> u64 {
    dd_tok();
    let s = dd_tks;
    let e = dd_tke;
    if e < s {
        exit(70);
    }
    let d = e - s;
    let h = d / 2;
    if d % 2 != 0 || h > cap {
        dd_fail(14, 5);
    }
    let t = mpt_sl(dd_inp(), DD_IN_CAP, s, d);
    let o = mpt_sl(dst, cap, 0, h);
    let i = 0;
    while i < h fuel DD_CODE_CAP {
        let q = mpt_sl(t, d, 2 * i, 2);
        let hi = dd_hexv(load8(q));
        let lo = dd_hexv(load8(q + 1));
        if hi > 15 || lo > 15 {
            dd_fail(14, 5);
        }
        store8(o + i, hi * 16 + lo);
        i = i + 1;
    }
    return h;
}

fn dd_tok_dec() -> u64 {
    dd_tok();
    let s = dd_tks;
    let e = dd_tke;
    if e <= s {
        dd_fail(16, 5);
    }
    let d = e - s;
    if d > 64 {
        dd_fail(16, 5);
    }
    let v = 0;
    let i = 0;
    while i < d fuel 64 {
        let c = dd_ch(s + i);
        if c < '0' || c > '9' {
            dd_fail(16, 5);
        }
        v = wadd(wmul(v, 10), c - '0');
        i = i + 1;
    }
    return v;
}

// ---- the genesis account set: address -> offset of its A line ----

@span(addr, 20, return, 32) fn dd_set_slot(addr: u64) -> u64 {
    let m = DD_SET_CAP - 1;
    let i = dd_hash(addr, 20) & m;
    let k = 0;
    while k < DD_SET_CAP fuel 1048577 {
        let e = dd_sete(i);
        if load64(e + 24) == 0 {
            return e;
        }
        if eng_eq(e, addr, 20) == 1 {
            return e;
        }
        i = (i + 1) & m;
        k = k + 1;
    }
    exit(60);
    return dd_sete(0);
}

@span(addr, 20) @pre(off < DD_IN_CAP) fn dd_set_put(addr: u64, off: Off) -> u64 {
    let e = dd_set_slot(addr);
    if load64(e + 24) == 0 {
        let n = dd_set_n;
        if n >= DD_SET_CAP / 4 * 3 {
            exit(60);
        }
        dd_set_n = n + 1;
        rlp_copy(e, addr, 20);
    }
    store64(e + 24, off + 1);
    return 0;
}

@span(addr, 20) fn dd_set_mark_storage(addr: u64) -> u64 {
    let e = dd_set_slot(addr);
    if load64(e + 24) != 0 {
        store8(e + 20, 1);
    }
    return 0;
}

// 1 when addr is a genesis account with genesis storage
@span(addr, 20) fn dd_set_has_storage(addr: u64) -> u64 {
    let e = dd_set_slot(addr);
    if load64(e + 24) == 0 {
        return 0;
    }
    return load8(e + 20);
}

// ---- the genesis slot table (import's collision rule) ----

@span(addr, 20, slot, 32) fn dd_gs_hash(addr: u64, slot: u64) -> u64 {
    let h = load64(slot) ^ wmul(load64(slot + 8), 11400714819323198485);
    h = h ^ wmul(load64(slot + 16) ^ load64(slot + 24), 14029467366897019727);
    h = h ^ wmul(load64(addr) ^ load64(addr + 12), 1609587929392839161);
    return h ^ (h >> 31);
}

fn dd_gs_alloc(n: u64) -> u64 {
    if n > DD_GS_MAXE / 2 {
        exit(60);
    }
    let cap = 1024;
    let t = 0;
    while t < 32 && cap < n * 2 && cap < DD_GS_MAXE fuel 32 {
        t = t + 1;
        cap = cap * 2;
    }
    if cap > DD_GS_MAXE {
        exit(60);
    }
    dd_gs = mpt_block(cap * DD_GS_E, 1);
    dd_gs_cap = cap;
    dd_gs_n = 0;
    dd_gs_hits = 0;
    return 0;
}

// The entry of (addr, slot) as its index + 1; a new one when create = 1; 0
// when absent.
@span(addr, 20, slot, 32) fn dd_gs_find(addr: u64, slot: u64, create: u64) -> u64 {
    let cap = dd_gs_cap;
    if cap == 0 {
        exit(60);
    }
    let m = cap - 1;
    let i = dd_gs_hash(addr, slot) & m;
    let k = 0;
    while k < cap fuel DD_GS_MAXE {
        let e = dd_gse(i);
        if load64(e) == 0 {
            if create == 0 {
                return 0;
            }
            let n = dd_gs_n;
            if n >= cap / 4 * 3 {
                exit(60);
            }
            store64(e, 1);
            rlp_copy(e + 8, addr, 20);
            rlp_copy(e + 32, slot, 32);
            dd_gs_n = n + 1;
            return i + 1;
        }
        if eng_eq(e + 32, slot, 32) == 1 && eng_eq(e + 8, addr, 20) == 1 {
            return i + 1;
        }
        i = (i + 1) & m;
        k = k + 1;
    }
    exit(60);
    return 0;
}

// The offset + 1 of addr's A line, 0 when it is not a genesis account.
@span(addr, 20) fn dd_set_get(addr: u64) -> u64 {
    return load64(dd_set_slot(addr) + 24);
}

// Parses the A line at dd_ip (past the tag) into dd_a, dd_b, nonce
// (returned), code (dd_code, length in dd_cl) and its hash (dd_h).
fn dd_parse_a() -> u64 {
    dd_tok_fixed(bufaddr(dd_a), 20);
    dd_tok_fixed(bufaddr(dd_b), 32);
    let nonce = dd_tok_dec();
    let cl = dd_tok_bytes(dd_codep(), DD_CODE_CAP);
    if cl > DD_CODE_CAP {
        exit(70);
    }
    st_keccak256(dd_codep(), cl, bufaddr(dd_h));
    dd_cl = cl;
    return nonce;
}

// One pass over the genesis.sh lines in dd_in. mode: DD_GEN_SET records the
// account set, DD_GEN_SR lists every account and slot into state_root.tl
// (alloc-only root into dd_aroot), DD_GEN_BULK feeds the engine's bulk load.
fn dd_gen(mode: u64) -> u64 {
    if (mode & DD_GEN_SR) != 0 {
        sr_begin();
    }
    dd_ip = 0;
    dd_gaccts = 0;
    dd_gslots = 0;
    let open = 0;
    // every line moves dd_ip past at least one byte (dd_eol)
    let k = 0;
    while k < DD_IN_CAP && dd_ip < dd_in_len fuel DD_IN_CAP {
        k = k + 1;
        let ls = dd_ip;
        let c = dd_ch(ls);
        if c == 'C' {
            dd_ip = ls + 1;
            dd_chain = dd_tok_dec();
        } else if c == 'A' {
            dd_ip = ls + 1;
            let nonce = dd_parse_a();
            let cl = dd_cl;
            rlp_copy(bufaddr(dd_cur), bufaddr(dd_a), 20);
            open = 1;
            if (mode & DD_GEN_SET) != 0 {
                dd_set_put(bufaddr(dd_a), ls);
            }
            if (mode & DD_GEN_SR) != 0 {
                sr_account(bufaddr(dd_a), nonce, bufaddr(dd_b), bufaddr(dd_h));
            }
            if (mode & DD_GEN_BULK) != 0 {
                if cl > 0 {
                    eng_bulk_code(bufaddr(dd_h), dd_codep(), cl);
                }
                eng_bulk_account(bufaddr(dd_a), nonce, bufaddr(dd_b), bufaddr(dd_h), 0);
            }
            dd_gaccts = wadd(dd_gaccts, 1);
        } else if c == 'S' {
            dd_ip = ls + 1;
            dd_tok_fixed(bufaddr(dd_a), 20);
            dd_tok_fixed(bufaddr(dd_s), 32);
            dd_tok_fixed(bufaddr(dd_v), 32);
            if open == 0 || eng_eq(bufaddr(dd_a), bufaddr(dd_cur), 20) == 0 {
                dd_fail(1, 5);
            }
            if (mode & DD_GEN_SR) != 0 {
                sr_slot(bufaddr(dd_s), bufaddr(dd_v));
            }
            if (mode & DD_GEN_GS) != 0 && eng_is0(bufaddr(dd_v), 32) == 0 {
                dd_set_mark_storage(bufaddr(dd_a));
                let gi = dd_gs_find(bufaddr(dd_a), bufaddr(dd_s), 1);
                if gi == 0 {
                    exit(60);
                }
                let g = dd_gse(gi - 1);
                if dd_cmp(bufaddr(dd_v), g + 64, 32) == 2 {
                    rlp_copy(g + 64, bufaddr(dd_v), 32);
                }
            }
            if (mode & DD_GEN_BULK) != 0 && dd_gs != 0 && eng_is0(bufaddr(dd_v), 32) == 0 {
                // the larger of the genesis and dump values (import)
                let gi = dd_gs_find(bufaddr(dd_a), bufaddr(dd_s), 0);
                if gi != 0 {
                    rlp_copy(bufaddr(dd_v), dd_gse(gi - 1) + 64, 32);
                }
            }
            if (mode & DD_GEN_BULK) != 0 {
                eng_bulk_slot(bufaddr(dd_a), bufaddr(dd_s), bufaddr(dd_v));
            }
            dd_gslots = wadd(dd_gslots, 1);
        }
        dd_eol();
    }
    if (mode & DD_GEN_SR) != 0 {
        sr_root(bufaddr(dd_aroot));
    }
    return dd_gaccts;
}

// ---- meta ----

fn dd_meta_build(entries: u64, pairs: u64, bytes: u64, flags: u64) -> u64 {
    eng_z(bufaddr(dd_meta), DD_META_LEN);
    rlp_copy(bufaddr(dd_meta), bufaddr(dd_mmagic), 8);
    dd_be64(bufaddr(dd_meta) + 8, DD_FORMAT);
    dd_be64(bufaddr(dd_meta) + 16, dd_chain);
    rlp_copy(bufaddr(dd_meta) + 24, bufaddr(dd_aroot), 32);
    dd_be64(bufaddr(dd_meta) + 56, entries);
    dd_be64(bufaddr(dd_meta) + 64, pairs);
    dd_be64(bufaddr(dd_meta) + 72, bytes);
    dd_be64(bufaddr(dd_meta) + 80, flags);
    dd_be64(bufaddr(dd_meta) + 88, dd_gaccts);
    dd_be64(bufaddr(dd_meta) + 96, dd_gslots);
    return DD_META_LEN;
}

var dd_mmagic: [u8; 8] = "TLDDMET1";

// ---- engine sizing ----
// The engine's kv geometry (page pool) is fixed by the first eng_open or
// eng_bulk_begin of a process. eng_open gets DD_OPEN_RAM_MIB; a bulk load
// (init, import) sizes its pool from eng_config_ram: dd_bulk_config sets it
// (import: the tool's ram argument, TL_DATADIR_RAM_MIB in tl-datadir,
// default 8192 MiB as eng_bench) and the 256 MiB log, and reserves the arena
// for the pool and the page table (eng_bench's formula). It must run before
// the process's first arena_alloc.
const DD_OPEN_RAM_MIB = 1024;
const DD_BULK_RAM_MIB = 8192;

@trusted("arena_reserve halts when it fails") fn dd_reserve(n: u64) -> u64 {
    return arena_reserve(n);
}

fn dd_bulk_config(ram_mib: u64, entries: u64) -> u64 {
    let ram = ram_mib;
    if ram == 0 {
        ram = DD_BULK_RAM_MIB;
    }
    if ram > 16777216 || entries > 1099511627776 {
        dd_fail(18, 2);
    }
    let disk = (entries * 1024 + 256 * 1048576 + 8388608) / 4096 + 8192;
    dd_reserve(1073741824 + 2 * ram * 128 * 4096 + disk * 64 + 536870912);
    eng_config(0, 256);
    eng_config_ram(ram);
    return 0;
}

// Opens the store and reads its meta into dd_meta; exits on failure.
fn dd_open(path: u64) -> u64 {
    let rc = eng_open(path, DD_OPEN_RAM_MIB);
    if rc == 5 {
        dd_fail(12, 4);
    }
    if rc != 0 {
        dd_fail_num(11, rc, 4);
    }
    let n = eng_meta(bufaddr(dd_meta));
    if n < DD_META_LEN || eng_eq(bufaddr(dd_meta), bufaddr(dd_mmagic), 8) == 0 || dd_get_be64(bufaddr(dd_meta) + 8) != DD_FORMAT {
        dd_fail(15, 4);
    }
    return 0;
}

// ---- init ----

fn dd_cmd_init(path: u64) -> u64 {
    dd_bulk_config(DD_OPEN_RAM_MIB, 1048576);
    dd_init();
    let t0 = dd_now_ms();
    dd_read_stdin();
    // count first (bulk sizing), then one pass: alloc root + bulk load
    dd_gen(0);
    eng_bulk_begin(path, wadd(dd_gslots, 1));
    dd_gen(DD_GEN_SR | DD_GEN_BULK);
    dd_meta_build(0, 0, 0, 0);
    let rc = eng_bulk_finish(bufaddr(dd_meta), DD_META_LEN, bufaddr(dd_root));
    if rc != 0 {
        dd_fail_num(11, rc, 4);
    }
    eng_close();
    put('i');
    put('n');
    put('i');
    put('t');
    dd_kv(0);
    put_num(dd_gaccts);
    dd_kv(1);
    put_num(dd_gslots);
    dd_kv(2);
    put_num(dd_chain);
    dd_kv(3);
    dd_put0x(bufaddr(dd_aroot), 32);
    dd_kv(4);
    dd_put0x(bufaddr(dd_root), 32);
    dd_kv(5);
    dd_put_ms(wsub(dd_now_ms(), t0));
    put('\n');
    flush();
    return 0;
}

// ---- regenesis ----

// Address i of the n packed 20-byte addresses at addrs (halts past n).
@span(addrs, DD_ADDRS * 20, return, 20) fn dd_addr_at(addrs: u64, n: u64, i: u64) -> u64 {
    if i >= n || n > DD_ADDRS {
        exit(70);
    }
    return mpt_sl(addrs, DD_ADDRS * 20, i * 20, 20);
}

// addrs: n (at most DD_ADDRS) packed 20-byte addresses (sorted and
// deduplicated here).
@span(addrs, DD_ADDRS * 20) @pre(n <= DD_ADDRS) fn dd_cmd_regenesis(path: u64, addrs: u64, n: u64) -> u64 {
    dd_init();
    dd_read_stdin();
    // sort + dedup (insertion sort; a handful of addresses)
    let i = 1;
    while i < n fuel 4096 {
        rlp_copy(bufaddr(dd_k), dd_addr_at(addrs, n, i), 20);
        let j = i;
        while j > 0 fuel 4096 {
            if dd_cmp(dd_addr_at(addrs, n, j - 1), bufaddr(dd_k), 20) != 2 {
                break;
            }
            rlp_copy(dd_addr_at(addrs, n, j), dd_addr_at(addrs, n, j - 1), 20);
            j = j - 1;
        }
        rlp_copy(dd_addr_at(addrs, n, j), bufaddr(dd_k), 20);
        i = i + 1;
    }
    let m = 0;
    i = 0;
    while i < n fuel 4096 {
        if m > i {
            exit(70);
        }
        if m == 0 || eng_eq(dd_addr_at(addrs, n, m - 1), dd_addr_at(addrs, n, i), 20) == 0 {
            rlp_copy(dd_addr_at(addrs, n, m), dd_addr_at(addrs, n, i), 20);
            m = m + 1;
        }
        i = i + 1;
    }
    if m > n {
        exit(70);
    }
    dd_gen(DD_GEN_SET | DD_GEN_SR);
    // every account must be in the new alloc (before any write)
    i = 0;
    while i < m fuel 4096 {
        if dd_set_get(dd_addr_at(addrs, n, i)) == 0 {
            dd_fail_hex(13, dd_addr_at(addrs, n, i), 20, 3);
        }
        i = i + 1;
    }
    dd_open(path);
    let flags = dd_get_be64(bufaddr(dd_meta) + 80);
    let entries = dd_get_be64(bufaddr(dd_meta) + 56);
    let pairs = dd_get_be64(bufaddr(dd_meta) + 64);
    let bytes = dd_get_be64(bufaddr(dd_meta) + 72);
    i = 0;
    while i < m fuel 4096 {
        let a = dd_addr_at(addrs, n, i);
        // past the A line's tag (the set holds its offset + 1)
        let off = dd_set_get(a);
        if off == 0 || off > dd_in_len {
            exit(70);
        }
        dd_ip = off;
        let nonce = dd_parse_a();
        let cl = dd_cl;
        eng_del_account(a);
        if cl > 0 {
            eng_put_code(bufaddr(dd_h), dd_codep(), cl);
        }
        eng_put_account(a, nonce, bufaddr(dd_b), bufaddr(dd_h), 0);
        dd_eol();
        let k = 0;
        while k < DD_IN_CAP && dd_ip < dd_in_len && dd_ch(dd_ip) == 'S' fuel DD_IN_CAP {
            k = k + 1;
            dd_ip = dd_ip + 1;
            dd_tok_fixed(bufaddr(dd_s), 20);
            dd_tok_fixed(bufaddr(dd_s), 32);
            dd_tok_fixed(bufaddr(dd_v), 32);
            if eng_is0(bufaddr(dd_v), 32) == 0 {
                eng_put_slot(a, bufaddr(dd_s), bufaddr(dd_v));
            }
            dd_eol();
        }
        i = i + 1;
    }
    if m > 0 {
        flags = flags | 2;
    }
    dd_meta_build(entries, pairs, bytes, flags);
    eng_set_meta(bufaddr(dd_meta), DD_META_LEN);
    let rc = eng_commit(0);
    if rc != 0 {
        dd_fail_num(11, rc, 4);
    }
    eng_root(bufaddr(dd_root));
    eng_close();
    if m > 0 && eng_eq(bufaddr(dd_root), bufaddr(dd_aroot), 32) == 0 {
        dd_emsg(17);
        dd_enl();
    }
    put('r');
    put('e');
    put('g');
    put('e');
    put('n');
    put('e');
    put('s');
    put('i');
    put('s');
    dd_kv(12);
    put_num(m);
    dd_kv(3);
    dd_put0x(bufaddr(dd_aroot), 32);
    dd_kv(4);
    dd_put0x(bufaddr(dd_root), 32);
    put('\n');
    flush();
    return 0;
}

// ---- reads ----

// EIP-55 checksummed 0x address (alloy's Address Display).
fn dd_put_addr_cs(addr: u64) -> u64 {
    let i = 0;
    while i < 20 fuel 20 {
        store8(bufaddr(dd_x) + 2 * i, dd_hexd[load8(addr + i) >> 4]);
        store8(bufaddr(dd_x) + 2 * i + 1, dd_hexd[load8(addr + i) & 15]);
        i = i + 1;
    }
    st_keccak256(bufaddr(dd_x), 40, bufaddr(dd_hk));
    put('0');
    put('x');
    i = 0;
    while i < 40 fuel 40 {
        let c = load8(bufaddr(dd_x) + i);
        let hb = load8(bufaddr(dd_hk) + i / 2);
        let nib = hb & 15;
        if i % 2 == 0 {
            nib = hb >> 4;
        }
        if c >= 'a' && nib >= 8 {
            c = c - 32;
        }
        put(c);
        i = i + 1;
    }
    return 0;
}

// U256 (32 bytes big-endian) in decimal.
@span(p, 32) fn dd_put_u256(p: u64) -> u64 {
    let l = bufaddr(dd_x) + 1024;
    let g = bufaddr(dd_x) + 1200;
    let i = 0;
    while i < 8 fuel 8 {
        let w = 0;
        let j = 0;
        while j < 4 fuel 4 {
            w = (w << 8) | load8(p + 4 * i + j);
            j = j + 1;
        }
        store64(l + 8 * i, w);
        i = i + 1;
    }
    let ng = 0;
    while ng < 12 fuel 12 {
        let rem = 0;
        let nz = 0;
        i = 0;
        while i < 8 fuel 8 {
            // rem < 10^9 and the word < 2^32: no wrap
            let cur = wadd(wmul(rem, 4294967296), load64(l + 8 * i));
            store64(l + 8 * i, cur / 1000000000);
            rem = cur % 1000000000;
            if load64(l + 8 * i) != 0 {
                nz = 1;
            }
            i = i + 1;
        }
        store64(g + 8 * ng, rem);
        ng = ng + 1;
        if nz == 0 {
            break;
        }
    }
    if ng == 0 {
        return 0;
    }
    put_num(load64(g + 8 * (ng - 1)));
    let k = ng - 1;
    while k > 0 fuel 12 {
        k = k - 1;
        // nine digits, zero padded
        let v = load64(g + 8 * k);
        let q = bufaddr(dd_x) + 1400;
        let t = 0;
        while t < 9 fuel 9 {
            store8(q + 8 - t, '0' + v % 10);
            v = v / 10;
            t = t + 1;
        }
        t = 0;
        while t < 9 fuel 9 {
            put(load8(q + t));
            t = t + 1;
        }
    }
    return 0;
}

var dd_js: [u8; 400] = "{\n  ~account~: |null,\n|{\n    ~balance~: ~|~,\n    ~code_hash~: |,\n    ~nonce~: |\n  },\n|  ~address~: ~|~,\n  ~block~: null,\n  ~storage~: |[]\n}\n|[\n|    {\n      ~key~: ~|~,\n      ~value~: ~|~\n    }|,\n|\n  ]\n}\n|null|";

fn dd_j(k: u64) -> u64 {
    return dd_say(bufaddr(dd_js), 400, k);
}

@span(s, 4096, dst, 20) fn dd_parse_addr_str(s: u64, dst: u64) -> u64 {
    let p = 0;
    if load8(s) == '0' && (load8(s + 1) == 'x' || load8(s + 1) == 'X') {
        p = 2;
    }
    let e = p;
    while e < 4000 && load8(s + e) != 0 fuel 4096 {
        e = e + 1;
    }
    if e < p || e - p != 40 {
        dd_fail(18, 2);
    }
    return dd_hex_fixed(s, p, e, dst, 20);
}

// reth 'db state <addr> --format json --limit N' on a storage-v2 (hashed
// state) database: HashedAccounts + HashedStorages walk, so storage keys are
// keccak(slot), in that order.
@span(addr_s, 4096) fn dd_cmd_db_state(path: u64, addr_s: u64, limit: u64) -> u64 {
    dd_init();
    dd_parse_addr_str(addr_s, bufaddr(dd_a));
    dd_open(path);
    let found = eng_account(bufaddr(dd_a), bufaddr(dd_acc));
    dd_j(0);
    if found == 0 {
        dd_j(1);
    } else {
        dd_j(2);
        dd_put_u256(bufaddr(dd_acc) + 8);
        dd_j(3);
        if eng_is0(bufaddr(dd_acc) + 40, 32) == 1 || eng_eq(bufaddr(dd_acc) + 40, bufaddr(dd_kempty), 32) == 1 {
            dd_j(15);
        } else {
            put(34);
            dd_put0x(bufaddr(dd_acc) + 40, 32);
            put(34);
        }
        dd_j(4);
        put_num(load64(bufaddr(dd_acc)));
        dd_j(5);
    }
    dd_j(6);
    dd_put_addr_cs(bufaddr(dd_a));
    dd_j(7);
    eng_slots_iter(bufaddr(dd_a));
    let n = 0;
    let k = 0;
    while k < DD_ITER_MAX && eng_next(bufaddr(dd_s), bufaddr(dd_v)) == 1 fuel DD_ITER_MAX {
        k = k + 1;
        if eng_is0(bufaddr(dd_v), 32) == 0 {
            if n == 0 {
                dd_j(9);
            } else {
                dd_j(13);
            }
            st_keccak256(bufaddr(dd_s), 32, bufaddr(dd_hk));
            dd_j(10);
            dd_put0x(bufaddr(dd_hk), 32);
            dd_j(11);
            dd_put0x(bufaddr(dd_v), 32);
            dd_j(12);
            n = n + 1;
        }
        if n >= limit {
            break;
        }
    }
    dd_iter_end(k);
    if n == 0 {
        dd_j(8);
    } else {
        dd_j(14);
    }
    flush();
    eng_close();
    return n;
}

// 'A 0xaddr bal nonce 0xcode' (genesis.sh's account line)
@span(addr, 20, acc, 136) fn dd_put_a_line(addr: u64, acc: u64) -> u64 {
    put('A');
    put(' ');
    dd_put0x(addr, 20);
    put(' ');
    dd_put_hex(acc + 8, 32);
    put(' ');
    put_num(load64(acc));
    put(' ');
    put('0');
    put('x');
    if eng_eq(acc + 40, bufaddr(dd_kempty), 32) == 0 && eng_is0(acc + 40, 32) == 0 {
        // eng_code: len + 1, 0 when absent (nothing copied past the cap)
        let l = eng_code(acc + 40, dd_codep(), DD_CODE_CAP);
        if l == 0 || l > DD_CODE_CAP + 1 {
            dd_fail_hex(15, acc + 40, 32, 4);
        }
        dd_put_hex(dd_codep(), l - 1);
    }
    put('\n');
    return 0;
}

@span(addr, 20) fn dd_put_s_lines(addr: u64, limit: u64) -> u64 {
    eng_slots_iter(addr);
    let n = 0;
    while n < limit && n < DD_ITER_MAX && eng_next(bufaddr(dd_s), bufaddr(dd_v)) == 1 fuel DD_ITER_MAX {
        put('S');
        put(' ');
        dd_put0x(addr, 20);
        put(' ');
        dd_put_hex(bufaddr(dd_s), 32);
        put(' ');
        dd_put_hex(bufaddr(dd_v), 32);
        put('\n');
        n = n + 1;
    }
    if n < limit {
        dd_iter_end(n);
    }
    return n;
}

fn dd_cmd_dump_lines(path: u64) -> u64 {
    dd_init();
    dd_open(path);
    put('C');
    put(' ');
    put_num(dd_get_be64(bufaddr(dd_meta) + 16));
    put('\n');
    eng_accounts_iter();
    let k = 0;
    while k < DD_ITER_MAX && eng_next_account(bufaddr(dd_k), bufaddr(dd_acc)) == 1 fuel DD_ITER_MAX {
        k = k + 1;
        rlp_copy(bufaddr(dd_cur), bufaddr(dd_k), 20);
        dd_put_a_line(bufaddr(dd_cur), bufaddr(dd_acc));
        dd_put_s_lines(bufaddr(dd_cur), 18446744073709551615);
    }
    dd_iter_end(k);
    flush();
    eng_close();
    return 0;
}

@span(addr_s, 4096) fn dd_cmd_get_account(path: u64, addr_s: u64) -> u64 {
    dd_init();
    dd_parse_addr_str(addr_s, bufaddr(dd_a));
    dd_open(path);
    if eng_account(bufaddr(dd_a), bufaddr(dd_acc)) == 0 {
        flush();
        return 1;
    }
    dd_put_a_line(bufaddr(dd_a), bufaddr(dd_acc));
    flush();
    eng_close();
    return 0;
}

@span(addr_s, 4096) fn dd_cmd_slots(path: u64, addr_s: u64, limit: u64) -> u64 {
    dd_init();
    dd_parse_addr_str(addr_s, bufaddr(dd_a));
    dd_open(path);
    dd_put_s_lines(bufaddr(dd_a), limit);
    flush();
    eng_close();
    return 0;
}

fn dd_cmd_meta(path: u64) -> u64 {
    dd_init();
    dd_open(path);
    eng_root(bufaddr(dd_root));
    put('m');
    put('e');
    put('t');
    put('a');
    dd_kv(13);
    put_num(dd_get_be64(bufaddr(dd_meta) + 8));
    dd_kv(2);
    put_num(dd_get_be64(bufaddr(dd_meta) + 16));
    dd_kv(3);
    dd_put0x(bufaddr(dd_meta) + 24, 32);
    dd_kv(4);
    dd_put0x(bufaddr(dd_root), 32);
    dd_kv(8);
    put_num(dd_get_be64(bufaddr(dd_meta) + 56));
    dd_kv(7);
    put_num(dd_get_be64(bufaddr(dd_meta) + 64));
    dd_kv(9);
    put_num(dd_get_be64(bufaddr(dd_meta) + 72));
    dd_kv(14);
    put_num(dd_get_be64(bufaddr(dd_meta) + 80));
    dd_kv(15);
    put_num(dd_get_be64(bufaddr(dd_meta) + 88));
    dd_kv(16);
    put_num(dd_get_be64(bufaddr(dd_meta) + 96));
    put('\n');
    flush();
    eng_close();
    return 0;
}

// put-lines: stdin 'A addr bal nonce code' / 'S addr slot value' /
// 'D addr' (delete the account and its storage) -> staged engine writes,
// then one eng_commit(block). Prints the new root.
fn dd_cmd_put_lines(path: u64, block: u64) -> u64 {
    dd_init();
    dd_read_stdin();
    dd_open(path);
    dd_ip = 0;
    let n = 0;
    // every line moves dd_ip past at least one byte (dd_eol)
    let k = 0;
    while k < DD_IN_CAP && dd_ip < dd_in_len fuel DD_IN_CAP {
        k = k + 1;
        let ls = dd_ip;
        let c = dd_ch(ls);
        if c == 'A' {
            dd_ip = ls + 1;
            let nonce = dd_parse_a();
            let cl = dd_cl;
            if cl > 0 {
                eng_put_code(bufaddr(dd_h), dd_codep(), cl);
            }
            eng_put_account(bufaddr(dd_a), nonce, bufaddr(dd_b), bufaddr(dd_h), 0);
        } else if c == 'S' {
            dd_ip = ls + 1;
            dd_tok_fixed(bufaddr(dd_a), 20);
            dd_tok_fixed(bufaddr(dd_s), 32);
            dd_tok_fixed(bufaddr(dd_v), 32);
            eng_put_slot(bufaddr(dd_a), bufaddr(dd_s), bufaddr(dd_v));
        } else if c == 'D' {
            dd_ip = ls + 1;
            dd_tok_fixed(bufaddr(dd_a), 20);
            eng_del_account(bufaddr(dd_a));
        }
        if c == 'A' || c == 'S' || c == 'D' {
            n = wadd(n, 1);
        }
        dd_eol();
    }
    let rc = eng_commit(block);
    if rc != 0 {
        dd_fail_num(11, rc, 4);
    }
    eng_root(bufaddr(dd_root));
    eng_close();
    put('p');
    put('u');
    put('t');
    put(' ');
    put('n');
    put('=');
    put_num(n);
    dd_kv(4);
    dd_put0x(bufaddr(dd_root), 32);
    put('\n');
    flush();
    return 0;
}

// set-meta: replaces the meta's alloc-only root and chain id from the
// genesis.sh lines on stdin (what a genesis.json swap without account sync
// changes), keeping the import fields.
fn dd_cmd_set_meta(path: u64) -> u64 {
    dd_init();
    dd_read_stdin();
    dd_gen(DD_GEN_SR);
    dd_open(path);
    dd_meta_build(dd_get_be64(bufaddr(dd_meta) + 56), dd_get_be64(bufaddr(dd_meta) + 64), dd_get_be64(bufaddr(dd_meta) + 72), dd_get_be64(bufaddr(dd_meta) + 80));
    eng_set_meta(bufaddr(dd_meta), DD_META_LEN);
    let rc = eng_commit(0);
    if rc != 0 {
        dd_fail_num(11, rc, 4);
    }
    eng_close();
    return dd_cmd_meta(path);
}

// alloc-root: the alloc-only root of the genesis.sh lines on stdin.
fn dd_cmd_alloc_root() -> u64 {
    dd_init();
    dd_read_stdin();
    dd_gen(DD_GEN_SR);
    dd_put0x(bufaddr(dd_aroot), 32);
    put('\n');
    flush();
    return 0;
}

unitless dd_put_ms "prints a millisecond count and returns 0, not a time";
