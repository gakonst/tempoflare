// The two-pass encoder at every RLP header boundary (built like
// drivers/node_replay.tl; no input): synthetic pool values whose strings and
// lists sit at the boundaries (payloads of 0, 1, 55/56, 255/256 and
// 65535/65536 bytes, lists nested up to three deep, every leaf kind and
// option state, legacy and typed txs in their block-list and EIP-2718 forms,
// a block-style list of txs, generic trees) encoded by enc_field /
// enc_tx_2718 and by enc_field2 / enc_tx_2718_2 (codec.tl, tempo.tl): the
// same bytes, and enc_len equal to their length. Prints
// "enc2 bounds checks=N mismatches=M" and exits 1 on any mismatch.

var eb_m: [u8; 32] = "enc2 bounds checks=";
var eb_m2: [u8; 16] = " mismatches=";
var eb_m3: [u8; 16] = "mismatch case ";
var eb_data: u64;    // arena: string bytes
var eb_tree: u64;    // arena: an encoded item for FieldKind.Tree
var eb_old: u64;     // arena: the reference encoding
var eb_checks: u64;
var eb_bad: u64;
var eb_case: u64;
@range(65537) var eb_len: [u64; 16];
var eb_txn: [u64; 16];
const EB_NLEN = 13;
const EB_DATA = 262144;

@span(p, n) @pre(n <= 32) fn eb_puts(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && load8(p + i) != 0 fuel 32 {
        put(load8(p + i));
        i = i + 1;
    }
    return 0;
}

// Slot s's fields (a full pool, s = POOL, halts as the store trapped).
fn eb_set(s: u64, kind: FieldKind, v: u64, o: u64, l: u64, p: u64) -> u64 {
    if s >= POOL {
        exit(1);
    }
    pk[s] = kind;
    pv[s] = v;
    po[s] = o;
    pl[s] = l;
    pp[s] = p;
    return s;
}

fn eb_slot(kind: FieldKind, v: u64, o: u64, l: u64, p: u64) -> u64 {
    return eb_set(pool_alloc(1), kind, v, o, l, p);
}

fn eb_pv(s: u64) -> u64 {
    if s >= POOL {
        exit(1);
    }
    return pv[s];
}

// A list of n one-byte items (u64 values below 0x80): an n-byte payload.
fn eb_list_n(n: u64) -> u64 {
    let c = pool_alloc(n);
    if c >= POOL || n > POOL - c {
        exit(1);
    }
    let k = 0;
    while k < n fuel 1048576 {
        eb_set(c + k, FieldKind.U64, 1 + k % 0x7f, 0, 0, 1);
        k = k + 1;
    }
    return eb_slot(FieldKind.Struct, c, 0, n, 1);
}

// A one-item list holding a copy of slot s.
fn eb_wrap(s: u64) -> u64 {
    if s >= POOL {
        exit(1);
    }
    let c = eb_slot(FieldKind(pk[s]), pv[s], po[s], pl[s], pp[s]);
    return eb_slot(FieldKind.Struct, c, 0, 1, 1);
}

// Slot s both ways; form 1 compares the EIP-2718 tx forms.
@grant(decode) fn eb_check(s: u64, form: u64) -> u64 {
    enc_init();
    if form == 1 {
        enc_tx_2718(s);
    } else {
        enc_field(DEC_DEP, s);
    }
    let n = wp;
    if wb == 0 || eb_old == 0 || n > ENC_CAP {
        exit(1);
    }
    mem_copy(eb_old, wb, n);
    enc_init();
    if form == 1 {
        enc_tx_2718_2(s);
    } else {
        enc_field2(s);
    }
    eb_checks = wadd(eb_checks, 1);
    let ok = 1;
    if wb == 0 || eb_old == 0 {
        exit(1);
    }
    if wp != n || mem_eq(wb, eb_old, n) == 0 {
        ok = 0;
    }
    if form == 0 && enc_len(DEC_DEP, s) != n {
        ok = 0;
    }
    if ok == 0 {
        eb_bad = wadd(eb_bad, 1);
        eb_puts(eb_m3, 16);
        put_num(eb_case);
        put(' ');
        put_num(n);
        put(' ');
        put_num(wp);
        put('\n');
    }
    eb_case = wadd(eb_case, 1);
    return ok;
}

// Leaves: every string kind at every length, from a first byte below and at
// or above 0x80; integers at their byte boundaries; booleans and options.
fn eb_leaves() -> u64 {
    let j = 0;
    while j < EB_NLEN fuel 16 {
        let n = eb_len[j];
        let o = 0;
        while o < 2 fuel 2 {
            pn = 1;
            eb_check(eb_slot(FieldKind.Fix, 0, eb_data + o, n, 1), 0);
            pn = 1;
            eb_check(eb_wrap(eb_slot(FieldKind.Bytes, 0, eb_data + o, n, 1)), 0);
            pn = 1;
            eb_check(eb_slot(FieldKind.Uint, 0, eb_data + o, n, 1), 0);
            pn = 1;
            eb_check(eb_wrap(eb_slot(FieldKind.Sig, 0, eb_data + o, n, 1)), 0);
            pn = 1;
            eb_check(eb_wrap(eb_slot(FieldKind.OptFix, 0, eb_data + o, n, 1)), 0);
            o = o + 1;
        }
        j = j + 1;
    }
    pn = 1;
    eb_check(eb_wrap(eb_slot(FieldKind.OptFix, 0, eb_data, 20, 0)), 0);
    let v = 0;
    let b = 0;
    while b < 9 fuel 9 {
        // 2^(8b) - 1 and 2^(8b); 0x7f and 0x80 shifted by 7b bits
        let w = 0;
        while w < 4 fuel 4 {
            if w == 0 && b < 8 {
                v = wsub(1 << (b * 8), 1);
            } else if w == 0 {
                v = 0xffffffffffffffff;
            } else if w == 1 && b < 8 {
                v = 1 << (b * 8);
            } else if w == 1 {
                v = 0x8000000000000000;
            } else if w == 2 {
                v = 0x7f << (b * 7);
            } else {
                v = 0x80 << (b * 7);
            }
            pn = 1;
            eb_check(eb_slot(FieldKind.U64, v, 0, 0, 1), 0);
            pn = 1;
            eb_check(eb_wrap(eb_slot(FieldKind.NzU64, v, 0, 0, 1)), 0);
            pn = 1;
            eb_check(eb_wrap(eb_slot(FieldKind.Enum, v, 0, 0, 1)), 0);
            w = w + 1;
        }
        b = b + 1;
    }
    pn = 1;
    eb_check(eb_wrap(eb_slot(FieldKind.Bool, 0, 0, 0, 1)), 0);
    pn = 1;
    eb_check(eb_wrap(eb_slot(FieldKind.Bool, 1, 0, 0, 1)), 0);
    // trailing option: absent, present (its value in a slot of its own)
    pn = 1;
    eb_check(eb_wrap(eb_slot(FieldKind.TOpt, 0, 0, 0, 0)), 0);
    pn = 1;
    let u = eb_slot(FieldKind.U64, 300, 0, 0, 1);
    eb_check(eb_wrap(eb_slot(FieldKind.TOpt, u, 0, 0, 1)), 0);
    pn = 1;
    let l = eb_list_n(60);
    eb_check(eb_wrap(eb_slot(FieldKind.TOpt, l, 0, 0, 1)), 0);
    // optional lists: absent and present
    pn = 1;
    eb_check(eb_wrap(eb_slot(FieldKind.OptStruct, 0, 0, 0, 0)), 0);
    pn = 1;
    eb_check(eb_wrap(eb_slot(FieldKind.MaybeList, 0, 0, 0, 0)), 0);
    pn = 1;
    l = eb_list_n(56);
    eb_check(eb_wrap(eb_slot(FieldKind.OptStruct, eb_pv(l), 0, 56, 1)), 0);
    pn = 1;
    l = eb_list_n(55);
    eb_check(eb_wrap(eb_slot(FieldKind.MaybeList, eb_pv(l), 0, 55, 1)), 0);
    return 0;
}

// Lists of every payload length from 0 to 300 and around the 3-byte length
// boundary, bare and nested one and two lists deeper; a list of a string of
// every length.
fn eb_lists() -> u64 {
    let n = 0;
    while n <= 300 fuel 301 {
        pn = 1;
        let l = eb_list_n(n);
        eb_check(l, 0);
        eb_check(eb_wrap(l), 0);
        eb_check(eb_wrap(eb_wrap(l)), 0);
        n = n + 1;
    }
    n = 65530;
    while n <= 65540 fuel 11 {
        pn = 1;
        let l = eb_list_n(n);
        eb_check(l, 0);
        eb_check(eb_wrap(eb_wrap(l)), 0);
        n = n + 1;
    }
    let j = 0;
    while j < EB_NLEN fuel 16 {
        pn = 1;
        let c = eb_slot(FieldKind.Bytes, 0, eb_data + 1, eb_len[j], 1);
        eb_slot(FieldKind.U64, 0, 0, 0, 1);
        eb_check(eb_slot(FieldKind.Struct, c, 0, 2, 1), 0);
        j = j + 1;
    }
    return 0;
}

// Txs whose field list has payloads around each boundary: legacy (a bare
// list) and typed (a type byte, then the list; in a block's list, a string
// wrapping both), alone, in EIP-2718 form, and in a block's tx list.
fn eb_txs() -> u64 {
    eb_txn[0] = 0; eb_txn[1] = 1; eb_txn[2] = 52; eb_txn[3] = 53;
    eb_txn[4] = 54; eb_txn[5] = 55; eb_txn[6] = 56; eb_txn[7] = 252;
    eb_txn[8] = 253; eb_txn[9] = 254; eb_txn[10] = 255; eb_txn[11] = 256;
    eb_txn[12] = 65532; eb_txn[13] = 65533; eb_txn[14] = 65534; eb_txn[15] = 65535;
    let j = 0;
    while j < 16 fuel 16 {
        let t = 0;
        while t < 3 fuel 3 {
            let ty = TxType.Legacy;
            if t == 1 {
                ty = TxType.Eip1559;
            } else if t == 2 {
                ty = TxType.Tempo;
            }
            pn = 1;
            let l = eb_list_n(eb_txn[j]);
            let x = eb_slot(FieldKind.Tx, l, ty, 1, 1);
            eb_check(x, 0);
            eb_check(x, 1);
            // a block's tx list: this tx between two small ones
            let s0 = eb_list_n(3);
            let s2 = eb_list_n(2);
            let c = eb_slot(FieldKind.Tx, s0, TxType.Tempo, 1, 1);
            eb_slot(FieldKind.Tx, l, ty, 1, 1);
            eb_slot(FieldKind.Tx, s2, TxType.Legacy, 1, 1);
            eb_check(eb_slot(FieldKind.ListOf, c, 0, 3, 1), 0);
            t = t + 1;
        }
        j = j + 1;
    }
    return 0;
}

// Generic trees (FieldKind.Tree): nested lists and strings re-encoded item by item.
fn eb_trees() -> u64 {
    let n = 50;
    while n <= 60 fuel 11 {
        pn = 1;
        let l = eb_wrap(eb_wrap(eb_list_n(n * 5)));
        enc_init();
        enc_field(DEC_DEP, l);
        mem_copy(eb_tree, wb, wp);
        let tl = wp;
        pn = 1;
        eb_check(eb_wrap(eb_slot(FieldKind.Tree, 0, eb_tree, tl, 1)), 0);
        n = n + 1;
    }
    if eb_data == 0 {
        exit(1);
    }
    let j = 0;
    while j < EB_NLEN fuel 16 {
        enc_init();
        enc_str(eb_data + 1, eb_len[j]);
        mem_copy(eb_tree, wb, wp);
        let tl = wp;
        pn = 1;
        eb_check(eb_wrap(eb_slot(FieldKind.Tree, 0, eb_tree, tl, 1)), 0);
        j = j + 1;
    }
    return 0;
}

fn main() -> u64 {
    eb_data = nd_alloc(EB_DATA);
    eb_tree = nd_alloc(EB_DATA);
    eb_old = nd_alloc(ENC_CAP);
    if eb_data == 0 || eb_tree == 0 || eb_old == 0 {
        exit(1);
    }
    let i = 0;
    while i < EB_DATA fuel EB_DATA {
        store8(eb_data + i, (i * 31 + 7) & 255);
        i = i + 1;
    }
    store8(eb_data, 0x05);
    store8(eb_data + 1, 0x85);
    eb_len[0] = 0; eb_len[1] = 1; eb_len[2] = 2; eb_len[3] = 54; eb_len[4] = 55;
    eb_len[5] = 56; eb_len[6] = 57; eb_len[7] = 255; eb_len[8] = 256;
    eb_len[9] = 1024; eb_len[10] = 65535; eb_len[11] = 65536; eb_len[12] = 65537;
    enc_init();
    eb_leaves();
    eb_lists();
    eb_txs();
    eb_trees();
    eb_puts(eb_m, 32);
    put_num(eb_checks);
    eb_puts(eb_m2, 16);
    put_num(eb_bad);
    put('\n');
    flush();
    if eb_bad != 0 {
        exit(1);
    }
    return 0;
}
