// Test driver for src-tl/crypto/blake3.tl, linked by tests/crypto_blake3.tl
// with drivers/vecfile.tl. Self-checking: one vector per line on stdin, hex
// fields ("-" empty), its expected result last; '#' lines are comments. IN
// is hex or "pN", the official vectors' input (N bytes, byte i = i mod 251):
//   h IN OUT          BLAKE3 hash, len(OUT) bytes of output
//   k KEY IN OUT      keyed_hash, KEY 32 bytes
//   d CTX IN OUT      derive_key, CTX the context string
// Each is checked one-shot, streamed in 1- (inputs up to 8 KiB), 63-,
// 1024- and 1025-byte pieces, and read back from an XOF offset of a third
// of the output. Inputs hold at most BD_INCAP bytes, outputs BD_OCAP and
// keys or contexts BD_KEY.
// Prints MISMATCH lines and "blake3: ok / total vectors"; exit 1 unless
// all pass.

const BD_INCAP = 131072;
const BD_OCAP = 1024;

const BD_KEY = 512;

var bd_m_sum: [u8; 16] = "blake3";
var bd_in: [u8; BD_INCAP];
var bd_key: [u8; BD_KEY];
var bd_o: [u8; BD_OCAP];
var bd_x: [u8; BD_OCAP];
var bd_t: [u8; BD_OCAP];
var bd_pc: [u8; 1032];

// Field k as input bytes in bd_in: "pN" is the official vectors' pattern
// (byte i = i mod 251) of N bytes, otherwise hex. Returns the length.
@pre(k < VF_NT)
fn bd_input(k: u64) -> u64 {
    if at(vf_ts[k]) == 'p' {
        let v = vf_num_from(k, 1);
        if v > BD_INCAP {
            exit(5);
        }
        let i = 0;
        while i < v && i < BD_INCAP fuel BD_INCAP {
            bd_in[i] = i % 251;
            i = i + 1;
        }
        return v;
    }
    let n = vf_blen(k);
    if n > BD_INCAP {
        exit(5);
    }
    let i = 0;
    while i < n && i < BD_INCAP fuel BD_INCAP {
        bd_in[i] = vf_byte(k, i);
        i = i + 1;
    }
    return n;
}

// The hasher for the vector's kind: keyed (the 32 bytes at key), derive
// (context the kn bytes at key) or plain.
@span(key, BD_KEY) @pre(kn <= BD_KEY)
fn bd_begin(mode: u64, key: u64, kn: u64) -> u64 {
    if mode == 'k' {
        return b3_init_keyed(key);
    }
    if mode == 'd' {
        return b3_init_derive(key, kn);
    }
    return b3_init();
}

// b3_update of bd_in[p .. p + k), copied through bd_pc (k <= 1025).
@pre(k <= 1025)
fn bd_piece(p: u64, k: u64) -> u64 {
    let j = 0;
    while j < k fuel 1025 {
        let q = p + j;
        if q >= BD_INCAP {
            return 0;
        }
        bd_pc[j] = bd_in[q];
        j = j + 1;
    }
    return b3_update(bufaddr(bd_pc), k);
}

// bd_in's first n bytes streamed in pieces of the given size; 1 when the
// outn bytes of output match bd_o.
@span(key, BD_KEY) @pre(kn <= BD_KEY && n <= BD_INCAP && piece <= 1025 && outn <= BD_OCAP)
fn bd_pieces(mode: u64, key: u64, kn: u64, n: u64, piece: u64, outn: u64) -> u64 {
    bd_begin(mode, key, kn);
    let p = 0;
    let it = 0;
    while p < n && it < BD_INCAP fuel BD_INCAP {
        it = it + 1;
        let rest = n - p;
        let k = piece;
        if rest < piece {
            k = rest;
        }
        bd_piece(p, k);
        p = p + k;
    }
    b3_finalize(bufaddr(bd_x), outn);
    let i = 0;
    while i < outn fuel BD_OCAP {
        if bd_x[i] != bd_o[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn bd_vec() -> u64 {
    let c = vf_op();
    let f = 1;
    if c == 'k' || c == 'd' {
        f = 2;
    } else if c != 'h' {
        exit(5);
    }
    let key = bufaddr(bd_key);
    let kn = 0;
    if f == 2 {
        kn = vf_blen(1);
        if kn > BD_KEY {
            exit(5);
        }
        let i = 0;
        while i < kn fuel BD_KEY {
            bd_key[i] = vf_byte(1, i);
            i = i + 1;
        }
    }
    let n = bd_input(f);
    let outn = vf_blen(f + 1);
    if outn > BD_OCAP {
        exit(5);
    }
    let m = bufaddr(bd_in);
    let o = bufaddr(bd_o);
    if c == 'h' {
        b3_hash(m, n, o, outn);
    } else if c == 'k' {
        b3_keyed(key, m, n, o, outn);
    } else {
        b3_derive(key, kn, m, n, o, outn);
    }
    let same = 1;
    if n <= 8192 {
        same = same & bd_pieces(c, key, kn, n, 1, outn);
    }
    same = same & bd_pieces(c, key, kn, n, 63, outn);
    same = same & bd_pieces(c, key, kn, n, 1024, outn);
    same = same & bd_pieces(c, key, kn, n, 1025, outn);
    // the XOF read from an offset matches the tail of the full output
    let h = outn / 3;
    let tn = 0;
    if h <= outn {
        tn = outn - h;
    }
    bd_begin(c, key, kn);
    b3_update(m, n);
    b3_finalize_seek(bufaddr(bd_t), tn, h);
    let i = 0;
    while i < tn fuel BD_OCAP {
        let j = h + i;
        if j < BD_OCAP {
            if bd_t[i] != bd_o[j] {
                same = 0;
            }
        }
        i = i + 1;
    }
    return vf_check(same & vf_eq(o, outn, f + 1), o, outn);
}

fn blake3_drv_main() -> u64 {
    read_all();
    let it = 0;
    while it < MAX_SRC && vf_next() == 1 fuel MAX_SRC {
        it = it + 1;
        bd_vec();
    }
    return vf_done(bufaddr(bd_m_sum), 16);
}
