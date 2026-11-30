// state_disk3_dix.tl: the xe seam's pending blocks by digest (prefix d3d_),
// for node/state_disk3_xe.tl (docs/engine/disk3.md section 13): slot x
// (< D3D_N) and its 32-byte digest, found either way in O(1). Only L
// (xe's leader, the seam's one caller) reads or writes it: private memory.
//
// An open-addressed table of D3D_IXN cells keyed by the digest's first word:
// a key's home is a seeded hash of that word, it sits at most D3D_IXP - 1
// cells past its home (linear probing), and a cell holds the digest's four
// words (in four columns, so a probe compares them in place) and the
// slot + 1 (0: empty). Deletion shifts the cells after it back (no
// tombstones), which only moves keys towards their homes. A key whose
// window is full at its put goes into the stash (D3D_SXN keys, searched on
// every lookup: a deletion may empty a window cell while its key stays
// there). A lookup compares all four words, so two digests sharing a first
// word are told apart. With at most D3D_N keys the table is at most 1/63
// full: a window of 3 is full at a put about once in 10^5 puts at that
// load (far rarer at the few pending blocks a node holds; the model test
// at 1,032 live keys: 1 stash put in 100,516), and the stash overflows
// (d3d_put refuses; the seam halts) only when five such keys are pending
// at once. The seed (d3d_init) keeps a block's digest from picking
// its cell. The cells and the stash are @keyed(d3d_seed) (tl0c/det.tl):
// only d3d_init, d3d_home, d3d_findw, d3d_put and d3d_del read the seed or
// walk them, and d3d_stat's stash count is a @commutative fold. Which keys
// land in the stash, and so whether d3d_put refuses, still depends on the
// seed; the seed itself comes from the caller (node/state_disk3_xe.tl:
// the clock and the pid, through seams the rule does not follow).
//
// Tests: src-tl/tests/d3e_dix.tl (random puts, finds and deletions against
// a model, with homes and first words drawn to collide; canaries).
//
// Checked.

@deterministic;

const D3D_N = 1040;                // slots (node/state_disk3_xe.tl's D3E_OV)
const D3D_IXN = 65536;             // cells
const D3D_IXM = 65535;
const D3D_IXP = 3;                 // cells a key may sit from its home
const D3D_SXN = 4;                 // the stash
const D3D_NONE = 18446744073709551615;

var d3d_dw: [u64; 4160];           // slot x's digest: words 4x .. 4x + 3 (little-endian loads of its bytes)
var d3d_in: [u64; 1040];           // 1: slot x is in the table
@keyed(d3d_seed) var d3d_ck0: [u64; 65536];         // a cell's digest words
@keyed(d3d_seed) var d3d_ck1: [u64; 65536];
@keyed(d3d_seed) var d3d_ck2: [u64; 65536];
@keyed(d3d_seed) var d3d_ck3: [u64; 65536];
@keyed(d3d_seed) var d3d_ixv: [u64; 65536];         // its slot + 1 (0: empty)
@keyed(d3d_seed) var d3d_sk0: [u64; 4];             // the stash: digest words
@keyed(d3d_seed) var d3d_sk1: [u64; 4];
@keyed(d3d_seed) var d3d_sk2: [u64; 4];
@keyed(d3d_seed) var d3d_sk3: [u64; 4];
@keyed(d3d_seed) var d3d_sxv: [u64; 4];             // and slot + 1 (0: empty)
var d3d_seed: u64;
var d3d_raw: u64;                  // tests: 1 a key's home is its first word's low bits (no hash)
var d3d_can: u64;                  // tests: 1 a deletion shifts nothing back, 2 a lookup matches the first word alone, 3 a lookup stops at an empty cell without the stash
var d3d_n: u64;                    // keys in the table
var d3d_n_stash: u64;              // puts into the stash
var d3d_n_refused: u64;            // puts refused (stash full)

// The table emptied; seed: the hash's (per process); raw, can: tests.
@keyed(d3d_seed) fn d3d_init(seed: u64, raw: u64, can: u64) -> u64 {
    let c = 0;
    while c < D3D_IXN fuel D3D_IXN {
        d3d_ixv[c] = 0;
        c = c + 1;
    }
    let x = 0;
    while x < D3D_N fuel D3D_N {
        d3d_in[x] = 0;
        x = x + 1;
    }
    let s = 0;
    while s < D3D_SXN fuel D3D_SXN {
        d3d_sxv[s] = 0;
        s = s + 1;
    }
    d3d_seed = seed;
    d3d_raw = raw;
    d3d_can = can;
    d3d_n = 0;
    return 0;
}

// First word w0's home cell.
@keyed(d3d_seed) @total fn d3d_home(w0: u64) -> u64 {
    if d3d_raw == 1 {
        return w0 & D3D_IXM;
    }
    return (wmul(w0 ^ d3d_seed, 0x9E3779B97F4A7C15) >> 48) & D3D_IXM;
}

// The slot of digest w0..w3, or D3D_NONE: its window, then the stash.
@keyed(d3d_seed) fn d3d_findw(w0: u64, w1: u64, w2: u64, w3: u64) -> u64 {
    let h = d3d_home(w0);
    let cn = d3d_can;
    let k = 0;
    while k < D3D_IXP fuel D3D_IXP {
        let c = (h + k) & D3D_IXM;
        let v = d3d_ixv[c];
        if v == 0 {
            if cn == 3 {
                return D3D_NONE;
            }
            break;
        }
        if d3d_ck0[c] == w0 && ((d3d_ck1[c] == w1 && d3d_ck2[c] == w2 && d3d_ck3[c] == w3) || cn == 2) {
            return v - 1;
        }
        k = k + 1;
    }
    let s = 0;
    while s < D3D_SXN fuel D3D_SXN {
        let v2 = d3d_sxv[s];
        if v2 != 0 && d3d_sk0[s] == w0 && ((d3d_sk1[s] == w1 && d3d_sk2[s] == w2 && d3d_sk3[s] == w3) || cn == 2) {
            return v2 - 1;
        }
        s = s + 1;
    }
    return D3D_NONE;
}

// The slot of digest d32, or D3D_NONE.
@span(d32, 32) fn d3d_find(d32: u64) -> u64 {
    return d3d_findw(load64(d32), load64(d32 + 8), load64(d32 + 16), load64(d32 + 24));
}

// Slot x (free) given digest d32: 0, 2 when d32 is in the table already,
// or 1 refused (x in use or out of range, or d32's window and the stash
// full); nothing changed but on 0. One pass over the window and the stash
// finds both a place and a duplicate: d32 sits, when present, before the
// window's first empty cell (or in the stash).
@keyed(d3d_seed) @span(d32, 32) fn d3d_put(x: u64, d32: u64) -> u64 {
    if x >= D3D_N || d3d_in[x] != 0 {
        return 1;
    }
    let w0 = load64(d32);
    let w1 = load64(d32 + 8);
    let w2 = load64(d32 + 16);
    let w3 = load64(d32 + 24);
    let h = d3d_home(w0);
    let at = D3D_NONE;
    let k = 0;
    while k < D3D_IXP fuel D3D_IXP {
        let c = (h + k) & D3D_IXM;
        if d3d_ixv[c] == 0 {
            at = c;
            break;
        }
        if d3d_ck0[c] == w0 && d3d_ck1[c] == w1 && d3d_ck2[c] == w2 && d3d_ck3[c] == w3 {
            return 2;
        }
        k = k + 1;
    }
    let sx = D3D_NONE;
    let s = 0;
    while s < D3D_SXN fuel D3D_SXN {
        if d3d_sxv[s] == 0 {
            if sx == D3D_NONE {
                sx = s;
            }
        } else if d3d_sk0[s] == w0 && d3d_sk1[s] == w1 && d3d_sk2[s] == w2 && d3d_sk3[s] == w3 {
            return 2;
        }
        s = s + 1;
    }
    if at == D3D_NONE && sx == D3D_NONE {
        d3d_n_refused = wadd(d3d_n_refused, 1);
        return 1;
    }
    let b = x * 4;
    d3d_dw[b] = w0;
    d3d_dw[b + 1] = w1;
    d3d_dw[b + 2] = w2;
    d3d_dw[b + 3] = w3;
    d3d_in[x] = 1;
    d3d_n = wadd(d3d_n, 1);
    if at < D3D_IXN {
        d3d_ck0[at] = w0;
        d3d_ck1[at] = w1;
        d3d_ck2[at] = w2;
        d3d_ck3[at] = w3;
        d3d_ixv[at] = x + 1;
        return 0;
    }
    if sx < D3D_SXN {
        d3d_sk0[sx] = w0;
        d3d_sk1[sx] = w1;
        d3d_sk2[sx] = w2;
        d3d_sk3[sx] = w3;
        d3d_sxv[sx] = x + 1;
        d3d_n_stash = wadd(d3d_n_stash, 1);
    }
    return 0;
}

// Slot x out of the table: 0, or 1 when it was not in it. A table cell is
// emptied and the cells after it, up to the next empty one, shift back
// when that moves their key no further from its home.
@keyed(d3d_seed) fn d3d_del(x: u64) -> u64 {
    if x >= D3D_N || d3d_in[x] == 0 {
        return 1;
    }
    d3d_in[x] = 0;
    if d3d_n > 0 {
        d3d_n = d3d_n - 1;
    }
    let s = 0;
    while s < D3D_SXN fuel D3D_SXN {
        if d3d_sxv[s] == x + 1 {
            d3d_sxv[s] = 0;
            return 0;
        }
        s = s + 1;
    }
    let h = d3d_home(d3d_dw[x * 4]);
    let i = D3D_NONE;
    let k = 0;
    while k < D3D_IXP fuel D3D_IXP {
        let c = (h + k) & D3D_IXM;
        if d3d_ixv[c] == x + 1 {
            i = c;
            break;
        }
        k = k + 1;
    }
    if i >= D3D_IXN {
        // in neither: the table is not what d3d_put made
        exit(77);
        return 1;
    }
    d3d_ixv[i] = 0;
    if d3d_can == 1 {
        return 0;
    }
    let j = (i + 1) & D3D_IXM;
    let g = 0;
    while g < D3D_IXN && d3d_ixv[j] != 0 fuel D3D_IXN {
        // the key at j moves to the hole at i when i lies in [its home, j)
        let hj = d3d_home(d3d_ck0[j]);
        if (wsub(j, hj) & D3D_IXM) >= (wsub(j, i) & D3D_IXM) {
            d3d_ck0[i] = d3d_ck0[j];
            d3d_ck1[i] = d3d_ck1[j];
            d3d_ck2[i] = d3d_ck2[j];
            d3d_ck3[i] = d3d_ck3[j];
            d3d_ixv[i] = d3d_ixv[j];
            d3d_ixv[j] = 0;
            i = j;
        }
        j = (j + 1) & D3D_IXM;
        g = g + 1;
    }
    return 0;
}

// Slot x's digest word j (< 4), as d3d_put stored it.
fn d3d_word(x: u64, j: u64) -> u64 {
    if x >= D3D_N || j >= 4 {
        return 0;
    }
    return d3d_dw[x * 4 + j];
}

// Counters: 0 keys, 1 stash puts, 2 refused puts, 3 keys in the stash now.
@commutative @total fn d3d_stat(i: u64) -> u64 {
    if i == 0 {
        return d3d_n;
    }
    if i == 1 {
        return d3d_n_stash;
    }
    if i == 2 {
        return d3d_n_refused;
    }
    let m = 0;
    let s = 0;
    while s < D3D_SXN fuel D3D_SXN {
        if d3d_sxv[s] != 0 {
            m = wadd(m, 1);
        }
        s = s + 1;
    }
    return m;
}
