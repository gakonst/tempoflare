// Trie DST: random put/delete sequences (short keys that are prefixes of
// each other, shared nibbles, 32-byte keys; values on both sides of the
// 32-byte embedding threshold) applied to the incremental in-memory trie
// (mpt_mem.tl) and to the sorted batch builder (mpt.tl); after every op both
// roots must agree. Two independent constructions of one function.
//
//   trie_dst [seeds] [ops] [first_seed]
// Prints "MISMATCH seed=<s> op=<i>" per divergence (replay with first_seed
// = s and seeds = 1) and "trie_dst seeds=.. ops=.. checks=.. mismatches=..".

var td_rng: u64;

@total fn td_next() -> u64 {
    td_rng = wadd(td_rng, 0x9E3779B97F4A7C15);
    let z = td_rng;
    z = wmul(z ^ (z >> 30), 0xBF58476D1CE4E5B9);
    z = wmul(z ^ (z >> 27), 0x94D049BB133111EB);
    return z ^ (z >> 31);
}

const TD_MAXK = 64;
const TD_KW = 48;
var td_keys: [u8; 3072];
var td_klen: [u64; TD_MAXK];
var td_nib: [u8; 128];
var td_val: [u8; 256];
var td_r1: [u8; 32];
var td_r2: [u8; 32];

// Key i (i < nk <= TD_MAXK) from the earlier keys: short keys of a few
// bytes, random 32-byte keys, or an earlier key's prefix extended (at most
// TD_KW bytes); stores its length.
@total @pre(i < TD_MAXK) fn td_key(i: u64) -> u64 {
    let ka = TD_KW * i;
    let mode = td_next() % 3;
    let l = 0;
    if mode == 0 || i == 0 {
        l = td_next() % 5;
        let j = 0;
        while j < l fuel 8 {
            let pick = td_next() % 5;
            let b = 0;
            if pick == 1 { b = 0x01; }
            if pick == 2 { b = 0x10; }
            if pick == 3 { b = 0x11; }
            if pick == 4 { b = 0xff; }
            td_keys[ka + j] = b;
            j = j + 1;
        }
    } else if mode == 1 {
        l = 32;
        let j = 0;
        while j < 32 fuel 32 {
            td_keys[ka + j] = td_next() % 256;
            j = j + 1;
        }
    } else {
        let src = td_next() % i;
        let sl = td_klen[src];
        if sl > TD_KW {
            sl = TD_KW;
        }
        let keep = td_next() % (sl + 1);
        let j = 0;
        while j < keep && j < TD_KW fuel TD_KW {
            td_keys[ka + j] = td_keys[TD_KW * src + j];
            j = j + 1;
        }
        let ext = td_next() % 4;
        j = 0;
        while j < ext fuel 4 {
            let b = (td_next() % 3) * 0x0f;
            let kj = keep + j;
            if kj < TD_KW {
                td_keys[ka + kj] = b;
            }
            j = j + 1;
        }
        l = keep + ext;
        if l > TD_KW {
            l = TD_KW;
        }
    }
    td_klen[i] = l;
    return 0;
}

// One op on key ki: a put of a random value (70%) or a delete into both
// tries; 1 when their roots agree.
@total @pre(ki < TD_MAXK) fn td_op(ki: u64) -> u64 {
    let kl = td_klen[ki];
    if kl > TD_KW {
        kl = TD_KW;
    }
    let vl = 0;
    if td_next() % 10 < 7 {
        let sz = td_next() % 3;
        if sz == 0 { vl = 1; }
        if sz == 1 { vl = 2 + td_next() % 30; }
        if sz == 2 { vl = 32 + td_next() % 60; }
        let j = 0;
        while j < vl && j < 128 fuel 128 {
            td_val[j] = td_next() % 256;
            j = j + 1;
        }
    }
    let ko = TD_KW * ki;
    let j = 0;
    while j < kl && j < TD_KW fuel 64 {
        let b = td_keys[ko + j];
        td_nib[2 * j] = b >> 4;
        td_nib[2 * j + 1] = b & 15;
        j = j + 1;
    }
    let kn = kl;
    let vn = vl;
    let nl = 2 * kn;
    let nb = mpt_sl(bufaddr(td_nib), 128, 0, nl);
    let vb = mpt_sl(bufaddr(td_val), 256, 0, vn);
    mm_put(nb, nl, vb, vn);
    let kb = mpt_sl(bufaddr(td_keys), 3072, ko, kn);
    mpt_put(kb, kn, vb, vn);
    mm_root(bufaddr(td_r1));
    mpt_root(0, bufaddr(td_r2));
    let same = 1;
    j = 0;
    while j < 32 fuel 32 {
        if td_r1[j] != td_r2[j] {
            same = 0;
        }
        j = j + 1;
    }
    return same;
}

fn main() -> u64 {
    mpt_init();
    mm_init();
    let seeds = mv_argnum(1, 300);
    let ops = mv_argnum(2, 200);
    let first = mv_argnum(3, 1);
    let checks = 0;
    let bad = 0;
    let s = first;
    let si = 0;
    while si < seeds && si < 1099511627776 fuel 1099511627776 {
        td_rng = wmul(s, 0xD1B54A32D192ED03);
        mpt_truncate(0);
        mm_reset();
        let nk = 1 + td_next() % TD_MAXK;
        let i = 0;
        while i < nk && i < TD_MAXK fuel TD_MAXK {
            td_key(i);
            i = i + 1;
        }
        let o = 0;
        let more = 1;
        let it = 0;
        while more == 1 && o < ops && it < 1099511627776 fuel 1099511627776 {
            it = it + 1;
            let ki = td_next() % nk;
            checks = wadd(checks, 1);
            if ki < TD_MAXK && td_op(ki) == 0 {
                bad = wadd(bad, 1);
                mv_put('M'); mv_put('I'); mv_put('S'); mv_put('M'); mv_put('A'); mv_put('T'); mv_put('C'); mv_put('H');
                mv_put(' '); mv_put('s'); mv_put('e'); mv_put('e'); mv_put('d'); mv_put('=');
                mv_num(s);
                mv_put(' '); mv_put('o'); mv_put('p'); mv_put('=');
                mv_num(o);
                mv_put('\n');
                more = 0;
            } else {
                o = o + 1;
            }
        }
        s = wadd(s, 1);
        si = si + 1;
    }
    mv_put('t'); mv_put('r'); mv_put('i'); mv_put('e'); mv_put('_'); mv_put('d'); mv_put('s'); mv_put('t');
    mv_put(' '); mv_put('s'); mv_put('e'); mv_put('e'); mv_put('d'); mv_put('s'); mv_put('=');
    mv_num(seeds);
    mv_put(' '); mv_put('o'); mv_put('p'); mv_put('s'); mv_put('=');
    mv_num(ops);
    mv_put(' '); mv_put('c'); mv_put('h'); mv_put('e'); mv_put('c'); mv_put('k'); mv_put('s'); mv_put('=');
    mv_num(checks);
    mv_put(' '); mv_put('m'); mv_put('i'); mv_put('s'); mv_put('m'); mv_put('a'); mv_put('t'); mv_put('c'); mv_put('h'); mv_put('e'); mv_put('s'); mv_put('=');
    mv_num(bad);
    mv_put('\n');
    mv_flush();
    if bad == 0 {
        return 0;
    }
    return 1;
}
