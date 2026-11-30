// node dkg.tl: the T15 boundary DKG outcome check. Reference:
// tempoxyz/tempo crates/evm/src/block.rs check_boundary_outcome,
// crates/evm/src/common.rs dkg_ceremony_config and
// DkgCeremonyConfig::boundary_outcome, crates/dkg-onchain-artifacts
// (OnchainDkgOutcome), crates/precompiles/src/validator_config_v2
// (get_active_validators) and commonware 2026.10.0's codec, ordered::Set,
// feldman_desmedt::Output, Sharing, Poly, G2 and ed25519 PublicKey readers.
//
// API: dkg_boundary_check(number, epoch_len, extra, extra_len) -> 0 ok,
// 1 reject (dkg_reason says why), 2 unavailable (a state read answered
// IfRes.Unavailable, or a cap below was hit: dkg_cap). The caller checks the
// fork (T15) and calls it before the block's transactions, while
// state_sload still reads the parent state. It passes (0) when
// (number + 1) % epoch_len != 0, when ValidatorConfigV2 is not initialized
// in the parent state, or when it was initialized above number - 1 (those
// boundaries took their players from ValidatorConfig V1); dkg_ran says
// whether the outcome was decoded and compared.
//
// Otherwise the header extra data must decode strictly as OnchainDkgOutcome
// (no trailing bytes):
//   UInt<u64> epoch (canonical LEB128: no zero continuation byte, no bits
//     past 64)
//   Output<MinSig, ed25519>: summary (32 bytes); Sharing: mode byte (0, the
//     only mode ModeVersion v0 reads), total (u32 big-endian, 1..=65535),
//     poly (UInt<u32> count 1..=65535, then that many compressed G2 points,
//     96 bytes, each on the curve, not infinity and in G2); dealers and
//     players (sets, 1..=65535), revealed (set, 0..=65535)
//   next_players (set, 1..=65535)
//   is_next_full_dkg (one byte, 0 or 1)
// A set is a UInt<u32> length then 32-byte ed25519 keys, each decoding like
// curve25519-dalek's decompress (crypto/ed25519.tl ed_decode), in strictly
// increasing byte order. Then, as boundary_outcome builds the expected
// outcome: epoch == number / epoch_len + 1; next_players == the public keys
// of getActiveValidators whose ingress parses as a std SocketAddr, egress as
// a std IpAddr and key as ed25519, sorted and deduplicated;
// is_next_full_dkg == (next_network_identity_rotation_epoch == epoch).
//
// dkg_reason: 1 decode, 2 epoch, 3 next players, 4 full-DKG flag, 5 state
// (ValidatorConfigV2 storage that the Rust reads refuse: a Vec length or a
// full-slot u64 past its type, a short string length over 31, a long one
// over u32, invalid UTF-8, an active index of 0 or past 2^32). The Rust
// check returns those as block execution errors, so they reject too.
//
// ValidatorConfigV2 (0xcccccccc00..01) slots read here (layout as in
// pc_vc2.tl): 0 config (is_init byte 11, init_at_height bytes 3..10,
// big-endian byte indexes); 4 next_network_identity_rotation_epoch (full
// slot u64); 6 active_indices (Vec<u64>: length at 6, element i at
// keccak(6) + i / 4, big-endian byte offset 24 - 8 (i % 4), 1-indexed into
// validators); 1 validators (record i at keccak(1) + 6 i, not bounds
// checked, like the Rust's unchecked index: +0 public_key, +2 ingress,
// +3 egress, Solidity strings: short in the slot with length * 2 in byte
// 31, long as length * 2 + 1 with data at keccak(slot) + k). Only those
// slots are read (the Rust record read also loads +1, +4 and +5, whose
// values the check does not use).
//
// Needs: state_sload and IfRes.Ok (node/iface.tl), keccak256, crypto/sha512.tl
// and crypto/ed25519.tl (ed_setup, ed_decode, point slot ED_PA), the
// BLS12-381 files (bls_init, curve_init, fp_zero_raw, fp_push_hex,
// g2_decompress, ct_g2_from_affine, g2_in_subgroup; fe slots 13280..13291
// are this file's), and arena_alloc.

enum DkgRes {
    Ok,
    Reject,
    Unavailable,
}

enum DkgWhy {
    None,
    Decode,
    Epoch,
    Players,
    Full,
    State,
}

@deterministic;

const DKG_MAXP = 65535;          // MAX_VALIDATORS (u16::MAX)
const DKG_MAXV = 4096;           // active validators modelled (more: unavailable)
const DKG_STRCAP = 4096;         // longest endpoint string modelled (more: unavailable)
const DKG_FAIL = 18446744073709551615;
@slots(fe, 2) const DKG_RAW = 13280;           // fe slots: compressed G2 (2)
@slots(fe, 4) const DKG_AFF = 13282;           // affine G2 (4)
@slots(fe, 6) const DKG_PJ = 13286;            // projective G2 (6)

var dkg_reason: DkgWhy;
var dkg_ran: u64;        // 1: V2 was initialized at the parent, the outcome compared
var dkg_cap: u64;        // 1: unavailable because a cap was hit, not a state read
// The decoded outcome (offsets into the extra data).
var dkg_epoch: Epoch;
var dkg_ep_len: Len;     // bytes of the epoch varint
var dkg_np: u64;         // next players
var dkg_np_cnt_at: u64;  // offset of their count
var dkg_np_at: u64;      // offset of their first key
var dkg_full: u64;
var dkg_full_at: u64;
// The expected outcome.
@capacity(DKG_MAXV, drop) var dkg_exp_n: u64;      // next players (keys at dkg_keys)
var dkg_exp_full: u64;
var dkg_next_full: u64;  // next_network_identity_rotation_epoch
var dkg_active: u64;     // getActiveValidators length

var dkg_inited: u64;
var dkg_a: [u8; 32];             // 0xcccccccc00..01
var dkg_b: [u8; 224];            // scratch words dkg_w(k), k <= 6
var dkg_vbase: [u8; 32];         // keccak(pad(1))
var dkg_ibase: [u8; 32];         // keccak(pad(6))
var dkg_keys: [u8; 131104];      // expected keys, 32 bytes each (DKG_MAXV + 1)
var dkg_pk: [u8; 32];            // a record's public key
var dkg_in: [u8; 4128];          // its ingress (DKG_STRCAP + 32)
var dkg_inl: u64;
var dkg_eg: [u8; 4128];          // its egress
var dkg_egl: u64;
var dkg_sl: u64;         // dkg_load_str: length
var dkg_n: u64;          // dkg_num: the number read
var dkg_gn: u64;         // dkg_groups: groups read
var dkg_g4: u64;         // dkg_groups: ended with an embedded IPv4
var dkg_cp: u64;         // decoder: position in the extra data
var dkg_cerr: u64;       // decoder: 1 after an error
var dkg_set_at: u64;     // dkg_set: offset of the first key

@once fn dkg_init() -> u64 {
    if dkg_inited == 1 {
        return 0;
    }
    dkg_inited = 1;
    dkg_a[0] = 204;
    dkg_a[1] = 204;
    dkg_a[2] = 204;
    dkg_a[3] = 204;
    dkg_a[19] = 1;
    dkg_u64_32(dkg_w(0), 1);
    keccak256(dkg_w(0), 32, bufaddr(dkg_vbase));
    dkg_u64_32(dkg_w(0), 6);
    keccak256(dkg_w(0), 32, bufaddr(dkg_ibase));
    bls_init();
    curve_init();
    return 0;
}

@total @pre(k <= 6) @span(return, 32) fn dkg_w(k: u64) -> u64 {
    return bufaddr(dkg_b) + 32 * k;
}

// Expected key k (k <= DKG_MAXV).
@total @pre(k <= DKG_MAXV) @span(return, 32) fn dkg_key(k: u64) -> u64 {
    return bufaddr(dkg_keys) + 32 * k;
}

// ---- words ---------------------------------------------------------------

@span(out32, 32) fn dkg_u64_32(out32: u64, v: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        store8(out32 + i, 0);
        i = i + 1;
    }
    i = 0;
    while i < 8 fuel 8 {
        store8(out32 + 31 - i, (v >> (8 * i)) & 255);
        i = i + 1;
    }
    return 0;
}

// out32 = base32 + k (mod 2^256), big-endian; out32 may be base32.
@span(out32, 32, base32, 32) fn dkg_add(out32: u64, base32: u64, k: u64) -> u64 {
    let c = k;
    let i = 0;
    while i < 32 fuel 32 {
        let s = load8(base32 + 31 - i) + (c & 255);
        store8(out32 + 31 - i, s & 255);
        c = (c >> 8) + (s >> 8);
        i = i + 1;
    }
    return 0;
}

@total @span(p, n) @pre(n <= 32) fn dkg_zero(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 32 {
        if load8(p + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Byte order of two 32-byte keys: 0 a < b, 1 equal, 2 a > b.
@total @span(a, 32, b, 32) fn dkg_cmp(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        let x = load8(a + i);
        let y = load8(b + i);
        if x < y {
            return 0;
        }
        if x > y {
            return 2;
        }
        i = i + 1;
    }
    return 1;
}

// ---- state ---------------------------------------------------------------

// ValidatorConfigV2 slot s32 into out32: 0, or DkgRes.Unavailable.
// exec/tempo.tl's tp_if_sload: the node state interface's state_sload,
// @trusted while the state backends are @legacy.
@span(s32, 32, out32, 32) fn dkg_sload(s32: u64, out32: u64) -> u64 {
    if tp_if_sload(bufaddr(dkg_a), s32, out32) != IfRes.Ok {
        return DkgRes.Unavailable;
    }
    return 0;
}

// std's String::from_utf8: 1 when p[0..l] is valid UTF-8.
@span(p, l) @pre(l <= DKG_STRCAP) fn dkg_utf8(p: u64, l: u64) -> u64 {
    let i = 0;
    let steps = 0;
    while i < l && steps < 4096 fuel 4096 {
        steps = steps + 1;
        let c = load8(p + i);
        if c < 128 {
            i = i + 1;
        } else {
            let n = 0;
            let v = 0;
            let lo = 0;
            if c >= 194 && c <= 223 {
                n = 1;
                v = c & 31;
                lo = 128;
            } else if c >= 224 && c <= 239 {
                n = 2;
                v = c & 15;
                lo = 2048;
            } else if c >= 240 && c <= 244 {
                n = 3;
                v = c & 7;
                lo = 65536;
            } else {
                return 0;
            }
            if i + n >= l {
                return 0;
            }
            let k = 1;
            while k <= n fuel 3 {
                let q = i + k;
                if q >= l {
                    return 0;
                }
                let d = load8(p + q);
                if (d & 192) != 128 {
                    return 0;
                }
                v = (v << 6) | (d & 63);
                k = k + 1;
            }
            if v < lo || v > 1114111 {
                return 0;
            }
            if v >= 55296 && v <= 57343 {
                return 0;
            }
            i = i + n + 1;
        }
    }
    return 1;
}

// The Solidity string at slot s32 into dst (dkg_sl its length): 0,
// DkgRes.Reject (a state error, dkg_reason set) or DkgRes.Unavailable.
@span(s32, 32, dst, 4128) fn dkg_load_str(s32: u64, dst: u64) -> u64 {
    let v = dkg_w(4);
    let r = dkg_sload(s32, v);
    if r != 0 {
        return r;
    }
    let b31 = load8(v + 31);
    let l = 0;
    if (b31 & 1) == 0 {
        l = b31 / 2;
        if l > 31 {
            dkg_reason = DkgWhy.State;
            return DkgRes.Reject;
        }
        hd_copy(dst, v, l);
    } else {
        // (value - 1) / 2 must fit a u32.
        if dkg_zero(v, 24) == 0 {
            dkg_reason = DkgWhy.State;
            return DkgRes.Reject;
        }
        l = np_be(v + 24, 8) >> 1;
        if l > 4294967295 {
            dkg_reason = DkgWhy.State;
            return DkgRes.Reject;
        }
        if l > DKG_STRCAP {
            dkg_cap = 1;
            return DkgRes.Unavailable;
        }
        let ds = dkg_w(5);
        let ck = dkg_w(6);
        keccak256(s32, 32, ds);
        let off = 0;
        while off < l && off < DKG_STRCAP fuel 129 {
            dkg_add(ck, ds, off / 32);
            r = dkg_sload(ck, v);
            if r != 0 {
                return r;
            }
            let c = l - off;
            if c > 32 {
                c = 32;
            }
            hd_copy(dst + off, v, c);
            off = off + 32;
        }
    }
    if dkg_utf8(dst, l) == 0 {
        dkg_reason = DkgWhy.State;
        return DkgRes.Reject;
    }
    dkg_sl = l;
    return 0;
}

// ---- std::net parsing (core::net::parser) ----------------------------------

@total fn dkg_digit(c: u64, radix: u64) -> u64 {
    if c >= 48 && c <= 57 {
        return c - 48;
    }
    if radix == 16 {
        if c >= 97 && c <= 102 {
            return c - 87;
        }
        if c >= 65 && c <= 70 {
            return c - 55;
        }
    }
    return 255;
}

// read_number(radix, max_digits (0: none), allow_zero_prefix) into a type
// whose largest value is maxv, at p[i..l]: the index past it (dkg_n the
// value), or DKG_FAIL. It takes every digit there is: a digit past
// max_digits or an overflow fails the whole number.
@span(p, l) @pre(l <= DKG_STRCAP && radix >= 2 && radix <= 16 && maxv <= 4294967295) fn dkg_num(p: u64, i: u64, l: u64, radix: u64, maxd: u64, zero_ok: u64, maxv: u64) -> u64 {
    let st = i;
    let nd = 0;
    let v = 0;
    while i < l fuel 4096 {
        let d = dkg_digit(load8(p + i), radix);
        if d >= radix {
            break;
        }
        v = v * radix + d;
        if v > maxv {
            return DKG_FAIL;
        }
        i = i + 1;
        nd = nd + 1;
        if maxd != 0 && nd > maxd {
            return DKG_FAIL;
        }
    }
    if nd == 0 {
        return DKG_FAIL;
    }
    if zero_ok == 0 && nd > 1 && st < l {
        if load8(p + st) == 48 {
            return DKG_FAIL;
        }
    }
    dkg_n = v;
    return i;
}

// read_ipv4_addr at p[i..l]: four decimal octets (at most three digits, no
// leading zero), dot separated.
@span(p, l) @pre(l <= DKG_STRCAP) fn dkg_v4(p: u64, i: u64, l: u64) -> u64 {
    let g = 0;
    while g < 4 fuel 4 {
        if g > 0 {
            if i >= l {
                return DKG_FAIL;
            }
            if load8(p + i) != 46 {
                return DKG_FAIL;
            }
            i = i + 1;
        }
        i = dkg_num(p, i, l, 10, 3, 0, 255);
        if i == DKG_FAIL {
            return DKG_FAIL;
        }
        g = g + 1;
    }
    return i;
}

// read_ipv6_addr's read_groups at p[i..l] with room for limit groups: the
// index past them, dkg_gn groups read, dkg_g4 = 1 when an embedded IPv4
// (two groups, tried while at least two are left) ended them.
@span(p, l) @pre(limit <= 8 && l <= DKG_STRCAP) fn dkg_groups(p: u64, i: u64, l: u64, limit: u64) -> u64 {
    dkg_g4 = 0;
    let n = 0;
    while n < limit fuel 8 {
        let j = i;
        let sep = 1;
        if n > 0 {
            sep = 0;
            if j < l {
                if load8(p + j) == 58 {
                    sep = 1;
                    j = j + 1;
                }
            }
        }
        if sep == 0 {
            dkg_gn = n;
            return i;
        }
        if n + 1 < limit {
            let k = dkg_v4(p, j, l);
            if k != DKG_FAIL {
                dkg_gn = n + 2;
                dkg_g4 = 1;
                return k;
            }
        }
        let h = dkg_num(p, j, l, 16, 4, 1, 65535);
        if h == DKG_FAIL {
            dkg_gn = n;
            return i;
        }
        i = h;
        n = n + 1;
    }
    dkg_gn = n;
    return i;
}

@span(p, l) @pre(l <= DKG_STRCAP) fn dkg_v6(p: u64, i: u64, l: u64) -> u64 {
    i = dkg_groups(p, i, l, 8);
    let head = dkg_gn;
    if head == 8 {
        return i;
    }
    if dkg_g4 == 1 {
        return DKG_FAIL;
    }
    if i >= l || l - i < 2 {
        return DKG_FAIL;
    }
    let j = i + 1;
    if j >= l {
        return DKG_FAIL;
    }
    if load8(p + i) != 58 || load8(p + j) != 58 {
        return DKG_FAIL;
    }
    return dkg_groups(p, i + 2, l, 7 - head);
}

// IpAddr::from_str: 1 when p[0..l] is an IPv4 or IPv6 address.
@span(p, l) @pre(l <= DKG_STRCAP) fn dkg_ip_ok(p: u64, l: u64) -> u64 {
    let k = dkg_v4(p, 0, l);
    if k != DKG_FAIL {
        return k == l;
    }
    k = dkg_v6(p, 0, l);
    if k == DKG_FAIL {
        return 0;
    }
    return k == l;
}

// ':' then a u16 port (any number of digits, leading zeros allowed).
@span(p, l) @pre(l <= DKG_STRCAP) fn dkg_port(p: u64, i: u64, l: u64) -> u64 {
    if i >= l {
        return DKG_FAIL;
    }
    if load8(p + i) != 58 {
        return DKG_FAIL;
    }
    return dkg_num(p, i + 1, l, 10, 0, 1, 65535);
}

// SocketAddr::from_str: 1 when p[0..l] is <ipv4>:<port> or
// [<ipv6>[%<u32 scope id>]]:<port>.
@span(p, l) @pre(l <= DKG_STRCAP) fn dkg_sock_ok(p: u64, l: u64) -> u64 {
    let k = dkg_v4(p, 0, l);
    if k != DKG_FAIL {
        k = dkg_port(p, k, l);
        if k != DKG_FAIL {
            return k == l;
        }
    }
    if l == 0 {
        return 0;
    }
    if load8(p) != 91 {
        return 0;
    }
    k = dkg_v6(p, 1, l);
    if k == DKG_FAIL {
        return 0;
    }
    if k < l {
        if load8(p + k) == 37 {
            let s = dkg_num(p, k + 1, l, 10, 0, 1, 4294967295);
            if s != DKG_FAIL {
                k = s;
            }
        }
    }
    if k >= l {
        return 0;
    }
    if load8(p + k) != 93 {
        return 0;
    }
    k = dkg_port(p, k + 1, l);
    if k == DKG_FAIL {
        return 0;
    }
    return k == l;
}

// ---- the parent's ValidatorConfigV2 ----------------------------------------

// dkg_ceremony_config(number) and boundary_outcome's player filter: 0 with
// dkg_keys / dkg_exp_n (sorted, deduplicated) and dkg_next_full; 3 when V2
// is not initialized as of number - 1; DkgRes.Reject (state) or
// DkgRes.Unavailable.
fn dkg_config(number: BlockNum) -> u64 {
    let s = dkg_w(0);
    let v = dkg_w(1);
    dkg_u64_32(s, 0);
    let r = dkg_sload(s, v);
    if r != 0 {
        return r;
    }
    if load8(v + 11) == 0 {
        return 3;
    }
    let parent = 0;
    if number > 0 {
        parent = number - 1;
    }
    if np_be(v + 3, 8) > parent {
        return 3;
    }
    // getActiveValidators: active_indices, then each record.
    dkg_u64_32(s, 6);
    r = dkg_sload(s, v);
    if r != 0 {
        return r;
    }
    if dkg_zero(v, 28) == 0 {
        dkg_reason = DkgWhy.State;
        return DkgRes.Reject;
    }
    let cnt = np_be(v + 24, 8);
    if cnt > DKG_MAXV {
        dkg_cap = 1;
        return DkgRes.Unavailable;
    }
    dkg_active = cnt;
    dkg_exp_n = 0;
    let b = dkg_w(2);
    let i = 0;
    while i < cnt fuel DKG_MAXV {
        dkg_add(s, bufaddr(dkg_ibase), i / 4);
        r = dkg_sload(s, v);
        if r != 0 {
            return r;
        }
        let idx1 = np_be(v + (24 - 8 * (i % 4)), 8);
        if idx1 == 0 || idx1 > 4294967296 {
            dkg_reason = DkgWhy.State;
            return DkgRes.Reject;
        }
        dkg_add(b, bufaddr(dkg_vbase), 6 * (idx1 - 1));
        r = dkg_sload(b, bufaddr(dkg_pk));
        if r != 0 {
            return r;
        }
        dkg_add(s, b, 2);
        r = dkg_load_str(s, bufaddr(dkg_in));
        if r != 0 {
            return r;
        }
        dkg_inl = dkg_sl;
        dkg_add(s, b, 3);
        r = dkg_load_str(s, bufaddr(dkg_eg));
        if r != 0 {
            return r;
        }
        dkg_egl = dkg_sl;
        if dkg_inl <= DKG_STRCAP && dkg_egl <= DKG_STRCAP {
            if dkg_sock_ok(bufaddr(dkg_in), dkg_inl) == 1 && dkg_ip_ok(bufaddr(dkg_eg), dkg_egl) == 1 {
                if ed_decode(ED_PA, bufaddr(dkg_pk)) == 1 && dkg_exp_n < DKG_MAXV {
                    hd_copy(dkg_key(dkg_exp_n), bufaddr(dkg_pk), 32);
                    dkg_exp_n = dkg_exp_n + 1;
                }
            }
        }
        i = i + 1;
    }
    // next_network_identity_rotation_epoch: a u64 in a full slot.
    dkg_u64_32(s, 4);
    r = dkg_sload(s, v);
    if r != 0 {
        return r;
    }
    if dkg_zero(v, 24) == 0 {
        dkg_reason = DkgWhy.State;
        return DkgRes.Reject;
    }
    dkg_next_full = np_be(v + 24, 8);
    dkg_sort();
    return 0;
}

// ordered::Set::from_iter_dedup over dkg_keys[0..dkg_exp_n].
fn dkg_sort() -> u64 {
    let t = dkg_w(3);
    let i = 1;
    while i < dkg_exp_n && i < DKG_MAXV fuel DKG_MAXV {
        hd_copy(t, dkg_key(i), 32);
        let j = i;
        while j > 0 fuel DKG_MAXV {
            if dkg_cmp(dkg_key(j - 1), t) != 2 {
                break;
            }
            hd_copy(dkg_key(j), dkg_key(j - 1), 32);
            j = j - 1;
        }
        hd_copy(dkg_key(j), t, 32);
        i = i + 1;
    }
    let n = 0;
    i = 0;
    while i < dkg_exp_n && i < DKG_MAXV fuel DKG_MAXV {
        let keep = 1;
        if n > 0 && n <= i {
            if dkg_cmp(dkg_key(n - 1), dkg_key(i)) == 1 {
                keep = 0;
            }
        }
        if keep == 1 && n <= i {
            if n != i {
                hd_copy(dkg_key(n), dkg_key(i), 32);
            }
            n = n + 1;
        }
        i = i + 1;
    }
    dkg_exp_n = n;
    return 0;
}

// ---- OnchainDkgOutcome decoding ---------------------------------------------

@total fn dkg_bitlen(b: u64) -> u64 {
    let n = 0;
    while n < 8 && b > 0 fuel 8 {
        b = b >> 1;
        n = n + 1;
    }
    return n;
}

// commonware UInt<u{bits}> (canonical LEB128) at b[dkg_cp..n].
@span(b, n) @pre(bits <= 64) fn dkg_uint(b: u64, n: u64, bits: u64) -> u64 {
    let v = 0;
    let sh = 0;
    while sh < bits fuel 10 {
        let cp = dkg_cp;
        if cp >= n {
            dkg_cerr = 1;
            return 0;
        }
        let x = load8(b + cp);
        dkg_cp = cp + 1;
        if sh > 0 && x == 0 {
            dkg_cerr = 1;
            return 0;
        }
        if bits - sh <= 7 {
            if dkg_bitlen(x) > bits - sh {
                dkg_cerr = 1;
                return 0;
            }
        }
        v = v | ((x & 127) << sh);
        if (x & 128) == 0 {
            return v;
        }
        sh = sh + 7;
    }
    dkg_cerr = 1;
    return 0;
}

// Raw fe slot d from the 48 big-endian bytes at a.
@slots(fe, d) @span(a, 48)
fn dkg_rawload(d: u64, a: u64) -> u64 {
    fp_zero_raw(d);
    let i = 0;
    while i < 48 fuel 48 {
        let b = load8(a + i);
        fp_push_hex(d, b >> 4);
        fp_push_hex(d, b & 15);
        i = i + 1;
    }
    return 0;
}

// G2::read: 1 when the 96 bytes at a are a compressed point of G2 other
// than infinity (blst_p2_uncompress, then is_inf and in_g2).
@span(a, 96) fn dkg_g2(a: u64) -> u64 {
    dkg_rawload(DKG_RAW, a);
    dkg_rawload(DKG_RAW + 1, a + 48);
    if g2_decompress(DKG_AFF, DKG_RAW) != 1 {
        return 0;
    }
    ct_g2_from_affine(DKG_PJ, DKG_AFF);
    return g2_in_subgroup(DKG_PJ);
}

// ordered::Set<ed25519::PublicKey> with a length in minlen..=65535 at
// b[dkg_cp..n]: its length (first key at dkg_set_at).
@span(b, n) fn dkg_set(b: u64, n: u64, minlen: u64) -> u64 {
    let c = dkg_uint(b, n, 32);
    if dkg_cerr != 0 {
        return 0;
    }
    if c < minlen || c > DKG_MAXP {
        dkg_cerr = 1;
        return 0;
    }
    let cp = dkg_cp;
    if cp > n || c > (n - cp) / 32 {
        dkg_cerr = 1;
        return 0;
    }
    dkg_set_at = cp;
    let i = 0;
    while i < c fuel 65535 {
        let off = cp + 32 * i;
        if off >= n || n - off < 32 {
            dkg_cerr = 1;
            return 0;
        }
        if ed_decode(ED_PA, b + off) == 0 {
            dkg_cerr = 1;
            return 0;
        }
        if i > 0 {
            let pk = cp + 32 * (i - 1);
            if pk >= n || n - pk < 32 {
                dkg_cerr = 1;
                return 0;
            }
            if dkg_cmp(b + pk, b + off) != 0 {
                dkg_cerr = 1;
                return 0;
            }
        }
        i = i + 1;
    }
    dkg_cp = cp + 32 * c;
    return c;
}

// OnchainDkgOutcome::decode of extra[0..len]: 0, or 1 on any error.
@span(extra, len) fn dkg_decode(extra: u64, len: Len) -> u64 {
    dkg_init();
    ed_setup();
    dkg_cp = 0;
    dkg_cerr = 0;
    dkg_epoch = 0;
    dkg_np = 0;
    dkg_full = 0;
    let e = dkg_uint(extra, len, 64);
    if dkg_cerr != 0 {
        return 1;
    }
    dkg_epoch = e;
    dkg_ep_len = dkg_cp;
    // Output: summary, then the Sharing (mode, total, poly).
    let cp = dkg_cp;
    if cp >= len || len - cp < 37 {
        return 1;
    }
    let mp = cp + 32;
    let tp = cp + 33;
    if mp >= len || tp >= len || len - tp < 4 {
        return 1;
    }
    if load8(extra + mp) != 0 {
        return 1;
    }
    let total = np_be(extra + tp, 4);
    if total == 0 || total > DKG_MAXP {
        return 1;
    }
    dkg_cp = cp + 37;
    let c = dkg_uint(extra, len, 32);
    if dkg_cerr != 0 {
        return 1;
    }
    if c == 0 || c > DKG_MAXP {
        return 1;
    }
    cp = dkg_cp;
    if cp > len || c > (len - cp) / 96 {
        return 1;
    }
    let j = 0;
    while j < c fuel 65535 {
        if cp >= len || len - cp < 96 {
            return 1;
        }
        if dkg_g2(extra + cp) == 0 {
            return 1;
        }
        cp = cp + 96;
        j = j + 1;
    }
    dkg_cp = cp;
    // dealers, players, revealed
    dkg_set(extra, len, 1);
    if dkg_cerr != 0 {
        return 1;
    }
    dkg_set(extra, len, 1);
    if dkg_cerr != 0 {
        return 1;
    }
    dkg_set(extra, len, 0);
    if dkg_cerr != 0 {
        return 1;
    }
    dkg_np_cnt_at = dkg_cp;
    let np = dkg_set(extra, len, 1);
    if dkg_cerr != 0 {
        return 1;
    }
    dkg_np = np;
    dkg_np_at = dkg_set_at;
    cp = dkg_cp;
    if cp >= len {
        return 1;
    }
    let f = load8(extra + cp);
    if f > 1 {
        return 1;
    }
    dkg_full = f;
    dkg_full_at = cp;
    if cp + 1 != len {
        return 1;
    }
    dkg_cp = cp + 1;
    return 0;
}

// ---- the check -------------------------------------------------------------

@span(extra, extra_len) fn dkg_boundary_check(number: BlockNum, epoch_len: Len, extra: u64, extra_len: Len) -> DkgRes {
    dkg_init();
    ed_setup();
    dkg_reason = DkgWhy.None;
    dkg_ran = 0;
    dkg_cap = 0;
    dkg_epoch = 0;
    dkg_np = 0;
    dkg_full = 0;
    dkg_exp_n = 0;
    dkg_exp_full = 0;
    dkg_active = 0;
    if epoch_len == 0 {
        return DkgRes.Ok;
    }
    let nx = number;
    if number < DKG_FAIL {
        nx = number + 1;
    }
    if nx % epoch_len != 0 {
        return DkgRes.Ok;
    }
    let r = dkg_config(number);
    if r == 3 {
        return DkgRes.Ok;
    }
    if r != 0 {
        return DkgRes(r);
    }
    dkg_ran = 1;
    if dkg_decode(extra, extra_len) != 0 {
        dkg_reason = DkgWhy.Decode;
        return DkgRes.Reject;
    }
    let next = wadd(number / epoch_len, 1);
    dkg_exp_full = dkg_next_full == next;
    if dkg_epoch != next {
        dkg_reason = DkgWhy.Epoch;
        return DkgRes.Reject;
    }
    if dkg_np != dkg_exp_n {
        dkg_reason = DkgWhy.Players;
        return DkgRes.Reject;
    }
    let i = 0;
    let at = dkg_np_at;
    while i < dkg_np && i < DKG_MAXV fuel 65535 {
        let off = at + 32 * i;
        if off > extra_len || extra_len - off < 32 {
            dkg_reason = DkgWhy.Players;
            return DkgRes.Reject;
        }
        if dkg_cmp(extra + off, dkg_key(i)) != 1 {
            dkg_reason = DkgWhy.Players;
            return DkgRes.Reject;
        }
        i = i + 1;
    }
    if dkg_full != dkg_exp_full {
        dkg_reason = DkgWhy.Full;
        return DkgRes.Reject;
    }
    return DkgRes.Ok;
}

// ---- the proposer's fee recipient (T14) -------------------------------------
//
// tempoxyz/tempo crates/evm/src/common.rs proposer_fee_recipient. From T14
// crates/evm/src/block.rs apply_pre_execution_changes refuses a block with
// a consensus context whose beneficiary is not this for its proposer, or
// whose proposer has none ("proposer .. has no ValidatorConfigV2 entry"),
// before the boundary outcome check; crates/payload/builder
// maybe_override_fee_recipient makes it the builder's beneficiary.
// ValidatorConfigV2 in the parent state of block number: slot 0 says
// initialized (byte 11) at a height (bytes 3..10) at or below number - 1,
// else none; pubkey_to_index[pk32] (slot 3, a Mapping<B256, u64>: a full
// slot at keccak(pk32 || pad(3)), 1-indexed, 0 none) names the record at
// keccak(pad(1)) + 6 (index - 1), read unchecked as read_validator_at reads
// it in a release build. The Rust record read decodes the whole record, so
// its strings (+2 ingress, +3 egress) are decoded as dkg_load_str decodes
// them; the fee recipient is +4's bytes 12..31.
// dkg_fee_recipient(number, pk32, out20): 0 with the fee recipient at
// out20, DKG_NONE when V2 is not initialized at the parent or pk32 has no
// record, DkgRes.Reject (dkg_reason DkgWhy.State) for storage the Rust read
// refuses, DkgRes.Unavailable when a read answered IfRes.Unavailable or a string
// is past DKG_STRCAP. Reads only state_sload (no BLS or ed25519 setup).

const DKG_NONE = 3;
var dkg_v2_inited: u64;
var dkg_mk: [u8; 64];            // pk32 || pad(3): pubkey_to_index's key preimage

@once fn dkg_v2_init() -> u64 {
    if dkg_v2_inited == 1 {
        return 0;
    }
    dkg_v2_inited = 1;
    dkg_a[0] = 204;
    dkg_a[1] = 204;
    dkg_a[2] = 204;
    dkg_a[3] = 204;
    dkg_a[19] = 1;
    dkg_u64_32(dkg_w(0), 1);
    keccak256(dkg_w(0), 32, bufaddr(dkg_vbase));
    return 0;
}

// The pubkey_to_index slot of pk32 into out32.
@span(pk32, 32, out32, 32) fn dkg_pk_slot(pk32: u64, out32: u64) -> u64 {
    let m = bufaddr(dkg_mk);
    hd_copy(m, pk32, 32);
    dkg_u64_32(mem_sl(m, 64, 32, 32), 3);
    keccak256(m, 64, out32);
    return 0;
}

@span(pk32, 32, out20, 20) fn dkg_fee_recipient(number: BlockNum, pk32: u64, out20: u64) -> u64 {
    dkg_v2_init();
    dkg_reason = DkgWhy.None;
    dkg_cap = 0;
    let s = dkg_w(0);
    let v = dkg_w(1);
    dkg_u64_32(s, 0);
    let r = dkg_sload(s, v);
    if r != 0 {
        return r;
    }
    if load8(v + 11) == 0 {
        return DKG_NONE;
    }
    let parent = 0;
    if number > 0 {
        parent = number - 1;
    }
    if np_be(v + 3, 8) > parent {
        return DKG_NONE;
    }
    dkg_pk_slot(pk32, s);
    r = dkg_sload(s, v);
    if r != 0 {
        return r;
    }
    if dkg_zero(v, 24) == 0 {
        dkg_reason = DkgWhy.State;
        return DkgRes.Reject;
    }
    let idx1 = np_be(v + 24, 8);
    if idx1 == 0 {
        return DKG_NONE;
    }
    // keccak(pad(1)) + 6 (index - 1) over 256 bits, as the Rust slot math
    let b = dkg_w(2);
    hd_copy(b, bufaddr(dkg_vbase), 32);
    let k = 0;
    while k < 6 fuel 6 {
        dkg_add(b, b, idx1 - 1);
        k = k + 1;
    }
    dkg_add(s, b, 2);
    r = dkg_load_str(s, bufaddr(dkg_in));
    if r != 0 {
        return r;
    }
    dkg_add(s, b, 3);
    r = dkg_load_str(s, bufaddr(dkg_eg));
    if r != 0 {
        return r;
    }
    dkg_add(s, b, 4);
    r = dkg_sload(s, v);
    if r != 0 {
        return r;
    }
    hd_copy(out20, mem_sl(v, 32, 12, 20), 20);
    return 0;
}

// The public key of ValidatorConfigV2's first record (validators[0] +0)
// into out32: 0, 1 when V2 is not initialized or has no record, else
// DkgRes.Unavailable. The offline builder (drivers/node_build.tl) proposes as
// it on a T14 chain, where a block must name a registered proposer.
@span(out32, 32) fn dkg_first_key(out32: u64) -> u64 {
    dkg_v2_init();
    let s = dkg_w(0);
    let v = dkg_w(1);
    dkg_u64_32(s, 0);
    if dkg_sload(s, v) != 0 {
        return DkgRes.Unavailable;
    }
    if load8(v + 11) == 0 {
        return 1;
    }
    dkg_u64_32(s, 1);
    if dkg_sload(s, v) != 0 {
        return DkgRes.Unavailable;
    }
    if dkg_zero(v, 32) == 1 {
        return 1;
    }
    if dkg_sload(bufaddr(dkg_vbase), out32) != 0 {
        return DkgRes.Unavailable;
    }
    return 0;
}
