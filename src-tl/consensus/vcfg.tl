// The next players and the network identity rotation epoch a boundary
// block's outcome reads from Tempo's validator config V2 precompile
// (0xcccccccc00000000000000000000000000000001, tempo crates/precompiles
// validator_config_v2) at the boundary's parent (tl0). Build after
// consensus/epoch.tl and crypto/keccak.tl; the includer defines
// vc_sload(slot32, out32) (the 32-byte storage word of that contract at
// the parent's state, zero when unset). Names vc_.
//
// Storage layout (the #[contract] struct, one field after another):
//   slot 1  validators: Vec<ValidatorRecord>, records of 6 slots at
//           keccak(1) + 6 i (public key first)
//   slot 4  next_network_identity_rotation_epoch (u64)
//   slot 6  active_indices: Vec<u64> of 1-based record indices, four per
//           slot from the low end at keccak(6) + k / 4
// The next players (parent_state next_players: get_active_validators'
// keys) are the active records' public keys as a sorted set;
// is_next_full_dkg is rotation epoch == next epoch.
//
//   vc_players(out)     the set encoding (UInt n, sorted keys) at out; n,
//                       0 when the contract lists none (or more than
//                       EP_MAXSET)
//   vc_rotation()       the rotation epoch
//   vc_ingress(key)     a validator's ingress address (its record's third
//                       field, "a.b.c.d:port" as a short string; an active
//                       record first, else a deactivated one, which stays a
//                       player until a reshare leaves it out) as
//                       (ip << 16) | port; U64_ALL when key has no record
//                       or the address is not IPv4:port

var vc_buf: u64;

// vc_buf's size, and the size of vc_players' out (UInt n, then n keys).
const VC_BUF = 256;
const VC_PLEN = 2049;
// The largest record index r with 6 r + 2 < 2^64 (the old code trapped
// past it; a halting check now).
const VC_BIG = 3074457345618258602;
// 4 * EP_MAXSET: at most that many active indices or records
const VC_MAXN = 256;

@total @span(src, n, dst, 32) fn vc_keccak(src: u64, n: u64, dst: u64) -> u64 {
    keccak256(src, n, dst);
    return 0;
}

@span(slot32, 32, out32, 32) fn vc_sload_h(slot32: u64, out32: u64) -> u64 {
    vc_sload(slot32, out32);
    return 0;
}

@once fn vcv_init() -> u64 {
    if vc_buf == 0 {
        vc_buf = mem_alloc8(VC_BUF);
    }
    return 0;
}

@span(return, VC_BUF) fn vc_b() -> u64 {
    if vc_buf == 0 { rt_fatal(70); return 0; }
    return vc_buf;
}

// vc_buf + off.
@pre(off <= 224) fn vc_at(off: u64) -> u64 {
    return vc_b() + off;
}

// slot32 = keccak(pad32(base)) + add (256-bit big-endian).
@pre(base <= 255) fn vc_dyn(base: u64, add: u64, out: u64) -> u64 {
    let vb = vc_b();
    let i = 0;
    while i < 32 fuel 32 {
        mem_st8(vb, VC_BUF, i, 0);
        i = i + 1;
    }
    mem_st8(vb, VC_BUF, 31, base);
    vc_keccak(vb, 32, out);
    let c = add;
    let b = 0;
    while b < 32 fuel 32 {
        let i = 31 - b;
        let v = (mem_ld8(out, 32, i) & 255) + (c & 255);
        mem_st8(out, 32, i, v & 255);
        c = (c >> 8) + (v >> 8);
        b = b + 1;
    }
    return 0;
}

@pre(slot <= 255) fn vc_small(slot: u64, out: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        mem_st8(out, 32, i, 0);
        i = i + 1;
    }
    mem_st8(out, 32, 31, slot);
    return 0;
}

// The low 8 bytes (big-endian word at w, from byte 24 - 8 k) as a u64.
@pre(k <= 3) fn vc_u64(w: u64, k: u64) -> u64 {
    let v = 0;
    let i = 0;
    while i < 8 fuel 8 {
        v = (v << 8) | mem_ld8(w, 32, 24 - 8 * k + i);
        i = i + 1;
    }
    return v;
}

fn vc_rotation() -> u64 {
    vcv_init();
    vc_small(4, vc_at(64));
    vc_sload_h(vc_at(64), vc_at(96));
    return vc_u64(vc_at(96), 0);
}

// "a.b.c.d:port" (n bytes at s) as (ip << 16) | port; U64_ALL if not one.
@span(s, n) @pre(n <= 32) fn vc_ingress_addr(s: u64, n: u64) -> u64 {
    let ip = 0;
    let v = 0;
    let parts = 0;
    let digits = 0;
    let i = 0;
    while i < n fuel 32 {
        let ch = mem_ld8(s, n, i);
        if ch >= 48 && ch <= 57 {
            if v > 65535 {
                return U64_ALL;
            }
            v = v * 10 + ch - 48;
            digits = 1;
            if v > 65535 {
                return U64_ALL;
            }
        } else if (ch == 46 && parts < 3) || (ch == 58 && parts == 3) {
            if digits == 0 || v > 255 {
                return U64_ALL;
            }
            ip = (ip << 8) | v;
            // parts <= 3 here
            if parts < 4 {
                parts = parts + 1;
            }
            v = 0;
            digits = 0;
        } else {
            return U64_ALL;
        }
        i = i + 1;
    }
    if parts != 4 || digits == 0 || v == 0 {
        return U64_ALL;
    }
    return (ip << 16) | v;
}

// Record r's ingress (its third field) as vc_ingress_addr gives it.
@pre(r <= VC_BIG) fn vc_rec_ingress(r: u64) -> u64 {
    vc_dyn(1, 6 * r + 2, vc_at(64));
    vc_sload_h(vc_at(64), vc_at(128));
    // a short string: the bytes, then 2 * length in the last byte
    let l = mem_ld8(vc_b(), VC_BUF, 159);
    let h = l / 2;
    if (l & 1) == 0 && h <= 31 {
        return vc_ingress_addr(vc_at(128), h);
    }
    return U64_ALL;
}

@span(key, 32) fn vc_ingress(key: u64) -> u64 {
    vcv_init();
    vc_small(6, vc_at(64));
    vc_sload_h(vc_at(64), vc_at(96));
    let n = vc_u64(vc_at(96), 0);
    if n > VC_MAXN {
        return U64_ALL;
    }
    let k = 0;
    while k < n fuel 1024 {
        vc_dyn(6, k / 4, vc_at(64));
        vc_sload_h(vc_at(64), vc_at(96));
        let idx = vc_u64(vc_at(96), k % 4);
        if idx > 0 {
            let r = idx - 1;
            if r > VC_BIG {
                rt_fatal(70);
                return U64_ALL;
            }
            vc_dyn(1, 6 * r, vc_at(64));
            vc_sload_h(vc_at(64), vc_at(128));
            if ep_eq(vc_at(128), key, 32) == 1 {
                return vc_rec_ingress(r);
            }
        }
        k = k + 1;
    }
    // a deactivated validator stays a player until a reshare leaves it
    // out, and peers must still reach it (restarted while deactivated, a
    // player whose key sorts last was dialed by nobody): its record's
    // address, the newest record first
    vc_small(1, vc_at(64));
    vc_sload_h(vc_at(64), vc_at(96));
    let nr = vc_u64(vc_at(96), 0);
    if nr > VC_MAXN {
        return U64_ALL;
    }
    let b = 0;
    while b < nr fuel 1024 {
        let b1 = b + 1;
        if b1 <= nr {
            let m = nr - b1;
            vc_dyn(1, 6 * m, vc_at(64));
            vc_sload_h(vc_at(64), vc_at(128));
            if ep_eq(vc_at(128), key, 32) == 1 {
                return vc_rec_ingress(m);
            }
        }
        b = b + 1;
    }
    return U64_ALL;
}

@span(out, VC_PLEN) fn vc_players(out: u64) -> u64 {
    vcv_init();
    vc_small(6, vc_at(64));
    vc_sload_h(vc_at(64), vc_at(96));
    let n = vc_u64(vc_at(96), 0);
    if n == 0 || n > EP_MAXSET {
        return 0;
    }
    let m = 0;
    let k = 0;
    while k < n fuel EP_MAXSET {
        vc_dyn(6, k / 4, vc_at(64));
        vc_sload_h(vc_at(64), vc_at(96));
        let idx = vc_u64(vc_at(96), k % 4);
        // m <= k < n <= EP_MAXSET: the m guard never fires
        let mm = m;
        if idx > VC_BIG {
            rt_fatal(70);
            return 0;
        }
        if idx > 0 && mm < EP_MAXSET {
            vc_dyn(1, 6 * (idx - 1), vc_at(64));
            vc_sload_h(vc_at(64), vc_at(128));
            // insert sorted, dropping duplicates
            let pos = 0;
            let dup = 0;
            while pos < mm fuel EP_MAXSET {
                let c = ep_cmp(mem_sl(out, VC_PLEN, 1 + 32 * pos, 32), vc_at(128), 32);
                if c == 1 {
                    dup = 1;
                    break;
                }
                if c == 2 {
                    break;
                }
                pos = pos + 1;
            }
            if dup == 0 && pos <= mm {
                let b = 0;
                let cnt = mm - pos;
                while b < cnt fuel EP_MAXSET {
                    // j = mm - b > pos >= 0
                    if b < mm {
                        let j = mm - b;
                        if j > 0 {
                            ep_cpy(out + 1 + 32 * j, out + 1 + 32 * (j - 1), 32);
                        }
                    }
                    b = b + 1;
                }
                ep_cpy(mem_sl(out, VC_PLEN, 1 + 32 * pos, 32), vc_at(128), 32);
                m = mm + 1;
            }
        }
        k = k + 1;
    }
    // m <= EP_MAXSET
    let mf = m;
    if mf <= 255 {
        mem_st8(out, VC_PLEN, 0, mf);
    }
    return m;
}

unitless vc_at.off "an Off into vc_buf, kept u64: tl0c inlines vc_at and binds a literal or lone-local argument only to a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
@deterministic;
