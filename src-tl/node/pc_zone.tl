// node pc_zone.tl: ZoneFactory 0x5af2.. (TIP-1091, T10+) createZone at the
// node level; transferOwnership, owner(), nextZoneId() and isZonePortal()
// are generated (pc_lg_zone_factory.tl), the view zones() is pc_sys.tl's
// np_zone_factory. Reference:
// tempoxyz/tempo crates/precompiles/src/zone_factory/{mod.rs,dispatch.rs,
// portal.rs}.
//
// Layout (#[contract] ZoneFactory): slot 0 next_zone_id u32 bytes 28..31 |
// owner bytes 8..27; zones 1 (Mapping<u32, ZoneInfoStorage>).
//
// Calldata is read through the input's span (inp, n): offsets into it, and
// sub-spans by mem_sl, which halts where a raw read would have run past it.

@deterministic;

// The calls tlg_zone_factory_abi (pc_lg_zone_factory.tl, generated from
// examples/precompiles/zone_factory.tl) leaves here, after it charged the
// input and checked the selector's arguments: createZone and zones().
@span(c20, 20, inp, n) fn np_zf_rest(c20: u64, inp: u64, n: u64, sel: u64) -> PcStatus {
    if sel == 0x89677d9e {
        return zc_create(c20, inp, n);
    }
    return np_zone_factory(c20, inp, n, sel);
}

const ZF_E_NOT_OWNER = 0x30cd7471;      // NotOwner()

// ---- createZone (zone_factory/mod.rs create_zone, portal.rs initialize) ----
//
// Calldata: createZone(CreateZoneParams): the tuple at its offset, head
// initialToken, accessMode, gatewayMode, allowedAccounts (offset),
// zoneGateways (offset), admin, sequencers (offset), threshold, rpcUrl
// (offset), offsets relative to the tuple.
//
// The portal at 0x5ad0 || 0 x 4 || zone_id (u64 be) gets the ERC-1167 proxy
// runtime (code deposit gas) and the ZonePortal Solidity layout:
//   0 admin, 6 token_configs (enabled byte 31 | deposits_active byte 30),
//   7 enabled_tokens (address[]), 12 rpc_url, 15 zone_id bytes 28..31 |
//   messenger bytes 8..27, 16 verifier bytes 12..31 | initialized byte 11 |
//   sequencer_set_version bytes 3..10 | sequencer_threshold byte 2,
//   18 sequencers (address[]), 20 role (Mapping<address, uint8>: Sequencer
//   1, Account 2, CallbackGateway 3), 21 is_access_enforced byte 31 |
//   is_gateway_enforced byte 30, 23 leader bytes 12..31 | leader_epoch
//   bytes 4..11, 24 leader_activation_tempo_block bytes 24..31 |
//   token_enable_count_block bytes 0..7, 25 tokens_enabled_in_current_block
//   bytes 24..31, 26 token_enablement_hash, 28 token_enablement_cursor_
//   initialized byte 23 (T13+).
// Each field is written on its own (shared slots read-modify-write; T5+
// dynamic writes read the old length / head first). The factory's
// zones[zone_id] record: +0 zone_id bytes 28..31 | portal bytes 8..27 |
// access byte 7 | gateway byte 6, +1 admin, +2 sequencers, +3 threshold
// byte 31 | verifier bytes 11..30, +4 rpc_url.

const ZF_E_TOKEN = 0xc1ab6dc1;          // InvalidToken()
const ZF_E_POLICY = 0x8074d401;         // TokenTransferPolicyNotSet()
const ZF_E_LOOP = 0xa1eaf730;           // InvalidClosedLoopConfig()
const ZF_E_ADMIN = 0xb5eba9f0;          // InvalidAdmin()
const ZF_E_SEQ = 0x52013e33;            // InvalidSequencerSet()
const ZF_E_INIT = 0x0dc149f0;           // AlreadyInitialized()
const ZF_E_META = 0x524d4f38;           // TokenMetadataTooLong()
const ZF_CREATION_GAS = 15000000;
// Loop bound for anything sized by calldata or a stored length: every
// iteration is either a calldata word (a precompile input is under 8 MiB
// within the 30M transaction gas cap) or a metered storage access (at least
// 100 gas), so gas runs out long before the fuel does.
const ZF_FUEL = 16777216;
// The most entries the three lists hold together: each is a 32-byte word of
// the input (they may share words), and an input of 8 MiB, past the 30M
// transaction gas cap, holds 262,144 words, so 3 x 262,144 < ZC_MAXM.
const ZC_MAXM = 1048576;
const ZC_FLG = 33554432;                // 32 ZC_MAXM: the flags after the records
const ZC_SCRN = 34603008;               // 33 ZC_MAXM: records and flags
// rpcUrl: at most the input's length (under 8 MiB, as above); its
// from_utf8_lossy copy takes up to 3 bytes for each.
const ZC_RPCAP = 8388608;
const ZC_LZN = 25165888;                // 3 ZC_RPCAP + 64
const ZC_EVN = 8192;                    // event data / hashing buffer

var zc_inited: u64;
var zc_w_buf: [u8; 768];                // scratch words zc_wd(k), k < 24
var zc_portalb: [u8; 32];               // the portal's address (20)
var zc_verb: [u8; 32];                  // 0x5a56.. (20)
var zc_msgb: [u8; 32];                  // 0x5a4d.. (20)
var zc_implb: [u8; 48];                 // proxy runtime (45)
var zc_topb: [u8; 192];                 // 6 event topics
var zc_evb: [u8; 8192];                 // event data / hashing buffer (ZC_EVN)
var zc_evtb: [u8; 128];                 // event topics (4 words)
var zc_strb: [u8; 96];                  // name, symbol, currency (3 x 32), lengths in zc_sl
var zc_sl: [u64; 3];
var zc_scrm: [u8; ZC_SCRN];             // sort records and flags (zc_scrb)
var zc_lzm: [u8; ZC_LZN];               // rpcUrl's lossy copy (zc_lzb)
// decoded lists: input offset of the first element word (counts are locals)
var zc_al: u64;
var zc_gw: u64;
var zc_sq: u64;
var zc_rp: u64;                         // rpcUrl: input offset (zc_rlz 0) or zc_lzb's copy (1)
var zc_rn: u64;
var zc_rlz: u64;
var zc_lp: u64;                         // zc_list result
var zc_ln: u64;

var zc_code_hex: [u8; 90] = "363d3d373d3d3d363d735ad10000000000000000000000000000000000005af43d82803e903d91602b57fd5bf3";
var zc_topic_hex: [u8; 384] = "3e5479494e0a078954a7ff8437aeca3bf7519b51a2fc06b3821251147ff9c5f79282e5956b9751944c6e527bb3fa37aed57d3cfb67979c8962f561a194fc0bc50e49bd8bbce34618e6af3bb74d587a65fa2a594df80b7cc21d690ee78c6d7a692359a069f5d7871f8f60ad861112ebe12dcf2ba55225c32ec04564d494afc69b4ac4dcc08b0c26c3fb6b58c64c1392b7934b1ce6b0382a5986ea5c3de795e0534f2c5b8ee43ce856328b02e8d2b193126eb1c13f34475bd902ecb9a1eaa826a4";
const ZC_T_MODES = 0;
const ZC_T_SEQSET = 1;
const ZC_T_LEADER = 2;
const ZC_T_ROLE = 3;
const ZC_T_TOKEN = 4;
const ZC_T_CREATED = 5;

@once fn zc_init() -> u64 {
    if zc_inited == 1 {
        return 0;
    }
    zc_inited = 1;
    let v = bufaddr(zc_verb);
    store8(v, 0x5a);
    store8(v + 1, 0x56);
    let m = bufaddr(zc_msgb);
    store8(m, 0x5a);
    store8(m + 1, 0x4d);
    let i = 0;
    while i < 45 fuel 45 {
        mem_st8(bufaddr(zc_implb), 48, i, wadd(wmul(hex_val(zc_code_hex[2 * i]), 16), hex_val(zc_code_hex[2 * i + 1])) & 255);
        i = i + 1;
    }
    i = 0;
    while i < 192 fuel 192 {
        mem_st8(bufaddr(zc_topb), 192, i, wadd(wmul(hex_val(zc_topic_hex[2 * i]), 16), hex_val(zc_topic_hex[2 * i + 1])) & 255);
        i = i + 1;
    }
    return 0;
}

// The sort records and flags (bss: pages only as touched).
@total @span(return, ZC_SCRN) fn zc_scrb() -> u64 {
    return bufaddr(zc_scrm);
}

// rpcUrl's from_utf8_lossy copy (bss).
@total @span(return, ZC_LZN) fn zc_lzb() -> u64 {
    return bufaddr(zc_lzm);
}

@total @span(return, 32) @pre(k <= 23) fn zc_wd(k: u64) -> u64 {
    return bufaddr(zc_w_buf) + 32 * k;
}

// The event data word at byte off of the event buffer.
@total @span(return, 32) fn zc_evp(off: u64) -> u64 {
    return mem_sl(bufaddr(zc_evb), ZC_EVN, off, 32);
}

// Topic word k of the event being built.
@total @span(return, 32) @pre(k < 4) fn zc_evtp(k: u64) -> u64 {
    return bufaddr(zc_evtb) + 32 * k;
}

// Token string i (name, symbol, currency): its 32-byte buffer.
@total @span(return, 32) @pre(i < 3) fn zc_strp(i: u64) -> u64 {
    return bufaddr(zc_strb) + 32 * i;
}

// The address[] whose offset word is at byte wo of the tuple (the tuple's
// head at input offset tbo) into zc_lp (input offset of its first element)
// and zc_ln: 1 ok, 0 decode error. Any length the calldata holds.
@total @span(inp, n) fn zc_list(inp: u64, n: u64, tbo: u64, wo: u64) -> u64 {
    if tbo > n {
        return 0;                               // unreachable: the head is inside the input
    }
    let rem = n - tbo;                          // bytes from the tuple to the end
    let ow = mem_sl(inp, n, wadd(tbo, wo), 32);
    if hd_iszero(ow, 24) == 0 {
        return 0;
    }
    let off = np_be(ow + 24, 8);
    if off > rem {
        return 0;
    }
    if rem - off < 32 {
        return 0;
    }
    let lpo = wadd(tbo, off);                   // the length word: lpo + 32 <= n
    let lp = mem_sl(inp, n, lpo, 32);
    if hd_iszero(lp, 24) == 0 {
        return 0;
    }
    let l = np_be(lp + 24, 8);
    let past = wsub(n, lpo);                    // n - lpo >= 32: mem_sl checked it
    if past < 32 {
        return 0;                               // unreachable
    }
    if l > (past - 32) / 32 {
        return 0;                               // its words run past the input
    }
    if l > ZF_FUEL {
        return 0;                               // unreachable: past 512 MiB of input
    }
    zc_lp = wadd(lpo, 32);
    zc_ln = l;
    return 1;
}

// Address element i of the list whose first word is at byte o of the span
// (base, bn) (20 bytes).
@total @span(base, bn, return, 20) fn zc_el(base: u64, bn: Len, o: u64, i: u64) -> u64 {
    return mem_sl(base, bn, wadd(o, wadd(wmul(32, i), 12)), 20);
}

// 1 when a20 is one of the c addresses of the input list at offset o.
@halts("unreviewed") @span(inp, n, a20, 20) fn zc_in(inp: u64, n: u64, o: u64, c: u64, a20: u64) -> u64 {
    if c > ZF_FUEL {
        rt_fatal(97);                           // unreachable: zc_list bounds every list
        return 0;
    }
    let i = 0;
    while i < c fuel ZF_FUEL {
        if hd_eqs(zc_el(inp, n, o, i), a20, 20) {
            return 1;
        }
        i = i + 1;
    }
    return 0;
}

// load_bytes_like of the string at slot s32 of account a20: its length,
// with the bytes in dst (32) when it is 31 bytes or shorter (longer metadata
// is TokenMetadataTooLong, so only its chunk reads matter); r into zc_r.
var zc_r: PcStatus;
@total @span(a20, 20, s32, 32, dst, 32) fn zc_load_str(a20: u64, s32: u64, dst: u64) -> u64 {
    let v = zc_wd(0);
    zc_r = np_sload(a20, s32, v);
    if zc_r != PcStatus.Ok {
        return 0;
    }
    if (load8(v + 31) & 1) == 0 {
        let l = load8(v + 31) / 2;
        if l > 31 {
            // calc_string_length's Fatal; unreachable: TIP-20 strings are
            // written by store_bytes_like, so a short form never says more than 31.
            zc_r = np_uns(69);
            return 0;
        }
        hd_copy(dst, v, l);
        return l;
    }
    let l = vc_long_len(v);
    if l > 0xffffffff {                         // vc_long_len: past u32 is all ones
        zc_r = vc_panic(0x11);                  // calc_string_length UnderOverflow
        return 0;
    }
    let ds = zc_wd(1);
    let ck = zc_wd(2);
    keccak256(s32, 32, ds);
    // One warm SLOAD (100 gas) per chunk: past ZF_FUEL chunks (1.6e9 gas)
    // the reference runs out of gas first.
    let nc = (l + 31) / 32;
    if nc > ZF_FUEL {
        zc_r = PcStatus.Oog;
        return 0;
    }
    let i = 0;
    while i < nc fuel ZF_FUEL {
        vc_slot(ck, ds, i);
        zc_r = np_sload(a20, ck, v);
        if zc_r != PcStatus.Ok {
            return 0;
        }
        if l <= 31 {
            hd_copy(dst, v, l);
        }
        i = i + 1;
    }
    return l;
}

// Vec<Address>::store at length slot s32 of a20 (FULL: T5+ clears a longer
// old tail first): the c addresses of the list at byte o of (base, bn).
@halts("unreviewed") @span(a20, 20, s32, 32, base, bn) fn zc_store_list(a20: u64, s32: u64, base: u64, bn: Len, o: u64, c: u64) -> PcStatus {
    if c > ZF_FUEL {
        rt_fatal(97);                           // unreachable: zc_list bounds every list
        return PcStatus.Ok;
    }
    let v = zc_wd(6);
    let ds = zc_wd(7);
    let ck = zc_wd(8);
    keccak256(s32, 32, ds);
    let r = PcStatus.Ok;
    if tempo_at(Fork.T5) {
        r = np_sload(a20, s32, v);
        if r != PcStatus.Ok {
            return r;
        }
        if hd_iszero(v, 28) == 0 {
            return vc_panic(0x11);              // load_checked_len past u32
        }
        let pl = np_be(v + 24, 8);
        if pl > c {
            // one SSTORE (at least 100 gas) per old entry: past ZF_FUEL of
            // them the reference runs out of gas first
            if pl > ZF_FUEL {
                return PcStatus.Oog;
            }
            hd_zero(v, 32);
            let j = c;
            while j < pl fuel ZF_FUEL {
                vc_slot(ck, ds, j);
                r = np_sstore(a20, ck, v);
                if r != PcStatus.Ok {
                    return r;
                }
                j = j + 1;
            }
        }
    }
    np_u64_32(v, c);
    r = np_sstore(a20, s32, v);
    if r != PcStatus.Ok {
        return r;
    }
    let i = 0;
    while i < c fuel ZF_FUEL {
        vc_slot(ck, ds, i);
        hd_zero(v, 12);
        hd_copy(v + 12, zc_el(base, bn, o, i), 20);
        r = np_sstore(a20, ck, v);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    return PcStatus.Ok;
}

// The rpcUrl string (the input's bytes or their lossy copy) stored at slot
// s32 of a20 (store_bytes_like).
@span(a20, 20, s32, 32, inp, n) fn zc_store_rpc(a20: u64, s32: u64, inp: u64, n: u64) -> PcStatus {
    let l = zc_rn;
    if zc_rlz != 0 {
        let q = mem_sl(zc_lzb(), ZC_LZN, 0, l);
        return np_store_str(a20, s32, q, l, 1);
    }
    let p = mem_sl(inp, n, zc_rp, l);
    return np_store_str(a20, s32, p, l, 1);
}

// Read-modify-write of nb bytes (value val, big-endian at byte index off)
// of slot 'slot' of a20.
@halts("unreviewed") @span(a20, 20) fn zc_put(a20: u64, slot: u64, off: Off, nb: u64, val: u64) -> PcStatus {
    if off > 32 || nb > 8 || nb > 32 - off {
        rt_fatal(97);                   // unreachable: callers name fixed fields
        return PcStatus.Ok;
    }
    let k = zc_wd(9);
    let v = zc_wd(10);
    np_u64_32(k, slot);
    let r = np_sload(a20, k, v);
    if r != PcStatus.Ok {
        return r;
    }
    let e = off + nb;
    let i = 0;
    while i < nb fuel 8 {
        let at = wsub(wsub(e, 1), i);   // off + nb - 1 - i, i < nb
        if at >= 32 {
            rt_fatal(97);               // unreachable: off + nb <= 32
            return PcStatus.Ok;
        }
        store8(v + at, (val >> (8 * i)) & 255);
        i = i + 1;
    }
    return np_sstore(a20, k, v);
}

// The same for a 20-byte address at bytes off..off+19.
@halts("unreviewed") @span(a20, 20, x20, 20) fn zc_put_addr(a20: u64, slot: u64, off: Off, x20: u64) -> PcStatus {
    if off > 12 {
        rt_fatal(97);                   // unreachable: callers name fixed fields
        return PcStatus.Ok;
    }
    let k = zc_wd(9);
    let v = zc_wd(10);
    np_u64_32(k, slot);
    let r = np_sload(a20, k, v);
    if r != PcStatus.Ok {
        return r;
    }
    hd_copy(v + off, x20, 20);
    return np_sstore(a20, k, v);
}

// role[a20] = role (portal mapping 20).
@total @span(a20, 20) fn zc_role(a20: u64, role: u64) -> PcStatus {
    let k = zc_wd(11);
    let v = zc_wd(12);
    hd_map(k, a20, 20, 20);
    np_u64_32(v, role);
    return np_sstore(bufaddr(zc_portalb), k, v);
}

// Event topic t (ZC_T_*) as topic 0 and the topics and data built in
// zc_evtb / zc_evb, emitted by a20.
@halts("unreviewed") @span(a20, 20) @pre(t < 6 && ntop <= 4) fn zc_emit(a20: u64, t: u64, ntop: u64, n: u64) -> PcStatus {
    if n > ZC_EVN {
        rt_fatal(97);                   // unreachable: every event's data fits
        return PcStatus.Ok;
    }
    hd_copy(bufaddr(zc_evtb), bufaddr(zc_topb) + 32 * t, 32);
    return np_emit(a20, ntop, bufaddr(zc_evtb), bufaddr(zc_evb), n);
}

@halts("unreviewed") @span(a20, 20) fn zc_t_addr(k: u64, a20: u64) -> u64 {
    if k > 3 {
        rt_fatal(97);                   // unreachable: topics 1..3
        return 0;
    }
    let t = bufaddr(zc_evtb);
    hd_zero(t + 32 * k, 12);
    hd_copy(t + 32 * k + 12, a20, 20);
    return 0;
}

// An ABI address[] of the c (at most 8) addresses of the input list at
// offset o, at byte at of the event data; returns the bytes written.
@halts("unreviewed") @span(inp, n) fn zc_d_list(at: u64, inp: u64, n: u64, o: u64, c: u64) -> u64 {
    if at > 4096 {
        rt_fatal(97);                   // unreachable: callers pass 64 or 224
        return 0;
    }
    if c > 8 {
        rt_fatal(97);                   // unreachable: validate_sequencer_set
        return 0;
    }
    np_u64_32(zc_evp(at), c);
    let i = 0;
    while i < c fuel 8 {
        let d = zc_evp(at + 32 + 32 * i);
        hd_zero(d, 12);
        hd_copy(d + 12, zc_el(inp, n, o, i), 20);
        i = i + 1;
    }
    return 32 + 32 * c;
}

// Token string i as ABI bytes at byte at of the event data; returns the
// bytes written.
@halts("unreviewed") @pre(i < 3) fn zc_d_str(at: u64, i: u64) -> u64 {
    let l = zc_sl[i];
    if at > 4096 {
        rt_fatal(97);                   // unreachable: at most 160 + 3 x 64
        return 0;
    }
    if l > 31 {
        rt_fatal(97);                   // unreachable: TokenMetadataTooLong first
        return 0;
    }
    np_u64_32(zc_evp(at), l);
    if l == 0 {
        return 32;
    }
    let d = zc_evp(at + 32);
    hd_zero(d, 32);
    hd_copy(d, zc_strp(i), l);
    return 64;
}

// ---- validate_closed_loop_config over allowedAccounts (list 0),
// zoneGateways (1) and sequencers (2), sorted: O(n log n) for lists of any
// length. A record is 32 bytes: the address (bytes 0..19), then list << 32
// | index (u64 at 24); record r at 32 r of zc_scrb, the flag of entry k at
// ZC_FLG + k.

@total @span(base, ZC_SCRN, return, 32) fn zc_rec(base: u64, r: u64) -> u64 {
    return mem_sl(base, ZC_SCRN, wmul(32, r), 32);
}

// 1 when record a sorts before record b (address bytes, then list, index).
@total @span(a, 32, b, 32) fn zc_rec_lt(a: u64, b: u64) -> u64 {
    let x = np_be(a, 8);
    let y = np_be(b, 8);
    if x != y {
        return x < y;
    }
    x = np_be(a + 8, 8);
    y = np_be(b + 8, 8);
    if x != y {
        return x < y;
    }
    x = np_be(a + 16, 4);
    y = np_be(b + 16, 4);
    if x != y {
        return x < y;
    }
    return load64(a + 24) < load64(b + 24);
}

@total @span(a, 32, b, 32) fn zc_rec_swap(a: u64, b: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        let t = load64(a + 8 * k);
        store64(a + 8 * k, load64(b + 8 * k));
        store64(b + 8 * k, t);
        k = k + 1;
    }
    return 0;
}

// Sift record root down a heap of m records (depth below 21 for m <=
// ZC_MAXM).
@total @span(base, ZC_SCRN) fn zc_sift(base: u64, root: u64, m: u64) -> u64 {
    let r = root;
    let d = 0;
    while d < 64 fuel 64 {
        if r > ZC_MAXM {
            return 0;                   // unreachable: r < m <= ZC_MAXM
        }
        let c = 2 * r + 1;
        if c >= m {
            return 0;
        }
        if c + 1 < m {
            if zc_rec_lt(zc_rec(base, c), zc_rec(base, c + 1)) {
                c = c + 1;
            }
        }
        if zc_rec_lt(zc_rec(base, r), zc_rec(base, c)) == 0 {
            return 0;
        }
        zc_rec_swap(zc_rec(base, r), zc_rec(base, c));
        r = c;
        d = d + 1;
    }
    return 0;
}

// Heap sort of m records at base.
@total @span(base, ZC_SCRN) @pre(m <= ZC_MAXM) fn zc_sort(base: u64, m: u64) -> u64 {
    if m < 2 {
        return 0;
    }
    let h = m / 2;
    let t = 0;
    while t < h fuel ZC_MAXM {
        zc_sift(base, wsub(wsub(h, 1), t), m);  // roots h - 1 down to 0 (t < h)
        t = t + 1;
    }
    let m1 = m - 1;
    t = 0;
    while t < m1 fuel ZC_MAXM {
        let e = wsub(m1, t);                    // m - 1 down to 1 (t < m - 1)
        zc_rec_swap(zc_rec(base, 0), zc_rec(base, e));
        zc_sift(base, 0, e);
        t = t + 1;
    }
    return 0;
}

// Records at..at+c-1 for the c entries of the input list at offset o, keyed
// kb | index (kb: the list << 32).
@total @span(inp, n, base, ZC_SCRN) @pre(c <= ZC_MAXM) fn zc_put_recs(inp: u64, n: u64, base: u64, at: u64, kb: u64, o: u64, c: u64) -> u64 {
    let i = 0;
    while i < c fuel ZC_MAXM {
        let rec = zc_rec(base, wadd(at, i));
        hd_copy(rec, zc_el(inp, n, o, i), 20);
        store64(rec + 24, kb | i);
        i = i + 1;
    }
    return 0;
}

// The flag of list entry k (allowedAccounts, then zoneGateways, then
// sequencers): 1 when an earlier entry of its own list is equal.
@total fn zc_flag(k: u64) -> u64 {
    if k >= ZC_MAXM {
        return 0;                       // unreachable: k < aln + gwn + sqn <= ZC_MAXM
    }
    return mem_ld8(zc_scrb(), ZC_SCRN, ZC_FLG + k);
}

// The closed-loop check after the messenger one: 1 when the lists violate
// it. T11+: any address twice across the three lists. Before: a gateway
// that is an account, or a sequencer that is either (repeats within a list
// are allowed). Sets the flag (zc_flag) of every entry that repeats an
// earlier entry of its own list (the RoleUpdated events' previous role).
// 2: more entries than ZC_MAXM, past what any input within the gas cap
// holds (out of gas).
@halts("unreviewed") @span(inp, n) fn zc_closed_loop(inp: u64, n: u64, aln: u64, gwn: u64, sqn: u64) -> u64 {
    if aln > ZC_MAXM {
        return 2;
    }
    if gwn > ZC_MAXM {
        return 2;
    }
    if sqn > ZC_MAXM {
        return 2;
    }
    let m = aln + gwn + sqn;
    if m > ZC_MAXM {
        return 2;
    }
    let base = zc_scrb();
    let fl = mem_sl(base, ZC_SCRN, ZC_FLG, ZC_MAXM);
    hd_zero(fl, m);
    zc_put_recs(inp, n, base, 0, 0, zc_al, aln);
    zc_put_recs(inp, n, base, aln, 1 << 32, zc_gw, gwn);
    zc_put_recs(inp, n, base, aln + gwn, 2 << 32, zc_sq, sqn);
    zc_sort(base, m);
    // one pass over the sorted records; seen: the lists of the current run
    // of equal addresses, a bit per list
    let seen = 0;
    let j = 0;
    while j < m fuel ZC_MAXM {
        let rec = zc_rec(base, j);
        if j > 0 {
            if hd_eqs(rec, zc_rec(base, j - 1), 20) {
                if tempo_at(Fork.T11) {
                    return 1;
                }
            } else {
                seen = 0;
            }
        }
        let key = load64(rec + 24);
        let list = key >> 32;
        let idx = key & 0xffffffff;
        if list > 2 {
            rt_fatal(97);               // unreachable: zc_put_recs keys lists 0..2
            return 0;
        }
        if (seen & (1 << list)) != 0 {
            let off = idx;
            if list >= 1 {
                off = off + aln;
            }
            if list == 2 {
                off = off + gwn;
            }
            if off < ZC_MAXM {
                mem_st8(fl, ZC_MAXM, off, 1);
            }
        }
        seen = seen | (1 << list);
        if (seen & 3) == 3 || ((seen & 4) != 0 && (seen & 3) != 0) {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

// RoleUpdated(account, prev, next) on the portal.
@total @span(a20, 20) fn zc_ev_role(a20: u64, prev: u64, next: u64) -> PcStatus {
    zc_t_addr(1, a20);
    np_u64_32(zc_evp(0), prev);
    np_u64_32(zc_evp(32), next);
    return zc_emit(bufaddr(zc_portalb), ZC_T_ROLE, 2, 64);
}

@span(caller20, 20, inp, n) fn zc_create(caller20: u64, inp: u64, n: u64) -> PcStatus {
    zc_init();
    // decode CreateZoneParams
    if np_need(n, 1) == 0 || hd_iszero(np_arg(inp, 0), 24) == 0 {
        return np_rev_empty();
    }
    let toff = np_be(np_arg(inp, 0) + 24, 8);
    if toff > n {
        return np_rev_empty();
    }
    if n - toff < 4 + 9 * 32 {
        return np_rev_empty();
    }
    let tbo = wadd(4, toff);                    // the tuple's head: 9 words inside the input
    let tb = mem_sl(inp, n, tbo, 288);
    let tok = mem_sl(tb, 288, 12, 20);
    let admin = mem_sl(tb, 288, 172, 20);
    // Value words are checked only from T11 (strict decoding); before it
    // alloy keeps an address's low 20 bytes and a uint8's low byte, and a
    // bool is any nonzero word. Only the normalized values are used below.
    if tempo_at(Fork.T11) {
        if hd_iszero(tb, 12) == 0 || hd_iszero(tb + 160, 12) == 0 {
            return np_rev_empty();
        }
        if hd_iszero(tb + 32, 31) == 0 || load8(tb + 63) > 1 || hd_iszero(tb + 64, 31) == 0 || load8(tb + 95) > 1 {
            return np_rev_empty();
        }
        if hd_iszero(tb + 224, 31) == 0 {
            return np_rev_empty();
        }
    }
    let access = hd_iszero(tb + 32, 32) == 0;
    let gateway = hd_iszero(tb + 64, 32) == 0;
    let threshold = load8(tb + 255);
    if zc_list(inp, n, tbo, 96) == 0 {
        return np_rev_empty();
    }
    zc_al = zc_lp;
    let aln = zc_ln;
    if zc_list(inp, n, tbo, 128) == 0 {
        return np_rev_empty();
    }
    zc_gw = zc_lp;
    let gwn = zc_ln;
    if zc_list(inp, n, tbo, 192) == 0 {
        return np_rev_empty();
    }
    zc_sq = zc_lp;
    let sqn = zc_ln;
    // rpcUrl
    if hd_iszero(tb + 256, 24) == 0 {
        return np_rev_empty();
    }
    let ro = np_be(tb + 280, 8);
    let rem = wsub(n, tbo);                     // tbo + 288 <= n: mem_sl checked it
    if ro > rem {
        return np_rev_empty();
    }
    if rem - ro < 32 {
        return np_rev_empty();
    }
    let rlo = wadd(tbo, ro);                    // its length word: rlo + 32 <= n
    let rl = mem_sl(inp, n, rlo, 32);
    if hd_iszero(rl, 24) == 0 {
        return np_rev_empty();
    }
    let rn = np_be(rl + 24, 8);
    let rpo = wadd(rlo, 32);
    if rn > wsub(n, rpo) {
        return np_rev_empty();
    }
    if rn > ZC_RPCAP {
        return PcStatus.Oog;                          // unreachable: an input past 8 MiB costs more than the gas cap
    }
    let rp = mem_sl(inp, n, rpo, rn);
    zc_rp = rpo;
    zc_rn = rn;
    zc_rlz = 0;
    // sol_data::String before T11: detokenize keeps String::from_utf8_lossy
    // of the bytes (from T11 np_abi_ok has already refused invalid UTF-8).
    if ip_utf8(rp, rn) == 0 {
        zc_rn = ip_lossy(rp, rn, zc_lzb(), ZC_LZN);
        zc_rlz = 1;
    }
    let r = np_mut();
    if r != PcStatus.Ok {
        return r;
    }
    r = np_use(ZF_CREATION_GAS);
    if r != PcStatus.Ok {
        return r;
    }
    let a = tlg_zone_factory_acct();
    let k0 = zc_wd(13);
    let v0 = zc_wd(14);
    np_u64_32(k0, 0);
    r = np_sload(a, k0, v0);                    // owner()
    if r != PcStatus.Ok {
        return r;
    }
    if hd_eqs(v0 + 8, caller20, 20) == 0 {
        return np_rev(ZF_E_NOT_OWNER);
    }
    // TIP20Factory::is_tip20
    if np_is_tip20(tok) == 0 {
        return np_rev(ZF_E_TOKEN);
    }
    r = np_acct_code(tok);
    if r != PcStatus.Ok {
        return r;
    }
    if np_flag == 0 {
        return np_rev(ZF_E_TOKEN);
    }
    // TIP403 token_transfer_policies[token].is_set
    let k1 = zc_wd(15);
    let v1 = zc_wd(16);
    hd_map(k1, tok, 20, 4);
    r = np_sload(tlg_tip403_registry_acct(), k1, v1);
    if r != PcStatus.Ok {
        return r;
    }
    if load8(v1 + 23) == 0 {
        return np_rev(ZF_E_POLICY);
    }
    // validate_closed_loop_config
    if zc_in(inp, n, zc_al, aln, bufaddr(zc_msgb)) {
        return np_rev(ZF_E_LOOP);
    }
    if tempo_at(Fork.T11) {
        // has_duplicates_metered: 20 gas per item
        r = np_use(wmul(20, wadd(aln, wadd(gwn, sqn))));
        if r != PcStatus.Ok {
            return r;
        }
    }
    let cl = zc_closed_loop(inp, n, aln, gwn, sqn);
    if cl == 2 {
        return PcStatus.Oog;
    }
    if cl != 0 {
        return np_rev(ZF_E_LOOP);
    }
    if aln > ZC_MAXM || gwn > ZC_MAXM {
        return PcStatus.Oog;                          // unreachable: zc_closed_loop returned 2
    }
    if hd_iszero(admin, 20) {
        return np_rev(ZF_E_ADMIN);
    }
    // validate_sequencer_set
    if sqn == 0 {
        return np_rev(ZF_E_SEQ);
    }
    if sqn > 8 {
        return np_rev(ZF_E_SEQ);
    }
    if threshold == 0 || threshold > sqn {
        return np_rev(ZF_E_SEQ);
    }
    let i = 0;
    while i < sqn fuel 8 {
        let x = zc_el(inp, n, zc_sq, i);
        if hd_iszero(x, 20) || zc_in(inp, n, zc_sq, i, x) {
            return np_rev(ZF_E_SEQ);
        }
        i = i + 1;
    }
    // next_zone_id
    r = np_sload(a, k0, v0);
    if r != PcStatus.Ok {
        return r;
    }
    let zid = np_be(v0 + 28, 4);
    let p = bufaddr(zc_portalb);
    hd_zero(p, 32);
    store8(p, 0x5a);
    store8(p + 1, 0xd0);
    hd_put64be(p + 12, zid);
    // token metadata: name 2, symbol 3, currency 4
    i = 0;
    while i < 3 fuel 3 {
        let ks = zc_wd(17);
        np_u64_32(ks, 2 + i);
        zc_sl[i] = zc_load_str(tok, ks, zc_strp(i));
        if zc_r != PcStatus.Ok {
            return zc_r;
        }
        i = i + 1;
    }
    i = 0;
    while i < 3 fuel 3 {
        if zc_sl[i] > 31 {
            return np_rev(ZF_E_META);
        }
        i = i + 1;
    }
    // token_enablement_hash = keccak(abi.encode(bytes32(0), token, name, symbol, currency))
    let ev = bufaddr(zc_evb);
    hd_zero(ev, 64);
    hd_copy(ev + 44, tok, 20);
    let at = 160;
    i = 0;
    while i < 3 fuel 3 {
        np_u64_32(zc_evp(64 + 32 * i), at);
        at = wadd(at, zc_d_str(at, i));
        i = i + 1;
    }
    let teh = zc_wd(18);
    keccak256(ev, at, teh);
    if zid == 0xffffffff {
        return vc_panic(0x11);                  // zone_id.checked_add(1): UnderOverflow
    }
    // next_zone_id.write(zone_id + 1)
    r = zc_put(a, 0, 28, 4, wadd(zid, 1));
    if r != PcStatus.Ok {
        return r;
    }
    // ZonePortalStorage::initialize
    let k2 = zc_wd(19);
    let v2 = zc_wd(20);
    np_u64_32(k2, 16);
    r = np_sload(p, k2, v2);
    if r != PcStatus.Ok {
        return r;
    }
    if load8(v2 + 11) != 0 {
        return np_rev(ZF_E_INIT);
    }
    r = np_use(wmul(45, gp(GP_CODE_DEPOSIT)));
    if r != PcStatus.Ok {
        return r;
    }
    let aw = np_tw(47);
    w_from_be(aw, p, 0, 20);
    let ai = sx_slot(aw);
    if ai >= SX_MAXA {
        rt_fatal(96);                           // unreachable: sx_slot halts when the table is full
        return PcStatus.Ok;
    }
    sx_warm_acct(ai);
    let cb = sx_halloc(45);
    hd_copy(cb, bufaddr(zc_implb), 45);
    sx_make_live(ai);
    sx_set_code(ai, cb, 45);
    // admin 0
    np_u64_32(k2, 0);
    hd_zero(v2, 12);
    hd_copy(v2 + 12, admin, 20);
    r = np_sstore(p, k2, v2);
    if r != PcStatus.Ok {
        return r;
    }
    // token_configs[token] = { enabled, deposits_active }
    hd_map(k2, tok, 20, 6);
    hd_zero(v2, 32);
    store8(v2 + 31, 1);
    store8(v2 + 30, 1);
    r = np_sstore(p, k2, v2);
    if r != PcStatus.Ok {
        return r;
    }
    // enabled_tokens = [token]
    let one = zc_wd(21);
    hd_zero(one, 32);
    hd_copy(one + 12, tok, 20);
    np_u64_32(k2, 7);
    r = zc_store_list(p, k2, one, 32, 0, 1);
    if r != PcStatus.Ok {
        return r;
    }
    np_u64_32(k2, 12);
    r = zc_store_rpc(p, k2, inp, n);
    if r != PcStatus.Ok {
        return r;
    }
    r = zc_put(p, 15, 28, 4, zid);
    if r != PcStatus.Ok {
        return r;
    }
    r = zc_put_addr(p, 15, 8, bufaddr(zc_msgb));
    if r != PcStatus.Ok {
        return r;
    }
    r = zc_put_addr(p, 16, 12, bufaddr(zc_verb));
    if r != PcStatus.Ok {
        return r;
    }
    r = zc_put(p, 16, 11, 1, 1);
    if r != PcStatus.Ok {
        return r;
    }
    r = zc_put(p, 16, 2, 1, threshold);
    if r != PcStatus.Ok {
        return r;
    }
    np_u64_32(k2, 18);
    r = zc_store_list(p, k2, inp, n, zc_sq, sqn);
    if r != PcStatus.Ok {
        return r;
    }
    i = 0;
    while i < sqn fuel 8 {
        r = zc_role(zc_el(inp, n, zc_sq, i), 1);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    r = zc_put(p, 21, 31, 1, access);
    if r != PcStatus.Ok {
        return r;
    }
    r = zc_put(p, 21, 30, 1, gateway);
    if r != PcStatus.Ok {
        return r;
    }
    r = zc_put_addr(p, 23, 12, zc_el(inp, n, zc_sq, 0));
    if r != PcStatus.Ok {
        return r;
    }
    r = zc_put(p, 23, 4, 8, 1);
    if r != PcStatus.Ok {
        return r;
    }
    let bn = np_bn;
    r = zc_put(p, 24, 24, 8, bn);
    if r != PcStatus.Ok {
        return r;
    }
    r = zc_put(p, 24, 0, 8, bn);
    if r != PcStatus.Ok {
        return r;
    }
    r = zc_put(p, 25, 24, 8, 1);
    if r != PcStatus.Ok {
        return r;
    }
    np_u64_32(k2, 26);
    r = np_sstore(p, k2, teh);
    if r != PcStatus.Ok {
        return r;
    }
    if tempo_at(Fork.T13) {
        r = zc_put(p, 28, 23, 1, 1);
        if r != PcStatus.Ok {
            return r;
        }
    }
    i = 0;
    while i < gwn fuel ZC_MAXM {
        r = zc_role(zc_el(inp, n, zc_gw, i), 3);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    i = 0;
    while i < aln fuel ZC_MAXM {
        r = zc_role(zc_el(inp, n, zc_al, i), 2);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    // zones[zone_id] = ZoneInfoStorage
    let kz = zc_wd(22);
    let zk = zc_wd(23);
    np_u64_32(zk, zid);
    hd_map(kz, zk + 28, 4, 1);
    hd_zero(v2, 32);
    hd_put64be(v2 + 24, zid);
    hd_copy(v2 + 8, p, 20);
    store8(v2 + 7, access);
    store8(v2 + 6, gateway);
    r = np_sstore(a, kz, v2);
    if r != PcStatus.Ok {
        return r;
    }
    vc_slot(k2, kz, 1);
    hd_zero(v2, 12);
    hd_copy(v2 + 12, admin, 20);
    r = np_sstore(a, k2, v2);
    if r != PcStatus.Ok {
        return r;
    }
    vc_slot(k2, kz, 2);
    r = zc_store_list(a, k2, inp, n, zc_sq, sqn);
    if r != PcStatus.Ok {
        return r;
    }
    vc_slot(k2, kz, 3);
    hd_zero(v2, 32);
    store8(v2 + 31, threshold);
    hd_copy(v2 + 11, bufaddr(zc_verb), 20);
    r = np_sstore(a, k2, v2);
    if r != PcStatus.Ok {
        return r;
    }
    vc_slot(k2, kz, 4);
    r = zc_store_rpc(a, k2, inp, n);
    if r != PcStatus.Ok {
        return r;
    }
    // portal events
    np_u64_32(ev, access);
    np_u64_32(ev + 32, gateway);
    r = zc_emit(p, ZC_T_MODES, 1, 64);
    if r != PcStatus.Ok {
        return r;
    }
    np_u64_32(zc_evtp(1), 0);
    np_u64_32(ev, threshold);
    np_u64_32(ev + 32, 64);
    let dn = wadd(64, zc_d_list(64, inp, n, zc_sq, sqn));
    r = zc_emit(p, ZC_T_SEQSET, 2, dn);
    if r != PcStatus.Ok {
        return r;
    }
    hd_zero(zc_evtp(1), 32);
    zc_t_addr(2, zc_el(inp, n, zc_sq, 0));
    np_u64_32(zc_evtp(3), 1);
    np_u64_32(ev, bn);
    r = zc_emit(p, ZC_T_LEADER, 4, 32);
    if r != PcStatus.Ok {
        return r;
    }
    // previous roles: a repeat of an earlier entry of the same list (the
    // closed-loop check rules out an address in both lists)
    i = 0;
    while i < gwn fuel ZC_MAXM {
        r = zc_ev_role(zc_el(inp, n, zc_gw, i), 3 * zc_flag(aln + i), 3);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    i = 0;
    while i < aln fuel ZC_MAXM {
        r = zc_ev_role(zc_el(inp, n, zc_al, i), 2 * zc_flag(i), 2);
        if r != PcStatus.Ok {
            return r;
        }
        i = i + 1;
    }
    zc_t_addr(1, tok);
    at = 96;
    i = 0;
    while i < 3 fuel 3 {
        np_u64_32(zc_evp(32 * i), at);
        at = wadd(at, zc_d_str(at, i));
        i = i + 1;
    }
    r = zc_emit(p, ZC_T_TOKEN, 2, at);
    if r != PcStatus.Ok {
        return r;
    }
    // ZoneCreated(zoneId, portal, initialToken, accessMode, gatewayMode,
    // admin, sequencers, threshold, verifier)
    np_u64_32(zc_evtp(1), zid);
    zc_t_addr(2, p);
    hd_zero(ev, 12);
    hd_copy(ev + 12, tok, 20);
    np_u64_32(ev + 32, access);
    np_u64_32(ev + 64, gateway);
    hd_zero(ev + 96, 12);
    hd_copy(ev + 108, admin, 20);
    np_u64_32(ev + 128, 224);
    np_u64_32(ev + 160, threshold);
    hd_zero(ev + 192, 12);
    hd_copy(ev + 204, bufaddr(zc_verb), 20);
    dn = wadd(224, zc_d_list(224, inp, n, zc_sq, sqn));
    r = zc_emit(a, ZC_T_CREATED, 3, dn);
    if r != PcStatus.Ok {
        return r;
    }
    let npo1 = np_o();
    np_u64_32(npo1, zid);
    hd_zero(npo1 + 32, 12);
    hd_copy(npo1 + 44, p, 20);
    np_out_len = 64;
    return PcStatus.Ok;
}

unitless zc_sift.root "the heap index of the subtree's top record, not a trie root";
unitless zc_evp.off "a byte offset kept u64: tl0c inlines this small helper and binds a constant argument only to a parameter spelled u64 (gen.tl il_pu64), so a unit here would change the code";
