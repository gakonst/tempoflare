// node pc_vc2.tl: the Validator Config V2 precompile 0xcccccccc00..01 (T2+)
// as a callable contract at the node level. Reference: tempoxyz/tempo
// crates/precompiles/src/validator_config_v2/{mod.rs,dispatch.rs}, ip.rs,
// storage layout from precompiles-macros (#[contract], Storable) and
// storage/types/{vec.rs,bytes_like.rs}; the V1 reads of the migration go
// through pc_vc.tl's record loader.
//
// Layout (#[contract] ValidatorConfigV2):
//   0  config: owner bytes 12..31 | is_init byte 11 | init_at_height
//      bytes 3..10 | migration_skipped_count byte 2 | v1_validator_count
//      byte 1 (big-endian byte indexes of the one packed slot)
//   1  validators: Vec<ValidatorRecord>, length at 1, record i at
//      keccak(1) + 6 i:
//        +0 public_key, +1 validator_address (bytes 12..31), +2 ingress,
//        +3 egress (Solidity strings), +4 fee_recipient bytes 12..31 |
//        index bytes 4..11, +5 active_idx bytes 24..31 | added_at_height
//        bytes 16..23 | deactivated_at_height bytes 8..15
//   2  address_to_index (Mapping<Address, u64>, 1-indexed)
//   3  pubkey_to_index (Mapping<B256, u64>, 1-indexed)
//   4  next_network_identity_rotation_epoch (full slot)
//   5  active_ingress_ips (Mapping<B256, bool>), keyed by ingress_key:
//      keccak(octets(ip) || port u16 be) for IPv4, keccak(octets(ip) ||
//      scope_id u32 be || port u16 be) for IPv6
//   6  active_indices: Vec<u64> packed four per slot at keccak(6) + i / 4,
//      element i at low-order byte offset 8 (i % 4)
// A record read loads all six slots (strings with their data slots); a
// record store writes them in field order, loading each packed group
// (+1, +4, +5) first before T4; a push stores with INIT (no T5 head read
// of the strings), a write with FULL. A single packed field write is a
// read-modify-write of its slot.
//
// Before T2 every call succeeds with empty output. Signatures (addValidator,
// rotateValidator) are ed25519 over commonware's union_unique(namespace,
// keccak(chainId || contract || validator || len || ingress || len ||
// egress [|| feeRecipient])), verified by crypto/ed25519.tl. Endpoints
// are parsed by pc_ip.tl (std's SocketAddr / IpAddr, IPv4 and IPv6); string
// arguments decode as in pc_vc.tl (vc_arg_str, vc_sput).

enum V2Msg {
    Ipport,
    Ip,
    Long,
    Mapped,
}

@deterministic;

const V2_E_ALREADY_INIT = 0x0dc149f0;    // AlreadyInitialized()
const V2_E_INGRESS = 0x8591b353;         // IngressAlreadyExists(string)
const V2_E_EMPTY_V1 = 0x77c218dd;        // EmptyV1ValidatorSet()
const V2_E_MIG_INDEX = 0x34e4bb70;       // InvalidMigrationIndex()
const V2_E_PUBKEY = 0xa2d0fee8;          // InvalidPublicKey()
const V2_E_SIG = 0x8baa579f;             // InvalidSignature()
const V2_E_SIG_FMT = 0x8529df1f;         // InvalidSignatureFormat()
const V2_E_VADDR = 0x713ce511;           // InvalidValidatorAddress()
const V2_E_NOT_INIT = 0x87138d5c;        // NotInitialized()
const V2_E_NOT_IP = 0xda00093e;          // NotIp(string,string)
const V2_E_NOT_IPPORT = 0x443ba5f5;      // NotIpPort(string,string)
const V2_E_INVALID_IP = 0xc87d8830;      // InvalidIp(string,string)
const V2_E_PK_EXISTS = 0xbfa96094;       // PublicKeyAlreadyExists()
const V2_E_UNAUTH = 0x82b42900;          // Unauthorized()
const V2_E_ADDR_HAS = 0x77a6ca7e;        // AddressAlreadyHasValidator()
const V2_E_DEACTIVATED = 0xfb1ba7c3;     // ValidatorAlreadyDeactivated()
const V2_E_NOT_FOUND = 0x580e542f;       // ValidatorNotFound()

// Event topics: ValidatorAdded, ValidatorDeactivated, FeeRecipientUpdated,
// IpAddressesUpdated, ValidatorOwnershipTransferred, OwnershipTransferred,
// ValidatorMigrated, NetworkIdentityRotationEpochSet, Initialized,
// SkippedValidatorMigration, ValidatorRotated.
const V2_T_ADDED = 0;
const V2_T_FEE = 2;
const V2_T_IP = 3;
const V2_T_VOWN = 4;
const V2_T_OWN = 5;
const V2_T_MIGRATED = 6;
const V2_T_EPOCH = 7;
const V2_T_SKIP = 9;
const V2_T_ROTATED = 10;
const V2_NT = 11;
var v2_th: [u8; 704] = "2f013b45d5e1f23545bf878cd3fd902f5a327541c96f83fc826a2d9bb25d79a167d2695de7744d47781e04f4e6e3c98540bd3efdf5eba283c32734701cf0d24022b6921469e5c41d4013782fda1738d3f501be71802a08377c25987f0a2a68c0241dec1e5ad7db0fa5d3d80c9fb8362e665dd623a4453decff244990e5db64b4424eaa11c8177b4916856bb34ad6fb8843c76b6c3a3ef340925dc733e3203fac8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e02e1e3dd2e695e031b81bb15d615eed5ff5ccd3f3334a6181e52dc878473b859c713bea732fe97c115b54c1b99ac96d7439806000ff4970322cc60f240180e3d0c7f505b2f371ae2175ee4913f4499e1f2633a7b5936321eed1cdaeb6115181d2acac4fb2a24744049568d5be18ddc954871a3c8e805ee63a438e15e7490b908d1068b9f6c5935b37af967e63040bf1a8540171c0bd0255180625784b00f5dd3b";
// The two signature namespaces (39 + 42 bytes) and the four parse errors'
// Display texts (input was not of the form <ip>:<port> in backquotes: 39,
// input was not a valid IP address: 32, IP address exceeds 255 bytes: 28,
// IPv4-mapped IPv6 address; use the IPv4 form: 43).
const V2_TXT_LEN = 223;
var v2_txt: [u8; V2_TXT_LEN] = "TEMPO_VALIDATOR_CONFIG_V2_ADD_VALIDATORTEMPO_VALIDATOR_CONFIG_V2_ROTATE_VALIDATORinput was not of the form `<ip>:<port>`input was not a valid IP addressIP address exceeds 255 bytesIPv4-mapped IPv6 address; use the IPv4 form";
// v2_rev_parse messages

const V2_EVN = 16778240;                 // 2 VC_STRCAP + 1024
var v2_inited: u64;
var v2_a_ok: u64;        // 1 once v2_acct wrote v2_ab
var v2_ab: [u8; 32];     // 0xcccccccc00..01
var v2_top_ok: u64;      // 1 once v2_topb decoded v2_topm
var v2_topm: [u8; 352];  // V2_NT topics, 32 bytes each
var v2_b: u64;           // scratch words v2_b + 32k, k < 40
var v2_b_buf: [u8; 1280];
var v2_evm: [u8; V2_EVN]; // event data / signed message (two strings and a head; bss)
var v2_evtm: [u8; 128];  // event topics buffer (4 words)
// the loaded record (v2_rec_load), also the record v2_rec_store writes
var v2_pkm: [u8; 32];
var v2_adm: [u8; 32];    // validator address (20)
var v2_inm: [u8; VC_STRBUF];
var v2_inl: u64;
var v2_egm: [u8; VC_STRBUF];
var v2_egl: u64;
var v2_feem: [u8; 32];   // fee recipient (20)
var v2_idx: u64;
var v2_aidx: u64;
var v2_added: u64;
var v2_deact: u64;
var v2_sl: u64;          // v2_load_str: length
var v2_ipm: [u8; 32];    // ingress_key preimage (at most 22)

@once @total fn v2_init() -> u64 {
    if v2_inited == 1 {
        return 0;
    }
    v2_inited = 1;
    v2_acct();
    v2_topb();
    v2_b = bufaddr(v2_b_buf);
    return 0;
}

@total @span(return, 32) fn v2_ipb() -> u64 {
    return bufaddr(v2_ipm);
}

// The event topics (v2_th decoded on first use), data and topics buffers.
@once @span(return, 352) fn v2_topb() -> u64 {
    if v2_top_ok == 0 {
        v2_top_ok = 1;
        let t = bufaddr(v2_topm);
        let i = 0;
        while i < 352 fuel 352 {
            store8(t + i, (hex_val(v2_th[2 * i]) * 16 + hex_val(v2_th[2 * i + 1])) & 255);
            i = i + 1;
        }
    }
    return bufaddr(v2_topm);
}

@total @span(return, V2_EVN) fn v2_evd() -> u64 {
    return bufaddr(v2_evm);
}

@total @span(return, 128) fn v2_evb() -> u64 {
    return bufaddr(v2_evtm);
}

// The precompile's account (0xcccccccc00..01, written on first use) and the
// loaded record's buffers (v2_rec_load).
@once @span(return, 32) fn v2_acct() -> u64 {
    if v2_a_ok == 0 {
        v2_a_ok = 1;
        let a = bufaddr(v2_ab);
        np_put20(a, 0xcccccccc);
        store8(a + 19, 1);
    }
    return bufaddr(v2_ab);
}

@total @span(return, 32) fn v2_pkb() -> u64 {
    return bufaddr(v2_pkm);
}

@total @span(return, 32) fn v2_adb() -> u64 {
    return bufaddr(v2_adm);
}

@total @span(return, VC_STRBUF) fn v2_inb() -> u64 {
    return bufaddr(v2_inm);
}

@total @span(return, VC_STRBUF) fn v2_egb() -> u64 {
    return bufaddr(v2_egm);
}

@total @span(return, 32) fn v2_feeb() -> u64 {
    return bufaddr(v2_feem);
}

@total @span(return, 32) @pre(k <= 38) fn v2_w(k: u64) -> u64 {
    return bufaddr(v2_b_buf) + 32 * k;
}

@total @span(return, 32) @pre(t <= 10) fn v2_topic(t: u64) -> u64 {
    return mem_sl(v2_topb(), 352, 32 * t, 32);
}

// ---- slots ---------------------------------------------------------------

// Base slot of validators[i]: keccak(pad(1)) + 6 i.
@total fn v2_rec_base(i: u64, out32: u64) -> u64 {
    let k = v2_w(0);
    let d = v2_w(1);
    np_u64_32(k, 1);
    keccak256(k, 32, d);
    return vc_slot(out32, d, wmul(6, i));
}

// Slot of active_indices element i into out32 (byte offset 8 (i % 4)).
@total fn v2_ai_slot(i: u64, out32: u64) -> u64 {
    let k = v2_w(0);
    let d = v2_w(1);
    np_u64_32(k, 6);
    keccak256(k, 32, d);
    return vc_slot(out32, d, i / 4);
}

// Big-endian byte index of active_indices element i inside its slot.
@total fn v2_ai_off(i: u64) -> Off {
    return 24 - 8 * (i % 4);
}

// The length of the Vec at slot 'slot' into np_pid (UnderOverflow past u32).
@total fn v2_vlen(slot: u64) -> PcStatus {
    let k = v2_w(2);
    let v = v2_w(3);
    np_u64_32(k, slot);
    let r = np_sload(v2_acct(), k, v);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(v, 28) == 0 {
        return np_t20_ovf();                    // Panic(0x11) past u32, as the reference's checked length
    }
    np_pid = np_be(v + 24, 8);
    return PcStatus.Ok;
}

@total fn v2_set_len(slot: u64, len: Len) -> PcStatus {
    let k = v2_w(2);
    let v = v2_w(3);
    np_u64_32(k, slot);
    np_u64_32(v, len);
    return np_sstore(v2_acct(), k, v);
}

// A u64 mapping value (address_to_index 2 / pubkey_to_index 3) into np_pid:
// Panic(0x11) past u64, as the reference's checked read.
@total @span(key, klen) @pre(klen <= 32) fn v2_map_u64(key: u64, klen: u64, slot: u64) -> PcStatus {
    let k = v2_w(5);
    let v = v2_w(6);
    hd_map(k, key, klen, slot);
    let r = np_sload(v2_acct(), k, v);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_iszero(v, 24) == 0 {
        return np_t20_ovf();
    }
    np_pid = np_be(v + 24, 8);
    return PcStatus.Ok;
}

@total @span(key, klen) @pre(klen <= 32) fn v2_map_put(key: u64, klen: u64, slot: u64, val: u64) -> PcStatus {
    let k = v2_w(5);
    let v = v2_w(6);
    hd_map(k, key, klen, slot);
    np_u64_32(v, val);
    return np_sstore(v2_acct(), k, v);
}

// Read-modify-write of nb bytes at big-endian index off of slot s32: the
// low nb bytes of val, big-endian.
@total @span(s32, 32) fn v2_put_packed(s32: u64, off: Off, nb: u64, val: u64) -> PcStatus {
    let v = v2_w(7);
    let r = np_sload(v2_acct(), s32, v);
    if r != PcStatus.Ok {
        return r;
    }
    if off > 24 || nb > 8 {
        return np_uns(122);     // unreachable: callers pass off <= 24, nb <= 8
    }
    let t = v2_w(11);
    hd_put64be(t, val);
    hd_copy(mem_sl(v, 32, off, nb), mem_sl(t, 32, 8 - nb, nb), nb);
    return np_sstore(v2_acct(), s32, v);
}

// ---- strings (bytes_like.rs) -----------------------------------------------

@total @span(s32, 32, dst, VC_STRBUF) fn v2_load_str(s32: u64, dst: u64) -> PcStatus {
    let v = v2_w(8);
    let r = np_sload(v2_acct(), s32, v);
    if r != PcStatus.Ok {
        return r;
    }
    if (load8(v + 31) & 1) == 0 {
        let l = load8(v + 31) / 2;
        if l > 31 {
            return np_uns(142);         // unreachable: Rust Fatal (short string length); only this precompile writes heads
        }
        hd_copy(dst, v, l);
        v2_sl = l;
        return PcStatus.Ok;
    }
    let l = vc_long_len(v);
    if l == 0xffffffffffffffff || l > VC_STRCAP {
        return np_uns(143);                     // unreachable: only calldata-bounded strings are stored
    }
    let ds = v2_w(9);
    keccak256(s32, 32, ds);
    let ck = v2_w(10);
    let nch = (l + 31) / 32;
    let i = 0;
    while i < nch fuel VC_NCH {
        vc_slot(ck, ds, i);
        r = np_sload(v2_acct(), ck, v);
        if r != PcStatus.Ok {
            return r;
        }
        let o = 32 * i;
        if o >= l {
            return np_uns(143);                 // unreachable: i < nch = (l + 31) / 32
        }
        let c = l - o;
        if c > 32 {
            c = 32;
        }
        hd_copy(mem_sl(dst, VC_STRBUF, o, 32), v, c);
        i = i + 1;
    }
    v2_sl = l;
    return PcStatus.Ok;
}

// ---- records ---------------------------------------------------------------

// validators[i].read() into the v2_* record.
@total fn v2_rec_load(i: u64) -> PcStatus {
    let b = v2_w(14);
    let s = v2_w(15);
    let v = v2_w(16);
    v2_rec_base(i, b);
    let r = np_sload(v2_acct(), b, v2_pkb());
    if r != PcStatus.Ok {
        return r;
    }
    vc_slot(s, b, 1);
    r = np_sload(v2_acct(), s, v);
    if r != PcStatus.Ok {
        return r;
    }
    hd_copy(v2_adb(), v + 12, 20);
    vc_slot(s, b, 2);
    r = v2_load_str(s, v2_inb());
    if r != PcStatus.Ok {
        return r;
    }
    v2_inl = v2_sl;
    vc_slot(s, b, 3);
    r = v2_load_str(s, v2_egb());
    if r != PcStatus.Ok {
        return r;
    }
    v2_egl = v2_sl;
    vc_slot(s, b, 4);
    r = np_sload(v2_acct(), s, v);
    if r != PcStatus.Ok {
        return r;
    }
    hd_copy(v2_feeb(), v + 12, 20);
    v2_idx = np_be(v + 4, 8);
    vc_slot(s, b, 5);
    r = np_sload(v2_acct(), s, v);
    if r != PcStatus.Ok {
        return r;
    }
    v2_aidx = np_be(v + 24, 8);
    v2_added = np_be(v + 16, 8);
    v2_deact = np_be(v + 8, 8);
    return PcStatus.Ok;
}

// The packed group at slot s32 as the struct store starts it: its old value
// before T4, zero from T4.
@total @span(s32, 32, v, 32) fn v2_group(s32: u64, v: u64) -> PcStatus {
    hd_zero(v, 32);
    if tempo_before(Fork.T4) {
        return np_sload(v2_acct(), s32, v);
    }
    return PcStatus.Ok;
}

// validators[i].write(record) (init = 1: the push's INIT store).
@total fn v2_rec_store(i: u64, init: u64) -> PcStatus {
    let il = v2_inl;
    let el = v2_egl;
    if il > VC_STRBUF || el > VC_STRBUF {
        return np_uns(143);                     // unreachable: only calldata-bounded strings are loaded or copied there
    }
    let full = 1;
    if init != 0 {
        full = 0;                               // init is 0 or 1
    }
    let b = v2_w(14);
    let s = v2_w(15);
    let v = v2_w(16);
    v2_rec_base(i, b);
    let r = np_sstore(v2_acct(), b, v2_pkb());
    if r != PcStatus.Ok {
        return r;
    }
    vc_slot(s, b, 1);
    r = v2_group(s, v);
    if r != PcStatus.Ok {
        return r;
    }
    hd_copy(v + 12, v2_adb(), 20);
    r = np_sstore(v2_acct(), s, v);
    if r != PcStatus.Ok {
        return r;
    }
    vc_slot(s, b, 2);
    r = np_store_str(v2_acct(), s, v2_inb(), il, full);
    if r != PcStatus.Ok {
        return r;
    }
    vc_slot(s, b, 3);
    r = np_store_str(v2_acct(), s, v2_egb(), el, full);
    if r != PcStatus.Ok {
        return r;
    }
    vc_slot(s, b, 4);
    r = v2_group(s, v);
    if r != PcStatus.Ok {
        return r;
    }
    hd_copy(v + 12, v2_feeb(), 20);
    hd_put64be(v + 4, v2_idx);
    r = np_sstore(v2_acct(), s, v);
    if r != PcStatus.Ok {
        return r;
    }
    vc_slot(s, b, 5);
    r = v2_group(s, v);
    if r != PcStatus.Ok {
        return r;
    }
    hd_put64be(v + 24, v2_aidx);
    hd_put64be(v + 16, v2_added);
    hd_put64be(v + 8, v2_deact);
    return np_sstore(v2_acct(), s, v);
}

// validators[i].deactivated_at_height into np_pid.
@total fn v2_deact_of(i: u64) -> PcStatus {
    let b = v2_w(17);
    let v = v2_w(18);
    v2_rec_base(i, b);
    vc_slot(b, b, 5);
    let r = np_sload(v2_acct(), b, v);
    if r != PcStatus.Ok {
        return r;
    }
    np_pid = np_be(v + 8, 8);
    return PcStatus.Ok;
}

// ---- endpoints (ip.rs, std SocketAddr / IpAddr parsing) --------------------

// NotIpPort / NotIp / InvalidIp(input, Display of the parse error m, a
// V2_M_*).
@total @span(p, l) fn v2_rev_parse(sel: u64, p: u64, l: u64, m: V2Msg) -> PcStatus {
    if l > NP_OUTCAP - 228 {
        return np_uns(144);                     // unreachable: a lossy echo past 16 MiB needs over 5 MiB of calldata
    }
    np_rev(sel);
    let npo1 = np_o();
    np_u64_32(npo1 + 4, 64);
    let at = 4 + 64;
    at = wadd(at, vc_put_str(at, p, l));
    np_u64_32(npo1 + 36, wsub(at, 4));
    let t = bufaddr(v2_txt);
    if m == V2Msg.Ipport {
        at = wadd(at, vc_put_str(at, mem_sl(t, V2_TXT_LEN, 81, 39), 39));
    } else if m == V2Msg.Ip {
        at = wadd(at, vc_put_str(at, mem_sl(t, V2_TXT_LEN, 120, 32), 32));
    } else if m == V2Msg.Long {
        at = wadd(at, vc_put_str(at, mem_sl(t, V2_TXT_LEN, 152, 28), 28));
    } else {
        at = wadd(at, vc_put_str(at, mem_sl(t, V2_TXT_LEN, 180, 43), 43));
    }
    np_out_len = at;
    return PcStatus.Rev;
}

// IngressAlreadyExists(ingress)
@total @span(p, l) fn v2_rev_ingress(p: u64, l: u64) -> PcStatus {
    if l > NP_OUTCAP - 100 {
        return np_uns(144);                     // unreachable: the string parsed as a socket address
    }
    np_rev(V2_E_INGRESS);
    np_u64_32(np_o() + 4, 32);
    np_out_len = wadd(36, vc_put_str(36, p, l));
    return PcStatus.Rev;
}

// validate_endpoints(ingress, egress): IpAddrWithPort::parse(ingress), then
// IpAddr::parse(egress); from T14 each is InvalidIp when longer than 255
// bytes (before parsing) or when it parses as an IPv4-mapped IPv6 address.
// A string past 16 MiB is from_utf8_lossy's (calldata holds at most 8 MiB),
// so it holds U+FFFD and parses as no address.
@total @span(ip, il, ep, el) fn v2_validate(ip: u64, il: u64, ep: u64, el: u64) -> PcStatus {
    if tempo_at(Fork.T14) && il > 255 {
        return v2_rev_parse(V2_E_INVALID_IP, ip, il, V2Msg.Long);
    }
    let k = 0;
    if il <= 16777216 {
        k = ip_sock(ip, il);
    }
    if k == 0 {
        return v2_rev_parse(V2_E_NOT_IPPORT, ip, il, V2Msg.Ipport);
    }
    if tempo_at(Fork.T14) && k == 6 && ip_mapped() {
        return v2_rev_parse(V2_E_INVALID_IP, ip, il, V2Msg.Mapped);
    }
    if tempo_at(Fork.T14) && el > 255 {
        return v2_rev_parse(V2_E_INVALID_IP, ep, el, V2Msg.Long);
    }
    k = 0;
    if el <= 16777216 {
        k = ip_addr(ep, el);
    }
    if k == 0 {
        return v2_rev_parse(V2_E_NOT_IP, ep, el, V2Msg.Ip);
    }
    if tempo_at(Fork.T14) && k == 6 && ip_mapped() {
        return v2_rev_parse(V2_E_INVALID_IP, ep, el, V2Msg.Mapped);
    }
    return PcStatus.Ok;
}

// ingress_key(p[0..l]) into out32 (NotIpPort when not a socket address).
@total @span(p, l, out32, 32) fn v2_ingress_key(p: u64, l: u64, out32: u64) -> PcStatus {
    let k = 0;
    if l <= 16777216 {
        k = ip_sock(p, l);                      // past 16 MiB: lossy, no address (v2_validate)
    }
    if k == 0 {
        return v2_rev_parse(V2_E_NOT_IPPORT, p, l, V2Msg.Ipport);
    }
    let b = v2_ipb();
    keccak256(b, ip_key_pre(b, k), out32);
    return PcStatus.Ok;
}

// active_ingress_ips[key32] into np_flag.
@total @span(key32, 32) fn v2_ingress_used(key32: u64) -> PcStatus {
    let k = v2_w(19);
    let v = v2_w(20);
    hd_map(k, key32, 32, 5);
    let r = np_sload(v2_acct(), k, v);
    if r != PcStatus.Ok {
        return r;
    }
    np_flag = hd_iszero(v, 32) == 0;
    return PcStatus.Ok;
}

@total @span(key32, 32) fn v2_ingress_set(key32: u64, on: u64) -> PcStatus {
    let k = v2_w(19);
    let v = v2_w(20);
    hd_map(k, key32, 32, 5);
    np_u64_32(v, on);
    return np_sstore(v2_acct(), k, v);
}

// require_unique_ingress(p[0..l]): the key into out32.
@total @span(p, l, out32, 32) fn v2_unique_ingress(p: u64, l: u64, out32: u64) -> PcStatus {
    let r = v2_ingress_key(p, l, out32);
    if r != PcStatus.Ok {
        return r;
    }
    r = v2_ingress_used(out32);
    if r != PcStatus.Ok {
        return r;
    }
    if np_flag {
        return v2_rev_ingress(p, l);
    }
    return PcStatus.Ok;
}

// update_ingress_ip_tracking(old, new).
@total @span(op, ol, np, nl) fn v2_track_ingress(op: u64, ol: u64, np: u64, nl: u64) -> PcStatus {
    let ok = v2_w(21);
    let nk = v2_w(22);
    let r = v2_ingress_key(op, ol, ok);
    if r != PcStatus.Ok {
        return r;
    }
    r = v2_ingress_key(np, nl, nk);
    if r != PcStatus.Ok {
        return r;
    }
    if hd_eq(ok, nk, 32) {
        return PcStatus.Ok;
    }
    r = v2_ingress_used(nk);
    if r != PcStatus.Ok {
        return r;
    }
    if np_flag {
        return v2_rev_ingress(np, nl);
    }
    r = v2_ingress_set(ok, 0);
    if r != PcStatus.Ok {
        return r;
    }
    return v2_ingress_set(nk, 1);
}

// ---- keys and signatures -----------------------------------------------------

// PublicKey::decode: 1 when pk32 is a valid ed25519 point encoding.
@total @span(pk32, 32) fn v2_pk_ok(pk32: u64) -> u64 {
    ed_setup();
    return ed_decode(ED_PA, pk32);
}

// np_flag = 1 when a20 has no active validator: its address_to_index (a
// u64, Panic(0x11) past it), then, when set, that record's
// deactivated_at_height alone.
@total @span(a20, 20) fn v2_addr_free(a20: u64) -> PcStatus {
    let r = v2_map_u64(a20, 20, 2);
    if r != PcStatus.Ok {
        return r;
    }
    np_flag = 1;
    if np_pid != 0 {
        r = v2_deact_of(np_pid - 1);
        if r != PcStatus.Ok {
            return r;
        }
        np_flag = np_pid != 0;
    }
    return PcStatus.Ok;
}

// verify_validator_signature over the signature the call decoded (sl
// bytes; its 64 at v2_sgb, v2_cap): with the fee recipient fee20 when wf
// is 1 (addValidator), without it when 0 (a rotation).
@total @span(pk32, 32, val20, 20, ip, il, ep, el, fee20, 20) fn v2_verify(pk32: u64, sl: u64, val20: u64, ip: u64, il: u64, ep: u64, el: u64, fee20: u64, wf: u64) -> PcStatus {
    if sl != 64 {
        return np_rev(V2_E_SIG_FMT);
    }
    if il > 255 || el > 255 {
        // Rust panics here (IpAddrWithPort::len expect); unreachable: no
        // valid block has it
        return np_uns(147);
    }
    let m = v2_evd();
    hd_put64be(m, np_chain);                    // np_env's BE_CHAIN_ID
    hd_copy(mem_sl(m, V2_EVN, 8, 20), v2_acct(), 20);
    hd_copy(mem_sl(m, V2_EVN, 28, 20), val20, 20);
    store8(mem_sl(m, V2_EVN, 48, 1), il);
    hd_copy(mem_sl(m, V2_EVN, 49, il), ip, il);
    let at = 49 + il;
    store8(mem_sl(m, V2_EVN, at, 1), el);
    hd_copy(mem_sl(m, V2_EVN, at + 1, el), ep, el);
    at = at + 1 + el;
    if wf != 0 {
        hd_copy(mem_sl(m, V2_EVN, at, 20), fee20, 20);
        at = at + 20;
    }
    let msg = v2_w(23);
    keccak256(m, at, msg);
    if v2_pk_ok(pk32) == 0 {
        return np_rev(V2_E_PUBKEY);
    }
    if v2_sgc == 0 || v2_sgp != v2_sgc {
        return np_uns(154);                     // unreachable: v2_cap kept the 64 bytes the call decoded
    }
    let sg = mem_sl(bufaddr(v2_b_buf), 1280, 768, 64);     // v2_w(24), v2_w(25)
    hd_copy(sg, bufaddr(v2_sgb), 64);
    let pk = v2_w(26);
    hd_copy(pk, pk32, 32);
    // the namespace, from v2_txt: ADD's (39 bytes) or ROTATE's (42)
    let t = bufaddr(v2_txt);
    let bad = 0;
    if wf != 0 {
        bad = ed25519_verify_ns(pk, mem_sl(t, V2_TXT_LEN, 0, 39), 39, msg, 32, sg);
    } else {
        bad = ed25519_verify_ns(pk, mem_sl(t, V2_TXT_LEN, 39, 42), 42, msg, 32, sg);
    }
    if bad != 0 {
        return np_rev(V2_E_SIG);
    }
    return PcStatus.Ok;
}

// ---- events -----------------------------------------------------------------

@total @pre(k <= 3) fn v2_t_u64(k: u64, v: u64) -> u64 {
    return np_u64_32(v2_evb() + 32 * k, v);
}

@total @span(a20, 20) @pre(k <= 3) fn v2_t_addr(k: u64, a20: u64) -> u64 {
    let t = v2_evb() + 32 * k;
    hd_zero(t, 12);
    hd_copy(t + 12, a20, 20);
    return 0;
}

@total @span(a20, 20) fn v2_d_addr(at: u64, a20: u64) -> u64 {
    let d = mem_sl(v2_evd(), V2_EVN, at, 32);
    hd_zero(d, 12);
    hd_copy(d + 12, a20, 20);
    return 0;
}

// An ABI string at v2_ev + at; returns the bytes written.
@total @span(p, l) @pre(l <= 16777216) fn v2_d_str(at: u64, p: u64, l: u64) -> u64 {
    let e = v2_evd();
    let pad = (32 - l % 32) % 32;
    np_u64_32(mem_sl(e, V2_EVN, at, 32), l);
    hd_copy(mem_sl(e, V2_EVN, wadd(at, 32), l), p, l);
    hd_zero(mem_sl(e, V2_EVN, wadd(wadd(at, 32), l), pad), pad);
    return wadd(32, l + pad);
}

@total @pre(t <= 10 && ntop <= 4 && n <= 16777216) fn v2_emit(t: u64, ntop: u64, n: u64) -> PcStatus {
    hd_copy(v2_evb(), v2_topic(t), 32);
    return np_emit(v2_acct(), ntop, v2_evb(), v2_evd(), n);
}

// The (ingress, egress) string pair after a data head of nh words whose
// string offsets sit at words oi and oe; returns the data size.
@total @span(ip, il, ep, el) @pre(il <= 16777216 && el <= 16777216) fn v2_d_strs(nh: u64, oi: u64, oe: u64, ip: u64, il: u64, ep: u64, el: u64) -> u64 {
    let at = wmul(32, nh);
    np_u64_32(mem_sl(v2_evd(), V2_EVN, wmul(32, oi), 32), at);
    at = wadd(at, v2_d_str(at, ip, il));
    np_u64_32(mem_sl(v2_evd(), V2_EVN, wmul(32, oe), 32), at);
    return wadd(at, v2_d_str(at, ep, el));
}

// ---- mutators ------------------------------------------------------------------

// append_validator(the record in v2_*; index and active_idx set here): the
// index into np_pid.
@total fn v2_append() -> PcStatus {
    let r = v2_vlen(1);
    if r != PcStatus.Ok {
        return r;
    }
    let count = np_pid;
    v2_aidx = 0;
    if v2_deact == 0 {
        // active_indices.push(count + 1)
        r = v2_vlen(6);
        if r != PcStatus.Ok {
            return r;
        }
        let al = np_pid;
        let s = v2_w(25);
        v2_ai_slot(al, s);
        r = v2_put_packed(s, v2_ai_off(al), 8, wadd(count, 1));     // count < 2^32
        if r != PcStatus.Ok {
            return r;
        }
        r = v2_set_len(6, wadd(al, 1));     // al < 2^32
        if r != PcStatus.Ok {
            return r;
        }
        r = v2_vlen(6);
        if r != PcStatus.Ok {
            return r;
        }
        v2_aidx = np_pid;
    }
    v2_idx = count;
    // validators.push(v)
    r = v2_vlen(1);
    if r != PcStatus.Ok {
        return r;
    }
    let len = np_pid;
    r = v2_rec_store(len, 1);
    if r != PcStatus.Ok {
        return r;
    }
    r = v2_set_len(1, wadd(len, 1));        // len < 2^32
    if r != PcStatus.Ok {
        return r;
    }
    r = v2_map_put(v2_pkb(), 32, 3, wadd(count, 1));
    if r != PcStatus.Ok {
        return r;
    }
    r = v2_map_put(v2_adb(), 20, 2, wadd(count, 1));
    if r != PcStatus.Ok {
        return r;
    }
    np_pid = count;
    return PcStatus.Ok;
}

// migrateValidator's step (node hook migrate_validator step), after
// require_migration_owner and the index check: v = idx + 2^64 * the
// config's skipped count as read. V1's validators(validators_array(idx));
// a skip (a key that does not decode, an outbound that does not parse, a
// key pubkey_to_index has, an active ingress already tracked) emits
// SkippedValidatorMigration and writes migration_skipped_count (a field
// write: the slot loaded and stored) as the read count plus one,
// saturating; AddressAlreadyHasValidator for an address an active record
// holds; else append_validator, the ingress tracked when active and
// ValidatorMigrated.
@total @span(v, 32) fn v2_mig_step(v: u64) -> PcStatus {
    v2_init();
    vc_init();
    let idx = load64(v);
    let skipped = load64(v + 8);
    if skipped > 255 || load64(v + 16) != 0 || load64(v + 24) != 0 {
        return np_uns(151);                     // unreachable: the op sets a u8 count and a u64 index
    }
    let h = tlg_validator_config_v2_node_in_height;     // np_env's BE_NUMBER (np_valconf2)
    // v1.validators(v1.validators_array(idx))
    let r = vc_len();
    if r != PcStatus.Ok {
        return r;
    }
    if idx >= np_pid {
        return vc_panic(0x32);
    }
    let k = v2_w(26);
    let vw = v2_w(27);
    vc_elem_slot(idx, k);
    r = np_sload(bufaddr(vc_ab), k, vw);
    if r != PcStatus.Ok {
        return r;
    }
    let b = v2_w(28);
    vc_base(vw + 12, b);
    r = vc_load(b);
    if r != PcStatus.Ok {
        return r;
    }
    let il = vc_in_len;
    let ol = vc_out_len;
    if il > VC_STRCAP || ol > VC_STRCAP {
        return np_uns(143);                     // unreachable: vc_load keeps calldata-bounded strings
    }
    let pk = v2_pkb();
    let ad = v2_adb();
    let s1 = bufaddr(vc_s1b);
    hd_copy(pk, bufaddr(vc_pkb), 32);
    hd_copy(ad, s1 + 3, 20);
    let active = load8(s1 + 31) != 0;
    let skip = 0;
    if v2_pk_ok(pk) == 0 {
        skip = 1;
    }
    let el = 0;
    if skip == 0 {
        let s = ip_sock(mem_sl(bufaddr(vc_outb), VC_STRBUF, 0, ol), ol);
        if s == 0 {
            skip = 1;
        } else {
            el = ip_fmt(mem_sl(v2_egb(), VC_STRBUF, 0, 39), s);     // SocketAddr::ip().to_string()
        }
    }
    if skip == 0 {
        r = v2_map_u64(pk, 32, 3);
        if r != PcStatus.Ok {
            return r;
        }
        if np_pid != 0 {
            skip = 1;
        }
    }
    if skip == 0 {
        r = v2_addr_free(ad);
        if r != PcStatus.Ok {
            return r;
        }
        if np_flag == 0 {
            return np_rev(V2_E_ADDR_HAS);
        }
    }
    let ik = v2_w(29);
    let ib = mem_sl(bufaddr(vc_inb), VC_STRBUF, 0, il);
    if skip == 0 {
        r = v2_ingress_key(ib, il, ik);
        if r != PcStatus.Ok {
            return r;
        }
        if active {
            r = v2_ingress_used(ik);
            if r != PcStatus.Ok {
                return r;
            }
            if np_flag {
                skip = 1;
            }
        }
    }
    if skip == 1 {
        v2_t_u64(1, idx);
        v2_t_addr(2, ad);
        hd_copy(v2_evd(), pk, 32);
        r = v2_emit(V2_T_SKIP, 3, 32);
        if r != PcStatus.Ok {
            return r;
        }
        np_u64_32(k, 0);
        let ns = skipped + 1;
        if ns > 255 {
            ns = 255;
        }
        return v2_put_packed(k, 2, 1, ns);
    }
    hd_copy(mem_sl(v2_inb(), VC_STRBUF, 0, il), ib, il);
    v2_inl = il;
    v2_egl = el;
    hd_zero(v2_feeb(), 20);
    v2_added = h;
    v2_deact = 0;
    if active == 0 {
        v2_deact = h;
    }
    r = v2_append();
    if r != PcStatus.Ok {
        return r;
    }
    let mi = np_pid;
    if active {
        r = v2_ingress_set(ik, 1);
        if r != PcStatus.Ok {
            return r;
        }
    }
    v2_t_u64(1, mi);
    v2_t_addr(2, ad);
    hd_copy(v2_evd(), pk, 32);
    return v2_emit(V2_T_MIGRATED, 3, 32);
}

// V1's word k for initializeIfMigrated (node input v1_word host v2_v1_word
// metered), at out32: validators_array's length (slot 1, validator_count():
// Panic(0x11) past u32) or next_full_dkg_ceremony (slot 3,
// get_next_full_dkg_ceremony(): Panic(0x11) past u64).
@total @span(k0, 32, out32, 32) fn v2_v1_word(k0: u64, out32: u64) -> PcStatus {
    v2_init();
    vc_init();
    let k = v2_w(26);
    let n = load64(k0);
    np_u64_32(k, n);
    let r = np_sload(bufaddr(vc_ab), k, out32);
    if r != PcStatus.Ok {
        return r;
    }
    let hi = 24;
    if n == 1 {
        hi = 28;
    }
    if hd_iszero(out32, hi) == 0 {
        return vc_panic(0x11);
    }
    return PcStatus.Ok;
}

// deactivateValidator's step (node hook deactivate_validator step), after
// the checks: active_ingress_ips[ingress_key(the record's ingress)]
// deleted (a stored ingress that does not parse reverts NotIpPort, as
// ingress_key's ?).
fn v2_deact_step(v: u64) -> PcStatus {
    v2_init();
    vc_init();
    if tlg_validator_config_v2_node_vsok() == 0 {
        return np_uns(77);                      // unreachable: the op reads its record first
    }
    let l = tlg_validator_config_v2_node_vsn(2);
    if l > 65536 {
        return np_uns(143);                     // unreachable: the record's loads and P_vsa keep at most 64 KiB
    }
    let ik = v2_w(29);
    let r = v2_ingress_key(mem_sl(tlg_validator_config_v2_node_vsp(2), 65536, 0, l), l, ik);
    if r != PcStatus.Ok {
        return r;
    }
    return v2_ingress_set(ik, 0);
}

// String argument k's bytes (vc_str_arg's copy at vc_lzb(k), vc_an[k]
// of them).
@total @span(return, l) fn v2_sbytes(k: u64, l: u64) -> u64 {
    return mem_sl(vc_lzb(k), VC_LZN, 0, l);
}

// addValidator's step (node hook add_validator step_addr), given the
// address, after require_new_address: validate_endpoints,
// require_unique_ingress, verify_validator_signature (with the fee
// recipient), active_ingress_ips[key] set and append_validator, whose index
// the op reads (node input add_index).
@total fn v2_add_step(v: u64) -> PcStatus {
    if vc_big != 0 {
        return np_uns(149);                     // unreachable: see vc_arg_str
    }
    let va = v2_w(30);
    w_to_be(va, 0, v);
    let pk = np_arg(v2_inp, 1);
    let fee = np_arg_addr(v2_inp, 4);
    let il = vc_an[0];
    let el = vc_an[1];
    let ip = v2_sbytes(0, il);
    let ep = v2_sbytes(1, el);
    let r = v2_validate(ip, il, ep, el);
    if r != PcStatus.Ok {
        return r;
    }
    let ik = v2_w(29);
    r = v2_unique_ingress(ip, il, ik);
    if r != PcStatus.Ok {
        return r;
    }
    r = v2_verify(pk, v2_sgn, va + 12, ip, il, ep, el, fee, 1);
    if r != PcStatus.Ok {
        return r;
    }
    if il > 255 || el > 255 {
        return np_uns(147);                     // unreachable: v2_verify bounds them
    }
    r = v2_ingress_set(ik, 1);
    if r != PcStatus.Ok {
        return r;
    }
    hd_copy(v2_pkb(), pk, 32);
    hd_copy(v2_adb(), va + 12, 20);
    hd_copy(mem_sl(v2_inb(), VC_STRBUF, 0, il), ip, il);
    v2_inl = il;
    hd_copy(mem_sl(v2_egb(), VC_STRBUF, 0, el), ep, el);
    v2_egl = el;
    hd_copy(v2_feeb(), fee, 20);
    v2_added = tlg_validator_config_v2_node_in_height;     // np_env's BE_NUMBER (np_valconf2)
    v2_deact = 0;
    r = v2_append();
    if r != PcStatus.Ok {
        return r;
    }
    tlg_validator_config_v2_node_in_add_index = np_pid;
    return PcStatus.Ok;
}

// The (ingress, egress) string pair of the call's log after a data head of
// nh words (v2_d_strs over the string arguments): the data size.
@total fn v2_d_args(nh: u64, oi: u64, oe: u64) -> u64 {
    let il = vc_an[0];
    let el = vc_an[1];
    if il > 16777216 || el > 16777216 {
        return 0xffffffffffffffff;              // unreachable: the call's host step parsed both
    }
    return v2_d_strs(nh, oi, oe, v2_sbytes(0, il), il, v2_sbytes(1, el), el);
}

// v2_emit of a log whose data v2_d_args wrote (dn bytes).
@total @pre(t <= 10 && ntop <= 4) fn v2_emit_args(t: u64, ntop: u64, dn: u64) -> PcStatus {
    if dn > 16777216 {
        return np_uns(144);                     // unreachable: the call's host step parsed both strings
    }
    return v2_emit(t, ntop, dn);
}

// ValidatorAdded(index, validatorAddress, publicKey, ingress, egress,
// feeRecipient), after an addValidator call (node emit).
@total fn v2_add_log(a: u64) -> PcStatus {
    v2_t_u64(1, tlg_validator_config_v2_node_in_add_index);
    v2_t_addr(2, v2_w(30) + 12);
    hd_copy(v2_evd(), np_arg(v2_inp, 1), 32);
    v2_d_addr(96, np_arg_addr(v2_inp, 4));
    return v2_emit_args(V2_T_ADDED, 3, v2_d_args(4, 1, 2));
}

// rotateValidator's and addValidator's signature (node abi .. arg signature
// bytes v2_sig_arg): its address and length as np_arg_bytes left them,
// kept for v2_rot_check and v2_add_step (Signature::decode is a step of
// the verification there). v2_cap, at the call's start, keeps its 64 bytes
// at v2_sgb when it has that many (v2_sgc: their address, which
// v2_verify checks is v2_sgp), so the verification reads them through a
// global array; np_dp, np_dn and the scratch words np_arg_boff writes are
// the generated call's own again when it decodes the argument (as
// pc_guard.tl's gd_cap).
var v2_sgp: u64;
var v2_sgn: u64;
var v2_sgb: [u8; 64];
var v2_sgc: u64;

@total fn v2_sig_arg(d: u64) -> PcStatus {
    v2_sgp = np_dp;
    v2_sgn = np_dn;
    return PcStatus.Ok;
}

@span(c20, 20, inp, n) fn v2_abi(c20: u64, inp: u64, n: u64) -> PcStatus {
    v2_cap(inp, n);
    return tlg_validator_config_v2_node_abi(c20, inp, n);
}

@total @span(inp, n) fn v2_cap(inp: u64, n: u64) -> u64 {
    v2_sgc = 0;
    if n < 4 {
        return 0;
    }
    let sel = np_be(inp, 4);
    let i = 4;                                  // rotateValidator's fifth argument
    if sel == 0x6dcf616a {
        i = 5;                                  // addValidator's sixth
    } else if sel != 0x82f20dbe {
        return 0;
    }
    if np_need(n, i + 1) == 0 {
        return 0;
    }
    let sp = np_dp;
    let sn = np_dn;
    let o = np_arg_boff(inp, n, i);
    let dn = np_dn;
    np_dp = sp;
    np_dn = sn;
    if o > n || dn != 64 {
        return 0;
    }
    return v2_cap_at(inp + o, n - o);
}

@total @span(q, qn) fn v2_cap_at(q: u64, qn: u64) -> u64 {
    if qn < 64 {
        return 0;                               // unreachable: np_arg_boff keeps the bytes inside the input
    }
    hd_copy(bufaddr(v2_sgb), q, 64);
    v2_sgc = q;
    return 0;
}

// rotateValidator's checks (node hook rotate_validator step_addr), given
// the record's address, after require_new_pubkey: validate_endpoints,
// require_unique_ingress, verify_validator_signature and
// update_ingress_ip_tracking(the record's ingress, the new one).
fn v2_rot_check(v: u64) -> PcStatus {
    if vc_big != 0 {
        return np_uns(149);                     // unreachable: see vc_arg_str
    }
    if tlg_validator_config_v2_node_vsok() == 0 {
        return np_uns(77);                      // unreachable: the op reads its record first
    }
    let va = v2_w(30);
    w_to_be(va, 0, v);
    let il = vc_an[0];
    let el = vc_an[1];
    let ip = v2_sbytes(0, il);
    let ep = v2_sbytes(1, el);
    let r = v2_validate(ip, il, ep, el);
    if r != PcStatus.Ok {
        return r;
    }
    r = v2_unique_ingress(ip, il, v2_w(29));
    if r != PcStatus.Ok {
        return r;
    }
    r = v2_verify(np_arg(v2_inp, 1), v2_sgn, va + 12, ip, il, ep, el, v2_feeb(), 0);
    if r != PcStatus.Ok {
        return r;
    }
    let ol = tlg_validator_config_v2_node_vsn(2);
    if ol > 65536 {
        return np_uns(143);                     // unreachable: the record's loads and P_vsa keep at most 64 KiB
    }
    return v2_track_ingress(mem_sl(tlg_validator_config_v2_node_vsp(2), 65536, 0, ol), ol, ip, il);
}

// rotateValidator's push of the old identity (node hook rotate_validator
// step), given the index: validators[idx].read() (the reference reads
// it after the push; every write here and after is apart from the others'
// slots, so reading it first leaves the gas as is), the record pushed with
// index validators.len() and deactivated at the block's height (INIT), and
// pubkey_to_index[old key] set to it. v2_rk_app and v2_w(34) (the old key)
// stay for the log.
var v2_rk_app: u64;

@total fn v2_rot_push(v: u64) -> PcStatus {
    let x = v2_w(31);
    w_to_be(x, 0, v);
    let r = v2_rec_load(np_be(x + 24, 8));
    if r != PcStatus.Ok {
        return r;
    }
    let opk = v2_w(34);
    hd_copy(opk, v2_pkb(), 32);
    r = v2_vlen(1);
    if r != PcStatus.Ok {
        return r;
    }
    let app = np_pid;
    r = v2_vlen(1);
    if r != PcStatus.Ok {
        return r;
    }
    v2_rk_app = app;
    v2_idx = app;
    v2_aidx = 0;
    v2_deact = tlg_validator_config_v2_node_in_height;     // np_env's BE_NUMBER (np_valconf2)
    r = v2_rec_store(app, 1);
    if r != PcStatus.Ok {
        return r;
    }
    r = v2_set_len(1, wadd(app, 1));            // app < 2^32 (v2_vlen)
    if r != PcStatus.Ok {
        return r;
    }
    return v2_map_put(opk, 32, 3, wadd(app, 1));
}

// ValidatorRotated(index, deactivatedIndex, validatorAddress, oldPublicKey,
// newPublicKey, ingress, egress, caller), after a rotateValidator call
// (node emit); its arguments at a, the address v2_rot_check read.
@total fn v2_rot_log(a: u64) -> PcStatus {
    let c = v2_w(32);
    w_to_be(c, 0, a);
    let x = v2_w(31);
    w_to_be(x, 0, wadd(a, 32));
    v2_t_u64(1, np_be(x + 24, 8));
    v2_t_u64(2, v2_rk_app);
    v2_t_addr(3, v2_w(30) + 12);
    let e = v2_evd();
    hd_copy(e, v2_w(34), 32);
    hd_copy(mem_sl(e, V2_EVN, 32, 32), np_arg(v2_inp, 1), 32);
    v2_d_addr(128, c + 12);
    return v2_emit_args(V2_T_ROTATED, 4, v2_d_args(5, 2, 3));
}

// transferValidatorOwnership's require_new_address lookup (the generated
// module's host input addr_free; its op checks zero first): v2_addr_free
// of the address at key word k0.
@total fn v2_addr_free_in(k0: u64) -> PcStatus {
    v2_init();
    let a = v2_w(35);
    w_to_be(a, 0, k0);
    return v2_addr_free(a + 12);
}

// String argument jj of a generated call (node abi .. arg P string
// v2_str_arg), the declaration's string k (0 or 1), for the checked
// module: 1 with their count at o + 8 and the bytes (at most 64 KiB, as
// the record keeps) copied to o + 16, kept for the host steps in vc_ap,
// vc_an (pc_vc.tl's vc_str_arg, V1 addValidator's too), or 0 on a decode
// error.
var v2_inp: u64;         // the call's input, for rotateValidator's host steps

@total @span(inp, n, o, 65552) fn v2_str_arg(inp: u64, n: u64, jj: u64, k: u64, o: u64) -> u64 {
    v2_init();
    if k == 0 {
        v2_inp = inp;
    }
    if vc_str_arg(inp, n, jj, k, o) == 0 {
        return 0;
    }
    let l = load64(o + 8);
    if l <= 65536 && l <= VC_LZN {
        hd_copy(mem_sl(o, 65552, 16, l), v2_sbytes(k, l), l);
    }
    return 1;
}

// setIpAddresses' host step (node hook set_ip_addresses step), after
// its authorization: validate_endpoints(ingress, egress), then
// update_ingress_ip_tracking(the record's ingress, the new one).
fn v2_ip_step(v: u64) -> PcStatus {
    if vc_big != 0 {
        return np_uns(149);                     // unreachable: see vc_arg_str
    }
    if tlg_validator_config_v2_node_vsok() == 0 {
        return np_uns(77);                      // unreachable: the op reads its record first
    }
    let il = vc_an[0];
    let el = vc_an[1];
    let ip = v2_sbytes(0, il);
    let r = v2_validate(ip, il, v2_sbytes(1, el), el);
    if r != PcStatus.Ok {
        return r;
    }
    let ol = tlg_validator_config_v2_node_vsn(2);
    if ol > 65536 {
        return np_uns(143);                     // unreachable: the record's loads and P_vsa keep at most 64 KiB
    }
    return v2_track_ingress(mem_sl(tlg_validator_config_v2_node_vsp(2), 65536, 0, ol), ol, ip, il);
}

// IpAddressesUpdated(index, ingress, egress, caller), after a setIpAddresses
// call (node emit); its arguments at a.
@total fn v2_ip_log(a: u64) -> PcStatus {
    let c = v2_w(30);
    w_to_be(c, 0, a);
    let x = v2_w(31);
    w_to_be(x, 0, wadd(a, 32));
    v2_t_u64(1, np_be(x + 24, 8));
    v2_d_addr(64, c + 12);
    return v2_emit_args(V2_T_IP, 2, v2_d_args(3, 0, 1));
}

// ---- dispatch -------------------------------------------------------------------

// The precompile's call: before T2 an empty contract (every call succeeds
// with empty output, the input charged); from T2 gen0's module
// (examples/precompiles/validator_config_v2_node.tl), which runs every
// selector (v2_abi).
var np_a_vc2: u64;        // 0xcccccccc00..01, the module's account (a span global)
var v2_acb: [u8; 32];     // its bytes (static: no allocation in the run phase)

@total @span(return, 32) fn v2_acb_at() -> u64 {
    return bufaddr(v2_acb);
}

@span(caller20, 20, inp, n) fn np_valconf2(caller20: u64, inp: u64, n: u64) -> PcStatus {
    if np_a_vc2 == 0 {
        let a = v2_acb_at();
        store8(a, 0xcc);
        store8(a + 1, 0xcc);
        store8(a + 2, 0xcc);
        store8(a + 3, 0xcc);
        store8(a + 19, 1);
        np_a_vc2 = v2_acb_at();
    }
    if tempo_before(Fork.T2) {
        let r = np_use(np_input_cost(n));
        if r != PcStatus.Ok {
            return r;
        }
        np_out_len = 0;
        return PcStatus.Ok;
    }
    tlg_validator_config_v2_node_in_height = np_bn;
    return v2_abi(caller20, inp, n);
}

unitless v2_set_len "an NP_* status of the store; its len is typed Len";
