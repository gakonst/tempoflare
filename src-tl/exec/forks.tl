// tl-exec forks.tl: Tempo's state changes at fork boundaries, run before
// a block's txs (tempo crates/evm/src/block.rs apply_pre_execution_changes,
// f8b31d6): each active fork's precompile gets marker code 0xef
// (deploy_precompile_at_boundary), T10 installs the zone factory
// (deploy_zone_factory_at_boundary: 0xef + slot 0 config at 0x5AF2.., and
// the portal implementation / verifier / messenger runtimes), and from T13
// the newest live Zone runtime set is installed (upgrade_zone_runtimes)
// unless the chain's genesis fork already runs that set.
// Works only through the node/iface.tl state calls (state_account,
// state_set_code, state_set_account, state_sstore), so exec builds test it
// on tempo_iface_stub.tl's table (drivers/tempotest.tl) and node builds run
// it from node_adapter.tl. The caller decides whether absence is
// authoritative (node_adapter's na_full_state). Prefix fk_.

@deterministic;

@range(140737488355328) var fk_a: u64;        // addr20 (32 bytes)
@range(140737488355328) var fk_bal: u64;      // 32
@range(140737488355328) var fk_ch: u64;       // code hash, 32
@range(140737488355328) var fk_h: u64;        // 32
@range(140737488355328) var fk_k: u64;        // slot key, 32
@range(140737488355328) var fk_v: u64;        // slot value, 32
@range(140737488355328) var fk_code: u64;     // ZR_MAX bytes

fn fk_init() -> u64 {
    fk_a = rt_alloc(32);
    fk_bal = rt_alloc(32);
    fk_ch = rt_alloc(32);
    fk_h = rt_alloc(32);
    fk_k = rt_alloc(32);
    fk_v = rt_alloc(32);
    fk_code = rt_alloc(ZR_MAX);
    return 0;
}

@span(return, 32) fn fk_ap() -> u64 {
    if fk_a == 0 { rt_fatal(99); return 0; }
    return fk_a;
}

@span(return, 32) fn fk_vp() -> u64 {
    if fk_v == 0 { rt_fatal(99); return 0; }
    return fk_v;
}

@span(return, ZR_MAX) fn fk_codep() -> u64 {
    if fk_code == 0 { rt_fatal(99); return 0; }
    return fk_code;
}

// The node/iface.tl state calls: each embedder (tempo_iface_stub.tl,
// node_adapter.tl, the SPF) brings its own, not checked yet.
@trusted("node state interface: the embedder's state_account") fn fk_if_account(addr20: u64, bal32: u64, codehash32: CodeHash) -> u64 {
    return state_account(addr20, bal32, codehash32);
}

@trusted("node state interface: the embedder's state_set_code") fn fk_if_set_code(addr20: u64, code: u64, code_len: u64) -> u64 {
    return state_set_code(addr20, code, code_len);
}

@trusted("node state interface: the embedder's state_set_account") fn fk_if_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: CodeHash) -> u64 {
    return state_set_account(addr20, nonce, bal32, codehash32);
}

@trusted("node state interface: the embedder's state_sstore") fn fk_if_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 {
    return state_sstore(addr20, slot32, val32);
}

// arena_alloc(n + 8), passed on as its first n bytes.
@trusted("arena_alloc halts when the arena is full; the n + 8 bytes hold the first n") @span(return, n) fn fk_alloc8(n: u64) -> u64 {
    return arena_alloc(n + 8);
}

// Every caller clears one 32-byte cell.
@halts("unreviewed") fn fk_zero(d: u64, n: u64) -> u64 {
    if n != 32 { rt_fatal(99); return 0; }
    w_zero(d);
    return 0;
}

// fk_a := the address whose first nb bytes are the big-endian hex digits of
// pre, left-aligned (0x51653 with nb 3 is 51 65 30), last byte lastb.
@span(return, 20) @pre(nb >= 1 && nb <= 8 && lastb <= 255) fn fk_addr(pre: u64, nb: u64, lastb: u64) -> u64 {
    fk_zero(fk_a, 32);
    let digits = 0;
    let t = pre;
    while digits < 16 fuel 16 {
        if t == 0 {
            break;
        }
        digits = digits + 1;
        t = t >> 4;
    }
    let m = 2 * nb;
    if digits > m {
        rt_fatal(99); return fk_ap();
    }
    let sh = 4 * (m - digits);
    if sh > 63 {
        rt_fatal(99); return fk_ap();
    }
    let v = pre << sh;
    let i = 0;
    while i < nb fuel 8 {
        let r = nb - i;
        if r >= 1 {
            span_st8(fk_ap(), 32, i, (v >> (8 * (r - 1))) & 255);
        }
        i = i + 1;
    }
    span_st8(fk_ap(), 32, 19, lastb);
    return fk_ap();
}

// 1 when the 32 bytes at ch are keccak256("").
@total fn fk_empty(ch: u64) -> u64 {
    return tp_empty_hash_at(ch);
}

@total fn fk_eq32(a: u64, b: u64) -> u64 {
    return w_eq(a, b);
}

// deploy_precompile_at_boundary: an account at fk_a whose code is empty gets
// code 0xef, nonce and balance kept; with slot = 1 also slot fk_k := fk_v.
// Returns 1 when it deployed.
fn fk_deploy(slot: u64) -> u64 {
    if fk_if_account(fk_a, fk_bal, fk_ch) != IfRes.Ok {
        return 0;
    }
    if fk_empty(fk_ch) == 0 {
        return 0;
    }
    let nonce = if_nonce;
    span_st8(fk_codep(), ZR_MAX, 0, 0xef);
    fk_if_set_code(fk_a, fk_code, 1);
    keccak256(fk_code, 1, fk_ch);
    fk_if_set_account(fk_a, nonce, fk_bal, fk_ch);
    if slot == 1 {
        fk_if_sstore(fk_a, fk_k, fk_v);
    }
    return 1;
}

@pre(nb >= 1 && nb <= 8 && lastb <= 255) fn fk_marker(fork: Fork, at: Fork, pre: u64, nb: u64, lastb: u64) -> u64 {
    if fork_before(fork, at) {
        return 0;
    }
    fk_addr(pre, nb, lastb);
    return fk_deploy(0);
}

@halts("unreviewed") fn fk_hexval(c: u64) -> u64 {
    if c >= 97 {
        return c - 87;
    }
    if c >= 65 {
        return c - 55;
    }
    if c < 48 { rt_fatal(99); return 0; }
    return c - 48;
}

// Runtime id's bytes and code hash, decoded and hashed once (every block
// from T13 checks the live set: about 26 KB of hex and its keccak).
// The byte of hex digits h and l (the tables hold valid hex).
fn fk_hexbyte(h: u64, l: u64) -> u64 {
    let a = fk_hexval(h);
    let b = fk_hexval(l);
    if a > 15 || b > 15 {
        rt_fatal(99); return 0;
    }
    return a * 16 + b;
}

const FK_NRT = 8;
var fk_rt_code: [u64; FK_NRT];
var fk_rt_hash: [CodeHash; FK_NRT];
var fk_rt_buf: [u64; FK_NRT];     // runtime id's decode buffer (fk_rt_alloc)
var fk_rt_hb: [u64; FK_NRT];      // and its 32-byte code hash
var fk_rt_ready: u64;

// The runtimes' buffers, on first use or at startup (node/handler.tl
// hd_static_init): arena blocks, untouched until fk_runtime decodes into
// them, which stays on first use (the block that installs the runtimes).
@once fn fk_rt_alloc() -> u64 {
    if fk_rt_ready == 0 {
        fk_rt_ready = 1;
        let id = 0;
        while id < FK_NRT fuel FK_NRT {
            // an id past ZR_MAX keeps no buffer: fk_runtime halts on it first
            let n = zr_len(id);
            if n <= ZR_MAX {
                fk_rt_buf[id] = fk_alloc8(n);
                fk_rt_hb[id] = rt_alloc(32);
            }
            id = id + 1;
        }
    }
    return 0;
}

@trusted("fk_rt_buf[id] is 0 or fk_alloc8(zr_len(id)) from fk_rt_alloc (its only assignment); halts unless n == zr_len(id) and the buffer is there") @span(return, n) fn fk_rt_bufp(id: u64, n: u64) -> u64 {
    if id >= FK_NRT || n != zr_len(id) || fk_rt_buf[id] == 0 { rt_fatal(99); return 0; }
    return fk_rt_buf[id];
}

@trusted("fk_rt_hb[id] is 0 or rt_alloc(32) from fk_rt_alloc (its only assignment); halts on 0") @span(return, 32) fn fk_rt_hbp(id: u64) -> u64 {
    if id >= FK_NRT || fk_rt_hb[id] == 0 { rt_fatal(99); return 0; }
    return fk_rt_hb[id];
}

// Byte i of runtime id's code, from its hex.
fn fk_rt_byte(id: u64, i: u64) -> u64 {
    if i >= ZR_MAX {
        rt_fatal(99); return 0;
    }
    return fk_hexbyte(zr_hex(id, 2 * i), zr_hex(id, 2 * i + 1));
}

@pre(id < FK_NRT) fn fk_runtime(id: u64) -> u64 {
    fk_rt_alloc();
    if fk_rt_code[id] == 0 {
        let n = zr_len(id);
        if n > ZR_MAX {
            rt_fatal(99); return 0;
        }
        let c = fk_rt_bufp(id, n);
        let i = 0;
        while i < n fuel ZR_MAX {
            let b = fk_rt_byte(id, i);
            if b > 255 {
                rt_fatal(99); return 0;
            }
            span_st8(c, n, i, b);
            i = i + 1;
        }
        let h = fk_rt_hbp(id);
        keccak256(c, n, h);
        fk_rt_hash[id] = h;
        fk_rt_code[id] = c;
    }
    return fk_rt_code[id];
}

// install_zone_runtimes for one account: fk_a gets runtime id unless its
// code hash already matches (storage, nonce and balance kept).
@pre(id < FK_NRT) fn fk_install(pre: u64, id: u64) -> u64 {
    fk_addr(pre, 2, 0);
    let n = zr_len(id);
    let code = fk_runtime(id);
    let h = fk_rt_hash[id];
    if fk_if_account(fk_a, fk_bal, fk_ch) != IfRes.Ok {
        return 0;
    }
    if fk_eq32(fk_ch, h) == 1 {
        return 0;
    }
    let nonce = if_nonce;
    fk_if_set_code(fk_a, code, n);
    fk_if_set_account(fk_a, nonce, fk_bal, h);
    return 1;
}

// Portal implementation 0x5AD1.., verifier 0x5A56.., messenger 0x5A4D...
@pre(portal < FK_NRT && verifier < FK_NRT && messenger < FK_NRT) fn fk_install_set(portal: u64, verifier: u64, messenger: u64) -> u64 {
    fk_install(0x5ad1, portal);
    fk_install(0x5a56, verifier);
    fk_install(0x5a4d, messenger);
    return 0;
}

// zone_runtime_fork: the fork whose Zone runtimes are live, 0 before T13.
@total fn fk_runtime_fork(fork: Fork) -> Fork {
    if fork_at(fork, Fork.T15) {
        return Fork.T15;
    }
    if fork_at(fork, Fork.T14) {
        return Fork.T14;
    }
    if fork_at(fork, Fork.T13) {
        return Fork.T13;
    }
    return Fork.None;
}

// INITIAL_FACTORY_OWNER
var fk_owner_hex: [u8; 40] = "af571fd4b3ad43a5807a5e58bfb25ea1ab327a14";

// deploy_zone_factory_at_boundary: once, when ZONE_FACTORY 0x5AF2.. has no
// code: 0xef with slot 0 := initial_zone_factory_config (1 | owner << 32),
// then the T10 runtime set.
fn fk_zone_factory() -> u64 {
    fk_zero(fk_k, 32);
    fk_zero(fk_v, 32);
    let i = 0;
    while i < 20 fuel 20 {
        let b = fk_hexbyte(fk_owner_hex[2 * i], fk_owner_hex[2 * i + 1]);
        if b > 255 {
            rt_fatal(99); return 0;
        }
        span_st8(fk_vp(), 32, 8 + i, b);
        i = i + 1;
    }
    span_st8(fk_vp(), 32, 31, 1);
    fk_addr(0x5af2, 2, 0);
    if fk_deploy(1) == 0 {
        return 0;
    }
    fk_install_set(ZR_PORTAL_T10, ZR_VERIFIER_T10, ZR_MESSENGER_T10);
    return 1;
}

// Every fork-boundary write for a block running Tempo fork 'fork' (Fork)
// on a chain whose genesis runs 'genesis' (Fork; 0 when unknown, which
// treats the genesis as pre-T13).
fn tempo_fork_markers(fork: Fork, genesis: Fork) -> u64 {
    fk_marker(fork, Fork.T2, 0xcccccccc, 4, 1);  // VALIDATOR_CONFIG_V2 0xCCCCCCCC..01
    fk_marker(fork, Fork.T3, 0x51653, 3, 0);     // SIGNATURE_VERIFIER 0x51653000..
    fk_marker(fork, Fork.T3, 0xfdc0, 2, 0);      // ADDRESS_REGISTRY 0xFDC0..
    fk_marker(fork, Fork.T5, 0x4d505, 3, 0);     // TIP20_CHANNEL_RESERVE 0x4D505000..
    fk_marker(fork, Fork.T6, 0xb10c, 2, 0);      // RECEIVE_POLICY_GUARD 0xB10C..
    fk_marker(fork, Fork.T7, 0x1060, 2, 0);      // STORAGE_CREDITS 0x1060..
    fk_marker(fork, Fork.T8, 0xc077e, 3, 0);     // CURRENT_COMMITTEE 0xC077E000..
    if fork_at(fork, Fork.T10) {
        fk_zone_factory();
    }
    fk_marker(fork, Fork.T14, 0xaacc, 2, 0);     // CONFIGURABLE_ACCOUNT 0xAACC..
    let rf = fk_runtime_fork(fork);
    if fork_isnt(rf, Fork.None) && fork_isnt(rf, fk_runtime_fork(genesis)) {
        if fork_is(rf, Fork.T15) {
            fk_install_set(ZR_PORTAL_T15, ZR_VERIFIER_T13, ZR_MESSENGER_T13);
        } else {
            if fork_is(rf, Fork.T14) {
                fk_install_set(ZR_PORTAL_T14, ZR_VERIFIER_T13, ZR_MESSENGER_T13);
            } else {
                fk_install_set(ZR_PORTAL_T13, ZR_VERIFIER_T13, ZR_MESSENGER_T13);
            }
        }
    }
    return 0;
}
unitless fk_if_set_code.code_len "the code's byte length; kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
