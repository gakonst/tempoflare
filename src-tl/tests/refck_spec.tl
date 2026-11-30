// refck_spec.tl: the reference state machine of the refinement checkers
// (src-tl/tests/refck_state.tl), prefix rs_: store/state.tl's semantics one
// for one, as node/state_full.tl's and node/state_disk3.tl's header
// comments state them, over small abstract maps (no tries, no journal, no
// caches): every state is a full copy of a fixed table, and the root is
// tests/refck_root.tl's (rr_, computed from scratch).
//
//   keys     addresses (RS_NA) and, per address, slot keys (RS_NSL) are
//            registered on first use, globally; a state holds per address
//            exists, nonce, balance, code hash, config commitment and the
//            slot values (zero: absent)
//   reads    rs_account (absent: nonce 0, balance 0, keccak("")), rs_sload,
//            rs_exists, rs_has_storage (exists and a nonzero slot: EIP-161,
//            EIP-7610), rs_cc (absent: zero), rs_code (by hash, every code
//            ever set; keccak("") is the empty code)
//   writes   rs_set_account (exists; the commitment and storage kept),
//            rs_sstore (the value it holds in an existing account is
//            nothing; else the account is made if absent, then the slot
//            written), rs_set_code (made if absent; code hash keccak(code)),
//            rs_set_cc (made if absent), rs_destroy (absent: nothing; else
//            not existing, fields cleared, every slot zero). The EIP-161
//            delete of an empty set_account is off, as st_eip161 is in
//            every node build.
//   blocks   rs_begin(number, parent_root32): IfRes.Invalid unless the parent
//            root (0: unchecked) is the root of the state as it stands; a
//            begin inside a block stacks on it. rs_checkpoint / rs_revert
//            (copies of the open state), rs_abort drops every stacked block,
//            rs_commit makes the open state the head.
//   overlays rs_ovl_open(d32) (0 or the head's digest: the head; else a
//            sealed overlay; an open block is dropped), rs_ovl_seal(d32)
//            (the open block, opened by rs_ovl_open, kept as overlay d32 on
//            the position it was opened on), rs_ovl_drop(d32) (0: the open
//            block; else the overlay and its descendants), rs_ovl_commit(d32)
//            (the head := the overlay, its digest the head's; the overlays on
//            the path from the head go, the ones that do not descend from
//            it are dropped, its children move onto the head),
//            rs_ovl_home(), rs_ovl_has(d32)
//   root     rs_root(out32): rr_ over the state as it stands (the open
//            block, else the position)
// The position after rs_ovl_drop of an ancestor or rs_ovl_commit is the
// head (the checkers position before every read).
//
// rs_canary (tests only): 1 an sstore to an absent account of the value it
// holds (zero) makes nothing; 2 an absent account's code hash reads zero.

const RS_NA = 8;
const RS_NSL = 8;
const RS_AB = 368;          // exists 8 | nonce 8 | balance 32 @16 | code hash 32 @48 | cc 32 @80 | slots 32 each @112
const RS_SZ = 2944;         // RS_NA * RS_AB
const RS_OV = 256;          // overlay slots
const RS_CPN = 64;          // checkpoints
const RS_NST = 324;         // head, open, overlays, checkpoints, scratch: 2 + RS_OV + RS_CPN + 2
const RS_NC = 64;           // codes
const RS_CB = 64;           // a code's bytes (cap)

var rs_st: [u8; 953856];    // RS_NST x RS_SZ
var rs_addr: [u8; 160];     // RS_NA x 20
var rs_nadr: u64;
var rs_slot: [u8; 2048];    // RS_NA x RS_NSL x 32
var rs_nsl: [u64; 8];
var rs_keb: [u8; 32];
var rs_ready: u64;
var rs_pos: u64;            // 0: the head; k + 1: overlay k
var rs_inblk: u64;
var rs_base: u64;           // the position the open block was opened on
var rs_viaopen: u64;        // 1: the open block began after rs_ovl_open
var rs_ovopen: u64;
var rs_number: u64;
var rs_hnum: u64;
var rs_hdig: [u8; 32];
var rs_cpn: u64;
var rs_ov_live: [u64; 256];
var rs_ov_par: [u64; 256];  // 0: the head; k + 1: overlay k
var rs_ov_num: [u64; 256];
var rs_ov_dig: [u8; 8192];
var rs_ch: [u8; 2048];      // RS_NC x 32
var rs_cb: [u8; 4096];      // RS_NC x RS_CB
var rs_cl: [u64; 64];
var rs_nc: u64;
var rs_nonce: u64;          // rs_account's
var rs_code_p: u64;         // rs_code's
var rs_code_n: u64;
var rs_tb: [u8; 128];
var rs_canary: u64;

@trusted("test reference: state i's bytes") fn rs_s(i: u64) -> u64 {
    if i >= RS_NST {
        exit(70);
    }
    return bufaddr(rs_st) + RS_SZ * i;
}

// state indexes: 0 the head, 1 the open block, 2 + k overlay k, 2 + RS_OV + c
// checkpoint c
@trusted("test reference: the state a position names") fn rs_pstate(p: u64) -> u64 {
    if p == 0 {
        return rs_s(0);
    }
    return rs_s(1 + p);
}

@trusted("test reference: the state reads and writes go to") fn rs_view() -> u64 {
    if rs_inblk == 1 {
        return rs_s(1);
    }
    return rs_pstate(rs_pos);
}

@trusted("refinement checker: test-only driver code") fn rs_init() -> u64 {
    if rs_ready == 1 {
        return 0;
    }
    rs_ready = 1;
    keccak256(bufaddr(rs_tb), 0, bufaddr(rs_keb));
    return 0;
}

@trusted("test reference: the registry index of addr20 (registered when new)") fn rs_ai(addr20: u64) -> u64 {
    let i = 0;
    while i < rs_nadr fuel 8 {
        if rr_eq(bufaddr(rs_addr) + 20 * i, addr20, 20) == 1 {
            return i;
        }
        i = i + 1;
    }
    if rs_nadr >= RS_NA {
        exit(70);
    }
    i = rs_nadr;
    rr_cp(bufaddr(rs_addr) + 20 * i, addr20, 20);
    rs_nadr = i + 1;
    return i;
}

@trusted("test reference: the registry index of slot32 under address i") fn rs_si(i: u64, slot32: u64) -> u64 {
    let j = 0;
    while j < rs_nsl[i] fuel 8 {
        if rr_eq(bufaddr(rs_slot) + 32 * (RS_NSL * i + j), slot32, 32) == 1 {
            return j;
        }
        j = j + 1;
    }
    if rs_nsl[i] >= RS_NSL {
        exit(70);
    }
    j = rs_nsl[i];
    rr_cp(bufaddr(rs_slot) + 32 * (RS_NSL * i + j), slot32, 32);
    rs_nsl[i] = j + 1;
    return j;
}

@trusted("test reference: account i's record in state s") fn rs_a(s: u64, i: u64) -> u64 {
    return s + RS_AB * i;
}

@trusted("test reference: zeroes n bytes") fn rs_z(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 4096 {
        store8(p + i, 0);
        i = i + 1;
    }
    return 0;
}

// ---- reads (the state as it stands) ----

@trusted("test reference: writes the caller's 32-byte outputs") fn rs_account(addr20: u64, bal32: u64, ch32: u64) -> u64 {
    let a = rs_a(rs_view(), rs_ai(addr20));
    if load64(a) == 0 {
        rs_nonce = 0;
        rs_z(bal32, 32);
        if rs_canary == 2 {
            rs_z(ch32, 32);
        } else {
            rr_cp(ch32, bufaddr(rs_keb), 32);
        }
        return 0;
    }
    rs_nonce = load64(a + 8);
    rr_cp(bal32, a + 16, 32);
    rr_cp(ch32, a + 48, 32);
    return 0;
}

@trusted("test reference: writes the caller's 32-byte output") fn rs_sload(addr20: u64, slot32: u64, out32: u64) -> u64 {
    let i = rs_ai(addr20);
    let j = rs_si(i, slot32);
    rr_cp(out32, rs_a(rs_view(), i) + 112 + 32 * j, 32);
    return 0;
}

@trusted("refinement checker: test-only driver code") fn rs_exists(addr20: u64) -> u64 {
    return load64(rs_a(rs_view(), rs_ai(addr20)));
}

@trusted("test reference: reads the view's record") fn rs_has_storage(addr20: u64) -> u64 {
    let i = rs_ai(addr20);
    let a = rs_a(rs_view(), i);
    if load64(a) == 0 {
        return 0;
    }
    let j = 0;
    while j < rs_nsl[i] fuel 8 {
        if rr_zero(a + 112 + 32 * j, 32) == 0 {
            return 1;
        }
        j = j + 1;
    }
    return 0;
}

@trusted("test reference: writes the caller's 32-byte output") fn rs_cc(addr20: u64, out32: u64) -> u64 {
    let a = rs_a(rs_view(), rs_ai(addr20));
    if load64(a) == 0 {
        rs_z(out32, 32);
        return 0;
    }
    rr_cp(out32, a + 80, 32);
    return 0;
}

// The code of a hash: 1 (rs_code_p, rs_code_n) or 0 when no code has it.
@trusted("test reference: the code table") fn rs_code(ch32: u64) -> u64 {
    if rr_eq(ch32, bufaddr(rs_keb), 32) == 1 {
        rs_code_p = bufaddr(rs_tb);
        rs_code_n = 0;
        return 1;
    }
    let c = 0;
    while c < rs_nc fuel 64 {
        if rr_eq(bufaddr(rs_ch) + 32 * c, ch32, 32) == 1 {
            rs_code_p = bufaddr(rs_cb) + RS_CB * c;
            rs_code_n = rs_cl[c];
            return 1;
        }
        c = c + 1;
    }
    return 0;
}

// ---- writes (the open block) ----

@trusted("test reference: the open state's record") fn rs_wa(addr20: u64) -> u64 {
    if rs_inblk == 0 {
        exit(71);
    }
    return rs_a(rs_s(1), rs_ai(addr20));
}

// An absent account made: exists, nonce 0, balance 0, keccak(""), cc 0.
@trusted("test reference: writes record a") fn rs_touch(a: u64) -> u64 {
    if load64(a) == 1 {
        return 0;
    }
    store64(a, 1);
    store64(a + 8, 0);
    rs_z(a + 16, 32);
    rr_cp(a + 48, bufaddr(rs_keb), 32);
    rs_z(a + 80, 32);
    return 0;
}

@trusted("test reference: copies the caller's words") fn rs_set_account(addr20: u64, nonce: u64, bal32: u64, ch32: u64) -> u64 {
    let a = rs_wa(addr20);
    if load64(a) == 0 {
        rs_z(a + 80, 32);
    }
    store64(a, 1);
    store64(a + 8, nonce);
    rr_cp(a + 16, bal32, 32);
    rr_cp(a + 48, ch32, 32);
    return 0;
}

@trusted("test reference: copies the caller's word") fn rs_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 {
    let i = rs_ai(addr20);
    let j = rs_si(i, slot32);
    let a = rs_wa(addr20);
    let v = a + 112 + 32 * j;
    if load64(a) == 1 && rr_eq(v, val32, 32) == 1 {
        return 0;
    }
    if rs_canary == 1 && load64(a) == 0 && rr_eq(v, val32, 32) == 1 {
        return 0;
    }
    rs_touch(a);
    rr_cp(v, val32, 32);
    return 0;
}

@trusted("test reference: hashes and keeps the caller's code (at most RS_CB bytes)") fn rs_set_code(addr20: u64, code: u64, n: u64) -> u64 {
    let a = rs_wa(addr20);
    let h = bufaddr(rs_tb) + 64;
    keccak256(code, n, h);
    if n > 0 && rs_code(h) == 0 {
        if rs_nc >= RS_NC || n > RS_CB {
            exit(70);
        }
        let c = rs_nc;
        rr_cp(bufaddr(rs_ch) + 32 * c, h, 32);
        rr_cp(bufaddr(rs_cb) + RS_CB * c, code, n);
        rs_cl[c] = n;
        rs_nc = c + 1;
    }
    rs_touch(a);
    rr_cp(a + 48, h, 32);
    return 0;
}

@trusted("test reference: copies the caller's word") fn rs_set_cc(addr20: u64, h32: u64) -> u64 {
    let a = rs_wa(addr20);
    rs_touch(a);
    rr_cp(a + 80, h32, 32);
    return 0;
}

@trusted("test reference: writes the open state's record") fn rs_destroy(addr20: u64) -> u64 {
    let a = rs_wa(addr20);
    if load64(a) == 0 {
        return 0;
    }
    store64(a, 0);
    store64(a + 8, 0);
    rs_z(a + 16, 32);
    rr_cp(a + 48, bufaddr(rs_keb), 32);
    rs_z(a + 80, 32);
    rs_z(a + 112, 32 * RS_NSL);
    return 0;
}

// ---- the root ----

@trusted("test reference: lists state s into rr_") fn rs_root_of(s: u64, out32: u64) -> u64 {
    rr_reset();
    let i = 0;
    while i < rs_nadr fuel 8 {
        let a = rs_a(s, i);
        if load64(a) == 1 {
            let ad = bufaddr(rs_addr) + 20 * i;
            rr_account(ad, load64(a + 8), a + 16, a + 48, a + 80);
            let j = 0;
            while j < rs_nsl[i] fuel 8 {
                rr_slot(ad, bufaddr(rs_slot) + 32 * (RS_NSL * i + j), a + 112 + 32 * j);
                j = j + 1;
            }
        }
        i = i + 1;
    }
    return rr_root(out32);
}

@trusted("refinement checker: test-only driver code") fn rs_root(out32: u64) -> u64 {
    return rs_root_of(rs_view(), out32);
}

// ---- blocks ----

@trusted("test reference: copies states") fn rs_begin(number: u64, parent_root32: u64) -> u64 {
    if parent_root32 != 0 {
        let r = bufaddr(rs_tb) + 96;
        rs_root(r);
        if rr_eq(r, parent_root32, 32) == 0 {
            return IfRes.Invalid;
        }
    }
    if rs_inblk == 0 {
        rr_cp(rs_s(1), rs_pstate(rs_pos), RS_SZ);
        rs_inblk = 1;
        rs_base = rs_pos;
        rs_viaopen = rs_ovopen;
    }
    rs_cpn = 0;
    rs_number = number;
    return IfRes.Ok;
}

@trusted("refinement checker: test-only driver code") fn rs_abort() -> u64 {
    rs_inblk = 0;
    rs_cpn = 0;
    return IfRes.Ok;
}

@trusted("test reference: copies states") fn rs_commit() -> u64 {
    if rs_inblk == 0 {
        return IfRes.Ok;
    }
    rr_cp(rs_s(0), rs_s(1), RS_SZ);
    rs_inblk = 0;
    rs_cpn = 0;
    rs_hnum = rs_number;
    rs_pos = 0;
    rs_ovopen = 0;
    return IfRes.Ok;
}

@trusted("test reference: copies states") fn rs_checkpoint() -> u64 {
    if rs_cpn >= RS_CPN {
        exit(70);
    }
    let c = rs_cpn;
    rr_cp(rs_s(2 + RS_OV + c), rs_s(1), RS_SZ);
    rs_cpn = c + 1;
    return c;
}

@trusted("test reference: copies states") fn rs_revert(c: u64) -> u64 {
    if c >= rs_cpn {
        return IfRes.Invalid;
    }
    rr_cp(rs_s(1), rs_s(2 + RS_OV + c), RS_SZ);
    rs_cpn = c + 1;
    return IfRes.Ok;
}

// ---- overlays ----

@trusted("test reference: the overlay of digest d32, RS_OV when none") fn rs_find(d32: u64) -> u64 {
    let k = 0;
    while k < RS_OV fuel 256 {
        if rs_ov_live[k] == 1 && rr_eq(bufaddr(rs_ov_dig) + 32 * k, d32, 32) == 1 {
            return k;
        }
        k = k + 1;
    }
    return RS_OV;
}

@trusted("test reference: compares a digest with the head's") fn rs_is_head(d32: u64) -> u64 {
    if d32 == 0 {
        return 1;
    }
    return rr_eq(d32, bufaddr(rs_hdig), 32);
}

@trusted("refinement checker: test-only driver code") fn rs_ovl_head(d32: u64) -> u64 {
    return rr_cp(bufaddr(rs_hdig), d32, 32);
}

@trusted("refinement checker: test-only driver code") fn rs_ovl_open(d32: u64) -> u64 {
    rs_abort();
    rs_ovopen = 0;
    if rs_is_head(d32) == 1 {
        rs_pos = 0;
        rs_ovopen = 1;
        return IfRes.Ok;
    }
    let k = rs_find(d32);
    if k == RS_OV {
        return IfRes.Invalid;
    }
    rs_pos = k + 1;
    rs_ovopen = 1;
    return IfRes.Ok;
}

@trusted("refinement checker: test-only driver code") fn rs_ovl_home() -> u64 {
    rs_abort();
    rs_ovopen = 0;
    rs_pos = 0;
    return IfRes.Ok;
}

@trusted("test reference: copies states") fn rs_ovl_seal(d32: u64) -> u64 {
    if rs_inblk == 0 || rs_viaopen == 0 || rs_find(d32) != RS_OV {
        return IfRes.Invalid;
    }
    let k = 0;
    while k < RS_OV && rs_ov_live[k] == 1 fuel 256 {
        k = k + 1;
    }
    if k == RS_OV {
        exit(70);
    }
    rr_cp(rs_s(2 + k), rs_s(1), RS_SZ);
    rr_cp(bufaddr(rs_ov_dig) + 32 * k, d32, 32);
    rs_ov_live[k] = 1;
    rs_ov_par[k] = rs_base;
    rs_ov_num[k] = rs_number;
    rs_inblk = 0;
    rs_cpn = 0;
    rs_pos = k + 1;
    rs_ovopen = 0;
    return IfRes.Ok;
}

// 1 when overlay k descends from position p (an overlay is its own).
@trusted("refinement checker: test-only driver code") fn rs_desc(k: u64, p: u64) -> u64 {
    let x = k + 1;
    let it = 0;
    while x != 0 && it < RS_OV fuel 256 {
        if x == p {
            return 1;
        }
        x = rs_ov_par[x - 1];
        it = it + 1;
    }
    if p == 0 {
        return 1;
    }
    return 0;
}

@trusted("refinement checker: test-only driver code") fn rs_ovl_drop(d32: u64) -> u64 {
    if d32 == 0 {
        rs_abort();
        rs_ovopen = 0;
        return IfRes.Ok;
    }
    let k = rs_find(d32);
    if k == RS_OV || rs_inblk == 1 {
        return IfRes.Invalid;
    }
    let pos_gone = 0;
    if rs_pos != 0 && rs_desc(rs_pos - 1, k + 1) == 1 {
        pos_gone = 1;
    }
    let j = 0;
    while j < RS_OV fuel 256 {
        if j != k && rs_ov_live[j] == 1 && rs_desc(j, k + 1) == 1 {
            rs_ov_live[j] = 0;
        }
        j = j + 1;
    }
    rs_ov_live[k] = 0;
    if pos_gone == 1 {
        rs_pos = 0;
    }
    return IfRes.Ok;
}

@trusted("test reference: copies states") fn rs_ovl_commit(d32: u64) -> u64 {
    let k = rs_find(d32);
    if k == RS_OV || rs_inblk == 1 {
        return IfRes.Invalid;
    }
    // descendants of k move onto the head; every other overlay goes
    let j = 0;
    while j < RS_OV fuel 256 {
        if j != k && rs_ov_live[j] == 1 && rs_desc(j, k + 1) == 0 {
            rs_ov_live[j] = 2;
        }
        j = j + 1;
    }
    j = 0;
    while j < RS_OV fuel 256 {
        if rs_ov_live[j] == 2 {
            rs_ov_live[j] = 0;
        }
        if rs_ov_live[j] == 1 && rs_ov_par[j] == k + 1 {
            rs_ov_par[j] = 0;
        }
        j = j + 1;
    }
    rr_cp(rs_s(0), rs_s(2 + k), RS_SZ);
    rr_cp(bufaddr(rs_hdig), d32, 32);
    rs_hnum = rs_ov_num[k];
    rs_ov_live[k] = 0;
    rs_pos = 0;
    rs_ovopen = 0;
    return IfRes.Ok;
}

@trusted("refinement checker: test-only driver code") fn rs_ovl_has(d32: u64) -> u64 {
    if rs_find(d32) == RS_OV {
        return 0;
    }
    return 1;
}
