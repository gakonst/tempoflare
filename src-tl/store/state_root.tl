// State root from a full account listing (Ethereum's secure state trie:
// keccak(address) -> RLP[nonce, balance, storage_root, code_hash], each
// storage trie keccak(slot) -> RLP(minimal big-endian value), zero slots
// left out). Prefix sr_. Build after crypto/keccak.tl, crypto/keccak_f.tl,
// rlp.tl, store/mpt.tl.
//
//   sr_init()           once at startup (calls mpt_init)
//   sr_begin()          no allocation; exit 78 before sr_init
//   per account: sr_account(addr20, nonce, bal32, codehash32), optionally
//                sr_account_ext(cc32) (Tempo's TIP-1108 config commitment:
//                a fifth leaf item 0x00 || cc32 when cc32 is non-zero, as
//                alloy-trie's account extension), then sr_slot(slot32,
//                val32) for each of its storage slots
//   sr_root(out32)
// Byte arguments are arena addresses (big-endian 32-byte words). Accounts
// may come in any order; a later listing of the same address wins.

@deterministic;

var sr_ready: u64;
var sr_buf: [u8; 4096];
var sr_mark: u64;
var sr_smark: u64;
var sr_open: u64;
var sr_ext: u64;     // 1: the open account has a commitment (sr_buf + 128)

// Startup only (a second call is a no-op).
fn sr_init() -> u64 {
    mpt_init();
    sr_ready = 1;
    return 0;
}

fn sr_begin() -> u64 {
    if sr_ready == 0 {
        exit(78);
    }
    sr_open = 0;
    sr_mark = mpt_mark();
    return 0;
}

// The account being listed: addr at sr_buf, nonce word at +32, balance at
// +64, code hash at +96.
fn sr_close() -> u64 {
    if sr_open == 0 {
        return 0;
    }
    sr_open = 0;
    let b = bufaddr(sr_buf);
    let sroot = b + 512;
    mpt_root(sr_smark, sroot);
    mpt_truncate(sr_smark);
    // the payload in sr_buf[1024..1536)
    let pay = b + 1024;
    let o = 0;
    o = o + rlp_put_uint_be_s(pay, 512, o, b + 32, 32);
    o = o + rlp_put_uint_be_s(pay, 512, o, b + 64, 32);
    o = o + rlp_put_bytes_s(pay, 512, o, sroot, 32);
    o = o + rlp_put_bytes_s(pay, 512, o, b + 96, 32);
    // the four items take at most 33 + 33 + 33 + 33 bytes
    if o > 512 - 34 {
        exit(77);
    }
    if sr_ext == 1 {
        store8(pay + o, 0xa1);
        store8(pay + o + 1, 0);
        rlp_copy(pay + o + 2, b + 128, 32);
        o = o + 34;
    }
    let l = mpt_wrap_s(b + 2048, 512, 0, pay, o);
    if l > 512 {
        exit(77);
    }
    st_keccak256(b, 20, b + 1536);
    mpt_put(b + 1536, 32, b + 2048, l);
    return 0;
}

@span(addr20, 20, bal32, 32, codehash32, 32) fn sr_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: CodeHash) -> u64 {
    sr_close();
    let b = bufaddr(sr_buf);
    rlp_copy(b, addr20, 20);
    let i = 0;
    while i < 32 fuel 32 {
        store8(b + 32 + i, 0);
        i = i + 1;
    }
    rlp_wr_be_s(b, 64, 56, nonce, 8);
    rlp_copy(b + 64, bal32, 32);
    rlp_copy(b + 96, codehash32, 32);
    sr_ext = 0;
    sr_open = 1;
    sr_smark = mpt_mark();
    return 0;
}

// The open account's config commitment (zero: no extension).
@span(cc32, 32) fn sr_account_ext(cc32: u64) -> u64 {
    if sr_open == 0 {
        exit(77);
    }
    sr_ext = 0;
    let i = 0;
    while i < 32 fuel 32 {
        if load8(cc32 + i) != 0 {
            sr_ext = 1;
        }
        i = i + 1;
    }
    rlp_copy(bufaddr(sr_buf) + 128, cc32, 32);
    return 0;
}

@span(slot32, 32, val32, 32) fn sr_slot(slot32: u64, val32: u64) -> u64 {
    if sr_open == 0 {
        exit(77);
    }
    let b = bufaddr(sr_buf);
    let v = b + 2560;
    let w = rlp_put_uint_be_s(v, 512, 0, val32, 32);
    if w == 1 && load8(v) == 0x80 {
        // zero: the slot is absent (a delete, so a zero listed after a
        // nonzero value of the same slot clears it)
        w = 0;
    }
    if w > 512 {
        exit(77);
    }
    st_keccak256(slot32, 32, b + 3072);
    mpt_put(b + 3072, 32, v, w);
    return 0;
}

@span(out32, 32) fn sr_root(out32: u64) -> u64 {
    sr_close();
    mpt_root(sr_mark, out32);
    mpt_truncate(sr_mark);
    return 0;
}
