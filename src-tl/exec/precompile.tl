// tl-exec precompiles: pc_call(n, buf, off, len, gas) for the precompile
// at address n. Returns 0 on success, 1 on failure (all forwarded gas is
// consumed, no output), 2 when not implemented here yet (the caller sets
// evm_unsupported). Sets pc_gas (gas used) and pc_out / pc_out_len.
// Gas rules and input framing live here; the cryptography is the crypto
// lane's: 0x01 ecrecover (pc_bn.tl over crypto/ecrecover.tl), 0x02 sha256
// (pc_jit.tl / crypto/x86_jit.tl / crypto/sha256.tl), 0x03 crypto/
// ripemd160.tl, 0x04 identity, 0x05 modexp (pc_modexp.tl), 0x06-0x08
// crypto/bn254_precompile.tl, 0x09 crypto/blake2f.tl (b2f_jit from
// crypto/x86_jit.tl), 0x0a KZG (pc_kzg.tl), 0x0b-0x11 BLS12-381 (pc_bls.tl),
// 0x100 P256VERIFY (pc_p256.tl over crypto/p256.tl).

@deterministic;

const PC_OUT_CAP = 1048576;
const PC_OUT_W = PC_OUT_CAP / 8;
const PC_BLK_CAP = 256;
// An input is mapped memory, and mapped memory lies below 2^47.
const PC_LEN_MAX = 140737488355328;

var pc_gas: Gas;
@range(140737488355328) var pc_out: u64;
var pc_out_len: Len;
var pc_ready: u64;
var pc_fork: u64;
var pc_h: [u64; 8];
@range(140737488355328) var pc_blk: u64;

fn pc_init() -> u64 {
    if pc_ready == 1 {
        return 0;
    }
    pc_ready = 1;
    pc_out = rt_alloc(PC_OUT_CAP);
    pc_blk = rt_alloc(256);
    pc_memo_buf = rt_alloc(PC_MEMO_CAP + 8);
    return 0;
}

@span(return, PC_OUT_CAP) fn pc_outp() -> u64 {
    if pc_out == 0 { rt_fatal(SPAN_BAD); return 0; }
    return pc_out;
}

@span(return, PC_BLK_CAP) fn pc_blkp() -> u64 {
    if pc_blk == 0 { rt_fatal(SPAN_BAD); return 0; }
    return pc_blk;
}

@span(return, PC_MEMO_SZ) fn pc_memop() -> u64 {
    if pc_memo_buf == 0 { rt_fatal(SPAN_BAD); return 0; }
    return pc_memo_buf;
}

// Highest precompile address of the fork.
// Also records the fork for pc_call (callers ask pc_count(fork) before
// calling a precompile).
@total fn pc_count(fork: u64) -> u64 {
    pc_fork = fork;
    if fork >= FORK_PRAGUE {
        return 17;
    }
    return 10;
}

// 1 if address n (low word of an address with zero upper words) is a
// precompile in the fork: 1..pc_count(fork), plus 0x100 P256VERIFY from Osaka.
@total fn pc_is_precompile(n: u64, fork: u64) -> u64 {
    let c = pc_count(fork);
    if n >= 1 && n <= c {
        return 1;
    }
    return n == 256 && fork >= FORK_OSAKA;
}

@total fn pc_words(n: u64) -> u64 {
    let q = n / 32;
    if n % 32 != 0 {
        q = q + 1;
    }
    return q;
}

// The input's address: the caller's buffer buf at offset off, with len
// bytes mapped there (the span every precompile reads).
@span(buf, len, return, len) fn pc_inp(buf: u64, off: Off, len: Len) -> u64 {
    if off != 0 { rt_fatal(SPAN_BAD); return 0; }
    return buf;
}

// The byte i of the input, zero past its end.
@span(buf, len) fn pc_in(buf: u64, off: Off, len: Len, i: u64) -> u64 {
    if i < len {
        return span_ld8(pc_inp(buf, off, len), len, i);
    }
    return 0;
}

// The crypto lane's entry points (not checked yet), on the input span.
@total @span(p, len, out, 32) fn pc_x_sha256_to(p: u64, len: Len, out: u64) -> u64 {
    return sha256_to(p, len, out);
}

@halts("unreviewed") @span(p, len) fn pc_x_sha_blocks(p: u64, len: u64, n: u64) -> u64 {
    if n > len / 64 {
        rt_fatal(SPAN_BAD); return 0;
    }
    return pc_sha_blocks(p, n);
}

@total @span(p, len, out, 32) fn pc_x_ripemd160(p: u64, len: Len, out: u64) -> u64 {
    return ripemd160_precompile(p, len, out);
}

@total @span(p, len, out, 64) fn pc_x_bn254_add(p: u64, len: Len, out: u64) -> u64 {
    return bn254_add_precompile(p, len, out);
}

@total @span(p, len, out, 64) fn pc_x_bn254_mul(p: u64, len: Len, out: u64) -> u64 {
    return bn254_mul_precompile(p, len, out);
}

@total @span(p, len, out, 32) fn pc_x_bn254_pairing(p: u64, len: Len, out: u64) -> u64 {
    if len > 192000000 {
        return 0;
    }
    return bn254_pairing_precompile(p, len, out);
}

@total @span(p, len, out, 64) fn pc_x_blake2f(p: u64, len: Len, out: u64) -> u64 {
    return blake2f_precompile(p, len, out);
}

@trusted("precompile: pc_bls_gas for any input length, as before (its @pre bounds its cost walk, not its arithmetic)") fn pc_x_bls_gas(n: u64, len: Len) -> Gas {
    return pc_bls_gas(n, len);
}

// --- sha256 (pc_jit.tl: SHA-NI, else crypto/x86_jit.tl generated code, else crypto/sha256.tl) ---

// Fills the 64-byte block k of the padded message (big-endian bit length).
@span(buf, len) fn pc_pad_block(buf: u64, off: Off, len: Len, k: u64) -> u64 {
    if k > 288230376151711743 {
        rt_fatal(SPAN_BAD);     // k * 64 + 63 would overflow
        return 0;
    }
    let i = 0;
    while i < 64 fuel 64 {
        let p = k * 64 + i;
        let v = 0;
        if p == len {
            v = 0x80;
        }
        if p < len {
            v = pc_in(buf, off, len, p) & 255;
        }
        span_st8(pc_blkp(), PC_BLK_CAP, i, v & 255);     // v is a byte already
        i = i + 1;
    }
    return 0;
}

fn pc_put_len(k: u64, len: Len, nblocks: u64) -> u64 {
    if k >= nblocks {
        return 0;
    }
    if k + 1 == nblocks {
        if len > 2305843009213693951 {
            rt_fatal(SPAN_BAD);     // len * 8 would overflow
            return 0;
        }
        let bits = len * 8;
        let i = 0;
        while i < 8 fuel 8 {
            span_st8(pc_blkp(), PC_BLK_CAP, 63 - i, (bits >> (8 * i)) & 255);
            i = i + 1;
        }
    }
    return 0;
}

@span(buf, len, out, 32) fn pc_sha256(buf: u64, off: Off, len: Len, out: u64) -> u64 {
    if pc_jit_mode == 2 {
        return pc_x_sha256_to(pc_inp(buf, off, len), len, out);
    }
    if len > 2305843009213693951 {
        rt_fatal(SPAN_BAD);     // the bit length len * 8 would overflow
        return 0;
    }
    pc_h[0] = 1779033703;
    pc_h[1] = 3144134277;
    pc_h[2] = 1013904242;
    pc_h[3] = 2773480762;
    pc_h[4] = 1359893119;
    pc_h[5] = 2600822924;
    pc_h[6] = 528734635;
    pc_h[7] = 1541459225;
    let nblocks = (len + 9 + 63) / 64;
    let nf = len / 64;
    pc_x_sha_blocks(pc_inp(buf, off, len), len, nf);
    // nblocks - nf padded blocks: 1 or 2
    let np = (len % 64 + 72) / 64;
    let t = 0;
    while t < np fuel 2 {
        let k = nf + t;
        pc_pad_block(buf, off, len, k);
        pc_put_len(k, len, nblocks);
        pc_x_sha_blocks(pc_blkp(), PC_BLK_CAP, 1);
        t = t + 1;
    }
    // the digest's words are 32-bit: store8 kept their low byte, & 255 does
    let i = 0;
    while i < 8 fuel 8 {
        let h = pc_h[i];
        span_st8(out, 32, 4 * i, (h >> 24) & 255);
        span_st8(out, 32, 4 * i + 1, (h >> 16) & 255);
        span_st8(out, 32, 4 * i + 2, (h >> 8) & 255);
        span_st8(out, 32, 4 * i + 3, h & 255);
        i = i + 1;
    }
    return 0;
}

// --- one-entry memo for the hash precompiles (pure functions; a contract
// hashing the same buffer in a loop pays the hash once) ---

const PC_MEMO_CAP = 1048576;
const PC_MEMO_SZ = PC_MEMO_CAP + 8;     // pc_memo_buf's bytes
const PC_MEMO_W = PC_MEMO_CAP / 8;
@range(140737488355328) var pc_memo_buf: u64;
var pc_memo_n: u64;
var pc_memo_len: Len;
var pc_memo_out: [u64; 4];

// The n bytes at byte o of p, a span of len bytes, as a span of its own.
@span(p, len, return, n) fn pc_sub(p: u64, len: Len, o: u64, n: u64) -> u64 {
    if o > len || n > len - o { rt_fatal(SPAN_BAD); return 0; }
    return p + o;
}

// Word w of p, a span of len bytes (w < len / 8: the word lies inside it).
@trusted("w < len / 8, checked: bytes 8w .. 8w + 8 lie inside the len bytes at p; halts otherwise") @span(p, len) fn pc_wld(p: u64, len: Len, w: u64) -> u64 {
    if w >= len / 8 { rt_fatal(SPAN_BAD); return 0; }
    return span_ld64(p, len / 8, w);
}

// 1 and pc_out = the cached digest when (n, input) matches the last hash.
// p is the input (pc_inp), len bytes; a remembered input is at most
// PC_MEMO_CAP bytes, so a longer one never hits.
@span(p, len) fn pc_memo_hit(n: u64, p: u64, len: Len) -> u64 {
    if pc_memo_n != n || pc_memo_len != len || pc_memo_buf == 0 {
        return 0;
    }
    if len > PC_MEMO_CAP {
        return 0;
    }
    let nw = len / 8;
    let w = 0;
    while w < nw fuel PC_MEMO_W {
        if pc_wld(p, len, w) != span_ld64(pc_memop(), PC_MEMO_W, w) {
            return 0;
        }
        w = w + 1;
    }
    let q = 8 * nw;
    let r = len % 8;
    let t = 0;
    while t < r fuel 8 {
        let x = q + t;
        if x < len {
            if span_ld8(p, len, x) != span_ld8(pc_memop(), PC_MEMO_SZ, x) {
                return 0;
            }
        }
        t = t + 1;
    }
    let i = 0;
    while i < 4 fuel 4 {
        span_st64(pc_outp(), PC_OUT_W, i, pc_memo_out[i]);
        i = i + 1;
    }
    return 1;
}

@span(p, len) fn pc_memo_put(n: u64, p: u64, len: Len) -> u64 {
    if len > PC_MEMO_CAP {
        pc_memo_n = 0;
        return 0;
    }
    let nw = len / 8;
    let w = 0;
    while w < nw fuel PC_MEMO_W {
        span_st64(pc_memop(), PC_MEMO_W, w, pc_wld(p, len, w));
        w = w + 1;
    }
    let q = 8 * nw;
    let r = len % 8;
    let t = 0;
    while t < r fuel 8 {
        let x = q + t;
        if x < len {
            span_st8(pc_memop(), PC_MEMO_SZ, x, span_ld8(p, len, x) & 255);
        }
        t = t + 1;
    }
    let i = 0;
    while i < 4 fuel 4 {
        pc_memo_out[i] = span_ld64(pc_outp(), PC_OUT_W, i);
        i = i + 1;
    }
    pc_memo_n = n;
    pc_memo_len = len;
    return 0;
}

// --- dispatch ---

@span(buf, len) fn pc_call(n: u64, buf: u64, off: Off, len: Len, gas: Gas) -> u64 {
    pc_gas = 0;
    pc_out_len = 0;
    if len > PC_LEN_MAX {
        rt_fatal(SPAN_BAD);     // not mapped: inputs lie below 2^47
        return 0;
    }
    if n == 2 || n == 3 || n == 4 {
        let w: u64 = (len + 31) / 32;    // pc_words(len)
        let cost = 15 + 3 * w;
        if n == 2 {
            cost = 60 + 12 * w;
        }
        if n == 3 {
            cost = 600 + 120 * w;
        }
        if cost > gas {
            pc_gas = gas;
            return 1;
        }
        pc_gas = cost;
        if n == 4 {
            if len > PC_OUT_CAP {
                return 2;
            }
            pc_inp(buf, off, len);      // halts on off != 0, as before
            let i = 0;
            while i < len fuel PC_OUT_CAP {
                span_st8(pc_outp(), PC_OUT_CAP, i, span_ld8(pc_inp(buf, off, len), len, i) & 255);
                i = i + 1;
            }
            pc_out_len = len;
        } else if pc_memo_hit(n, pc_inp(buf, off, len), len) == 1 {
            pc_out_len = 32;
        } else {
            if n == 2 {
                pc_sha256(buf, off, len, pc_outp());
            } else {
                pc_x_ripemd160(pc_inp(buf, off, len), len, pc_outp());
            }
            pc_out_len = 32;
            pc_memo_put(n, pc_inp(buf, off, len), len);
        }
        return 0;
    }
    if n == 1 || n == 6 || n == 7 || n == 8 {
        let cost = 3000;
        if n == 6 {
            cost = 150;
        } else if n == 7 {
            cost = 6000;
        } else if n == 8 {
            cost = 45000 + 34000 * (len / 192);
        }
        if cost > gas || len > 192 * 100000 {
            pc_gas = gas;
            return 1;
        }
        pc_gas = cost;
        let st = 0;
        if n == 1 {
            st = pc_ecrecover(buf, off, len);
        } else {
            if n == 6 {
                pc_out_len = pc_x_bn254_add(pc_inp(buf, off, len), len, pc_outp());
            } else if n == 7 {
                pc_out_len = pc_x_bn254_mul(pc_inp(buf, off, len), len, pc_outp());
            } else {
                pc_out_len = pc_x_bn254_pairing(pc_inp(buf, off, len), len, pc_outp());
            }
            if pc_out_len == 0 {
                st = 1;
            }
        }
        if st != 0 {
            pc_gas = gas;
            pc_out_len = 0;
        }
        return st;
    }
    if n == 5 {
        let st = pc_modexp(buf, off, len, gas);
        if st == 1 {
            pc_out_len = 0;
        }
        return st;
    }
    if n == 10 {
        if gas < 50000 {
            pc_gas = gas;
            return 1;
        }
        pc_gas = 50000;
        let st = pc_kzg(buf, off, len);
        if st != 0 {
            pc_gas = gas;
            pc_out_len = 0;
        }
        return st;
    }
    if n >= 11 && n <= 17 {
        let cost = pc_x_bls_gas(n, len);
        if cost > gas {
            pc_gas = gas;
            return 1;
        }
        pc_gas = cost;
        let st = pc_bls(n, buf, off, len);
        if st == 1 {
            pc_gas = gas;
            pc_out_len = 0;
        }
        return st;
    }
    if n == 256 {
        if gas < 6900 {
            pc_gas = gas;
            return 1;
        }
        pc_gas = 6900;
        return pc_p256(buf, off, len);
    }
    if n == 9 {
        // EIP-152: gas = rounds (the BE u32 at in[0..4]), charged only for
        // well-formed input; crypto/blake2f.tl checks the length and flag.
        pc_inp(buf, off, len);      // halts on off != 0, as before
        let bad = 1;
        let rounds = 0;
        if len == 213 {
            rounds = (span_ld8(pc_inp(buf, off, len), len, 0) << 24) | (span_ld8(pc_inp(buf, off, len), len, 1) << 16) | (span_ld8(pc_inp(buf, off, len), len, 2) << 8) | span_ld8(pc_inp(buf, off, len), len, 3);
            if span_ld8(pc_inp(buf, off, len), len, 212) <= 1 && rounds <= gas {
                bad = 0;
            }
        }
        if bad == 1 {
            pc_gas = gas;
            return 1;
        }
        pc_gas = rounds;
        pc_out_len = pc_x_blake2f(pc_inp(buf, off, len), len, pc_outp());
        return 0;
    }
    return 2;
}
unitless pc_put_len "pads block k with the message's bit length; its result is always 0, not a length (its len parameter is a Len)";
unitless pc_x_sha_blocks.len "the span's byte length (pc_sha256 passes the const PC_BLK_CAP); kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
