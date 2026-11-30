// tl-exec differential: random cases in the line protocol (dump.tl).
//   diffgen SEED COUNT FORK [fee]    (SEED decimal)
// fee (Tempo forks): Tempo-scale fees (base fee 1e10, prices up to 2e10)
// and a pathUSD balance for the sender (dump.tl dp_put_fee_bal: usually
// 1e18, one case in ten a random amount under 30000 units).
// Each case: a sender, 2..5 contracts at 0x1000.. with random bytecode and
// slots, a random transaction and a fixed block.
// Code fragments: calls into each other, SSTORE/SLOAD, TSTORE/TLOAD, LOG,
// SELFDESTRUCT, random opcodes and bytes, plus edge fragments whose effects
// land in storage: precompile calls (0x01..0x11, 0x100) with structured
// inputs at the edges (modexp lengths, curve points and scalars at and past
// the field moduli, blake2f rounds and flags, EIP-2537 lengths), memory
// offsets and sizes near and past the limits (huge offset with size 0
// included), word ops on edge operands, self-recursion, CREATE/CREATE2 of
// fixed initcodes (empty, SELFDESTRUCT, 0xEF code, code at and past the size
// limit, revert after SSTORE, call back into the creator), CREATE2 twice
// with one salt, BLOBHASH/BLOBBASEFEE.
// Transactions: legacy / 2930 / 1559, blob (type 3, Cancun forks) and
// EIP-7702 (type 4) with tuples signed by keys 1..4 (chain 0, 1 or wrong,
// nonce right or off, delegation to contracts, precompiles, other
// authorities or zero, flipped parity, high s); authorities and the sender
// with pre-state (absent, nonce, delegation or real code; the sender may be
// an authority); call or create, with a pre-existing account at the CREATE
// address sometimes (nonce, code, storage only, balance only); gas at the
// intrinsic / EIP-7623 floor edge, the Osaka cap 2^24 and the block limit;
// sometimes a wrong nonce or too little balance.
var dg_s: u64;
var dg_fork: [u8; 64];
var dg_fl: u64;
var dg_feem: u64;   // 1: Tempo fee mode
var dg_ops: [u8; 192] = "0102030405060708090a0b101112131415161718191a1b1c1d20303132333435363738393a3b3c3d3e3f404142434445464748494a505152535455565758595a5b5c5d5e5f8081829091a0a1a2f0f1f2f3f4f5fafdfeff001e0b1415";   // opcodes as hex pairs
const DG_NOPS = 92;
// Edge words (64 hex digits each): secp256k1 n, bn254 p, bn254 n, 2^256-1,
// 2^255, secp256k1 p, P-256 n, P-256 p, secp256k1 G.x, G.y, P-256 G.x,
// G.y, 2^255-1, bn254 p-1, secp256k1 n/2 (+1 is the first high s).
var dg_hx: [u8; 960] = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036414130644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd4730644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8000000000000000000000000000000000000000000000000000000000000000fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551ffffffff00000001000000000000000000000000ffffffffffffffffffffffff79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b86b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f57fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd467fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0";
const DG_NHX = 15;
// Addresses of private keys 1..4 (EIP-7702 authorities).
var dg_au: [u8; 160] = "7e5f4552091a69125d5dfcb7b8c2659029395bdf2b5ad5c4795c026514f8317c7a215e218dccd6cf6813eb9362372eef6200f3b1dbc3f819671cba691eff47bc3a10a45d4b230b5d10e37751fe6aa718";
// An address argument >= DG_AUTH is authority (v - DG_AUTH), 1..4.
const DG_AUTH = 1099511627776;
// Tempo system addresses (fee mode; tests/evm/genesis/tempo_fee.txt):
// pathUSD, fee manager, TIP-403 registry, DEX, nonce manager, and an
// uninitialized TIP-20 (0x20c0..05). An address argument >= DG_SYS is
// entry (v - DG_SYS) here.
var dg_sys: [u8; 240] = "20c0000000000000000000000000000000000000feec000000000000000000000000000000000000403c000000000000000000000000000000000000dec00000000000000000000000000000000000004e4f4e434500000000000000000000000000000020c0000000000000000000000000000000000005";
const DG_SYS = 2199023255552;
// Initcodes (CREATE fragments), hex, each after a '.': none, return empty,
// ADDRESS SELFDESTRUCT, SELFDESTRUCT to 0xdead, deploy 0xef, deploy 24576
// and 24577 zero bytes, SSTORE then revert, SSTORE then a 1-byte code,
// call back into the creator then return, INVALID, return 32 bytes.
var dg_ic: [u8; 256] = "..60006000f3.30ff.61deadff.60ef60005360016000f3.6160006000f3.6160016000f3.600160005560006000fd.600160005560016000f3.5f5f5f5f5f335af15060006000f3.fe.60206000f3.";
const DG_NIC = 12;
// Precompile addresses drawn by pc fragments.
var dg_pcs: [u8; 20] = "0102030405060708090a";
// Word-op opcodes for edge operands (3-operand ones: 08 09).
var dg_wops: [u8; 48] = "0102030405060708090a0b10111213141a1b1c1d1e";
const DG_NWOPS = 21;
// Tx data capture (gas edges need the bytes).
const DG_CAPN = 65536;
var dg_cap: u64;
@capacity(DG_CAPN, drop) var dg_cn: u64;   // dg_byte sheds bytes past DG_CAPN
var dg_cb: [u8; DG_CAPN];
var dg_nc: u64;          // contracts in this case
var dg_aun: [u64; 8];    // authority k: 0 absent, else 1 + nonce
var dg_auc: [u64; 8];    // authority k has real (non-delegation) code
var dg_kb: u64;          // keccak / signing scratch (arena, DG_KB bytes)
var dg_kd: u64;          // 32 bytes
var dg_key: u64;         // 32 bytes
var dg_sig: u64;         // 72 bytes
var dg_ca: [u8; 20];     // a computed CREATE address
const DG_KB = 256;

// The scratch buffers as spans: each is 0 or its rt_alloc in main (its only assignment).
@span(return, DG_KB) fn dg_kbp() -> u64 {
    if dg_kb == 0 { rt_fatal(SPAN_BAD); return 0; }
    return dg_kb;
}
@span(return, 32) fn dg_kdp() -> u64 {
    if dg_kd == 0 { rt_fatal(SPAN_BAD); return 0; }
    return dg_kd;
}
@span(return, 32) fn dg_keyp() -> u64 {
    if dg_key == 0 { rt_fatal(SPAN_BAD); return 0; }
    return dg_key;
}
@span(return, 72) fn dg_sigp() -> u64 {
    if dg_sig == 0 { rt_fatal(SPAN_BAD); return 0; }
    return dg_sig;
}

// Byte i of arena buffer b of cap bytes (0 past it), and a byte store that
// sheds what falls outside it: span.tl's accessors behind the bound.
@span(b, cap) fn dg_ld(b: u64, cap: u64, i: u64) -> u64 {
    if i < cap {
        return span_ld8(b, cap, i);
    }
    return 0;
}

@span(b, cap) fn dg_st(b: u64, cap: u64, i: u64, v: u64) -> u64 {
    if i < cap && v <= 255 {
        span_st8(b, cap, i, v);
    }
    return 0;
}

fn dg_kld(i: u64) -> u64 {
    return dg_ld(dg_kbp(), DG_KB, i);
}

fn dg_kst(i: u64, v: u64) -> u64 {
    return dg_st(dg_kbp(), DG_KB, i, v);
}

@trusted("secp256k1_sign.tl's sign_hash, not checked yet: signs the 32-byte hash h with the 32-byte key k into the 65-byte sig") fn dg_sign_hash(h: u64, k: u64, sig: u64) -> u64 { return sign_hash(h, k, sig); }

@total fn dg_next() -> u64 {
    let x = dg_s;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    dg_s = x;
    return wmul(x, 0x2545F4914F6CDD1D) >> 11;
}

// A draw below n. Callers that index a table with one reduce it again
// (% the table's entries), which changes nothing but shows the bound.
fn dg_r(n: u64) -> u64 {
    let x = dg_next();
    if n == 0 {
        return 0;
    }
    return x % n;
}

fn dg_byte(b: u64) -> u64 {
    if dg_cap == 1 {
        if dg_cn < DG_CAPN {
            dg_cb[dg_cn] = b & 255;
            dg_cn = dg_cn + 1;
        }
        return 0;
    }
    put_hex_digit((b >> 4) & 15);
    put_hex_digit(b & 15);
    return 0;
}

fn dg_push1(v: u64) -> u64 {
    dg_byte(0x60);
    dg_byte(v & 255);
    return 3;
}

fn dg_push2(v: u64) -> u64 {
    dg_byte(0x61);
    dg_byte((v >> 8) & 255);
    dg_byte(v & 255);
    return 3;
}

// The shortest PUSHn of v (PUSH1 for 0).
fn dg_pushv(v: u64) -> u64 {
    let n = 1;
    while n < 8 && (v >> (8 * n)) != 0 fuel 8 {
        n = n + 1;
    }
    dg_byte(0x5f + n);
    let k = 0;
    while k < n && k < 8 fuel 8 {
        k = k + 1;
        dg_byte((v >> (8 * (wsub(n, k) & 7))) & 255);
    }
    return 2;
}

// PUSH32 of edge word i (dg_hx).
fn dg_push_hx(i: u64) -> u64 {
    dg_byte(0x7f);
    let b = 64 * (i % DG_NHX);
    let k = 0;
    while k < 32 fuel 32 {
        dg_byte(dp_hexv(dg_hx[b + 2 * k]) * 16 + dp_hexv(dg_hx[b + 2 * k + 1]));
        k = k + 1;
    }
    return 33;
}

// PUSH32 of a random word.
fn dg_push_rand() -> u64 {
    dg_byte(0x7f);
    let k = 0;
    while k < 32 fuel 32 {
        dg_byte(dg_r(256));
        k = k + 1;
    }
    return 33;
}

// An edge stack value: tiny, a field modulus or 2^n edge, a random u64 or
// a random word.
fn dg_push_edge() -> u64 {
    let k = dg_r(12);
    if k < 3 {
        let t = dg_r(8);
        if t == 0 {
            return dg_pushv(0);
        }
        if t == 1 {
            return dg_pushv(1);
        }
        if t == 2 {
            return dg_pushv(31);
        }
        if t == 3 {
            return dg_pushv(32);
        }
        if t == 4 {
            return dg_pushv(255);
        }
        if t == 5 {
            return dg_pushv(256);
        }
        if t == 6 {
            return dg_pushv(2);
        }
        return dg_pushv(30);
    }
    if k < 8 {
        return dg_push_hx(dg_r(DG_NHX));
    }
    if k == 8 {
        return dg_pushv(dg_next());
    }
    if k == 9 {
        return dg_pushv(0xffffffffffffffff);
    }
    if k == 10 {
        return dg_pushv(0x7fffffffffffffff);
    }
    return dg_push_rand();
}

// A memory offset or size at the edges: small, 2^16, 2^32 - 1, 2^32,
// 2^64 - 1, 2^256 - 1.
fn dg_push_memv(small: u64) -> u64 {
    let k = dg_r(12);
    if k < small {
        let t = dg_r(5);
        if t == 0 {
            return dg_pushv(0);
        }
        if t == 1 {
            return dg_pushv(1);
        }
        if t == 2 {
            return dg_pushv(32);
        }
        if t == 3 {
            return dg_pushv(33);
        }
        return dg_pushv(dg_r(1024));
    }
    let t = dg_r(8);
    if t == 0 {
        return dg_pushv(0xffff);
    }
    if t == 1 {
        return dg_pushv(0x10000);
    }
    if t == 2 {
        return dg_pushv(0xffffffff);
    }
    if t == 3 {
        return dg_pushv(0x100000000);
    }
    if t == 4 {
        return dg_pushv(0xffffffffffffffff);
    }
    if t == 5 {
        return dg_push_hx(3);
    }
    if t == 6 {
        return dg_pushv(0x1ffffe0);
    }
    return dg_pushv(0x3ffff);
}

// PUSH of an address argument (DG_AUTH + k: authority k as PUSH20).
fn dg_push_addr(v: u64) -> u64 {
    if v >= DG_SYS {
        let k = (v - DG_SYS) % 6;
        dg_byte(0x73);
        let i = 0;
        while i < 20 fuel 20 {
            dg_byte(dp_hexv(dg_sys[40 * k + 2 * i]) * 16 + dp_hexv(dg_sys[40 * k + 2 * i + 1]));
            i = i + 1;
        }
        return 21;
    }
    if v >= DG_AUTH {
        let k = wsub(v, DG_AUTH + 1) % 4;
        dg_byte(0x73);
        let i = 0;
        while i < 20 fuel 20 {
            dg_byte(dp_hexv(dg_au[40 * k + 2 * i]) * 16 + dp_hexv(dg_au[40 * k + 2 * i + 1]));
            i = i + 1;
        }
        return 21;
    }
    return dg_pushv(v);
}

// A call target: a contract, a precompile, an authority or nothing there.
fn dg_target(nc: u64) -> u64 {
    let k = dg_r(16);
    if k < 11 {
        return 0x1000 + dg_r(nc + 1);
    }
    if k < 13 {
        return DG_AUTH + 1 + dg_r(4);
    }
    if k == 13 {
        return 1 + dg_r(0x11);
    }
    if k == 14 {
        return 0x100;
    }
    return 0xdead;
}

// SSTORE of the top of stack into slot s.
fn dg_keep(s: u64) -> u64 {
    dg_push1(s);
    dg_byte(0x55);
    return 3;
}

// MSTORE of an edge word (structured) at memory offset off.
fn dg_mw_hx(off: Off, i: u64) -> u64 {
    dg_push_hx(i);
    dg_push2(off);
    dg_byte(0x52);
    return 37;
}

fn dg_mw_v(off: Off, v: u64) -> u64 {
    dg_pushv(v);
    dg_push2(off);
    dg_byte(0x52);
    return 12;
}

fn dg_mw_edge(off: Off) -> u64 {
    dg_push_edge();
    dg_push2(off);
    dg_byte(0x52);
    return 37;
}

fn dg_mw_rand(off: Off) -> u64 {
    dg_push_rand();
    dg_push2(off);
    dg_byte(0x52);
    return 37;
}

// A curve coordinate or scalar for bn254: 0, 1, 2, 3, p, p - 1, n, 2^256-1,
// random.
fn dg_mw_bn(off: Off) -> u64 {
    let k = dg_r(10);
    if k < 4 {
        return dg_mw_v(off, k);
    }
    if k == 4 {
        return dg_mw_hx(off, 1);
    }
    if k == 5 {
        return dg_mw_hx(off, 13);
    }
    if k == 6 {
        return dg_mw_hx(off, 2);
    }
    if k == 7 {
        return dg_mw_hx(off, 3);
    }
    if k == 8 {
        return dg_mw_v(off, dg_next());
    }
    return dg_mw_rand(off);
}

// A modexp length: mostly small, sometimes past EIP-7823's 1024 or huge.
fn dg_mw_modlen(off: Off) -> u64 {
    let k = dg_r(16);
    if k < 9 {
        return dg_mw_v(off, dg_r(5) * 8 + dg_r(2));
    }
    if k == 9 {
        return dg_mw_v(off, 32);
    }
    if k == 10 {
        return dg_mw_v(off, 64 + dg_r(2));
    }
    if k == 11 {
        return dg_mw_v(off, 1024 + dg_r(2));
    }
    if k == 12 {
        return dg_mw_v(off, 0xffffffff);
    }
    if k == 13 {
        return dg_mw_v(off, 0xffffffffffffffff);
    }
    if k == 14 {
        return dg_mw_hx(off, 3);
    }
    return dg_mw_v(off, 0);
}

// A precompile call with structured input at memory 0; success, return
// data size and keccak of the return data land in slots 0x60.. .
fn dg_pc_frag() -> u64 {
    let k = dg_r(24);
    let a = 0;
    if k < 10 {
        a = k + 1;
    } else if k < 17 {
        a = k + 1;           // 0x0b..0x11
    } else if k < 20 {
        a = 1 + dg_r(10);
    } else if k < 22 {
        a = 0x100;
    } else if k == 22 {
        a = 0x12;
    } else {
        a = 5;
    }
    let n = 0;               // input length
    if a == 1 {
        dg_mw_rand(0);
        if dg_r(2) == 0 {
            dg_mw_v(32, 27 + dg_r(2));
        } else {
            dg_mw_edge(32);
        }
        if dg_r(2) == 0 {
            dg_mw_hx(64, 8);
        } else {
            dg_mw_edge(64);
        }
        if dg_r(3) == 0 {
            dg_mw_hx(96, 14);
        } else {
            dg_mw_edge(96);
        }
        n = 128;
    } else if a == 5 {
        dg_mw_modlen(0);
        dg_mw_modlen(32);
        dg_mw_modlen(64);
        let w = dg_r(4);
        let k = 0;
        while k < w && k < 4 fuel 4 {
            k = k + 1;
            dg_mw_edge(96 + 32 * (wsub(w, k) & 3));
        }
        n = 96 + dg_r(130);
    } else if a == 6 {
        dg_mw_bn(0);
        dg_mw_bn(32);
        dg_mw_bn(64);
        dg_mw_bn(96);
        n = 128;
    } else if a == 7 {
        dg_mw_bn(0);
        dg_mw_bn(32);
        dg_mw_bn(64);
        n = 96;
    } else if a == 8 {
        let p = dg_r(3);
        let w = 0;
        while w < 6 * p && w < 12 fuel 12 {
            if dg_r(3) == 0 {
                dg_mw_bn(32 * w);
            }
            w = w + 1;
        }
        n = 192 * p;
    } else if a == 9 {
        // rounds (4 bytes) at 0, h m t at 4..212, f at 212
        let rr = dg_r(6);
        let rounds = 0;
        if rr == 1 {
            rounds = 1;
        } else if rr == 2 {
            rounds = 12;
        } else if rr == 3 {
            rounds = 0xffff;
        } else if rr == 4 {
            rounds = 0xffffffff;
        } else if rr == 5 {
            rounds = dg_r(64);
        }
        let w = 1;
        while w < 7 fuel 8 {
            if dg_r(2) == 0 {
                dg_mw_rand(32 * w);
            }
            w = w + 1;
        }
        dg_pushv(rounds);
        dg_push1(224);
        dg_byte(0x1b);
        dg_push1(0);
        dg_byte(0x52);
        dg_push1(dg_r(3));
        dg_push1(212);
        dg_byte(0x53);
        n = 213;
    } else if a >= 0x0b && a <= 0x11 {
        // EIP-2537: mostly zero (infinity) points, a stray word sometimes
        let unit = 256;
        if a == 0x0c {
            unit = 160;
        } else if a == 0x0d {
            unit = 512;
        } else if a == 0x0e {
            unit = 288;
        } else if a == 0x0f {
            unit = 384;
        } else if a == 0x10 {
            unit = 64;
        } else if a == 0x11 {
            unit = 128;
        }
        let cnt = 1;
        if a == 0x0c || a == 0x0e || a == 0x0f {
            cnt = dg_r(3);
        }
        n = wmul(unit, cnt);
        if dg_r(2) == 0 && n > 0 {
            let off = 32 * dg_r(n / 32);
            if dg_r(2) == 0 {
                dg_mw_v(off, 1 + dg_r(3));
            } else {
                dg_mw_edge(off);
            }
        }
    } else if a == 0x100 {
        dg_mw_rand(0);
        let w = 1;
        while w < 5 fuel 5 {
            let t = dg_r(8);
            if t < 2 {
                dg_mw_hx(32 * w, 10 + (w & 1));
            } else if t == 2 {
                dg_mw_hx(32 * w, 6);
            } else if t == 3 {
                dg_mw_hx(32 * w, 7);
            } else if t == 4 {
                dg_mw_v(32 * w, dg_r(2));
            } else {
                dg_mw_rand(32 * w);
            }
            w = w + 1;
        }
        n = 160;
    } else {
        let w = dg_r(4);
        let k = 0;
        while k < w && k < 4 fuel 4 {
            k = k + 1;
            dg_mw_rand(32 * (wsub(w, k) & 3));
        }
        n = dg_r(100);
    }
    // length edits: one short, one long, zero
    let le = dg_r(10);
    if le == 0 && n > 0 {
        n = n - 1;
    } else if le == 1 {
        n = wadd(n, 1);
    } else if le == 2 {
        n = 0;
    }
    // retLen retOff argLen argOff [value] addr gas CALL*
    dg_push1(0);
    dg_push1(0);
    dg_pushv(n);
    dg_push1(0);
    let op = dg_r(8);
    if op < 2 || op == 3 {
        dg_push1(dg_r(4) / 3);
    }
    dg_pushv(a);
    let g = dg_r(4);
    if g == 0 {
        dg_pushv(dg_r(5000));
    } else {
        dg_byte(0x5a);
    }
    if op < 2 {
        dg_byte(0xf1);
    } else if op == 2 {
        dg_byte(0xf4);
    } else if op == 3 {
        dg_byte(0xf2);
    } else {
        dg_byte(0xfa);
    }
    dg_keep(0x60 + dg_r(4));
    dg_byte(0x3d);
    dg_keep(0x64);
    // RETURNDATACOPY all to 0x4000, keccak it
    dg_byte(0x3d);
    dg_push1(0);
    dg_push2(0x4000);
    dg_byte(0x3e);
    dg_byte(0x3d);
    dg_push2(0x4000);
    dg_byte(0x20);
    dg_keep(0x65 + dg_r(2));
    return 120;
}

// One memory op at edge offsets and sizes, then MSIZE into slot 0x52.
fn dg_mem_frag(nc: u64) -> u64 {
    let op = dg_r(11);
    if op == 0 {
        dg_push_edge();
        dg_push_memv(6);
        dg_byte(wadd(0x52, dg_r(2)));     // MSTORE / MSTORE8
    } else if op == 1 {
        dg_push_memv(6);
        dg_byte(0x51);
        dg_keep(0x53);
    } else if op == 2 || op == 3 || op == 4 {
        dg_push_memv(8);             // size
        dg_push_memv(6);             // source offset
        dg_push_memv(6);             // dest
        if op == 2 {
            dg_byte(0x37);
        } else if op == 3 {
            dg_byte(0x39);
        } else {
            dg_byte(0x3e);
        }
    } else if op == 5 {
        dg_push_memv(8);
        dg_push_memv(6);
        dg_push_memv(6);
        dg_byte(0x5e);               // MCOPY
    } else if op == 6 {
        dg_push_memv(8);
        dg_push_memv(6);
        dg_byte(0x20);
        dg_keep(0x54);
    } else if op == 7 {
        dg_push_memv(8);
        dg_push_memv(6);
        dg_byte(0xa0);
    } else if op == 8 {
        dg_push_memv(8);
        dg_push_memv(6);
        dg_push_memv(6);
        dg_push_addr(dg_target(nc));
        dg_byte(0x3c);
    } else {
        // a call whose argument / return regions are empty at huge offsets
        // (no expansion) or sized at edges
        dg_push_memv(10);
        dg_push_memv(4);
        dg_push_memv(10);
        dg_push_memv(4);
        dg_push1(0);
        dg_push_addr(dg_target(nc));
        dg_byte(0x5a);
        dg_byte(0xf1);
        dg_keep(0x55);
    }
    dg_byte(0x59);
    dg_keep(0x52);
    return 40;
}

// A word op on edge operands, result into slot 0x58.. .
fn dg_word_frag() -> u64 {
    let o = dg_r(DG_NWOPS) % DG_NWOPS;
    let op = dp_hexv(dg_wops[2 * o]) * 16 + dp_hexv(dg_wops[2 * o + 1]);
    if op == 0x08 || op == 0x09 {
        dg_push_edge();
    }
    dg_push_edge();
    dg_push_edge();
    dg_byte(op);
    dg_keep(0x58 + dg_r(8));
    return 60;
}

// Self-recursion with a transient depth counter; the depth seen lands in
// slot 0x3e.
fn dg_depth_frag() -> u64 {
    dg_push1(1);
    dg_push1(0);
    dg_byte(0x5c);
    dg_byte(0x01);
    dg_byte(0x80);
    dg_push1(0);
    dg_byte(0x5d);
    dg_keep(0x3e);
    dg_push1(0);
    dg_push1(0);
    dg_push1(0);
    dg_push1(0);
    dg_push1(0);
    dg_byte(0x30);
    dg_byte(0x5a);
    dg_byte(0xf1);
    dg_keep(0x3f);
    return 30;
}

// CREATE / CREATE2 of initcode i (dg_ic), sometimes CREATE2 twice with one
// salt; results land in slots 0x70.. .
fn dg_create_frag() -> u64 {
    let i = dg_r(DG_NIC);
    // p: just past the '.' that opens initcode i, q: the '.' that ends it
    let p = 0;
    let c = 0;
    while p < 256 && c <= i fuel 256 {
        if dg_ic[p] == '.' {
            c = c + 1;
        }
        p = p + 1;
    }
    let q = p;
    while q < 256 && dg_ic[q] != '.' fuel 256 {
        q = q + 1;
    }
    let n = wsub(q, p) / 2;
    // PUSH32 of the initcode left-aligned, MSTORE at 0
    if n > 0 {
        dg_byte(0x7f);
        let k = 0;
        while k < 32 fuel 32 {
            let x = p + 2 * k;
            if k < n && x < 255 {
                dg_byte(dp_hexv(dg_ic[x]) * 16 + dp_hexv(dg_ic[x + 1]));
            } else {
                dg_byte(0);
            }
            k = k + 1;
        }
        dg_push1(0);
        dg_byte(0x52);
    }
    let two = dg_r(2);
    let salt = dg_r(3);
    let reps = 1 + dg_r(2);
    let value = dg_r(4) / 3;
    let r = 0;
    while r < reps && r < 2 fuel 2 {
        if two == 1 {
            dg_pushv(salt);
        }
        dg_pushv(n);
        dg_push1(0);
        dg_pushv(value);
        if two == 1 {
            dg_byte(0xf5);
        } else {
            dg_byte(0xf0);
        }
        dg_keep(0x70 + 2 * dg_r(4) + r);
        r = r + 1;
    }
    dg_byte(0x3d);
    dg_keep(0x78);
    return 60;
}

// A TIP-20 call (fee mode only): a selector of pathUSD's interface (or a
// random one) with address and amount arguments at the edges, sent by
// CALL / STATICCALL / DELEGATECALL / CALLCODE to pathUSD, an uninitialized
// TIP-20 or another system precompile, sometimes with a short or long
// calldata; success, return data size, its keccak and first word land in
// slots 0x68.. .
fn dg_tip20_frag(nc: u64) -> u64 {
    let s = dg_r(11);
    let sel = 0xa9059cbb;            // transfer(to, amount)
    let na = 2;
    if s == 1 {
        sel = 0x095ea7b3;            // approve(spender, amount)
    } else if s == 2 {
        sel = 0x23b872dd;            // transferFrom(from, to, amount)
        na = 3;
    } else if s == 3 {
        sel = 0x70a08231;            // balanceOf(owner)
        na = 1;
    } else if s == 4 {
        sel = 0xdd62ed3e;            // allowance(owner, spender)
    } else if s == 5 {
        sel = 0x18160ddd;            // totalSupply()
        na = 0;
    } else if s == 6 {
        sel = 0x95777d59;            // transferWithMemo(to, amount, memo)
        na = 3;
    } else if s == 7 {
        sel = 0x313ce567;            // decimals()
        na = 0;
    } else if s == 8 {
        sel = dg_r(4294967296);
    } else if s == 9 {
        sel = 0x06fdde03;            // name()
        na = 0;
    }
    dg_byte(0x63);
    dg_byte((sel >> 24) & 255);
    dg_byte((sel >> 16) & 255);
    dg_byte((sel >> 8) & 255);
    dg_byte(sel & 255);
    dg_push1(0xe0);
    dg_byte(0x1b);
    dg_push2(0x200);
    dg_byte(0x52);
    let j = 0;
    while j < na && j < 3 fuel 3 {
        // amount: the second argument of transfer/approve/allowance-less
        // calls, the third of transferFrom; memo: the third of
        // transferWithMemo; everything else an address
        let amt = (j == 1 && (s == 0 || s == 1 || s == 6 || s == 8)) || (j == 2 && s == 2);
        if amt {
            let a = dg_r(8);
            if a == 0 {
                dg_push1(0);
            } else if a == 1 {
                dg_push1(1);
            } else if a == 2 {
                dg_pushv(dg_r(30000));
            } else if a == 3 {
                dg_pushv(1000000000000000000);
            } else if a == 4 {
                dg_push_hx(3);       // 2^256 - 1
            } else if a == 5 {
                dg_pushv(1000000000000000001);
            } else {
                dg_push_edge();
            }
        } else if j == 2 && s == 6 {
            dg_push_rand();
        } else {
            let t = dg_r(9);
            if t == 0 {
                dg_byte(0x30);       // ADDRESS
            } else if t == 1 {
                dg_byte(0x33);       // CALLER
            } else if t == 2 {
                dg_byte(0x32);       // ORIGIN
            } else if t == 3 {
                dg_push1(0);
            } else if t == 4 {
                dg_push_addr(DG_SYS + dg_r(3));
            } else if t == 5 {
                dg_push_addr(DG_AUTH + 1 + dg_r(4));
            } else {
                dg_push2(0x1000 + dg_r(nc + 1));
            }
        }
        dg_push2(0x204 + 32 * j);
        dg_byte(0x52);
        j = j + 1;
    }
    let n = 4 + 32 * (na % 4);
    let le = dg_r(12);
    if le == 0 {
        n = n - 1;
    } else if le == 1 {
        n = n + 1;
    } else if le == 2 {
        n = dg_r(4);
    }
    // retLen retOff argLen argOff [value] addr gas CALL*
    dg_push1(0x40);
    dg_push2(0x300);
    dg_pushv(n);
    dg_push2(0x200);
    let op = dg_r(20);
    if op < 16 || op == 19 {
        if dg_r(8) == 0 {
            dg_push1(1);
        } else {
            dg_push1(0);
        }
    }
    let tg = dg_r(20);
    if tg < 15 {
        dg_push_addr(DG_SYS);
    } else if tg == 15 {
        dg_push_addr(DG_SYS + 5);
    } else {
        dg_push_addr(DG_SYS + 1 + dg_r(3));
    }
    if dg_r(6) == 0 {
        dg_pushv(5000 + dg_r(60000));
    } else {
        dg_byte(0x5a);
    }
    if op < 16 {
        dg_byte(0xf1);
    } else if op == 16 || op == 17 {
        dg_byte(0xfa);
    } else if op == 18 {
        dg_byte(0xf4);
    } else {
        dg_byte(0xf2);
    }
    dg_keep(0x68 + dg_r(2));
    dg_byte(0x3d);
    dg_keep(0x6a);
    dg_byte(0x3d);
    dg_push1(0);
    dg_push2(0x4000);
    dg_byte(0x3e);
    dg_byte(0x3d);
    dg_push2(0x4000);
    dg_byte(0x20);
    dg_keep(0x6b);
    dg_push2(0x300);
    dg_byte(0x51);
    dg_keep(0x6c);
    return 200;
}

// One random code fragment; nc contracts for call targets. Returns bytes
// written.
fn dg_frag(nc: u64) -> u64 {
    let k = dg_r(34);
    if k < 3 {
        // call template: retLen retOff argLen argOff [value] addr gas CALL*
        dg_push1(dg_r(2) * 32);
        dg_push1(0);
        dg_push1(dg_small());
        dg_push1(0);
        let op = dg_r(4);
        if op == 0 || op == 1 {
            dg_push1(dg_r(3));
        }
        if dg_r(4) == 0 {
            dg_push_addr(dg_target(nc));
        } else {
            dg_push2(0x1000 + dg_r(nc + 1));
        }
        if dg_r(3) == 0 {
            dg_push2(dg_r(30000));
        } else {
            dg_byte(0x5a);
        }
        if op == 0 {
            dg_byte(0xf1);
        } else if op == 1 {
            dg_byte(0xf2);
        } else if op == 2 {
            dg_byte(0xf4);
        } else {
            dg_byte(0xfa);
        }
        return 20;
    }
    if k < 6 {
        // SSTORE / TSTORE
        dg_push1(dg_small());
        dg_push1(dg_r(4));
        if dg_r(4) == 0 {
            dg_byte(0x5d);
        } else {
            dg_byte(0x55);
        }
        return 5;
    }
    if k < 8 {
        // SLOAD / TLOAD then store the result in slot k+8
        dg_push1(dg_r(4));
        if dg_r(4) == 0 {
            dg_byte(0x5c);
        } else {
            dg_byte(0x54);
        }
        dg_push1(8 + dg_r(4));
        dg_byte(0x55);
        return 6;
    }
    if k == 8 {
        // LOGn
        let n = dg_r(3);
        let t = 0;
        while t < n && t < 4 fuel 4 {
            dg_push1(dg_r(256));
            t = t + 1;
        }
        dg_push1(dg_small());
        dg_push1(dg_small());
        dg_byte(0xa0 + n);
        return 10;
    }
    if k == 9 {
        // CREATE / CREATE2 of a short initcode in memory
        dg_push1(0x60 + dg_r(2) * 0x9d);   // 0x60 or 0xfd
        dg_push1(0);
        dg_byte(0x53);
        if dg_r(2) == 0 {
            dg_push1(dg_r(4));
            dg_push1(dg_r(3));
            dg_push1(0);
            dg_push1(dg_r(2));
            dg_byte(0xf5);
        } else {
            dg_push1(dg_r(3));
            dg_push1(0);
            dg_push1(dg_r(2));
            dg_byte(0xf0);
        }
        dg_push1(16 + dg_r(4));
        dg_byte(0x55);
        return 20;
    }
    if k == 10 && dg_r(4) == 0 {
        let t = dg_r(6);
        if t == 0 {
            dg_byte(0x30);          // to self
        } else if t == 1 {
            dg_push1(1);            // to a precompile
        } else if t == 2 {
            dg_byte(0x33);          // to the caller
        } else {
            dg_push2(0x1000 + dg_r(nc + 1));
        }
        dg_byte(0xff);
        return 4;
    }
    if k < 14 {
        dg_push1(dg_small());
        return 2;
    }
    if k < 19 {
        let o = dg_r(DG_NOPS) % DG_NOPS;
        dg_byte(dp_hexv(dg_ops[2 * o]) * 16 + dp_hexv(dg_ops[2 * o + 1]));
        return 1;
    }
    if k == 19 {
        dg_byte(dg_r(256));
        return 1;
    }
    if k < 23 {
        return dg_pc_frag();
    }
    if k == 23 {
        return dg_mem_frag(nc);
    }
    if k < 26 {
        return dg_word_frag();
    }
    if k == 26 {
        if dg_r(2) == 0 {
            return dg_depth_frag();
        }
        return dg_word_frag();
    }
    if k < 29 {
        return dg_create_frag();
    }
    if k == 29 {
        // BLOBHASH / BLOBBASEFEE / CHAINID / SELFBALANCE / BASEFEE
        let t = dg_r(5);
        if t == 0 {
            dg_push1(dg_r(3));
            dg_byte(0x49);
        } else if t == 1 {
            dg_byte(0x4a);
        } else if t == 2 {
            dg_byte(0x46);
        } else if t == 3 {
            dg_byte(0x47);
        } else {
            dg_byte(0x48);
        }
        dg_keep(0x79 + t);
        return 4;
    }
    if k == 30 {
        // EXTCODEHASH / EXTCODESIZE / BALANCE of a target
        dg_push_addr(dg_target(nc));
        let t = dg_r(3);
        if t == 0 {
            dg_byte(0x3f);
        } else if t == 1 {
            dg_byte(0x3b);
        } else {
            dg_byte(0x31);
        }
        dg_keep(0x7e + t);
        return 25;
    }
    if k == 31 {
        // TSTORE, reentrant self call that may revert, TLOAD
        dg_push1(1 + dg_r(3));
        dg_push1(5);
        dg_byte(0x5d);
        dg_push1(0);
        dg_push1(0);
        dg_push1(0);
        dg_push1(0);
        dg_byte(0x30);
        dg_pushv(dg_r(40000));
        dg_byte(0xfa);
        dg_byte(0x50);
        dg_push1(5);
        dg_byte(0x5c);
        dg_keep(0x5f);
        return 25;
    }
    if k == 32 {
        if dg_tempo() && dg_feem == 1 {
            return dg_tip20_frag(nc);
        }
    }
    dg_push1(dg_small());
    return 2;
}

// A small stack value: mostly tiny, sometimes 0x20-aligned or 255.
fn dg_small() -> u64 {
    let k = dg_r(8);
    if k < 4 {
        return dg_r(4);
    }
    if k < 6 {
        return wmul(32, dg_r(4));
    }
    if k == 6 {
        return dg_r(256);
    }
    return 255;
}

fn dg_code(nc: u64, len: Len) -> u64 {
    if dg_cap == 0 {
        put('0');
        put('x');
    }
    let n = 0;
    let it = 0;
    while n < len && it < 4096 fuel 4096 {
        it = it + 1;
        n = wadd(n, dg_frag(nc));
    }
    // end by storing GAS and returning a little memory, so effects show up
    if dg_r(2) == 0 {
        dg_byte(0x5a);
        dg_push1(30);
        dg_byte(0x55);
    }
    dg_push1(dg_small());
    dg_push1(0);
    if dg_r(5) == 0 {
        dg_byte(0xfd);
    } else {
        dg_byte(0xf3);
    }
    return 0;
}

fn dg_hexnum(v: u64) -> u64 {
    put('0');
    put('x');
    let started = 0;
    let i = 0;
    while i < 16 fuel 16 {
        i = i + 1;
        let k = 16 - i;
        let d = (v >> (k * 4)) & 15;
        if d != 0 || started || k == 0 {
            put_hex_digit(d);
            started = 1;
        }
    }
    return 0;
}

// 20 address bytes of v (DG_AUTH + k: authority k) at dg_kb + off.
fn dg_addr20(v: u64, off: Off) -> u64 {
    let i = 0;
    while i < 20 fuel 20 {
        let o = wadd(off, i);
        if v >= DG_SYS {
            let k = (v - DG_SYS) % 6;
            dg_kst(o, dp_hexv(dg_sys[40 * k + 2 * i]) * 16 + dp_hexv(dg_sys[40 * k + 2 * i + 1]));
        } else if v >= DG_AUTH {
            let k = wsub(v, DG_AUTH + 1) % 4;
            dg_kst(o, dp_hexv(dg_au[40 * k + 2 * i]) * 16 + dp_hexv(dg_au[40 * k + 2 * i + 1]));
        } else if i < 12 {
            dg_kst(o, 0);
        } else {
            dg_kst(o, (v >> (8 * (19 - i))) & 255);
        }
        i = i + 1;
    }
    return 0;
}

fn dg_addr(v: u64) -> u64 {
    put('0');
    put('x');
    if v >= DG_SYS {
        let i = 0;
        let k = (v - DG_SYS) % 6;
        while i < 40 fuel 40 {
            put(dg_sys[40 * k + i]);
            i = i + 1;
        }
        return 0;
    }
    if v >= DG_AUTH {
        let k = wsub(v, DG_AUTH + 1) % 4;
        let i = 0;
        while i < 40 fuel 40 {
            put(dg_au[40 * k + i]);
            i = i + 1;
        }
        return 0;
    }
    let i = 0;
    while i < 40 fuel 40 {
        i = i + 1;
        let k = 40 - i;
        if k < 16 {
            put_hex_digit((v >> (k * 4)) & 15);
        } else {
            put('0');
        }
    }
    return 0;
}

// Bytes off..off + n of arena buffer b (cap bytes) in hex.
@span(b, cap) fn dg_put_bytes(b: u64, cap: u64, off: Off, n: u64) -> u64 {
    put('0');
    put('x');
    let i = 0;
    while i < n && i < 65536 fuel 65536 {
        let c = dg_ld(b, cap, wadd(off, i));
        put_hex_digit(c >> 4);
        put_hex_digit(c & 15);
        i = i + 1;
    }
    return 0;
}

// The captured tx data in hex.
fn dg_put_cb() -> u64 {
    put('0');
    put('x');
    let i = 0;
    while i < dg_cn && i < DG_CAPN fuel DG_CAPN {
        put_hex_digit(dg_cb[i] >> 4);
        put_hex_digit(dg_cb[i] & 15);
        i = i + 1;
    }
    return 0;
}

// RLP of integer v at dg_kb + p; returns the new end.
fn dg_rlp_u64(p: u64, v: u64) -> u64 {
    if v == 0 {
        dg_kst(p, 0x80);
        return wadd(p, 1);
    }
    if v < 0x80 {
        dg_kst(p, v);
        return wadd(p, 1);
    }
    let n = 1;
    while n < 8 && (v >> (8 * n)) != 0 fuel 8 {
        n = n + 1;
    }
    dg_kst(p, 0x80 + n);
    let i = 0;
    while i < n && i < 8 fuel 8 {
        dg_kst(wadd(wadd(p, 1), i), (v >> (8 * (wsub(wsub(n, 1), i) & 7))) & 255);
        i = i + 1;
    }
    return wadd(wadd(p, 1), n);
}

// dg_ca = the CREATE address of (sender v, nonce).
fn dg_create_addr(v: u64, nonce: Nonce) -> u64 {
    dg_kst(1, 0x94);
    dg_addr20(v, 2);
    let p = dg_rlp_u64(22, nonce);
    dg_kst(0, wsub(wadd(0xc0, p), 1));
    keccak256(dg_kb, p, dg_kd);
    let i = 0;
    while i < 20 fuel 20 {
        dg_ca[i] = dg_ld(dg_kdp(), 32, 12 + i) & 255;
        i = i + 1;
    }
    return 0;
}

fn dg_put_ca() -> u64 {
    put('0');
    put('x');
    let i = 0;
    while i < 20 fuel 20 {
        put_hex_digit(dg_ca[i] >> 4);
        put_hex_digit(dg_ca[i] & 15);
        i = i + 1;
    }
    return 0;
}

// Delegation code 0xef0100 || address of v.
fn dg_put_deleg(v: u64) -> u64 {
    put('0');
    put('x');
    put('e');
    put('f');
    put('0');
    put('1');
    put('0');
    put('0');
    dg_addr20(v, 0);
    let i = 0;
    while i < 20 fuel 20 {
        put_hex_digit(dg_kld(i) >> 4);
        put_hex_digit(dg_kld(i) & 15);
        i = i + 1;
    }
    return 0;
}

@total fn dg_str(a: u64, b: u64, c: u64, d: u64) -> u64 {
    return put_s(a, b, c, d);
}

// Tempo forks charge fees in TIP-20 tokens the random pre-state lacks, so
// their cases use base fee 0 and gas price 0.
@total fn dg_tempo() -> u64 {
    return dg_fl > 0 && (dg_fork[0] == 'T' || dg_fork[0] == 'G');
}

// Tempo forks without fee mode: no fees.
@total fn dg_free() -> u64 {
    return dg_tempo() && dg_feem == 0;
}

fn dg_fee() -> u64 {
    if dg_tempo() && dg_feem == 1 {
        return 10000000000 + dg_r(10000000000);
    }
    if dg_tempo() {
        return 0;
    }
    return 7 + dg_r(10);
}

// Forks with the EIP-7623 calldata floor (Prague on, and Tempo's).
@total fn dg_floor_fork() -> u64 {
    return dg_tempo() || dg_fork[0] == 'P' || dg_fork[0] == 'O';
}

fn dg_fork_put() -> u64 {
    let i = 0;
    while i < dg_fl && i < 64 fuel 64 {
        put(dg_fork[i]);
        i = i + 1;
    }
    return 0;
}

// "tx auth <chain> <addr> <nonce> <y> <r> <s>": a tuple signed by key k.
fn dg_auth(k: u64, sender_is: u64) -> u64 {
    let ct = dg_r(10);
    let chain = 1;
    if ct < 3 {
        chain = 0;
    } else if ct == 9 {
        chain = 2 + dg_r(3);
    }
    let at = dg_r(10);
    let target = 0x1000 + dg_r(dg_nc);
    if at == 6 {
        target = 0;
    } else if at == 7 {
        target = 1 + dg_r(10);
    } else if at == 8 {
        target = DG_AUTH + 1 + dg_r(4);
    } else if at == 9 {
        target = 0xdead;
    }
    let nonce = 0;
    if k < 8 && dg_aun[k] > 0 {
        nonce = wsub(dg_aun[k], 1);
    }
    nonce = wadd(nonce, sender_is);
    let nt = dg_r(12);
    if nt == 0 {
        nonce = wadd(nonce, 1);
    } else if nt == 1 && nonce > 0 {
        nonce = nonce - 1;
    } else if nt == 2 {
        nonce = 0xffffffffffffffff;
    }
    // keccak(0x05 || rlp([chain, address, nonce]))
    dg_kst(0, 0x05);
    let p = dg_rlp_u64(2, chain);
    dg_kst(p, 0x94);
    dg_addr20(target, wadd(p, 1));
    p = dg_rlp_u64(wadd(p, 21), nonce);
    dg_kst(1, wsub(wadd(0xc0, p), 2));
    keccak256(dg_kb, p, dg_kd);
    let i = 0;
    while i < 32 fuel 32 {
        dg_st(dg_keyp(), 32, i, 0);
        i = i + 1;
    }
    dg_st(dg_keyp(), 32, 31, k);
    dg_sign_hash(dg_kd, dg_key, dg_sig);
    let y = dg_ld(dg_sigp(), 72, 64) & 1;
    let yt = dg_r(14);
    if yt == 0 {
        y = y ^ 1;
    } else if yt == 1 {
        y = 2 + dg_r(26);
    }
    if dg_r(14) == 0 {
        // high s: n - s
        let borrow = 0;
        let jj = 0;
        while jj < 32 fuel 32 {
            jj = jj + 1;
            let j = 32 - jj;
            let nb = dp_hexv(dg_hx[2 * j]) * 16 + dp_hexv(dg_hx[2 * j + 1]);
            let sb = wadd(dg_ld(dg_sigp(), 72, 32 + j), borrow);
            if nb >= sb {
                dg_st(dg_sigp(), 72, 32 + j, nb - sb);
                borrow = 0;
            } else {
                dg_st(dg_sigp(), 72, 32 + j, wsub(wadd(nb, 256), sb));
                borrow = 1;
            }
        }
        y = y ^ 1;
    }
    dg_str('t', 'x', ' ', 'a');
    dg_str('u', 't', 'h', ' ');
    dg_hexnum(chain);
    put(' ');
    dg_addr(target);
    put(' ');
    dg_hexnum(nonce);
    put(' ');
    dg_hexnum(y);
    put(' ');
    dg_put_bytes(dg_sigp(), 72, 0, 32);
    put(' ');
    dg_put_bytes(dg_sigp(), 72, 32, 32);
    put('\n');
    return 0;
}

// Calldata of a TIP-20 call sent by the transaction itself (captured for
// the intrinsic gas): transfer, transferWithMemo, approve or balanceOf to a
// contract, an authority, the zero address or a system address, with an
// edge amount.
fn dg_t20_data(nc: u64) -> u64 {
    let s = dg_r(4);
    let sel = 0xa9059cbb;
    if s == 1 {
        sel = 0x95777d59;
    } else if s == 2 {
        sel = 0x095ea7b3;
    } else if s == 3 {
        sel = 0x70a08231;
    }
    dg_byte((sel >> 24) & 255);
    dg_byte((sel >> 16) & 255);
    dg_byte((sel >> 8) & 255);
    dg_byte(sel & 255);
    let t = dg_r(8);
    let to = 0x1000 + dg_r(nc + 1);
    if t == 0 {
        to = 0;
    } else if t == 1 {
        to = DG_SYS + dg_r(6);
    } else if t == 2 {
        to = DG_AUTH + 1 + dg_r(4);
    }
    dg_addr20(to, 0);
    let i = 0;
    while i < 12 fuel 12 {
        dg_byte(0);
        i = i + 1;
    }
    i = 0;
    while i < 20 fuel 20 {
        dg_byte(dg_kld(i));
        i = i + 1;
    }
    if s == 3 {
        return 0;
    }
    let a = dg_r(6);
    let v = 0;
    if a == 1 {
        v = 1;
    } else if a == 2 {
        v = dg_r(30000);
    } else if a == 3 {
        v = 1000000000000000000;
    } else if a == 4 {
        v = 1000000000000000001;
    }
    i = 0;
    while i < 24 fuel 24 {
        if a == 5 {
            dg_byte(255);
        } else {
            dg_byte(0);
        }
        i = i + 1;
    }
    i = 0;
    while i < 8 fuel 8 {
        if a == 5 {
            dg_byte(255);
        } else {
            dg_byte((v >> (8 * (7 - i))) & 255);
        }
        i = i + 1;
    }
    if s == 1 {
        i = 0;
        while i < 32 fuel 32 {
            dg_byte(dg_r(256));
            i = i + 1;
        }
    }
    return 0;
}

fn dg_case(id: u64) -> u64 {
    let nc = 2 + dg_r(4);
    dg_nc = nc;
    let snonce = dg_r(3);
    let tempo = dg_tempo();
    // transaction type: 0 1 2 as before, 3 blob (Cancun forks, call), 4
    // EIP-7702 (call)
    let ty = dg_r(3);
    let tt = dg_r(10);
    if tt == 0 && tempo == 0 {
        ty = 3;
    } else if (tt == 1 || tt == 2) && dg_fork[0] != 'C' {
        ty = 4;              // Prague on
    }
    let create = dg_r(8) == 0 && ty < 3;
    // the sender: 0xa0, or authority 1 when the tx carries authorizations
    let sender = 0xa0;
    if ty == 4 && dg_r(4) == 0 {
        sender = DG_AUTH + 1;
    }
    dg_str('c', 'a', 's', 'e');
    put(' ');
    dg_fork_put();
    dg_str(' ', 'r', 'a', 'n');
    dg_str('d', 'o', 'm', ' ');
    put_num(id);
    put('\n');
    dg_str('f', 'o', 'r', 'k');
    put(' ');
    dg_fork_put();
    put('\n');
    // sender: usually rich
    dg_str('a', 'c', 'c', 't');
    put(' ');
    dg_addr(sender);
    put(' ');
    dg_hexnum(snonce);
    put(' ');
    if dg_r(10) == 0 {
        dg_hexnum(dg_r(1000000));
    } else {
        dg_hexnum(1000000000000000000);
    }
    put(' ');
    if sender != 0xa0 && dg_r(3) == 0 {
        dg_put_deleg(0x1000 + dg_r(nc));
    } else {
        put('-');
    }
    put('\n');
    let k = 1;
    while k <= 4 fuel 5 {
        dg_aun[k] = 0;
        dg_auc[k] = 0;
        k = k + 1;
    }
    if sender != 0xa0 {
        dg_aun[1] = 1 + snonce;
    }
    // authorities 2..4 (1 when not the sender): absent, or with a nonce
    // and no code, delegation code or real code
    k = 1;
    while k <= 4 fuel 5 {
        if (k > 1 || sender == 0xa0) && dg_r(2) == 0 {
            let an = dg_r(3);
            dg_aun[k] = 1 + an;
            dg_str('a', 'c', 'c', 't');
            put(' ');
            dg_addr(DG_AUTH + k);
            put(' ');
            dg_hexnum(an);
            put(' ');
            dg_hexnum(wmul(dg_r(3), dg_r(1000)));
            put(' ');
            let ck = dg_r(4);
            if ck == 0 {
                dg_put_deleg(0x1000 + dg_r(nc));
            } else if ck == 1 {
                dg_auc[k] = 1;
                dg_code(nc, 4 + dg_r(20));
            } else {
                put('-');
            }
            put('\n');
        }
        k = k + 1;
    }
    let c = 0;
    let cn0 = 0;
    while c < nc && c < 8 fuel 8 {
        dg_str('a', 'c', 'c', 't');
        put(' ');
        dg_addr(0x1000 + c);
        put(' ');
        let cn = dg_r(2);
        if c == 0 {
            cn0 = cn;
        }
        dg_hexnum(cn);
        put(' ');
        dg_hexnum(wmul(dg_r(3), dg_r(1000)));
        put(' ');
        if c > 0 && dg_r(6) == 0 {
            put('-');
        } else {
            dg_code(nc, 4 + dg_r(60));
        }
        put('\n');
        c = c + 1;
    }
    c = 0;
    while c < nc && c < 8 fuel 8 {
        let s = dg_r(3);
        let si = 0;
        while si < s && si < 4 fuel 4 {
            dg_str('s', 'l', 'o', 't');
            put(' ');
            dg_addr(0x1000 + c);
            put(' ');
            dg_hexnum(dg_r(4));
            put(' ');
            dg_hexnum(dg_r(3));
            put('\n');
            si = si + 1;
        }
        c = c + 1;
    }
    // something already at an address CREATE will take: the tx's, or
    // contract 0x1000's next CREATE
    let ctn = snonce;
    if dg_r(16) == 0 {
        ctn = snonce + 1;
    }
    if dg_r(5) == 0 {
        if create && dg_r(2) == 0 {
            dg_create_addr(sender, ctn);
        } else {
            dg_create_addr(0x1000, cn0);
        }
        let kind = dg_r(4);
        dg_str('a', 'c', 'c', 't');
        put(' ');
        dg_put_ca();
        put(' ');
        dg_hexnum(kind == 0);
        put(' ');
        dg_hexnum(dg_r(2) * 1000);
        put(' ');
        if kind == 1 {
            put('0');
            put('x');
            put('0');
            put('0');
        } else {
            put('-');
        }
        put('\n');
        if kind == 2 {
            dg_str('s', 'l', 'o', 't');
            put(' ');
            dg_put_ca();
            dg_str(' ', '0', 'x', '1');
            dg_str(' ', '0', 'x', '1');
            put('\n');
        }
    }
    dg_str('e', 'n', 'v', ' ');
    dg_str('c', 'o', 'i', 'n');
    dg_str('b', 'a', 's', 'e');
    put(' ');
    dg_addr(0xc0);
    put('\n');
    dg_str('e', 'n', 'v', ' ');
    dg_str('n', 'u', 'm', 'b');
    dg_str('e', 'r', ' ', '0');
    dg_str('x', '1', '\n', 0);
    dg_str('e', 'n', 'v', ' ');
    dg_str('t', 'i', 'm', 'e');
    dg_str('s', 't', 'a', 'm');
    dg_str('p', ' ', '0', 'x');
    dg_str('3', 'e', '8', '\n');
    dg_str('e', 'n', 'v', ' ');
    dg_str('g', 'a', 's', 'l');
    dg_str('i', 'm', 'i', 't');
    dg_str(' ', '0', 'x', '1');
    dg_str('c', '9', 'c', '3');
    dg_str('8', '0', '\n', 0);
    dg_str('e', 'n', 'v', ' ');
    dg_str('b', 'a', 's', 'e');
    dg_str('f', 'e', 'e', ' ');
    if dg_free() {
        dg_str('0', 'x', '0', '\n');
    } else if tempo {
        dg_hexnum(10000000000);
        put('\n');
    } else {
        dg_str('0', 'x', '7', '\n');
    }
    dg_str('e', 'n', 'v', ' ');
    dg_str('p', 'r', 'e', 'v');
    dg_str('r', 'a', 'n', 'd');
    dg_str('a', 'o', ' ', '0');
    dg_str('x', '2', '0', '0');
    dg_str('0', '0', '\n', 0);
    if tempo == 0 && dg_r(3) == 0 {
        dg_str('e', 'n', 'v', ' ');
        dg_str('e', 'x', 'c', 'e');
        dg_str('s', 's', 'b', 'l');
        dg_str('o', 'b', 'g', 'a');
        dg_str('s', ' ', 0, 0);
        let e = dg_r(4);
        if e == 0 {
            dg_hexnum(wmul(0x60000, dg_r(40)));
        } else if e == 1 {
            dg_hexnum(dg_r(0x1000000));
        } else if e == 2 {
            dg_hexnum(0x4000000 + dg_r(0x4000000));
        } else {
            dg_hexnum(0);
        }
        put('\n');
    }
    // transaction
    dg_str('t', 'x', ' ', 't');
    dg_str('y', 'p', 'e', ' ');
    dg_hexnum(ty);
    put('\n');
    dg_str('t', 'x', ' ', 'f');
    dg_str('r', 'o', 'm', ' ');
    dg_addr(sender);
    put('\n');
    dg_str('t', 'x', ' ', 't');
    dg_str('o', ' ', 0, 0);
    let t20 = 0;
    if tempo && create == 0 {
        if dg_feem == 1 {
            t20 = dg_r(6) == 0;
        }
    }
    if create {
        put('-');
    } else if t20 {
        dg_addr(DG_SYS);                    // pathUSD: a TIP-20 call from the sender
    } else if ty == 4 && dg_r(4) == 0 {
        dg_addr(DG_AUTH + 1 + dg_r(4));     // into a (maybe) delegated account
    } else {
        dg_addr(0x1000 + dg_r(nc));
    }
    put('\n');
    dg_str('t', 'x', ' ', 'n');
    dg_str('o', 'n', 'c', 'e');
    put(' ');
    if dg_r(16) == 0 {
        dg_hexnum(snonce + 1);
    } else {
        dg_hexnum(snonce);
    }
    put('\n');
    dg_str('t', 'x', ' ', 'v');
    dg_str('a', 'l', 'u', 'e');
    put(' ');
    if tempo {
        dg_hexnum(0);          // Tempo rejects native value transfers
    } else {
        dg_hexnum(wmul(dg_r(3), dg_r(100000)));
    }
    put('\n');
    // data, captured for the intrinsic gas
    dg_cap = 1;
    dg_cn = 0;
    let empty = 0;
    if create {
        dg_code(nc, 2 + dg_r(30));
        if dg_r(40) == 0 {
            // initcode at the EIP-3860 limit or one past it
            let lim = 49152 + dg_r(2);
            let it = 0;
            while dg_cn < lim && it < 65536 fuel 65536 {
                it = it + 1;
                dg_byte(0);
            }
        }
    } else if t20 {
        dg_t20_data(nc);
    } else if dg_r(3) == 0 {
        empty = 1;
    } else {
        let n = dg_r(70);
        let k = 0;
        while k < n && k < 128 fuel 128 {
            if dg_r(3) == 0 {
                dg_byte(0);
            } else {
                dg_byte(dg_r(256));
            }
            k = k + 1;
        }
    }
    dg_cap = 0;
    dg_str('t', 'x', ' ', 'd');
    dg_str('a', 't', 'a', ' ');
    if empty {
        put('-');
    } else {
        dg_put_cb();
    }
    put('\n');
    let z = 0;
    let i = 0;
    while i < dg_cn fuel DG_CAPN {
        if dg_cb[i] == 0 {
            z = wadd(z, 1);
        }
        i = i + 1;
    }
    let nz = wsub(dg_cn, z);
    let ig = wadd(wadd(21000, wmul(4, z)), wmul(16, nz));
    if create {
        ig = wadd(ig, 32000 + 2 * ((dg_cn + 31) / 32));
    }
    if ty >= 1 && dg_r(2) == 0 {
        dg_str('t', 'x', ' ', 'a');
        dg_str('c', 'c', 'e', 's');
        dg_str('s', ' ', 0, 0);
        if dg_r(4) == 0 {
            dg_addr(dg_target(nc));
        } else {
            dg_addr(0x1000 + dg_r(nc));
        }
        put('\n');
        ig = wadd(ig, 2400);
        if dg_r(2) == 0 {
            dg_str('t', 'x', ' ', 'k');
            dg_str('e', 'y', ' ', 0);
            dg_hexnum(dg_r(4));
            put('\n');
            ig = wadd(ig, 1900);
        }
    }
    if ty == 4 {
        let na = dg_r(4);
        if dg_r(8) != 0 && na == 0 {
            na = 1;
        }
        let a = 0;
        while a < na && a < 4 fuel 4 {
            let ak = 1 + dg_r(4);
            let si = 0;
            if sender != 0xa0 && ak == 1 {
                si = 1;
            }
            dg_auth(ak, si);
            ig = wadd(ig, 25000);
            a = a + 1;
        }
    }
    if ty == 3 {
        let nb = dg_r(9);
        if dg_r(4) != 0 && nb == 0 {
            nb = 1;
        }
        let bi = 0;
        while bi < nb && bi < 9 fuel 9 {
            dg_str('t', 'x', ' ', 'b');
            dg_str('l', 'o', 'b', ' ');
            put('0');
            put('x');
            put('0');
            if dg_r(16) == 0 {
                put('2');
            } else {
                put('1');
            }
            let h = 0;
            while h < 31 fuel 31 {
                dg_byte(dg_r(256));
                h = h + 1;
            }
            put('\n');
            bi = bi + 1;
        }
        dg_str('t', 'x', ' ', 'm');
        dg_str('a', 'x', 'b', 'l');
        dg_str('o', 'b', 'f', 'e');
        dg_str('e', ' ', 0, 0);
        let mb = dg_r(4);
        if mb == 0 {
            dg_hexnum(0);
        } else if mb == 1 {
            dg_hexnum(1);
        } else {
            dg_hexnum(dg_r(100000));
        }
        put('\n');
    }
    let floor = wadd(21000, wmul(10, wadd(z, wmul(4, nz))));
    let need = ig;
    if dg_floor_fork() && floor > need {
        need = floor;
    }
    dg_str('t', 'x', ' ', 'g');
    dg_str('a', 's', ' ', 0);
    let g = dg_r(16);
    if g < 3 {
        dg_hexnum(21000 + dg_r(30000));
    } else if g < 6 {
        dg_hexnum(53000 + dg_r(100000));
    } else if g < 11 {
        dg_hexnum(100000 + dg_r(900000));
    } else if g == 11 {
        dg_hexnum(wsub(need, 1));
    } else if g == 12 {
        dg_hexnum(need);
    } else if g == 13 {
        dg_hexnum(wadd(need, dg_r(3000)));
    } else if g == 14 {
        dg_hexnum(16777215 + dg_r(3));     // around the Osaka cap 2^24
    } else {
        let gg = dg_r(3);
        if gg == 0 {
            dg_hexnum(30000000);            // the block limit
        } else if gg == 1 {
            dg_hexnum(30000001);
        } else {
            dg_hexnum(2000000 + dg_r(8000000));
        }
    }
    put('\n');
    if ty < 2 {
        dg_str('t', 'x', ' ', 'g');
        dg_str('a', 's', 'p', 'r');
        dg_str('i', 'c', 'e', ' ');
        dg_hexnum(dg_fee());
        put('\n');
    } else {
        dg_str('t', 'x', ' ', 'm');
        dg_str('a', 'x', 'f', 'e');
        dg_str('e', ' ', 0, 0);
        dg_hexnum(dg_fee());
        put('\n');
        dg_str('t', 'x', ' ', 'm');
        dg_str('a', 'x', 'p', 'r');
        dg_str('i', 'o', ' ', 0);
        if dg_free() {
            dg_hexnum(0);
        } else if tempo {
            dg_hexnum(wmul(dg_r(3), dg_r(1000000000)));
        } else {
            dg_hexnum(dg_r(4));
        }
        put('\n');
    }
    if tempo && dg_feem == 1 {
        let aw = w_new();
        if sender == 0xa0 {
            w_set64(aw, sender);
        } else {
            dg_addr20(sender, 0);
            let j = 0;
            while j < 20 fuel 20 {
                dg_st(dg_kdp(), 32, 12 + j, dg_kld(j));
                j = j + 1;
            }
            j = 0;
            while j < 12 fuel 12 {
                dg_st(dg_kdp(), 32, j, 0);
                j = j + 1;
            }
            w_from_be(aw, dg_kd, 0, 32);
        }
        let bw = w_new();
        if dg_r(10) == 0 {
            w_set64(bw, dg_r(30000));
        } else {
            w_set64(bw, 1000000000000000000);
        }
        dp_put_fee_bal(aw, bw);
        // pathUSD balances for some contracts, so their TIP-20 calls move
        // tokens too
        let c = 0;
        while c < nc && c < 8 fuel 8 {
            let b = dg_r(4);
            if b != 0 {
                w_set64(aw, 0x1000 + c);
                if b == 1 {
                    w_set64(bw, dg_r(30000));
                } else {
                    w_set64(bw, 1000000000000000000);
                }
                dp_put_fee_bal(aw, bw);
            }
            c = c + 1;
        }
    }
    dg_str('r', 'u', 'n', '\n');
    return 0;
}

// argv[i] as a decimal (read into statetest.tl's st_arg).
fn dg_num_arg(i: u64) -> u64 {
    let n = st_argv_raw(i);
    let v = 0;
    let k = 0;
    while k < n && k < 64 fuel 64 {
        v = wadd(wmul(v, 10), wsub(st_arg[k], '0'));
        k = k + 1;
    }
    return v;
}

fn main() -> u64 {
    exec_init();
    dp_init();
    dg_kb = rt_alloc(DG_KB);
    dg_kd = rt_alloc(32);
    dg_key = rt_alloc(32);
    dg_sig = rt_alloc(72);
    if argc() < 4 {
        dg_str('u', 's', 'a', 'g');
        dg_str('e', ':', ' ', 'd');
        dg_str('i', 'f', 'f', 'g');
        dg_str('e', 'n', ' ', 'S');
        dg_str('E', 'E', 'D', ' ');
        dg_str('C', 'O', 'U', 'N');
        dg_str('T', ' ', 'F', 'O');
        dg_str('R', 'K', '\n', 0);
        flush();
        return 2;
    }
    let seed = dg_num_arg(1);
    let count = dg_num_arg(2);
    dg_fl = st_argv_raw(3);
    let k = 0;
    while k < dg_fl && k < 64 fuel 64 {
        dg_fork[k] = st_arg[k];
        k = k + 1;
    }
    if argc() >= 5 && st_argv_raw(4) == 3 && st_arg[0] == 'f' {
        dg_feem = 1;
    }
    dg_s = wadd(wmul(seed, 0x9E3779B97F4A7C15), 0x632BE59BD9B4E019);
    if dg_s == 0 {
        dg_s = 1;
    }
    let i = 0;
    while i < count && i < 100000000 fuel 100000000 {
        dg_case(wadd(wmul(seed, 1000000), i));
        i = i + 1;
    }
    flush();
    return 0;
}
unitless dg_mw_bn "an MSTORE of a bn254-shaped word (bn is the curve, not a block number); its result is the count of code bytes it emitted";
