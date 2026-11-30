// AES contexts over crypto/aes.tl: several keys at once (aes.tl holds one
// key schedule), CTR mode with a 128-bit big-endian counter (the IV is the
// first counter block, the AES-CTR of devp2p's ECIES and RLPx frames) and
// single-block ECB (RLPx's MAC updates).
//
// Build: crypto/aes.tl crypto/aes_ctr.tl YOURS.tl (+ rt.tl for arena_alloc).
// API (arena addresses):
//   ax_new(key, n, iv) -> ctx    n = 16 or 32; iv 16 bytes (0: all zero)
//   ax_init(ctx, key, n, iv) -> ctx   the same on an existing context
//   ax_ctr(ctx, addr, n)         xor n bytes at addr with the key stream,
//                                continuing where the last call stopped
//   ax_ecb(ctx, src, dst)        dst[0..16] = E_K(src[0..16])
// A context is AX_SIZE bytes: the 120-word fixsliced schedule, the key
// size, the next counter block, 64 bytes of key stream and its position.

// ct-public
const AX_NK = 960;
// ct-public
const AX_CTR = 968;
const AX_KS = 984;
// ct-public
const AX_POS = 1048;
const AX_SIZE = 1056;

var ax_cur: u64;
var ax_blk: [u8; 64];

// Make ctx's schedule aes.tl's current one.
@span(ctx, AX_SIZE)
fn ax_load(ctx: u64) -> u64 {
    if ax_cur == ctx {
        return 0;
    }
    let i = 0;
    while i < 120 fuel 120 {
        ae_w[i] = load64(ctx + 8 * i);
        i = i + 1;
    }
    ae_nk = load64(ctx + AX_NK);
    ax_cur = ctx;
    return 0;
}

@trusted("a new AX_SIZE-byte context in the arena; arena_alloc halts when the arena is full") fn ax_new(key: u64, n: u64, iv: u64) -> u64 {
    return ax_init(arena_alloc(AX_SIZE), key, n, iv);
}

// Byte i of the IV: iv is 0 (all zero) or the caller's 16 bytes, which a
// span cannot say.
@trusted("byte i < 16 of the caller's 16-byte IV, or 0 when iv is 0") fn ax_iv8(iv: u64, i: u64) -> u64 {
    if iv == 0 {
        return 0;
    }
    return load8(iv + i);
}

// ax_new on an existing context (a reused connection's).
@span(ctx, AX_SIZE, key, n)
fn ax_init(ctx: u64, key: u64, n: u64, iv: u64) -> u64 {
    aes_set_key(key, n);
    let i = 0;
    while i < 120 fuel 120 {
        store64(ctx + 8 * i, ae_w[i]);
        i = i + 1;
    }
    store64(ctx + AX_NK, n);
    i = 0;
    while i < 16 fuel 16 {
        store8(ctx + AX_CTR + i, ax_iv8(iv, i));
        i = i + 1;
    }
    store64(ctx + AX_POS, 64);
    ax_cur = ctx;
    return ctx;
}

// counter += 1 (big-endian, wrapping).
@span(ctx, AX_SIZE)
fn ax_inc(ctx: u64) -> u64 {
    let i = 16;
    let c = 1;
    while i > 0 && c == 1 fuel 16 {
        i = i - 1;
        let v = load8(ctx + AX_CTR + i) + 1;
        store8(ctx + AX_CTR + i, v & 255);
        c = v >> 8;
    }
    return 0;
}

// The next 64 bytes of key stream (four counter blocks).
@span(ctx, AX_SIZE)
fn ax_refill(ctx: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        let i = 0;
        while i < 16 fuel 16 {
            ax_blk[16 * j + i] = load8(ctx + AX_CTR + i);
            i = i + 1;
        }
        ax_inc(ctx);
        j = j + 1;
    }
    ax_load(ctx);
    aes_encrypt4(ax_blk, ctx + AX_KS);
    store64(ctx + AX_POS, 0);
    return 0;
}

// The key stream position a context holds is at most 64: ax_init stores 64
// and ax_refill 0, ax_ctr only positions it reached; anything else is not
// a context, and halts.
@span(ctx, AX_SIZE)
fn ax_pos(ctx: u64) -> u64 {
    let pos = load64(ctx + AX_POS);
    if pos > 64 {
        rt_fatal(70);
    }
    return pos;
}

@span(ctx, AX_SIZE, addr, n)
@pre(n <= 1099511627776)
fn ax_ctr(ctx: u64, addr: u64, n: u64) -> u64 {
    let pos = ax_pos(ctx);
    let i = 0;
    while i < n fuel 1099511627776 {
        if pos == 64 {
            ax_refill(ctx);
            pos = 0;
        }
        store8(addr + i, load8(addr + i) ^ load8(ctx + AX_KS + pos));
        pos = pos + 1;
        i = i + 1;
    }
    store64(ctx + AX_POS, pos);
    return 0;
}

@span(ctx, AX_SIZE, src, 16, dst, 16)
fn ax_ecb(ctx: u64, src: u64, dst: u64) -> u64 {
    ax_load(ctx);
    aes_encrypt_block(src, dst);
    return 0;
}
