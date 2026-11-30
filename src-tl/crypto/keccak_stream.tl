// Running Keccak-256 states over crypto/keccak.tl's permutation: absorb
// bytes any number of times and read the digest of everything so far
// without ending the state (RLPx's egress and ingress MACs).
//
// Build: crypto/keccak.tl crypto/keccak_f.tl crypto/keccak_stream.tl
// YOURS.tl (+ rt.tl for arena_alloc).
// API (arena addresses):
//   kx_new() -> ctx              an empty state
//   kx_init(ctx) -> ctx          an existing state emptied
//   kx_update(ctx, addr, n)      absorb n bytes
//   kx_digest(ctx, out)          out[0..32] = keccak256 of all bytes so far
// A context is KX_SIZE bytes: 25 lanes, a 136-byte partial block and its
// length. Uses keccak.tl's kst and kblk as scratch.

const KX_BUF = 200;
// ct-public
const KX_POS = 336;
const KX_SIZE = 344;

fn kx_new() -> u64 {
    return kx_init(arena_alloc(KX_SIZE));
}

// An existing context emptied (a reused connection's).
@span(ctx, KX_SIZE)
fn kx_init(ctx: u64) -> u64 {
    if k_ready == 0 {
        keccak_init();
    }
    let i = 0;
    while i < KX_SIZE fuel KX_SIZE {
        store8(ctx + i, 0);
        i = i + 1;
    }
    return ctx;
}

// Absorb the full block in ctx's buffer.
@span(ctx, KX_SIZE)
fn kx_block(ctx: u64) -> u64 {
    let j = 0;
    while j < 17 fuel 17 {
        kst[j] = load64(ctx + 8 * j) ^ load64(ctx + KX_BUF + 8 * j);
        j = j + 1;
    }
    while j < 25 fuel 8 {
        kst[j] = load64(ctx + 8 * j);
        j = j + 1;
    }
    keccak_permute();
    j = 0;
    while j < 25 fuel 25 {
        store64(ctx + 8 * j, kst[j]);
        j = j + 1;
    }
    return 0;
}

// The fill position a context holds is below KECCAK_RATE: kx_init zeroes
// it and kx_update stores only positions below it; anything else is not a
// context, and halts.
@span(ctx, KX_SIZE)
fn kx_pos(ctx: u64) -> u64 {
    let pos = load64(ctx + KX_POS);
    if pos >= KECCAK_RATE {
        rt_fatal(70);
    }
    return pos;
}

@span(ctx, KX_SIZE, addr, n)
@pre(n <= 1099511627776)
fn kx_update(ctx: u64, addr: u64, n: u64) -> u64 {
    let pos = kx_pos(ctx);
    let i = 0;
    while i < n fuel 1099511627776 {
        store8(ctx + KX_BUF + pos, load8(addr + i));
        pos = pos + 1;
        if pos == KECCAK_RATE {
            kx_block(ctx);
            pos = 0;
        }
        i = i + 1;
    }
    store64(ctx + KX_POS, pos);
    return 0;
}

@span(ctx, KX_SIZE, out, 32)
fn kx_digest(ctx: u64, out: u64) -> u64 {
    let pos = kx_pos(ctx);
    let j = 0;
    while j < 25 fuel 25 {
        kst[j] = load64(ctx + 8 * j);
        j = j + 1;
    }
    j = 0;
    while j < 200 fuel 200 {
        kblk[j] = 0;
        j = j + 1;
    }
    j = 0;
    while j < pos fuel KECCAK_RATE {
        kblk[j] = load8(ctx + KX_BUF + j);
        j = j + 1;
    }
    keccak_final(pos, 1);
    j = 0;
    while j < 32 fuel 32 {
        store8(out + j, kout[j]);
        j = j + 1;
    }
    return 0;
}
