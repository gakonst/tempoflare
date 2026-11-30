// xe_adv.tl: an adversarial generator of TIP-20 transfer blocks for the xe
// models (xe/xe_ref.tl; driven by tests/xe_prop.tl). A deterministic
// PRNG (splitmix64) from a seed picks a world (accounts, tokens, ring
// size, expiry window, hash space, case weights, starting balances, a
// half-full ring with live and expired entries) and then blocks whose
// transactions stress what the parallel model must get right:
//
//   XaCase.HotSnd   the block's hot sender, many times
//   XaCase.Self     recipient == sender
//   XaCase.Credit   a spend only an earlier (or later) same-block credit covers
//   XaCase.SameTok  fee token == transfer token, amount near balance - fee
//   XaCase.DupH     a replay hash from this block or a recent one
//   XaCase.Expired  past valid_before, no valid_before, past the window, a bad
//               price or gas limit
//   XaCase.General  sponsored (fee payer != sender, sometimes == sender) on an
//               expiring nonce, or a 2D nonce (right, early or late)
//   XaCase.Zero     amount 0
//   XaCase.Exact    the balance exactly the amount (or amount plus fee)
//   XaCase.Fresh    a recipient with no balance (0 -> x)
//   XaCase.Oog      a gas limit between the plain call's gas and the 0 -> x one
//   XaCase.FeeLow   a max fee far above the price (fee check above the charge)
//   XaCase.Evict    a hash some ring slot holds (eviction meets insertion)
//
// xa_fp = 1 adds the footprinted general ops (the last section; off by
// default, when the stream is exactly what it always was).
//
// Knobs: xa_world's choices (xr_na accounts, xr_nt tokens, xa_nblk block
// size, xr_rs ring size, xr_mexp window, xa_nh hash ids, xa_w weights);
// xa_multi (set by the driver, 0 by default: XaCase.Expired then draws exactly
// what it always did) gives half the XaCase.Expired transactions a second
// defect, so the order of hd_aa's checks shows.

enum XaCase {
    Plain,
    HotSnd,
    Self,
    Credit,
    SameTok,
    DupH,
    Expired,
    General,
    Zero,
    Exact,
    Fresh,
    Oog,
    FeeLow,
    Evict,
}

@deterministic;

const XA_NC = 14;

var xa_rng: u64;
var xa_nblk: u64;                    // new transactions per block, at most
var xa_nh: u64;                      // hash ids 1..xa_nh - 1
var xa_w: [u64; 16];                 // case weights
var xa_wsum: u64;
var xa_id: u64;                      // transactions generated
var xa_hist: [u64; 64];              // recent hashes
var xa_hp: u64;                      // next xa_hist slot
var xa_cc: [u64; 16];                // transactions per case
var xa_hs: u64;                      // the block's hot sender
var xa_n2: [u64; 64];                // the next 2D nonce per account in this block
var xa_calm: u64;                    // 1: a calm block (rich senders, small amounts)
var xa_multi: u64;                   // 1: an XaCase.Expired transaction may get two of its defects (0 by default)

fn xa_next() -> u64 {
    xa_rng = wadd(xa_rng, 0x9e3779b97f4a7c15);
    let z = xa_rng;
    z = wmul(z ^ (z >> 30), 0xbf58476d1ce4e5b9);
    z = wmul(z ^ (z >> 27), 0x94d049bb133111eb);
    return z ^ (z >> 31);
}

// A number below n (0 when n is 0).
fn xa_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    return xa_next() % n;
}

// lo plus a number below n.
fn xa_in(lo: u64, n: u64) -> u64 {
    return wadd(lo, xa_below(n));
}

// 1 with probability p / 100.
fn xa_pct(p: u64) -> u64 {
    return xa_below(100) < p;
}

fn xa_acct() -> u64 {
    let n = xr_na;
    if n == 0 || n > XR_MA {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xa_below(n);
}

fn xa_tok() -> u64 {
    let n = xr_nt;
    if n == 0 || n > XR_MT {
        rt_fatal(XR_BAD);
        return 0;
    }
    return xa_below(n);
}

// A fresh hash id, remembered.
fn xa_hash() -> u64 {
    if xa_nh < 2 || xa_nh > XR_MH {
        rt_fatal(XR_BAD);
        return 0;
    }
    let h = xa_in(1, xa_nh - 1);
    xa_hist[xa_hp % 64] = h;
    xa_hp = wadd(xa_hp, 1);
    return h;
}

// A hash generated recently (a replay), or a fresh one before any.
fn xa_old_hash() -> u64 {
    if xa_hp == 0 {
        return xa_hash();
    }
    let n = xa_hp;
    if n > 64 {
        n = 64;
    }
    let h = xa_hist[xa_below(n) % 64];
    if h == 0 || h >= XR_MH {
        return xa_hash();
    }
    return h;
}

fn xa_pick(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 {
    let k = xa_below(n);
    if k == 0 {
        return a;
    }
    if k == 1 {
        return b;
    }
    if k == 2 {
        return c;
    }
    return d;
}

// A world from seed on committed state c: knobs, balances, a ring.
fn xa_world(seed: u64, c: u64) -> u64 {
    xa_rng = seed;
    xa_id = 0;
    xa_hp = 0;
    let i = 0;
    while i < 64 fuel 64 {
        xa_hist[i] = 0;
        i = i + 1;
    }
    xr_na = xa_pick(4, 2, 3, xa_pick(2, 5, 8, 8, 8), xa_pick(3, 16, 33, 64, 64));
    xr_nt = xa_pick(4, 1, 2, 2, 4);
    xr_rs = xa_pick(4, 16, 17, 32, 64);
    xr_mexp = xa_pick(4, 2, 3, 6, 12);
    xa_nh = xa_pick(4, 24, 64, 256, 1023);
    xa_nblk = xa_pick(4, 4, 12, 24, 48);
    xr_now = 1000;
    xr_bf = 10;
    xr_cb = 0;
    xr_bgl = 30000000;
    xa_wsum = 0;
    i = 0;
    while i < XA_NC fuel XA_NC {
        let w = xa_in(1, 8);
        if i == XaCase.Plain {
            w = 12;
        }
        if xa_pct(15) == 1 {
            w = 0;                   // a world without this case
        }
        xa_w[i] = w;
        xa_wsum = wadd(xa_wsum, w);
        i = i + 1;
    }
    xr_clear(c);
    let t = 0;
    while t < XR_MT fuel XR_MT {
        let a = 0;
        while a < XR_MA fuel XR_MA {
            let r = xa_below(10);
            let v = 0;
            if r >= 2 && r < 5 {
                v = xa_below(3000);
            } else if r >= 5 && r < 8 {
                v = xa_in(3000, 30000);
            } else if r >= 8 {
                v = xa_in(100000, 1000000);
            }
            xr_bal_set(c, t, a, v);
            a = a + 1;
        }
        xr_cred_set(c, t, xa_below(3));
        t = t + 1;
    }
    let a = 0;
    while a < XR_MA fuel XR_MA {
        xr_n2d_set(c, a, xa_below(3));
        a = a + 1;
    }
    // a ring with live and expired entries
    let p = 0;
    while p < xr_rs && p < XR_MR fuel XR_MR {
        if xa_pct(50) == 1 {
            let h = xa_hash();
            xr_ring_set(c, p, h);
            xr_seen_set(c, h, wadd(wsub(xr_now, 5), xa_below(wadd(xr_mexp, 6))));
        }
        p = p + 1;
    }
    xr_ptr_set(c, xa_below(xr_rs));
    if xa_fp == 1 {
        xa_fworld(c);
    }
    return 0;
}

// The next block's environment.
fn xa_env() -> u64 {
    if xr_now > 1000000000000 {
        rt_fatal(XR_BAD);
        return 0;
    }
    xr_now = xr_add(xr_now, xa_in(1, 3));
    xr_bf = xa_in(8, 5);
    xr_cb = xa_below(XR_MC);
    return 0;
}

fn xa_case() -> XaCase {
    let x = xa_below(xa_wsum);
    let i = 0;
    while i < XA_NC fuel XA_NC {
        let w = xa_w[i];
        if x < w {
            return XaCase(i);
        }
        x = x - w;
        i = i + 1;
    }
    return XaCase.Plain;
}

// Appends a hot transaction with default fields to block b: its index, or
// XR_MN when b is full. The caller adjusts fields with xr_fset.
fn xa_tx(b: u64, cs: u64) -> u64 {
    let n = xr_len(b);
    if n >= XR_MN {
        return XR_MN;
    }
    xr_setlen(b, n + 1);
    let ttk = xa_tok();
    let ftk = ttk;
    if xa_pct(30) == 1 {
        ftk = xa_tok();
    }
    let snd = xa_acct();
    let rcp = xa_acct();
    let gl = xa_in(XR_INTR + 300000, 50000);
    if xa_calm == 0 && xa_pct(40) == 1 {
        gl = xa_in(XR_INTR + 15000, 20000);
    }
    let h = 0;
    if xa_calm == 1 {
        snd = xa_rich(ftk);
        rcp = xa_held(ttk);
        h = xa_in(1, XR_MH - 1);
    } else {
        h = xa_hash();
    }
    let bal = xr_bal_get(0, ttk, snd);
    let amt = xa_below(bal / 2 + 1);
    if xa_calm == 1 {
        amt = xa_below(bal / 8 + 1);
    }
    let f = 0;
    while f < XR_NF fuel XR_NF {
        xr_fset(b, n, f, 0);
        f = f + 1;
    }
    xr_fset(b, n, XF_KIND, XrKind.Hot);
    xr_fset(b, n, XF_SND, snd);
    xr_fset(b, n, XF_RCP, rcp);
    xr_fset(b, n, XF_PAY, snd);
    xr_fset(b, n, XF_FTK, ftk);
    xr_fset(b, n, XF_TTK, ttk);
    xr_fset(b, n, XF_AMT, amt);
    xr_fset(b, n, XF_GL, gl);
    xr_fset(b, n, XF_MAXF, xr_add(xr_bf, xa_below(6)));
    xr_fset(b, n, XF_PRIO, xa_below(4));
    xr_fset(b, n, XF_HASH, h);
    xr_fset(b, n, XF_VB, xr_add(xr_now, xa_in(1, xr_mexp)));
    xr_fset(b, n, XF_ID, xa_id);
    xr_fset(b, n, XF_CASE, cs);
    xa_id = wadd(xa_id, 1);
    if cs < 16 {
        xa_cc[cs] = wadd(xa_cc[cs], 1);
    }
    return n;
}

// Re-points transaction j of block b at sender s, its amount redrawn
// from the committed balance (state 0).
fn xa_sender(b: u64, j: u64, s: u64) -> u64 {
    xr_fset(b, j, XF_SND, s);
    xr_fset(b, j, XF_PAY, s);
    let bal = xr_bal_get(0, xr_f(b, j, XF_TTK), s);
    xr_fset(b, j, XF_AMT, xa_below(bal / 2 + 1));
    return 0;
}

// The fee transaction j of block b charges (gas limit * effective price).
fn xa_coll(b: u64, j: u64) -> u64 {
    let maxf = xr_f(b, j, XF_MAXF);
    let p = xr_add(xr_bf, xr_f(b, j, XF_PRIO));
    if maxf < p {
        p = maxf;
    }
    return xr_spend(xr_f(b, j, XF_GL), p);
}

// An account with no balance in token t, or any account.
fn xa_fresh(t: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let a = xa_acct();
        if xr_bal_get(0, t, a) == 0 {
            return a;
        }
        k = k + 1;
    }
    return xa_acct();
}

// An account holding some of token t, or any account.
fn xa_held(t: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let a = xa_acct();
        if xr_bal_get(0, t, a) != 0 {
            return a;
        }
        k = k + 1;
    }
    return xa_acct();
}

// A rich account in token t (the largest of a few tries).
fn xa_rich(t: u64) -> u64 {
    let best = xa_acct();
    let k = 0;
    while k < 6 fuel 6 {
        let a = xa_acct();
        if xr_bal_get(0, t, a) > xr_bal_get(0, t, best) {
            best = a;
        }
        k = k + 1;
    }
    return best;
}

// Transaction j of block b made invalid on its own fields: past
// valid_before, no valid_before, past the window, a bad price, a gas limit
// below intrinsic or above the block's.
fn xa_expire(b: u64, j: u64) -> u64 {
    let k = xa_below(6);
    if k == 0 {
        xr_fset(b, j, XF_VB, xr_sub(xr_now, xa_below(3)));
    } else if k == 1 {
        xr_fset(b, j, XF_VB, 0);
    } else if k == 2 {
        xr_fset(b, j, XF_VB, xr_add(xr_add(xr_now, xr_mexp), xa_in(1, 4)));
    } else if k == 3 {
        xr_fset(b, j, XF_PRIO, xr_add(xr_f(b, j, XF_MAXF), 1));
    } else if k == 4 {
        xr_fset(b, j, XF_GL, 20000);
    } else {
        xr_fset(b, j, XF_GL, xr_add(xr_bgl, 1));
    }
    return 0;
}

// One case's transactions appended to block b.
fn xa_gen(b: u64, cs: XaCase) -> u64 {
    let j = xa_tx(b, cs);
    if j >= XR_MN {
        return 0;
    }
    let ttk = xr_f(b, j, XF_TTK);
    let snd = xr_f(b, j, XF_SND);
    if cs == XaCase.HotSnd {
        xa_sender(b, j, xa_hs);
        let bal = xr_bal_get(0, ttk, xa_hs);
        xr_fset(b, j, XF_AMT, xa_below(bal / 6 + 1));
        if xa_pct(50) == 1 {
            xr_fset(b, j, XF_FTK, ttk);
        }
    } else if cs == XaCase.Self {
        xr_fset(b, j, XF_RCP, snd);
    } else if cs == XaCase.Credit {
        // s spends more than it has; a rich account credits the rest
        let s = snd;
        let bs = xr_bal_get(0, ttk, s);
        let m = xa_in(1000, 5000);
        let ex = 0;
        if xr_f(b, j, XF_FTK) == ttk {
            ex = xa_coll(b, j);
        }
        let amt = xr_add(xr_add(bs, 1), xa_below(m));
        if amt > ex {
            amt = amt - ex;
        }
        xr_fset(b, j, XF_AMT, amt);
        let k = xa_tx(b, XaCase.Credit);
        if k < XR_MN {
            xa_sender(b, k, xa_rich(ttk));
            xr_fset(b, k, XF_TTK, ttk);
            xr_fset(b, k, XF_RCP, s);
            xr_fset(b, k, XF_AMT, m);
            if xa_pct(70) == 1 {
                // the credit first: swap the two
                let f = 0;
                while f < XR_NF fuel XR_NF {
                    let v = xr_f(b, j, f);
                    xr_fset(b, j, f, xr_f(b, k, f));
                    xr_fset(b, k, f, v);
                    f = f + 1;
                }
            }
        }
    } else if cs == XaCase.SameTok && xa_calm == 1 {
        xr_fset(b, j, XF_FTK, ttk);
    } else if cs == XaCase.SameTok {
        xr_fset(b, j, XF_FTK, ttk);
        let bs = xr_bal_get(0, ttk, snd);
        let co = xa_coll(b, j);
        if bs > co {
            let rest = bs - co;
            let cut = xa_below(4);
            if rest > cut {
                rest = rest - cut;
            }
            xr_fset(b, j, XF_AMT, rest);
        }
    } else if cs == XaCase.DupH {
        xr_fset(b, j, XF_HASH, xa_old_hash());
    } else if cs == XaCase.Expired {
        xa_expire(b, j);
        if xa_multi == 1 && xa_pct(50) == 1 {
            xa_expire(b, j);         // a second one: which check fails first
        }
    } else if cs == XaCase.General {
        if xa_pct(50) == 1 {
            xr_fset(b, j, XF_KIND, XrKind.Spon);
            let p = xa_rich(xr_f(b, j, XF_FTK));
            if xa_pct(10) == 1 {
                p = snd;
            }
            xr_fset(b, j, XF_PAY, p);
        } else {
            xr_fset(b, j, XF_KIND, XrKind.TwoD);
            xr_fset(b, j, XF_VB, 0);
            let nn = xa_n2[snd % 64];
            if xa_pct(80) == 1 {
                xa_n2[snd % 64] = wadd(nn, 1);
            } else {
                nn = wadd(nn, xa_below(3));
                nn = wsub(nn, 1);
            }
            xr_fset(b, j, XF_NONCE, nn);
        }
    } else if cs == XaCase.Zero {
        xr_fset(b, j, XF_AMT, 0);
    } else if cs == XaCase.Exact {
        let bs = xr_bal_get(0, ttk, snd);
        if xr_f(b, j, XF_FTK) == ttk {
            let co = xa_coll(b, j);
            if bs >= co {
                xr_fset(b, j, XF_AMT, bs - co);
            }
        } else {
            xr_fset(b, j, XF_AMT, bs);
        }
    } else if cs == XaCase.Fresh {
        xr_fset(b, j, XF_RCP, xa_fresh(ttk));
        xr_fset(b, j, XF_AMT, xa_in(1, 100));
    } else if cs == XaCase.Oog {
        xr_fset(b, j, XF_GL, xa_in(XR_INTR + 9000, 14000));
        if xa_pct(50) == 1 {
            xr_fset(b, j, XF_RCP, xa_fresh(ttk));
        }
    } else if cs == XaCase.FeeLow {
        xr_fset(b, j, XF_MAXF, xr_add(xr_bf, 40));
        xr_fset(b, j, XF_GL, xa_in(XR_INTR + 300000, 300000));
    } else if cs == XaCase.Evict {
        // a hash a ring slot near the pointer holds
        let p = xr_ptr_get(0);
        let q = xr_add(p, xa_below(wadd(xa_nblk, 1)));
        if xr_rs != 0 {
            let h = xr_ring_get(0, q % xr_rs);
            if h != 0 {
                xr_fset(b, j, XF_HASH, h);
            }
        }
    }
    return 0;
}

// A calm block's case: plain transfers mostly, the hot sender, self,
// fee token == transfer token, zero amounts, and now and then a spend
// only a same-block credit covers.
fn xa_case_calm() -> XaCase {
    if xa_pct(8) == 1 {
        return XaCase.Credit;
    }
    let k = xa_below(8);
    if k == 4 {
        return XaCase.HotSnd;
    }
    if k == 5 {
        return XaCase.Self;
    }
    if k == 6 {
        return XaCase.SameTok;
    }
    if k == 7 {
        return XaCase.Zero;
    }
    return XaCase.Plain;
}

// Appends a block's new transactions to block b (which may already hold
// deferred ones), against committed state 0. Nearly half the blocks are
// calm: rich senders, small amounts, wide hashes, at most a quarter of
// the ring, general transactions last.
fn xa_block(b: u64) -> u64 {
    xa_calm = xa_pct(45);
    xa_lch = 0;
    let a = 0;
    while a < XR_MA fuel XR_MA {
        xa_n2[a] = xr_n2d_get(0, a);
        a = a + 1;
    }
    if xa_calm == 1 {
        xa_hs = xa_rich(xa_tok());
        let q = xr_rs / 4;
        if q == 0 {
            q = 1;
        }
        let want = xr_add(xr_len(b), xa_in(1, q));
        let it = 0;
        while it < XR_MN && xr_len(b) < want fuel XR_MN {
            if xa_fp == 1 {
                if xa_pct(xa_fpp) == 1 {
                    xa_fgen(b);
                } else {
                    xa_gen(b, xa_case_calm());
                }
            } else {
                xa_gen(b, xa_case_calm());
            }
            it = it + 1;
        }
        let ng = xa_below(3);
        let g = 0;
        while g < ng && g < 3 fuel 3 {
            xa_gen(b, XaCase.General);
            g = g + 1;
        }
        return 0;
    }
    xa_hs = xa_acct();
    let want = xr_add(xr_len(b), xa_in(1, xa_nblk));
    let it = 0;
    while it < XR_MN && xr_len(b) < want fuel XR_MN {
        if xa_fp == 1 {
            if xa_pct(xa_fpp) == 1 {
                xa_fgen(b);
            } else {
                xa_gen(b, xa_case());
            }
        } else {
            xa_gen(b, xa_case());
        }
        it = it + 1;
    }
    return 0;
}


// ---- footprinted general ops (tests/xe_fprop.tl) ------------------------------
// With xa_fp = 1 (0 by default, when nothing here draws a number and every
// older driver's stream is unchanged) the world also gets the general ops'
// cells (xe_ref.tl xr_x: supplies, caps, issuers, portals, storage
// credits) and a block's draws are general ops xa_fpp percent of the time,
// in these cases (xa_fw weights; XF_CASE 16 + case):
//
//   XaOp.Mint    a mint by an issuer, sometimes two to an account holding none
//   XaOp.MintHot a mint to the block's hot sender, who spends more than it
//                held before (in either order)
//   XaOp.Cap     past the supply cap: one mint, or two only together
//   XaOp.Burn    a burn: within, near or past the balance, by an issuer or
//                the hot sender
//   XaOp.SetCap  a new cap (sometimes below the supply), then sometimes a
//                mint between the old cap and the new
//   XaOp.Open    a channel open: an id the block opened already, the hot
//                sender near its balance, a zero deposit, another token's id
//   XaOp.ZDep    a portal deposit, by the hot sender, two on one portal
//   XaOp.ZWd     a withdrawal near or past the portal's balance
//   XaOp.Vault   a vault deposit or redemption
//   XaOp.FeeTok  a burn, open or deposit in the sender's fee token, its
//                amount near the balance less the fee
//   XaOp.Role    the token's admin revokes an issuer (or grants an
//                account) the issuer role, then sometimes that account mints
enum XaOp {
    Mint,
    MintHot,
    Cap,
    Burn,
    SetCap,
    Open,
    ZDep,
    ZWd,
    Vault,
    FeeTok,
    Role,
}
const XA_FNC = 11;

var xa_fp: u64;                      // 1: general ops (tests/xe_fprop.tl)
var xa_fpp: u64;                     // percent of a block's draws that are general ops
var xa_fw: [u64; 16];                // case weights
var xa_fwsum: u64;
var xa_fcc: [u64; 16];               // ops per case
var xa_lch: u64;                     // 1 + the last channel id this block opened (0: none)

// The general ops' cells of world c (after xa_world's own draws).
fn xa_fworld(c: u64) -> u64 {
    xa_fpp = xa_pick(4, 15, 25, 40, 40);
    xa_fwsum = 0;
    let i = 0;
    while i < XA_FNC fuel XA_FNC {
        let w = xa_in(1, 8);
        if xa_pct(10) == 1 {
            w = 0;
        }
        xa_fw[i] = w;
        xa_fwsum = wadd(xa_fwsum, w);
        i = i + 1;
    }
    if xa_fwsum == 0 {
        xa_fw[XaOp.Mint] = 1;
        xa_fwsum = 1;
    }
    let t = 0;
    while t < XR_MT fuel XR_MT {
        let sum = 0;
        let a = 0;
        while a < XR_MA fuel XR_MA {
            sum = xr_add(sum, xr_bal_get(c, t, a));
            if xa_pct(12) == 1 {
                xr_x_set(c, xr_o_ta(XO_ROLE, t, a), 1);
            }
            a = a + 1;
        }
        xr_x_set(c, xr_o_ta(XO_ROLE, t, xa_acct()), 1);
        xr_x_set(c, XO_ADM + t, xa_acct());
        let z = 0;
        while z < XR_MZ fuel XR_MZ {
            let zb = xa_below(40000);
            xr_x_set(c, xr_o_zt(XO_ZBAL, z, t), zb);
            xr_x_set(c, xr_o_zt(XO_ZACT, z, t), xa_pct(85));
            sum = xr_add(sum, zb);
            z = z + 1;
        }
        let sup = xr_add(sum, xa_below(100000));
        xr_x_set(c, XO_SUP + t, sup);
        xr_x_set(c, XO_CAP + t, xr_add(sup, xa_pick(4, xa_below(200), xa_below(2000), xa_in(2000, 50000), xa_in(50000, 1000000))));
        t = t + 1;
    }
    let a = 0;
    while a < XR_MA fuel XR_MA {
        xr_x_set(c, XO_SCR + a, xa_below(3));
        a = a + 1;
    }
    let z = 0;
    while z < XR_MZ fuel XR_MZ {
        xr_x_set(c, XO_ZSQ + z, xa_acct());
        xr_x_set(c, XO_ZQ + z, xa_next());
        xr_x_set(c, XO_ZW + z, xa_next());
        z = z + 1;
    }
    return 0;
}

fn xa_fcase() -> XaOp {
    let x = xa_below(xa_fwsum);
    let i = 0;
    while i < XA_FNC fuel XA_FNC {
        let w = xa_fw[i];
        if x < w {
            return XaOp(i);
        }
        x = x - w;
        i = i + 1;
    }
    return XaOp.Mint;
}

// An issuer of token t (committed state 0), or any account.
fn xa_issuer(t: u64) -> u64 {
    let k = 0;
    while k < 12 fuel 12 {
        let a = xa_acct();
        if xr_x_get(0, xr_o_ta(XO_ROLE, t, a)) == 1 {
            return a;
        }
        k = k + 1;
    }
    let a = 0;
    while a < xr_na && a < XR_MA fuel XR_MA {
        if xr_x_get(0, xr_o_ta(XO_ROLE, t, a)) == 1 {
            return a;
        }
        a = a + 1;
    }
    return xa_acct();
}

// Room under token t's cap (committed).
fn xa_room(t: u64) -> u64 {
    if t >= XR_MT {
        rt_fatal(XR_BAD);
        return 0;
    }
    let sup = xr_x_get(0, XO_SUP + t);
    let cap = xr_x_get(0, XO_CAP + t);
    if cap > sup {
        return cap - sup;
    }
    return 0;
}

// Appends general op kind by sender s on token t to block b: its index, or
// XR_MN when b is full. The caller sets the amount and the rest.
fn xa_ftx(b: u64, kind: XrKind, s: u64, t: u64, cs: u64) -> u64 {
    let n = xr_len(b);
    if n >= XR_MN || s >= XR_MA || t >= XR_MT {
        return XR_MN;
    }
    xr_setlen(b, n + 1);
    let f = 0;
    while f < XR_NF fuel XR_NF {
        xr_fset(b, n, f, 0);
        f = f + 1;
    }
    let ftk = t;
    if xa_pct(60) == 1 {
        ftk = xa_tok();
    }
    let base = XG_MINT;
    if kind == XrKind.Burn {
        base = XG_BURN;
    } else if kind == XrKind.SetCap {
        base = XG_CAP;
    } else if kind == XrKind.Open {
        base = XG_OPEN;
    } else if kind == XrKind.ZDep {
        base = XG_ZDEP;
    } else if kind == XrKind.ZWd {
        base = XG_ZWD;
    } else if kind == XrKind.Role {
        base = XG_ROLE;
    } else if kind == XrKind.VDep || kind == XrKind.VWd {
        base = XG_VDEP;
    }
    let gl = xr_add(XR_INTR + base, xa_in(6000, 30000));
    if xa_pct(12) == 1 {
        gl = xr_add(XR_INTR + base, xa_in(3000, 2000));   // a 0 -> x credit runs out
    }
    let nn = xa_n2[s % 64];
    if xa_pct(90) == 1 {
        xa_n2[s % 64] = wadd(nn, 1);
    } else {
        nn = wsub(wadd(nn, xa_below(3)), 1);
    }
    xr_fset(b, n, XF_KIND, kind);
    xr_fset(b, n, XF_SND, s);
    xr_fset(b, n, XF_PAY, s);
    xr_fset(b, n, XF_RCP, xa_acct());
    xr_fset(b, n, XF_FTK, ftk);
    xr_fset(b, n, XF_TTK, t);
    xr_fset(b, n, XF_GL, gl);
    xr_fset(b, n, XF_MAXF, xr_add(xr_bf, xa_below(6)));
    xr_fset(b, n, XF_PRIO, xa_below(4));
    xr_fset(b, n, XF_NONCE, nn);
    xr_fset(b, n, XF_ID, xa_id);
    xr_fset(b, n, XF_CASE, wadd(16, cs));
    xa_id = wadd(xa_id, 1);
    if cs < 16 {
        xa_fcc[cs] = wadd(xa_fcc[cs], 1);
    }
    return n;
}

// The fee op j of block b charges (gas limit * effective price).
fn xa_fcoll(b: u64, j: u64) -> u64 {
    return xa_coll(b, j);
}

// A mint of amount m by an issuer of t to r.
fn xa_mint(b: u64, t: u64, r: u64, m: u64, cs: XaOp) -> u64 {
    let j = xa_ftx(b, XrKind.Mint, xa_issuer(t), t, cs);
    if j < XR_MN {
        xr_fset(b, j, XF_RCP, r);
        xr_fset(b, j, XF_AMT, m);
    }
    return j;
}

// One case's general ops appended to block b.
fn xa_fgen(b: u64) -> u64 {
    let cs = xa_fcase();
    let t = xa_tok();
    let room = xa_room(t);
    if cs == XaOp.Mint {
        let r = xa_held(t);
        let fr = xa_pct(20);
        if fr == 1 {
            r = xa_fresh(t);
        }
        xa_mint(b, t, r, xa_below(room / 3 + 2), cs);
        if fr == 1 && xa_pct(50) == 1 {
            xa_mint(b, t, r, xa_below(room / 3 + 2), cs);   // 0 -> x, then x -> y
        }
    } else if cs == XaOp.MintHot {
        let m = xa_in(1, room / 4 + 1);
        let first = xa_pct(70);
        if first == 1 {
            xa_mint(b, t, xa_hs, m, cs);
        }
        let k = xa_tx(b, XaCase.HotSnd);
        if k < XR_MN {
            xr_fset(b, k, XF_TTK, t);
            xa_sender(b, k, xa_hs);
            xr_fset(b, k, XF_AMT, xr_add(xr_bal_get(0, t, xa_hs), xa_below(wadd(m, 1))));
        }
        if first == 0 {
            xa_mint(b, t, xa_hs, m, cs);
        }
    } else if cs == XaOp.Cap {
        if xa_pct(50) == 1 {
            xa_mint(b, t, xa_held(t), xr_add(room, xa_in(1, 500)), cs);
        } else {
            let m = wadd(wmul(room / 3, 2), 1);
            xa_mint(b, t, xa_held(t), m, cs);
            xa_mint(b, t, xa_held(t), m, cs);
        }
    } else if cs == XaOp.Burn {
        let s = xa_issuer(t);
        if xa_pct(30) == 1 {
            s = xa_hs;
        }
        let j = xa_ftx(b, XrKind.Burn, s, t, cs);
        if j < XR_MN {
            let bs = xr_bal_get(0, t, s);
            let amt = xa_below(bs / 2 + 1);
            let k = xa_below(4);
            if k == 0 {
                amt = xr_add(bs, xa_in(1, 100));
            } else if k == 1 && bs > 3 {
                amt = xr_sub(bs, xa_below(3));
            }
            xr_fset(b, j, XF_AMT, amt);
        }
    } else if cs == XaOp.SetCap {
        let sup = xr_x_get(0, XO_SUP + t);
        let nc = xr_add(sup, xa_below(3000));
        if xa_pct(15) == 1 && sup > 600 {
            nc = xr_sub(sup, xa_in(1, 500));
        }
        let j = xa_ftx(b, XrKind.SetCap, xa_issuer(t), t, cs);
        if j < XR_MN {
            xr_fset(b, j, XF_AMT, nc);
        }
        if nc >= sup && xa_pct(50) == 1 {
            xa_mint(b, t, xa_held(t), xr_add(nc - sup, xa_in(1, 500)), cs);
        }
    } else if cs == XaOp.Open || (cs == XaOp.FeeTok && xa_pct(33) == 1) {
        let s = xa_acct();
        if xa_pct(30) == 1 {
            s = xa_hs;
        }
        let ch = xa_below(XR_MCH);
        if xa_lch != 0 && xa_pct(20) == 1 {
            ch = wsub(xa_lch, 1) % XR_MCH;
        }
        if xr_nt == 0 {
            rt_fatal(XR_BAD);
            return 0;
        }
        let ct = ch % xr_nt;
        if xa_pct(10) == 1 {
            ct = xa_tok();
        }
        let j = xa_ftx(b, XrKind.Open, s, ct, cs);
        if j < XR_MN {
            let bs = xr_bal_get(0, ct, s);
            let amt = xa_below(bs / 2 + 1);
            if xa_pct(25) == 1 && bs > 3 {
                amt = xr_sub(bs, xa_below(3));
            }
            if xa_pct(5) == 1 {
                amt = 0;
            }
            if cs == XaOp.FeeTok {
                xr_fset(b, j, XF_FTK, ct);
                let co = xa_fcoll(b, j);
                if bs > co {
                    amt = xr_sub(xr_sub(bs, co), xa_below(xr_min(xr_sub(bs, co), 3)));
                }
            }
            xr_fset(b, j, XF_AMT, amt);
            xr_fset(b, j, XF_HASH, ch);
            xa_lch = wadd(ch, 1);
        }
    } else if cs == XaOp.ZDep || (cs == XaOp.FeeTok && xa_pct(50) == 1) {
        let z = xa_below(XR_MZ);
        let nd = 1;
        if xa_pct(40) == 1 {
            nd = 2;
        }
        let d = 0;
        while d < nd && d < 2 fuel 2 {
            let s = xa_acct();
            if d == 0 && xa_pct(40) == 1 {
                s = xa_hs;
            }
            let j = xa_ftx(b, XrKind.ZDep, s, t, cs);
            if j < XR_MN {
                let bs = xr_bal_get(0, t, s);
                let amt = xa_below(bs / 3 + 1);
                if cs == XaOp.FeeTok {
                    xr_fset(b, j, XF_FTK, t);
                    let co = xa_fcoll(b, j);
                    if bs > co {
                        amt = xr_sub(xr_sub(bs, co), xa_below(xr_min(xr_sub(bs, co), 3)));
                    }
                }
                xr_fset(b, j, XF_AMT, amt);
                xr_fset(b, j, XF_HASH, z);
            }
            d = d + 1;
        }
    } else if cs == XaOp.ZWd {
        let z = xa_below(XR_MZ);
        let s = xr_x_get(0, XO_ZSQ + z % XR_MZ);
        if xa_pct(15) == 1 {
            s = xa_acct();
        }
        let j = xa_ftx(b, XrKind.ZWd, s, t, cs);
        if j < XR_MN {
            let zb = xr_x_get(0, xr_o_zt(XO_ZBAL, z, t));
            let amt = xa_below(xr_add(zb, 200));
            if xa_pct(30) == 1 && zb > 3 {
                amt = xr_sub(zb, xa_below(3));
            }
            let r = xa_held(t);
            if xa_pct(20) == 1 {
                r = xa_fresh(t);
            }
            xr_fset(b, j, XF_AMT, amt);
            xr_fset(b, j, XF_HASH, z);
            xr_fset(b, j, XF_RCP, r);
        }
    } else if cs == XaOp.Role {
        let a = xa_issuer(t);
        let has = 0;
        if xa_pct(40) == 1 {
            a = xa_acct();
            has = 1;
        }
        let ad = xr_x_get(0, XO_ADM + t % XR_MT);
        if xa_pct(10) == 1 {
            ad = xa_acct();
        }
        let j = xa_ftx(b, XrKind.Role, ad, t, cs);
        if j < XR_MN {
            xr_fset(b, j, XF_RCP, a);
            xr_fset(b, j, XF_AMT, has);
        }
        if xa_pct(60) == 1 {
            let k = xa_ftx(b, XrKind.Mint, a, t, cs);
            if k < XR_MN {
                xr_fset(b, k, XF_RCP, xa_held(t));
                xr_fset(b, k, XF_AMT, xa_below(room / 3 + 2));
            }
        }
    } else if cs == XaOp.Vault {
        let s = xa_acct();
        if xa_pct(50) == 1 {
            let j = xa_ftx(b, XrKind.VDep, s, t, cs);
            if j < XR_MN {
                xr_fset(b, j, XF_AMT, xa_below(xr_bal_get(0, t, s) / 3 + 1));
            }
        } else {
            let j = xa_ftx(b, XrKind.VWd, s, t, cs);
            if j < XR_MN {
                xr_fset(b, j, XF_AMT, xa_below(xr_add(xr_x_get(0, xr_o_ta(XO_VSH, t, s)), 2)));
            }
        }
    } else {
        // XaOp.FeeTok's burn
        let s = xa_issuer(t);
        let j = xa_ftx(b, XrKind.Burn, s, t, cs);
        if j < XR_MN {
            xr_fset(b, j, XF_FTK, t);
            let bs = xr_bal_get(0, t, s);
            let co = xa_fcoll(b, j);
            let amt = 0;
            if bs > co {
                amt = xr_sub(xr_sub(bs, co), xa_below(xr_min(xr_sub(bs, co), 3)));
            }
            xr_fset(b, j, XF_AMT, amt);
        }
    }
    return 0;
}
