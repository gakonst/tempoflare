// exec/word.tl's w_from_be (the n big-endian bytes at buf[off..] as a
// word) against a byte-at-a-time reference, for every n from 0 to 32 at
// every offset 0..15 of random buffers, so its 20-, 16- and 32-byte load
// paths read exactly the bytes the reference reads (the bytes around them
// are random too) and write every limb, and one known 20-byte address.
// Self-checking: prints 'from_be ok checks=N mismatches=0' and exits 1 on
// any mismatch.

var fb_m_ok: [u8; 32] = "from_be ok checks=";
var fb_m_bad: [u8; 32] = "from_be FAIL checks=";
var fb_m_mis: [u8; 16] = " mismatches=";
var fb_rng: u64;

// The NUL-terminated string in the n bytes at p.
@span(p, n) fn fb_puts(p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 32 && load8(p + i) != 0 fuel 32 {
        put(load8(p + i));
        i = i + 1;
    }
    return 0;
}

fn fb_next() -> u64 {
    fb_rng = wadd(wmul(fb_rng, 6364136223846793005), 1442695040888963407);
    return fb_rng >> 33;
}

// The reference: byte i goes to limb p / 8 at bit (p % 8) * 8, p = n - 1 - i.
fn fb_ref(d: u64, buf: u64, off: u64, n: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        store64(d + 8 * k, 0);
        k = k + 1;
    }
    let i = 0;
    let p = n;
    while i < n && p > 0 fuel 32 {
        p = p - 1;
        let a = d + 8 * (p / 8);
        store64(a, load64(a) | (load8(buf + off + i) << ((p % 8) * 8)));
        i = i + 1;
    }
    return 0;
}

fn fb_same(a: u64, b: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        if load64(a + 8 * k) != load64(b + 8 * k) {
            return 0;
        }
        k = k + 1;
    }
    return 1;
}

fn main() -> u64 {
    fb_rng = 20;
    let buf = rt_alloc(4096);
    let a = rt_alloc(4096);
    let b = a + 64;
    let checks = 0;
    let bad = 0;
    let r = 0;
    while r < 64 fuel 64 {
        let i = 0;
        while i < 64 fuel 64 {
            store8(buf + i, fb_next() & 255);
            i = i + 1;
        }
        let off = 0;
        while off < 16 fuel 16 {
            let n = 0;
            while n <= 32 fuel 33 {
                // a destination full of garbage: every limb must be written
                store64(b, fb_next());
                store64(b + 8, fb_next());
                store64(b + 16, fb_next());
                store64(b + 24, fb_next());
                fb_ref(a, buf, off, n);
                w_from_be(b, buf, off, n);
                if fb_same(a, b) == 0 {
                    bad = wadd(bad, 1);
                }
                checks = wadd(checks, 1);
                n = n + 1;
            }
            off = off + 1;
        }
        r = r + 1;
    }
    // bytes 0x01..0x14 as an address
    let i = 0;
    while i < 20 fuel 20 {
        store8(buf + 3 + i, i + 1);
        i = i + 1;
    }
    w_from_be(b, buf, 3, 20);
    if load64(b) != 0x0d0e0f1011121314 || load64(b + 8) != 0x05060708090a0b0c || load64(b + 16) != 0x01020304 || load64(b + 24) != 0 {
        bad = wadd(bad, 1);
    }
    checks = wadd(checks, 1);
    if bad == 0 {
        fb_puts(bufaddr(fb_m_ok), 32);
    } else {
        fb_puts(bufaddr(fb_m_bad), 32);
    }
    put_num(checks);
    fb_puts(bufaddr(fb_m_mis), 16);
    put_num(bad);
    put('\n');
    flush();
    return bad != 0;
}
