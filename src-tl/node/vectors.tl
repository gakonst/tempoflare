// Vector input for node drivers: the whole of stdin in inb, and readers for
// the lines src-tl/node/fetch.sh writes ("B <number> <hash> <ntx>",
// "T <tx hash>", "R <raw block hex>"), plus numbered output words.

@deterministic;

// the input line buffer and a raw block: 32 and 8 MiB in wasm (tl0c/parse.tl TL_WASM)
const IN_CAP = 268435456 - TL_WASM * (268435456 - 33554432);
var inb: [u8; IN_CAP];
var in_len: Len;
var ip: u64;
var in_trunc: u64;   // read_in hit IN_CAP and dropped the input's tail

var raw: u64;      // arena: decoded raw block
var tmp: u64;      // arena: scratch hash outputs
var bh: u64;       // arena: expected block hash
var txh: u64;      // arena: expected tx hashes (32 each)
const MAX_TX = 65536;
// Raw block buffer (tl0's arena is 16 GiB from selfhost3 9d9e9b8, so the
// node drivers keep half the input buffer again, as before the 1 GiB squeeze).
const RAW_CAP = 134217728 - TL_WASM * (134217728 - 8388608);

@halts("unreviewed") fn vec_read(off: u64) -> u64 {
    if off > IN_CAP {
        exit(5);
    }
    return read(0, inb, off, IN_CAP - off);
}

fn read_in() -> u64 {
    let k = 0;
    while k < 268435457 fuel 268435457 {
        k = k + 1;
        let n = in_len;
        if n > IN_CAP {
            exit(5);
        }
        let r = vec_read(n);
        if r == 0 {
            break;
        }
        // A read error (-errno) exits as the old checked in_len + r trapped.
        if r > IN_CAP - n {
            exit(5);
        }
        n = n + r;
        in_len = n;
        if n == IN_CAP {
            // Input larger than the buffer: keep the complete lines read so
            // far and drop the rest (in_trunc tells the driver).
            cap_hit(CapKind.Input);
            in_trunc = 1;
            while n > 0 && inb[n - 1] != '\n' fuel IN_CAP {
                n = n - 1;
            }
            in_len = n;
            break;
        }
    }
    return 0;
}

fn skip_sp() -> u64 {
    let n = in_len;
    if n > IN_CAP {
        exit(5);
    }
    let p = ip;
    while p < n && (inb[p] == ' ' || inb[p] == '\n' || inb[p] == '\r') fuel IN_CAP {
        p = p + 1;
    }
    ip = p;
    return 0;
}

fn get_dec() -> u64 {
    skip_sp();
    let n = in_len;
    if n > IN_CAP {
        exit(5);
    }
    let p = ip;
    let v = 0;
    let d = 0;
    while d < 21 && p < n fuel 21 {
        let ch = inb[p];
        if ch < '0' || ch > '9' {
            break;
        }
        let c = ch - '0';
        if v > 1844674407370955161 {
            exit(5);
        }
        v = v * 10;
        if c > 18446744073709551615 - v {
            exit(5);
        }
        v = v + c;
        p = p + 1;
        ip = p;
        d = d + 1;
    }
    // A 22nd digit exits as the old loop ran out of fuel.
    if d == 21 && p < n {
        let ch = inb[p];
        if ch >= '0' && ch <= '9' {
            exit(5);
        }
    }
    return v;
}

// Hex token into dst; returns its byte count. Accepts an optional 0x. The
// token ends at a space or newline; any other non-hex byte, or an odd digit
// count, exits 5. Digits decode through hexv_t (255: not a hex digit).
var hexv_t: [u8; 256];
var hexv_ready: u64;

@total fn hexv_init() -> u64 {
    let c = 0;
    while c < 256 fuel 256 {
        hexv_t[c] = hex_val(c);
        c = c + 1;
    }
    hexv_ready = 1;
    return 0;
}

// Sixteen ASCII hex digits (x the first eight, little-endian, y the next)
// as eight bytes, when every one is 0-9 or a-f (hex16_ok = 1); else
// hex16_ok = 0 and get_hex takes those digits one pair at a time.
var hex16_ok: u64;

@total fn hex4(x: u64) -> u64 {
    let hi = 0x8080808080808080;
    if (x & hi) != 0 {
        hex16_ok = 0;
        return 0;
    }
    // per byte, top bit: c >= '0', c <= '9', c >= 'a', c <= 'f' (no byte
    // borrows from its neighbour: every byte is below 0x80)
    let dig = wsub(x | hi, 0x3030303030303030) & wsub(0xb9b9b9b9b9b9b9b9, x) & hi;
    let alpha = wsub(x | hi, 0x6161616161616161) & wsub(0xe6e6e6e6e6e6e6e6, x) & hi;
    if (dig | alpha) != hi {
        hex16_ok = 0;
        return 0;
    }
    let v = (x & 0x0f0f0f0f0f0f0f0f) + 9 * (alpha >> 7);
    // byte pairs (first digit high) into the low byte of each 16-bit lane,
    // then the four lanes' bytes together
    let p = ((v & 0x000f000f000f000f) << 4) | ((v & 0x0f000f000f000f00) >> 8);
    p = (p | (p >> 8)) & 0x0000ffff0000ffff;
    return (p | (p >> 16)) & 0xffffffff;
}

@total fn hex16(x: u64, y: u64) -> u64 {
    hex16_ok = 1;
    let a = hex4(x);
    let b = hex4(y);
    return a | (b << 32);
}

// Decodes the hex token at ip into dst and returns its byte count. A token
// longer than cap bytes is malformed input: exit 5 before any store at or past
// dst + cap, as every other malformed token here does.
@span(dst, cap) fn get_hex(dst: u64, cap: u64) -> u64 {
    skip_sp();
    let len = in_len;
    if len > IN_CAP {
        exit(5);
    }
    let p = ip;
    if p > len {
        return 0;
    }
    if p + 1 < len && inb[p] == '0' && inb[p + 1] == 'x' {
        p = p + 2;
    }
    if hexv_ready == 0 {
        hexv_init();
    }
    let n = 0;
    let base = bufaddr(inb);
    while p < len && len - p >= 16 fuel IN_CAP {
        let w = hex16(load64(base + p), load64(base + p + 8));
        if hex16_ok == 0 {
            break;
        }
        if n + 8 > cap {
            break;
        }
        store64(dst + n, w);
        n = n + 8;
        p = p + 16;
    }
    while p < len fuel IN_CAP {
        let c = inb[p];
        if c == ' ' || c == '
' {
            break;
        }
        if p + 1 >= len {
            exit(5);
        }
        let h = hexv_t[c];
        let l = hexv_t[inb[p + 1]];
        if h > 15 || l > 15 {
            exit(5);
        }
        if n >= cap {
            exit(5);
        }
        store8(dst + n, h * 16 + l);
        n = n + 1;
        p = p + 2;
    }
    ip = p;
    return n;
}

fn get_tag() -> u64 {
    skip_sp();
    let n = in_len;
    if n > IN_CAP {
        exit(5);
    }
    let p = ip;
    if p >= n {
        return 0;
    }
    let c = inb[p];
    ip = p + 1;
    return c;
}

// Output words, numbered by position: put_lbl(k) prints word k.
var lbl: [u8; 128] = "blocks decoded identical hash_ok ctx txs tx_hash_ok fail dec tail bytes hash ntx txh type enc2 ";

fn put_lbl(k: u64) -> u64 {
    let i = 0;
    while i < 128 && k > 0 fuel 128 {
        if lbl[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 128 && lbl[i] != ' ' fuel 128 {
        put(lbl[i]);
        i = i + 1;
    }
    return 0;
}


// Skips the rest of the current line (vector lines a driver does not use).
fn skip_line() -> u64 {
    let n = in_len;
    if n > IN_CAP {
        exit(5);
    }
    let p = ip;
    while p < n && inb[p] != '\n' fuel IN_CAP {
        p = p + 1;
    }
    ip = p;
    return 0;
}

unitless vec_read.off "the read position, kept u64: its one caller passes in_len, the length read so far (a Len), as the next write offset";
