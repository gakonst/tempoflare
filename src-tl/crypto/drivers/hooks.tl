// Driver for src-tl/crypto/hooks.tl, linked by src-tl/tests/crypto_hooks.tl
// (crypto_hooks.files). Each stdin line is "HASH PARITY R S" (hex 64,
// decimal digit, hex 64, hex 64); prints secp256k1_recover's status and, on
// 0, the 40-hex-digit address. A malformed line exits 4.

@range(MAX_SRC) var hp: u64;
var hk_h: [u8; 32];
var hk_r: [u8; 32];
var hk_s: [u8; 32];
var hk_o: [u8; 20];

fn hk_hexv(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    exit(4);
    return 0;
}

// Skips blanks and a 0x prefix.
fn hk_skip() -> u64 {
    let p = hp;
    while p < len && at(p) == ' ' fuel MAX_SRC {
        p = p + 1;
    }
    if p + 1 < len && at(p) == '0' && at(p + 1) == 'x' {
        p = p + 2;
    }
    hp = p;
    return 0;
}

// 32 big-endian bytes from 64 hex digits into dst.
@span(dst, 32)
fn hk_word(dst: u64) -> u64 {
    hk_skip();
    let p = hp;
    let i = 0;
    while i < 32 fuel 32 {
        store8(dst + i, (hk_hexv(at(p)) & 15) * 16 + (hk_hexv(at(p + 1)) & 15));
        if p + 2 > len {
            exit(4);
        }
        p = p + 2;
        i = i + 1;
    }
    hp = p;
    return 0;
}

fn hk_nib(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return 'a' + v - 10;
}

fn hooks_drv_main() -> u64 {
    read_all();
    hp = 0;
    let it = 0;
    while it < MAX_SRC && hp < len fuel MAX_SRC {
        it = it + 1;
        hk_word(bufaddr(hk_h));
        hk_skip();
        let c = at(hp);
        if c < '0' || c > '9' || hp >= len {
            exit(4);
            return 1;
        }
        hp = hp + 1;
        hk_word(bufaddr(hk_r));
        hk_word(bufaddr(hk_s));
        let st = secp256k1_recover(bufaddr(hk_h), c - '0', bufaddr(hk_r), bufaddr(hk_s), bufaddr(hk_o));
        put_num(st);
        if st == 0 {
            put(' ');
            let i = 0;
            while i < 20 fuel 20 {
                put(hk_nib(hk_o[i] >> 4));
                put(hk_nib(hk_o[i] & 15));
                i = i + 1;
            }
        }
        put('\n');
        let p = hp;
        while p < len && at(p) != '\n' fuel MAX_SRC {
            p = p + 1;
        }
        hp = p;
        if p < len {
            hp = p + 1;
        }
    }
    flush();
    return 0;
}
