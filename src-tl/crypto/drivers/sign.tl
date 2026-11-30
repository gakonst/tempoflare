// Signing driver, linked by src-tl/tests/crypto_sign.tl (crypto_sign.files):
// each stdin line is "key hash" in hex (64 digits each); prints r || s ||
// recid as 130 hex digits, or "err N" with sign_hash's result.

@range(MAX_SRC) var sd_pos: u64;
var sd_key: [u8; 32];
var sd_hash: [u8; 32];
var sd_sig: [u8; 72];

fn sd_hexval(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 16;
}

fn sd_nib(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return 'a' + v - 10;
}

// Parses 64 hex digits into 32 bytes at addr; returns 0 when malformed.
@span(addr, 32)
fn sd_hex32(addr: u64) -> u64 {
    let p = sd_pos;
    while p < len && (at(p) == ' ' || at(p) == '\t') fuel MAX_SRC {
        p = p + 1;
    }
    let i = 0;
    while i < 32 fuel 32 {
        if p + 1 >= len {
            sd_pos = p;
            return 0;
        }
        let a = sd_hexval(at(p));
        let b = sd_hexval(at(p + 1));
        if a > 15 || b > 15 {
            sd_pos = p;
            return 0;
        }
        store8(addr + i, a * 16 + b);
        p = p + 2;
        i = i + 1;
    }
    sd_pos = p;
    return 1;
}

fn sign_drv_main() -> u64 {
    read_all();
    let key = bufaddr(sd_key);
    let hash = bufaddr(sd_hash);
    let sig = bufaddr(sd_sig);
    sd_pos = 0;
    let it = 0;
    while it < MAX_SRC && sd_pos < len fuel MAX_SRC {
        it = it + 1;
        if at(sd_pos) == '\n' {
            sd_pos = sd_pos + 1;
            continue;
        }
        let ok = sd_hex32(key);
        if ok == 1 {
            ok = sd_hex32(hash);
        }
        if ok == 1 {
            let rc = sign_hash(hash, key, sig);
            if rc == 0 {
                let i = 0;
                while i < 65 fuel 65 {
                    put(sd_nib(sd_sig[i] >> 4));
                    put(sd_nib(sd_sig[i] & 15));
                    i = i + 1;
                }
            } else {
                put('e'); put('r'); put('r'); put(' ');
                put_num(rc);
            }
        } else {
            put('e'); put('r'); put('r'); put(' '); put('p');
        }
        put('\n');
        let p = sd_pos;
        while p < len && at(p) != '\n' fuel MAX_SRC {
            p = p + 1;
        }
        sd_pos = p;
    }
    flush();
    return 0;
}
