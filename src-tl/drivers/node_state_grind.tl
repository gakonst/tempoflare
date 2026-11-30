// Slot grinder for witness fetching (node2-state lane): for each input line
// "G <block> <addr> <nibble prefix>" prints "G <block> <addr> <slot32 hex>
// <nibble prefix>" with keccak(slot) starting with the prefix. node/fetch_state.sh asks
// eth_getProof for that slot so the witness holds the storage trie node at
// that path (the sibling a deletion's branch collapse needs). The tag letter
// picks the search start, (tag - 'G') << 40, so parallel grinders with tags
// G, H, I... search disjoint ranges.
// Built from rt.tl node/hex.tl, crypto keccak, node/vectors.tl, this file.

var gr_slot: u64;
var gr_h: u64;
var gr_pre: [u8; 64];

@pre(v <= 255) fn gr_hex(v: u64) -> u64 {
    if v < 10 {
        return '0' + v;
    }
    return 'a' + v - 10;
}

// Input byte p (p < in_len <= IN_CAP).
fn gr_ch(p: u64) -> u64 {
    if p >= IN_CAP {
        exit(5);
    }
    return inb[p];
}

fn main() -> u64 {
    read_in();
    gr_slot = nd_alloc(32);
    gr_h = nd_alloc(32);
    let lines = 0;
    while lines < 1000000 fuel 1000000 {
        lines = lines + 1;
        let tag = get_tag();
        if tag == 0 {
            break;
        }
        let num = get_dec();
        skip_sp();
        let a0 = ip;
        let al = 0;
        while al < 64 && ip < in_len && gr_ch(ip) != ' ' fuel 64 {
            ip = wadd(ip, 1);
            al = al + 1;
        }
        if al == 64 && ip < in_len && gr_ch(ip) != ' ' {
            exit(5);                 // an address over 64 characters
        }
        let a1 = ip;
        skip_sp();
        let pl = 0;
        while pl < 64 && ip < in_len && gr_ch(ip) != '\n' && gr_ch(ip) != ' ' fuel 64 {
            gr_pre[pl] = hex_val(gr_ch(ip));
            pl = pl + 1;
            ip = wadd(ip, 1);
        }
        if pl == 64 && ip < in_len && gr_ch(ip) != '\n' && gr_ch(ip) != ' ' {
            exit(5);                 // a prefix over 64 nibbles
        }
        if tag < 'G' || gr_slot == 0 || gr_h == 0 {
            exit(5);
        }
        let i = (tag - 'G') << 40;
        let found = 0;
        let tries = 0;
        while found == 0 && tries < 1099511627776 fuel 1099511627776 {
            tries = tries + 1;
            if gr_slot == 0 {
                exit(5);
            }
            let k = 0;
            while k < 32 fuel 32 {
                store8(gr_slot + k, 0);
                k = k + 1;
            }
            k = 0;
            while k < 8 fuel 8 {
                store8(gr_slot + 31 - k, (i >> (8 * k)) & 255);
                k = k + 1;
            }
            keccak256(gr_slot, 32, gr_h);
            if gr_h == 0 {
                exit(5);
            }
            let ok = 1;
            let j = 0;
            while j < pl && ok == 1 fuel 64 {
                let b = load8(gr_h + j / 2);
                let nib = b >> 4;
                if j % 2 == 1 {
                    nib = b & 15;
                }
                if nib != gr_pre[j] {
                    ok = 0;
                }
                j = j + 1;
            }
            if ok == 1 {
                found = 1;
            } else {
                i = wadd(i, 1);
            }
        }
        if found == 0 || gr_slot == 0 {
            exit(5);
        }
        put('G');
        put(' ');
        put_num(num);
        put(' ');
        let q = a0;
        let c = 0;
        while q < a1 && c < 64 fuel 64 {
            put(gr_ch(q));
            q = wadd(q, 1);
            c = c + 1;
        }
        put(' ');
        let k = 0;
        while k < 32 fuel 32 {
            put(gr_hex(load8(gr_slot + k) >> 4));
            put(gr_hex(load8(gr_slot + k) & 15));
            k = k + 1;
        }
        put(' ');
        k = 0;
        while k < pl fuel 64 {
            put(gr_hex(gr_pre[k]));
            k = k + 1;
        }
        put('\n');
        flush();
    }
    return 0;
}

