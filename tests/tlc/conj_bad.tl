ledger t; state m: map[address] u256; state s: u256; state c: u256;
        invariant cap: c <= max_u128; invariant b: s <= c; invariant k: sum(m) == s;
        op f(p: address, x: u256) { require s + x > x && x <= m[p] else E; m[p] -= x; s -= x; }
