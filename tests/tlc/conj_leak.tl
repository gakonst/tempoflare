ledger t; state m: map[address] u256; state s: u256; invariant k: sum(m) == s;
        op f(p: address, x: u256, y: u256) { if x <= m[p] && y > 0 { m[p] -= x; s -= x; } else { m[p] -= x; s -= x; } }
