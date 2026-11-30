ledger t; state s: u256;
        op f(p: address, q: address, x: u256) { require p != q && s + x > 0 else E; s = x; }
