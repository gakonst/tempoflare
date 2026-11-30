// The mutation canaries on examples/tip20_core.tl, as data for
// src-tl/tests/canaries.tl (the same tables as tests/common/canaries.rs).
// Each record is one byte string of NUL-terminated fields; cn_canary(i),
// cn_more(i), cn_blind(i) and cn_bad(i) copy record i into cn_rec (the rest
// of it zeroed) and return 1, or return 0 past the end.
//
// CANARIES and MORE_CANARIES: name, find, replace, kind, op, invariant,
// aliasing substring. CANARIES must be the only diagnostic; for
// MORE_CANARIES the first diagnostic of op must match. A MORE_CANARIES
// record may add an alternate kind and invariant (fields 7 and 8): a
// narrowed require that the op's completes clause rejects at the require,
// before the underflow it would cause.


// The record being run: at least as long as the longest record.
const CN_REC = 512;
var cn_rec: [u8; 512];

// Copy the n-byte record r into cn_rec, zero the rest; 1.
@span(r, n) fn cn_take(r: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < CN_REC fuel CN_REC {
        cn_rec[i] = load8(r + i);
        i = i + 1;
    }
    while i < CN_REC fuel CN_REC {
        cn_rec[i] = 0;
        i = i + 1;
    }
    return 1;
}

var cn_c0: [u8; 264] = "transfer drops its balance require\0    require amount <= balance[from] else InsufficientBalance;\n    balance[from] -= amount;\n    balance[to] += amount;\n}\n\nop mint\0    balance[from] -= amount;\n    balance[to] += amount;\n}\n\nop mint\0underflow\0transfer\0\0from != to\0";
var cn_c1: [u8; 176] = "transfer credits the recipient twice\0    balance[to] += amount;\n}\n\nop mint\0    balance[to] += amount;\n    balance[to] += amount;\n}\n\nop mint\0conservation\0transfer\0conserve\0\0";
var cn_c2: [u8; 328] = "transfer caches both balances and forgets from == to\0    balance[from] -= amount;\n    balance[to] += amount;\n}\n\nop mint\0    let from_before = balance[from];\n    let to_before = balance[to];\n    balance[from] = from_before - amount;\n    balance[to] = to_before + amount;\n}\n\nop mint\0conservation\0transfer\0conserve\0from == to\0";
var cn_c3: [u8; 144] = "mint without the supply cap check\0    require amount <= supply_cap - total_supply else SupplyCapExceeded;\n\0\0invariant\0mint\0supply_bound\0\0";
var cn_c4: [u8; 216] = "mint without the supply cap or the Panic(0x11) check\0    require amount <= max_u256 - total_supply else UnderOverflow;\n    require amount <= supply_cap - total_supply else SupplyCapExceeded;\n\0\0overflow\0mint\0\0\0";
var cn_c5: [u8; 160] = "mint bounded by max_u128 instead of supply_cap\0amount <= supply_cap - total_supply else\0amount <= max_u128 - total_supply else\0invariant\0mint\0supply_bound\0\0";
var cn_c6: [u8; 160] = "mint credits without raising total_supply\0    total_supply += amount;\n    balance[to] += amount;\n\0    balance[to] += amount;\n\0conservation\0mint\0conserve\0\0";
var cn_c7: [u8; 152] = "burn leaves total_supply unchanged\0    balance[from] -= amount;\n    total_supply -= amount;\n\0    balance[from] -= amount;\n\0conservation\0burn\0conserve\0\0";
var cn_c8: [u8; 168] = "transfer_from decrements the allowance with swapped keys\0allowance[from][spender] -= amount\0allowance[spender][from] -= amount\0underflow\0transfer_from\0\0spender != from\0";
var cn_c9: [u8; 152] = "transfer_from decrements an unchecked allowance\0    require amount <= allowance[from][spender] else InsufficientAllowance;\n\0\0underflow\0transfer_from\0\0\0";
var cn_c10: [u8; 416] = "transfer_from checks the balance after writing the allowance\0    require amount <= balance[from] else InsufficientBalance;\n    if allowance[from][spender] != max_u256 {\n        allowance[from][spender] -= amount;\n    }\n\0    if allowance[from][spender] != max_u256 {\n        allowance[from][spender] -= amount;\n    }\n    require amount <= balance[from] else InsufficientBalance;\n\0require_after_effect\0transfer_from\0\0\0";
var cn_c11: [u8; 136] = "set_supply_cap without the max_u128 bound\0    require cap <= max_u128 else SupplyCapExceeded;\n\0\0invariant\0set_supply_cap\0cap_bound\0\0";

fn cn_canary(i: u64) -> u64 {
    if i == 0 {
        return cn_take(bufaddr(cn_c0), 264);
    }
    if i == 1 {
        return cn_take(bufaddr(cn_c1), 176);
    }
    if i == 2 {
        return cn_take(bufaddr(cn_c2), 328);
    }
    if i == 3 {
        return cn_take(bufaddr(cn_c3), 144);
    }
    if i == 4 {
        return cn_take(bufaddr(cn_c4), 216);
    }
    if i == 5 {
        return cn_take(bufaddr(cn_c5), 160);
    }
    if i == 6 {
        return cn_take(bufaddr(cn_c6), 160);
    }
    if i == 7 {
        return cn_take(bufaddr(cn_c7), 152);
    }
    if i == 8 {
        return cn_take(bufaddr(cn_c8), 168);
    }
    if i == 9 {
        return cn_take(bufaddr(cn_c9), 152);
    }
    if i == 10 {
        return cn_take(bufaddr(cn_c10), 416);
    }
    if i == 11 {
        return cn_take(bufaddr(cn_c11), 136);
    }
    return 0;
}

var cn_m0: [u8; 432] = "transfer checks the recipient's balance instead of the sender's\0    require amount <= balance[from] else InsufficientBalance;\n    balance[from] -= amount;\n    balance[to] += amount;\n}\n\nop mint\0    require amount <= balance[to] else InsufficientBalance;\n    balance[from] -= amount;\n    balance[to] += amount;\n}\n\nop mint\0underflow\0transfer\0\0from != to\0completes\0completes when !invalid_recipient[to] && amount <= balance[from]\0";
var cn_m1: [u8; 368] = "transfer checks the balance only when from != to\0    require amount <= balance[from] else InsufficientBalance;\n    balance[from] -= amount;\n    balance[to] += amount;\n}\n\nop mint\0    if from != to {\n        require amount <= balance[from] else InsufficientBalance;\n    }\n    balance[from] -= amount;\n    balance[to] += amount;\n}\n\nop mint\0underflow\0transfer\0\0from == to\0";
var cn_m2: [u8; 312] = "transfer credits before it checks\0    require amount <= balance[from] else InsufficientBalance;\n    balance[from] -= amount;\n    balance[to] += amount;\n}\n\nop mint\0    balance[to] += amount;\n    require amount <= balance[from] else InsufficientBalance;\n    balance[from] -= amount;\n}\n\nop mint\0overflow\0transfer\0\0\0";
var cn_m3: [u8; 216] = "transfer moves amount + 1 after checking amount\0    balance[from] -= amount;\n    balance[to] += amount;\n}\n\nop mint\0    balance[from] -= amount + 1;\n    balance[to] += amount + 1;\n}\n\nop mint\0underflow\0transfer\0\0\0";
var cn_m4: [u8; 192] = "mint overwrites the balance instead of adding\0    total_supply += amount;\n    balance[to] += amount;\n\0    total_supply += amount;\n    balance[to] = amount;\n\0conservation\0mint\0conserve\0\0";
var cn_m5: [u8; 144] = "mint bounded by the cap alone, not the headroom\0amount <= supply_cap - total_supply else\0amount <= supply_cap else\0invariant\0mint\0supply_bound\0\0";
var cn_m6: [u8; 152] = "mint with an off-by-one headroom\0amount <= supply_cap - total_supply else\0amount <= supply_cap - total_supply + 1 else\0invariant\0mint\0supply_bound\0\0";
var cn_m7: [u8; 336] = "burn checks total_supply instead of the balance\0{\n    require amount <= balance[from] else InsufficientBalance;\n    balance[from] -= amount;\n    total_supply -= amount;\0{\n    require amount <= total_supply else InsufficientBalance;\n    balance[from] -= amount;\n    total_supply -= amount;\0underflow\0burn\0\0\0";
var cn_m8: [u8; 160] = "burn lowers total_supply but not the balance\0    balance[from] -= amount;\n    total_supply -= amount;\n\0    total_supply -= amount;\n\0conservation\0burn\0conserve\0\0";
var cn_m9: [u8; 128] = "approve adds to the allowance\0allowance[owner][spender] = amount;\0allowance[owner][spender] += amount;\0overflow\0approve\0\0\0";
var cn_m10: [u8; 304] = "transfer_from checks the allowance with swapped keys\0require amount <= allowance[from][spender] else\0require amount <= allowance[spender][from] else\0underflow\0transfer_from\0\0spender != from\0completes\0completes when !invalid_recipient[to] && amount <= allowance[from][spender] && amount <= balance[from]\0";
var cn_m11: [u8; 232] = "transfer_from debits the spender\0    balance[from] -= amount;\n    balance[to] += amount;\n}\n\nop set_supply_cap\0    balance[spender] -= amount;\n    balance[to] += amount;\n}\n\nop set_supply_cap\0underflow\0transfer_from\0\0spender != from\0";
var cn_m12: [u8; 136] = "set_supply_cap without the supply check\0    require cap >= total_supply else InvalidSupplyCap;\n\0\0invariant\0set_supply_cap\0supply_bound\0\0";
var cn_m13: [u8; 152] = "set_supply_cap with a strict bound one too high\0require cap <= max_u128 else\0require cap <= max_u128 + 1 else\0invariant\0set_supply_cap\0cap_bound\0\0";
var cn_m14: [u8; 144] = "conservation dropped: credits are no longer bounded by total_supply\0invariant conserve: sum(balance) == total_supply;\n\0\0overflow\0transfer\0\0\0";
var cn_m15: [u8; 128] = "supply bound dropped: mint's headroom can underflow\0invariant supply_bound: total_supply <= supply_cap;\n\0\0underflow\0mint\0\0\0";

fn cn_more(i: u64) -> u64 {
    if i == 0 {
        return cn_take(bufaddr(cn_m0), 432);
    }
    if i == 1 {
        return cn_take(bufaddr(cn_m1), 368);
    }
    if i == 2 {
        return cn_take(bufaddr(cn_m2), 312);
    }
    if i == 3 {
        return cn_take(bufaddr(cn_m3), 216);
    }
    if i == 4 {
        return cn_take(bufaddr(cn_m4), 192);
    }
    if i == 5 {
        return cn_take(bufaddr(cn_m5), 144);
    }
    if i == 6 {
        return cn_take(bufaddr(cn_m6), 152);
    }
    if i == 7 {
        return cn_take(bufaddr(cn_m7), 336);
    }
    if i == 8 {
        return cn_take(bufaddr(cn_m8), 160);
    }
    if i == 9 {
        return cn_take(bufaddr(cn_m9), 128);
    }
    if i == 10 {
        return cn_take(bufaddr(cn_m10), 304);
    }
    if i == 11 {
        return cn_take(bufaddr(cn_m11), 232);
    }
    if i == 12 {
        return cn_take(bufaddr(cn_m12), 136);
    }
    if i == 13 {
        return cn_take(bufaddr(cn_m13), 152);
    }
    if i == 14 {
        return cn_take(bufaddr(cn_m14), 144);
    }
    if i == 15 {
        return cn_take(bufaddr(cn_m15), 128);
    }
    return 0;
}

// BLIND_SPOTS: name, find, replace. Wrong in spirit but invisible to
// the declared invariants: the checker accepts them.

var cn_b0: [u8; 136] = "transfer_from decrements only an infinite allowance\0if allowance[from][spender] != max_u256 {\0if allowance[from][spender] == max_u256 {\0";
var cn_b1: [u8; 104] = "approve writes the reverse pair\0allowance[owner][spender] = amount;\0allowance[spender][owner] = amount;\0";
var cn_b2: [u8; 200] = "transfer_from credits the sender back\0    balance[from] -= amount;\n    balance[to] += amount;\n}\n\nop set_supply_cap\0    balance[from] -= amount;\n    balance[from] += amount;\n}\n\nop set_supply_cap\0";

fn cn_blind(i: u64) -> u64 {
    if i == 0 {
        return cn_take(bufaddr(cn_b0), 136);
    }
    if i == 1 {
        return cn_take(bufaddr(cn_b1), 104);
    }
    if i == 2 {
        return cn_take(bufaddr(cn_b2), 200);
    }
    return 0;
}

// Ill-formed programs: source, expected kind. A parse error of that kind,
// or for genesis exactly one diagnostic of that kind.

var cn_x0: [u8; 72] = "ledger x; state b: map[address] u256; op f(a: u256) { b[a] = 1; }\0type\0";
var cn_x1: [u8; 56] = "ledger x; state t: u256; op f(v: u256) { v = 1; }\0type\0";
var cn_x2: [u8; 56] = "ledger x; state t: u256; invariant i: t != 0;\0syntax\0";
var cn_x3: [u8; 48] = "ledger x; state t: u256; op f() { t = q; }\0name\0";
var cn_x4: [u8; 32] = "ledger x; state sum: u256;\0name\0";
var cn_x5: [u8; 56] = "ledger x; state t: u256; invariant i: t >= 1;\0genesis\0";

fn cn_bad(i: u64) -> u64 {
    if i == 0 {
        return cn_take(bufaddr(cn_x0), 72);
    }
    if i == 1 {
        return cn_take(bufaddr(cn_x1), 56);
    }
    if i == 2 {
        return cn_take(bufaddr(cn_x2), 56);
    }
    if i == 3 {
        return cn_take(bufaddr(cn_x3), 48);
    }
    if i == 4 {
        return cn_take(bufaddr(cn_x4), 32);
    }
    if i == 5 {
        return cn_take(bufaddr(cn_x5), 56);
    }
    return 0;
}
