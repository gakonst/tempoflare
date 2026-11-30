// TIP-20 core ledger, as a tl-ledger program: the balance, supply and
// allowance rules of Tempo's TIP-20 precompile, crates/precompiles/src/tip20/
// mod.rs in tempoxyz/tempo at commit 123d4f71 (T8+, rewards inert).
// Mirrors
//   transfer       -> _transfer (mod.rs:1332): debit the sender
//                     (InsufficientBalance), then credit the recipient.
//                     Sequential writes make from == to a no-op, which the
//                     checker proves conserves supply in that alias case too.
//   mint           -> _mint (mod.rs:567): supply + amount must stay
//                     <= supply_cap (SupplyCapExceeded).
//   burn           -> _burn (mod.rs:707): debit the sender, then reduce
//                     total_supply.
//   approve        -> approve (mod.rs:744): overwrite the allowance.
//   transfer_from  -> consume_allowance (mod.rs:1023): an allowance of
//                     max_u256 is infinite and is not decremented; then the
//                     transfer.
//   set_supply_cap -> set_supply_cap (mod.rs:312): cap >= supply
//                     (InvalidSupplyCap) and cap <= max_u128.
//
// Recipient validation follows Tempo's Rust TIP-20 (crates/precompiles/src/
// tip20/mod.rs in tempoxyz/tempo at 123d4f71), the oracle's ground truth:
// Recipient::validate refuses a zero or TIP-20-prefixed target with
// InvalidRecipient before any allowance, balance or cap check, in transfer,
// transfer_from and mint. The predicate is extern input (it is a fixed
// function of the address, supplied by the caller as invalid_recipient[to]).
// A mint whose total_supply + amount passes 2^256 fails as the reference's
// checked_add does, with Panic(0x11) (UnderOverflow), ahead of the cap.
//
// Left out in v0: roles, pause, TIP-403 policies, virtual addresses, memos,
// events, rewards.

ledger tip20_core;

state balance: map[address] u256;
state allowance: map[address][address] u256;
state total_supply: u256;
state supply_cap: u256;

// Recipient::validate: the target is zero or carries the TIP-20 prefix.
extern invalid_recipient: map[address] bool;

invariant cap_bound: supply_cap <= max_u128;
invariant supply_bound: total_supply <= supply_cap;
invariant conserve: sum(balance) == total_supply;

op transfer(from: address, to: address, amount: u256) {
    require !invalid_recipient[to] else InvalidRecipient;
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    balance[to] += amount;
}

op mint(to: address, amount: u256) {
    require !invalid_recipient[to] else InvalidRecipient;
    require amount <= max_u256 - total_supply else UnderOverflow;
    require amount <= supply_cap - total_supply else SupplyCapExceeded;
    total_supply += amount;
    balance[to] += amount;
}

op burn(from: address, amount: u256) {
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    total_supply -= amount;
}

op approve(owner: address, spender: address, amount: u256) {
    allowance[owner][spender] = amount;
}

op transfer_from(spender: address, from: address, to: address, amount: u256) {
    require !invalid_recipient[to] else InvalidRecipient;
    require amount <= allowance[from][spender] else InsufficientAllowance;
    require amount <= balance[from] else InsufficientBalance;
    if allowance[from][spender] != max_u256 {
        allowance[from][spender] -= amount;
    }
    balance[from] -= amount;
    balance[to] += amount;
}

op set_supply_cap(cap: u256) {
    require cap >= total_supply else InvalidSupplyCap;
    require cap <= max_u128 else SupplyCapExceeded;
    supply_cap = cap;
}
