// Past bug class (e): a reachable trap in consensus code. A fee refund
// computed paid - used without checking used <= paid, so a transaction
// whose gas used exceeded its prepaid amount underflowed (and trapped).
// Expected: tl0c: error 65 line 6 (paid - used can underflow)
@total fn fee_refund(paid: u64, used: u64) -> u64 {
    return paid - used; // <- error
}

fn main() -> u64 {
    return fee_refund(10, 3);
}
@legacy;
