// hillclimb facts: a facts clause whose braces never close is a parse
// error (message 82), not a silent skip of the rest of the file.
ledger facts_reject_unclosed;

state balance: map[address] u256;

op touch(a: address)
    facts {
        footprint depth 0: balance[a];
