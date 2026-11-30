// hillclimb facts with information-flow labels: the facts clause comes
// right after the parameter list, before the op's zone clause, so flow.tl
// (and gen0) still find the body's '{' where they look for it, and both
// checks pass.
ledger facts_ok_flow;

state pub_total: u256;
state notes: map[address] u256 secret(Z);

invariant total_cap: pub_total <= 1000000;

op deposit(a: address, amount: u256)
    facts {
        footprint depth 0: pub_total;
        algebra pub_total delta cap 1000000 - amount;
        width pub_total u64;
    }
{
    require amount <= 1000000 - pub_total else Full;
    pub_total += amount;
}

op note(a: address, v: u256 secret(Z))
    facts {
        footprint depth 0: notes[a];
        algebra notes[a] exact;
    }
    zone(Z)
{
    notes[a] = v;
}
