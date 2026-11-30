// hillclimb facts with information-flow labels: a facts clause does not
// hide the body from flow.tl. The op leaks a secret into public state;
// flow.tl still finds the body (after the clause) and rejects it, and the
// clause itself holds.
ledger facts_reject_flow;

state pub_total: u256;
state notes: map[address] u256 secret(Z);

invariant total_cap: pub_total <= 1000000;

op leak(a: address)
    facts {
        footprint depth 0: notes[a], pub_total;
        algebra pub_total exact;
    }
    zone(Z)
{
    require notes[a] <= 1000000 else Big;
    pub_total = notes[a];
}
