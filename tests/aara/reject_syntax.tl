// aara (E170): a malformed clause (a term that is neither N nor len(X)).
ledger aara_syntax;

state a: u256;

op f(x: u256) cost (sstore 1 + x) {
    a = x;
}
