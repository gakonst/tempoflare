ledger caps;
state n0: map[address] address;
state n1: map[address] address;
state n2: map[address] address;
state n3: map[address] address;
state n4: map[address] address;
op f(p: address) {
    n0[n0[n0[p]]] = p;
    n1[n1[n1[p]]] = p;
    n2[n2[n2[p]]] = p;
}
op g(p: address) {
    n3[n3[n3[p]]] = p;
    n4[n4[n4[p]]] = p;
}
