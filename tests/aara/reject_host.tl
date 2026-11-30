// aara (E175): a host emits this op's logs (node emit), which the
// analysis cannot see, so a log bound is not checkable.
ledger aara_host;

state a: u256;

op f(x: u256) cost (log 1) {
    a = x;
}

node emit f host np_f_emit;
