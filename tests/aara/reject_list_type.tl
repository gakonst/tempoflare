// aara: a sized list's elements are whole words (address, u256, bytes32)
// and its bound a number from 1 to 1048576, as T[N]'s.
ledger aara_ltype;

state a: u256;

op f(xs: list[address; <= 0]) {
    a = 1;
}
