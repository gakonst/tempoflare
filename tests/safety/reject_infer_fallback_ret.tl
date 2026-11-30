// The prepass's fallback forgets guessed returns (tl0c/infer.tl): the
// chain g0 -> g15 widens one link per round, so no round within IN_ROUNDS
// proves the guesses, and the last walk, callers first, clears every
// assumed return before it walks. main is walked before rf, so h's
// parameter join takes no bound from rf's return (g15 & 3, below 4) and
// arr[i] in h is not proven: tl0c: error 65 line 52. A fallback that kept
// round 1's returns for some function (one that skipped clearing them)
// would prove it.
var arr: [u64; 4];
var g0: u64;
var g1: u64;
var g2: u64;
var g3: u64;
var g4: u64;
var g5: u64;
var g6: u64;
var g7: u64;
var g8: u64;
var g9: u64;
var g10: u64;
var g11: u64;
var g12: u64;
var g13: u64;
var g14: u64;
var g15: u64;

fn bump() -> u64 {
    g15 = g14;
    g14 = g13;
    g13 = g12;
    g12 = g11;
    g11 = g10;
    g10 = g9;
    g9 = g8;
    g8 = g7;
    g7 = g6;
    g6 = g5;
    g5 = g4;
    g4 = g3;
    g3 = g2;
    g2 = g1;
    g1 = g0;
    g0 = (g0 + 1) & 1023;
    return 0;
}

fn rf() -> u64 {
    return g15 & 3;
}

fn h(i: u64) -> u64 {
    return arr[i];
}

fn main() -> u64 {
    let k = 0;
    while k < 40 fuel 40 {
        bump();
        k = k + 1;
    }
    return h(rf());
}
