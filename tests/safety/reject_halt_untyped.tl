// A function that never returns is a halt primitive and says so in its
// type: "fn f(..) -> !". Otherwise its calls would hide halts from the
// meter (scripts/meter.sh counts calls of exit and of "-> !" functions).
// Expected: tl0c: error 225 line 5 (die never returns but says -> u64)
fn die(code: u64) -> u64 { // <- error
    exit(code);
    return 0;
}

fn main() -> u64 {
    return die(3);
}
