// expect: error tl0c: error 15 line 5
// A } at the top level of a program with an enum: once a trap (the brace
// depth of tl0c/enum.tl's passes went below zero).
enum X { A, B, }
}
fn main() -> u64 { return 0; }
@legacy;
