// tl0c: the tl0 compiler alone (tl0c/compile.tl's tl0c_main), built from
// rt.tl x86.tl elf.tl tl0c/lex.tl tl0c/scope.tl tl0c/enum.tl tl0c/parse.tl tl0c/gen.tl tl0c/safety.tl tl0c/units.tl tl0c/checked.tl tl0c/infer.tl tl0c/compile.tl
// tl0c/main.tl. tlc.tl holds the same compiler as tlc build0, and seed/tlc
// is that tlc.
//
//   tl0c < program.tl > program && chmod +x program

fn main() -> u64 {
    return tl0c_main();
}
