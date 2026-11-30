// main for drivers/interp.tl: program, 0 byte and commands on stdin.

fn main() -> u64 {
    init_words();
    read_all();
    return ir_go();
}
