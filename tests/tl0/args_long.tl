// expect: exit 2
// expect: args xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
// expect: stdout "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"

var buf: [u8; 64];
var nl: [u8; 1] = "\n";
fn main() -> u64 {
    let n = argc();
    let i = 1;
    while i < n fuel 100 {
        let len = argv(i, buf, 2, 60);
        write(1, buf, 2, len);
        write(1, nl, 0, 1);
        i = i + 1;
    }
    return n;
}
@legacy;
