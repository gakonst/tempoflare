// expect: exit 1
var path: [u8; 16] = "/dev/null";
var b: [u8; 8];
fn main() -> u64 {
    let fd = syscall6(2, bufaddr(path), 1, 0, 0, 0, 0);
    if slt(fd, 0) { return 1; }
    store8(bufaddr(b), 65);
    let w = syscall6(1, fd, bufaddr(b), 1, 0, 0, 0);
    syscall6(3, fd, 0, 0, 0, 0, 0);
    return w;
}
@legacy;
