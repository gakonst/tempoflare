// expect: exit 75
// expect: stdout "hihi"

var buf: [u8; 4096];
var msg: [u8; 3] = "hi";
var sh: [u8; 8] = "/bin/sh";
var dash_c: [u8; 3] = "-c";
var cmd: [u8; 8] = "exit 5";
fn reap(pid: u64) -> u64 {
    let st = arena_alloc(8);
    syscall6(61, pid, st, 0, 0, 0, 0);
    return (load64(st) >> 8) & 255;
}
fn main() -> u64 {
    write(1, msg, 0, 2);
    let fds = arena_alloc(8);
    syscall6(293, fds, 0, 0, 0, 0, 0);
    let rfd = load64(fds) & 0xffffffff;
    let wfd = load64(fds) >> 32;
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 { write(wfd, msg, 0, 2); exit(7); }
    syscall6(3, wfd, 0, 0, 0, 0, 0);
    let k = read(rfd, buf, 0, 16);
    write(1, buf, 0, k);
    let c1 = reap(pid);
    let av = arena_alloc(32);
    store64(av, bufaddr(sh));
    store64(av + 8, bufaddr(dash_c));
    store64(av + 16, bufaddr(cmd));
    let pid2 = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid2 == 0 { syscall6(59, bufaddr(sh), av, av + 24, 0, 0, 0); exit(98); }
    let c2 = reap(pid2);
    if k != 2 { return 1; }
    return c1 * 10 + c2;
}
@legacy;
