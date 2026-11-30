// open, rename and file mmaps (tl0c/safety.tl sf_sys_ok, sf_mmap_ro):
// open and rename with each path in a region of PATH_MAX (4096) bytes,
// as far as the kernel reads a path; open's flags a constant without
// O_PATH, O_TMPFILE or O_DIRECT. A read-only file mmap with no hint maps
// fresh pages, and a let holding it is a span of its length where it is
// known below 2^47 (an error return lies above); MAP_FIXED | MAP_PRIVATE
// replaces n bytes of a region with n bytes. These @total functions hold
// no raw site. Runs: exit 0.
var path: [u8; 4096];
var to: [u8; 4096];
var st: [u8; 144];
var img: [u8; 8192];

@total fn paths() -> u64 {
    let fd = syscall6(2, bufaddr(path), 577, 420, 0, 0, 0);
    syscall6(3, fd, 0, 0, 0, 0, 0);
    syscall6(82, bufaddr(path), bufaddr(to), 0, 0, 0, 0);
    return syscall6(2, bufaddr(path), 524288, 0, 0, 0, 0);
}

@total @span(alt, n, return, n) fn map_ro(fd: u64, n: u64, alt: u64) -> u64 {
    let h = syscall6(9, 0, n, 1, 32770, fd, 0);
    if h < 140737488355328 {
        return h;
    }
    return alt;
}

@total fn first(fd: u64) -> u64 {
    syscall6(5, fd, bufaddr(st), 0, 0, 0, 0);
    let n = load64(bufaddr(st) + 48);
    if n == 0 {
        return 0;
    }
    let h = syscall6(9, 0, n, 1, 2, fd, 0);
    if h >= 140737488355328 {
        return 0;
    }
    return load8(h);
}

@total fn fixed(fd: u64) -> u64 {
    return syscall6(9, bufaddr(img), 4096, 3, 18, fd, 0);
}

fn main() -> u64 {
    paths();
    first(4294967295);
    map_ro(4294967295, 4096, bufaddr(img));
    fixed(4294967295);
    return 0;
}
