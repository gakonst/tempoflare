// open with O_PATH (2097152) is not in the table (only access mode,
// O_CREAT, O_EXCL, O_NOCTTY, O_TRUNC, O_APPEND, O_NONBLOCK, O_DSYNC,
// O_DIRECTORY, O_NOFOLLOW and O_CLOEXEC), so it stays a raw site.
// Expected: tl0c: error 65 line 7 (the open)
var name: [u8; 4096];

@total fn op() -> u64 { return syscall6(2, bufaddr(name), 2097152, 0, 0, 0, 0); }

fn main() -> u64 { return op(); }
