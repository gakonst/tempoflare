// tl0c: error 196 line 4.
// A raw mmap syscall (number 9) in a @zero_alloc function: 196.
@zero_alloc fn hot(n: u64) -> u64 {
    return syscall6(9, 0, n, 3, 34, 0, 0);
}

fn main() -> u64 {
    return 0;
}
@legacy;
