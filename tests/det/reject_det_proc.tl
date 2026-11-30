// Reading /proc/self/environ is the environment: 203.
// Expected: tl0c: error 203 line 6
@deterministic;
var envp: [u8; 24] = "/proc/self/environ";
fn env_fd() -> u64 {
    return syscall6(2, bufaddr(envp), 0, 0, 0, 0, 0);
}
fn main() -> u64 { return env_fd() & 0; }
@legacy;
