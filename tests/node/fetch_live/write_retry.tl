@legacy;
// Native Linux x86-64 fixture for the real fl_write EAGAIN retry branch.
// write_retry.py supplies a full nonblocking pipe and drains only after
// observing the real zero-fd/10ms poll syscall. Its deadline kills/reaps
// the process on failure; never wait for FL_FILE retries to expire.
// The existing legacy entrypoint also exercises the real legacy string
// wrappers: keep their original cases out of the @total bounded main.
var ff_hash: [u8; 4] = "abc";
var ff_token: [u8; 11] = " \tabc def\n";
var ff_trim: [u8; 7] = "abc\n\n\n";
var fwr_byte: [u8; 1] = "!";
fn main() -> u64 {
    if argc() != 2 { return 1; }
    let fd = fl_num(sys_argv(1));
    let i = 0;
    while i < 256 fuel 256 { fl_st[i] = 165; i = i + 1; }
    if fl_write(fd, bufaddr(fwr_byte), 1) != 0 { return 2; }
    i = 0;
    while i < 256 fuel 256 { if fl_st[i] != 165 { return 3; } i = i + 1; }
    fl_pool = rt_mmap(FL_MEM); fl_used = 0;
    let token = fl_token(ff_token, 10, 2);
    if fl_token_end != 5 || fl_eq(token, ff_hash) != 1 { return 26; }
    token = fl_token(ff_token, 10, 5);
    if fl_token_end != 5 || fl_len(token) != 0 { return 27; }
    token = fl_token(ff_token, 10, 10);
    if fl_token_end != 10 || fl_len(token) != 0 { return 28; }
    let trimmed = fl_trim(ff_trim, 6);
    if fl_eq(trimmed, ff_hash) != 1 { return 29; }
    trimmed = fl_trim(ff_trim, 0);
    if fl_len(trimmed) != 0 { return 30; }
    return 0;
}
