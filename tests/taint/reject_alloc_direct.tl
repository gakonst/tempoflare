// tl0c: error 210 line 9.
// An @untrusted global (a decoder's result) sizes arena_alloc directly.
@untrusted var rd_cnt: u64;

@trusted("test: the arena") fn t_alloc_cnt() -> u64 {
    if rd_cnt == 0 {
        return 0;
    }
    return arena_alloc(rd_cnt * 32);
}

fn main() -> u64 {
    rd_cnt = argc();
    return t_alloc_cnt() & 1;
}
