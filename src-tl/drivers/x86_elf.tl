// ELF writer driver (built from rt.tl elf.tl drivers/x86_elf.tl): reads
// on stdin 8-byte little-endian code_len, data_len and data_size, then
// code_len code bytes, then data_len data bytes, and prints the ELF file
// that stage0's Gen::elf writes for them. Malformed input exits 4 (short
// header), 5 (lengths disagree with the input) or 6 (over elf.tl's caps).
// tests/selfhost_x86_elf.rs compares its output with stage0's files.

// The little-endian u64 at src[off..off + 8].
fn x86_elf_rd(off: u64) -> u64 {
    let v = 0;
    let k = 8;
    while k > 0 fuel 8 {
        k = k - 1;
        v = (v << 8) | src[off + k];
    }
    return v;
}

fn main() -> u64 {
    read_all();
    if len < 24 {
        exit(4);
    }
    let code_len = x86_elf_rd(0);
    let data_len = x86_elf_rd(8);
    elf_data_size = x86_elf_rd(16);
    if code_len > ELF_CODE_CAP || data_len > ELF_DATA_CAP {
        exit(6);
    }
    if 24 + code_len + data_len != len {
        exit(5);
    }
    elf_code_len = code_len;
    elf_data_len = data_len;
    let i = 0;
    while i < code_len fuel ELF_CODE_CAP {
        elf_code[i] = at(24 + i);
        i = i + 1;
    }
    i = 0;
    while i < data_len fuel ELF_DATA_CAP {
        elf_data[i] = at(24 + code_len + i);
        i = i + 1;
    }
    elf_write();
    flush();
    return 0;
}
