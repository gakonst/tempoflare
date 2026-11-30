// End to end through both tl0 back-end pieces: src-tl/x86.tl encodes a
// program and src-tl/elf.tl wraps it in an executable, written to stdout.
// Built from rt.tl x86.tl elf.tl drivers/x86_exe.tl. stdin holds two u256
// values a and b (32 bytes each, little-endian); they become the emitted
// program's initialized data. The emitted program adds them with an
// add/adc chain (a carry out jumps to a ud2 trap, as src/x86.rs does),
// writes the 32-byte sum to stdout and exits 0. tests/selfhost_x86.rs runs
// it and compares with tempolang::num.
//
// syscall is not an Asm form, so it goes in as raw bytes (0f 05).

@total fn exe_syscall() -> u64 {
    asm_byte(0x0f);
    asm_byte(0x05);
    return 0;
}

fn main() -> u64 {
    read_all();
    if len != 64 {
        exit(4);
    }
    asm_reset();
    let trap = asm_label();
    // rdi = the data segment: a at +0, b at +32, the sum at +64.
    asm_mov_imm(RDI, ELF_DATA_BASE);
    let i = 0;
    while i < 4 fuel 4 {
        let r = RAX;
        if i == 1 {
            r = RCX;
        } else if i == 2 {
            r = R10;
        } else if i == 3 {
            r = R11;
        }
        asm_load(r, RDI, 8 * i);
        asm_load(R8, RDI, 32 + 8 * i);
        if i == 0 {
            asm_alu(ALU_ADD, r, R8);
        } else {
            asm_alu(ALU_ADC, r, R8);
        }
        i = i + 1;
    }
    asm_jcc(CC_B, trap);
    asm_store(RDI, 64, RAX);
    asm_store(RDI, 72, RCX);
    asm_store(RDI, 80, R10);
    asm_store(RDI, 88, R11);
    // write(1, data + 64, 32)
    asm_mov_imm(RSI, ELF_DATA_BASE + 64);
    asm_mov_imm(RDX, 32);
    asm_mov_imm(RDI, 1);
    asm_mov_imm(RAX, 1);
    exe_syscall();
    // exit(0)
    asm_mov_imm(RDI, 0);
    asm_mov_imm(RAX, 60);
    exe_syscall();
    asm_bind(trap);
    asm_ud2();
    asm_finish();

    let k = 0;
    while k < asm_len fuel ASM_CAP {
        elf_code[k] = asm_code[k];
        k = k + 1;
    }
    elf_code_len = asm_len;
    k = 0;
    while k < 64 fuel 64 {
        elf_data[k] = src[k];
        k = k + 1;
    }
    elf_data_len = 64;
    elf_data_size = 96;
    elf_write();
    flush();
    return 0;
}
