// tests/jit_stores canary: three pages x86_jit.tl's emitter writes with a
// store check.py must refuse (run.sh checks each with --only): abs, a store
// to an absolute address; imm, a store through a register loaded with a
// constant; rip, a rip-relative store.

var js_nm: [u8; 16] = "abs imm rip \0";

fn js_word(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while n < k && i < 16 fuel 16 {
        if js_nm[i] == ' ' {
            n = n + 1;
        }
        i = i + 1;
    }
    while i < 16 && js_nm[i] != ' ' && js_nm[i] != 0 fuel 16 {
        put(js_nm[i]);
        i = i + 1;
    }
    return 0;
}

fn js_e(a: u64, k: u64) -> u64 {
    put('E');
    put(' ');
    put_num(a);
    put(' ');
    js_word(k);
    put(10);
    return 0;
}

fn main() -> u64 {
    // mov [0x400000], rax; ret
    xj_begin();
    xj_b(0x48); xj_b(0x89); xj_b(0x04); xj_b(0x25); xj_d32(0x400000);
    xj_b(0xC3);
    js_e(xj_end(), 0);
    // mov rax, 0x400000 (imm64); mov [rax], rdx; ret
    xj_begin();
    xj_b(0x48); xj_b(0xB8); xj_d32(0x400000); xj_d32(0);
    xj_b(0x48); xj_b(0x89); xj_b(0x10);
    xj_b(0xC3);
    js_e(xj_end(), 1);
    // mov [rip + 0], rax; ret
    xj_begin();
    xj_b(0x48); xj_b(0x89); xj_b(0x05); xj_d32(0);
    xj_b(0xC3);
    js_e(xj_end(), 2);
    put('W');
    put(10);
    flush();
    read_all();
    return 0;
}
