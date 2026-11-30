// Driver for tests/selfhost_x86.rs: reads an instruction script on stdin,
// encodes it with src-tl/x86.tl and prints the code as lowercase hex.
// Built from rt.tl x86.tl drivers/x86_asm.tl. One instruction per line, a
// form number and its decimal arguments (a displacement or patch value may
// be negative):
//
//   0 load dst base disp     6 jcc cc label         12 xor_eax_eax
//   1 store base disp src    7 jmp label            13 leave_ret
//   2 alu opcode dst src     8 push_rbp             14 ud2
//   3 mov_imm dst v          9 mov_rbp_rsp          15 align n
//   4 label                 10 sub_rsp
//   5 bind label            11 patch_i32 pos v
//
// Labels are numbered in creation order. An unknown form exits 20.
//
// Forms 16 and up are the stage0 forms (asm_* names in x86.tl; d, v and
// fd are i32/imm32 and may be negative):
//
//   16 call l           36 test_rcx         56 movzx_eax_mrax   76 add_checked trap
//   17 movabs_rax v     37 cmp_rax_rcx      57 store_mrcx_rax   77 sub_checked trap
//   18 movabs_rcx v     38 cmp_rdx_rax      58 store_mrcx_al    78 mul_checked trap
//   19 frame_load d     39 cmp_rax_255      59 setcc cc         79 divmod is_mod trap
//   20 frame_store d    40 cmp_rcx_63       60 movzx_eax_al     80 shift is_left trap
//   21 syscall          41 add_rax_rcx      61 add_rsp_imm32 v  81 index n sz trap
//   22 push_rax         42 sub_rax_rcx      62 depth_inc        82 field off
//   23 pop_rax          43 and_rax_rcx      63 depth_dec        83 store_u8 trap
//   24 pop_rcx          44 or_rax_rcx       64 prologue         84 fuel_step fd trap
//   25 pop_rdx          45 xor_rax_rcx      65 patch_frame pos slots
//   26 pop_rsi          46 add_rax_rdx      66 depth_guard trap
//   27 pop_rdi          47 add_rsi_rax      67 epilogue
//   28 pop_rbp          48 sub_rax_1        68 sys_exit
//   29 ret              49 mul_rcx          69 start main trap
//   30 mov_rdi_rax      50 div_rcx          70 sys_rw nr n addr trap
//   31 mov_rcx_rax      51 xor_edx_edx      71 call_args l np
//   32 mov_rax_rsi      52 shl_rax_cl       72 not
//   33 mov_rax_rdx      53 shr_rax_cl       73 truthy
//   34 mov_rsp_rbp      54 imul_rax_imm32 v 74 bin_operands
//   35 test_rax         55 load_rax_mrax    75 cmp_set cc

var p: u64;
var neg: u64;

fn skip_ws() -> u64 {
    let q = p;
    while q < len && (at(q) == ' ' || at(q) == '\n' || at(q) == '\r' || at(q) == '\t') fuel MAX_SRC {
        q = q + 1;
    }
    p = q;
    return 0;
}

// The next decimal number's magnitude; neg says whether a '-' led it.
fn num() -> u64 {
    skip_ws();
    neg = 0;
    if p < len && src[p] == '-' {
        neg = 1;
        p = p + 1;
    }
    if p >= len || src[p] < '0' || src[p] > '9' {
        exit(21);
    }
    let v = 0;
    let n = 0;
    while n < 32 && p < len && src[p] >= '0' && src[p] <= '9' fuel 32 {
        v = wadd(wmul(v, 10), wsub(at(p), '0'));
        p = p + 1;
        n = n + 1;
    }
    return v;
}

// The next number as an i32 in two's complement.
fn num32() -> u64 {
    let m = num();
    if neg == 1 {
        return asm_neg32(m);
    }
    return m;
}

fn hex(d: u64) -> u64 {
    if d < 10 {
        put('0' + d);
    } else {
        put('a' + d - 10);
    }
    return 0;
}

// Forms 16 and up: the stage0 forms of x86.tl (tests/selfhost_x86_stage0.rs).
// Returns 1 when f is one of them.
fn stage0_form(f: u64) -> u64 {
    if f == 16 {
        asm_call(num());
    } else if f == 17 {
        asm_movabs_rax(num());
    } else if f == 18 {
        asm_movabs_rcx(num());
    } else if f == 19 {
        asm_frame_load(num32());
    } else if f == 20 {
        asm_frame_store(num32());
    } else if f == 21 {
        asm_syscall();
    } else if f == 22 {
        asm_push_rax();
    } else if f == 23 {
        asm_pop_rax();
    } else if f == 24 {
        asm_pop_rcx();
    } else if f == 25 {
        asm_pop_rdx();
    } else if f == 26 {
        asm_pop_rsi();
    } else if f == 27 {
        asm_pop_rdi();
    } else if f == 28 {
        asm_pop_rbp();
    } else if f == 29 {
        asm_ret();
    } else if f == 30 {
        asm_mov_rdi_rax();
    } else if f == 31 {
        asm_mov_rcx_rax();
    } else if f == 32 {
        asm_mov_rax_rsi();
    } else if f == 33 {
        asm_mov_rax_rdx();
    } else if f == 34 {
        asm_mov_rsp_rbp();
    } else if f == 35 {
        asm_test_rax();
    } else if f == 36 {
        asm_test_rcx();
    } else if f == 37 {
        asm_cmp_rax_rcx();
    } else if f == 38 {
        asm_cmp_rdx_rax();
    } else if f == 39 {
        asm_cmp_rax_255();
    } else if f == 40 {
        asm_cmp_rcx_63();
    } else if f == 41 {
        asm_add_rax_rcx();
    } else if f == 42 {
        asm_sub_rax_rcx();
    } else if f == 43 {
        asm_and_rax_rcx();
    } else if f == 44 {
        asm_or_rax_rcx();
    } else if f == 45 {
        asm_xor_rax_rcx();
    } else if f == 46 {
        asm_add_rax_rdx();
    } else if f == 47 {
        asm_add_rsi_rax();
    } else if f == 48 {
        asm_sub_rax_1();
    } else if f == 49 {
        asm_mul_rcx();
    } else if f == 50 {
        asm_div_rcx();
    } else if f == 51 {
        asm_xor_edx_edx();
    } else if f == 52 {
        asm_shl_rax_cl();
    } else if f == 53 {
        asm_shr_rax_cl();
    } else if f == 54 {
        asm_imul_rax_imm32(num32());
    } else if f == 55 {
        asm_load_rax_mrax();
    } else if f == 56 {
        asm_movzx_eax_mrax();
    } else if f == 57 {
        asm_store_mrcx_rax();
    } else if f == 58 {
        asm_store_mrcx_al();
    } else if f == 59 {
        asm_setcc(num());
    } else if f == 60 {
        asm_movzx_eax_al();
    } else if f == 61 {
        asm_add_rsp_imm32(num32());
    } else if f == 62 {
        asm_depth_inc();
    } else if f == 63 {
        asm_depth_dec();
    } else if f == 64 {
        asm_prologue();
    } else if f == 65 {
        let q = num();
        asm_patch_i32(q, asm_frame_size(num()));
    } else if f == 66 {
        asm_depth_guard(num());
    } else if f == 67 {
        asm_epilogue();
    } else if f == 68 {
        asm_sys_exit();
    } else if f == 69 {
        let m = num();
        asm_start(m, num());
    } else if f == 70 {
        let nr = num();
        let n = num();
        let a = num();
        asm_sys_rw(nr, n, a, num());
    } else if f == 71 {
        let l = num();
        asm_call_args(l, num());
    } else if f == 72 {
        asm_not();
    } else if f == 73 {
        asm_truthy();
    } else if f == 74 {
        asm_bin_operands();
    } else if f == 75 {
        asm_cmp_set(num());
    } else if f == 76 {
        asm_add_checked(num());
    } else if f == 77 {
        asm_sub_checked(num());
    } else if f == 78 {
        asm_mul_checked(num());
    } else if f == 79 {
        let m = num();
        asm_divmod(m, num());
    } else if f == 80 {
        let s = num();
        asm_shift(s, num());
    } else if f == 81 {
        let n = num();
        let s = num();
        asm_index(n, s, num());
    } else if f == 82 {
        asm_field(num());
    } else if f == 83 {
        asm_store_u8(num());
    } else if f == 84 {
        let d = num32();
        asm_fuel_step(d, num());
    } else {
        return 0;
    }
    return 1;
}

fn main() -> u64 {
    read_all();
    asm_reset();
    let it = 0;
    while it < MAX_SRC fuel MAX_SRC {
        it = it + 1;
        skip_ws();
        if p >= len {
            break;
        }
        let f = num();
        if f == 0 {
            let d = num();
            let b = num();
            asm_load(d, b, num32());
        } else if f == 1 {
            let b = num();
            let d = num32();
            asm_store(b, d, num());
        } else if f == 2 {
            let o = num();
            let d = num();
            asm_alu(o, d, num());
        } else if f == 3 {
            let d = num();
            asm_mov_imm(d, num());
        } else if f == 4 {
            asm_label();
        } else if f == 5 {
            asm_bind(num());
        } else if f == 6 {
            let c = num();
            asm_jcc(c, num());
        } else if f == 7 {
            asm_jmp(num());
        } else if f == 8 {
            asm_push_rbp();
        } else if f == 9 {
            asm_mov_rbp_rsp();
        } else if f == 10 {
            asm_sub_rsp();
        } else if f == 11 {
            let q = num();
            asm_patch_i32(q, num32());
        } else if f == 12 {
            asm_xor_eax_eax();
        } else if f == 13 {
            asm_leave_ret();
        } else if f == 14 {
            asm_ud2();
        } else if f == 15 {
            asm_align(num());
        } else if stage0_form(f) == 0 {
            exit(20);
        }
    }
    asm_finish();
    let i = 0;
    while i < asm_len fuel ASM_CAP {
        hex(asm_code[i] >> 4);
        hex(asm_code[i] & 15);
        i = i + 1;
    }
    put('\n');
    flush();
    return 0;
}
