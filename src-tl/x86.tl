// x86-64 encoder in tl0: a port of Asm in src/x86.rs, byte for byte
// (tests/selfhost_x86.rs encodes random instruction sequences both ways).
// The encoder is global state, as tl0 has no heap: the code buffer
// asm_code[0..asm_len], the label table and the fixup list. Labels are
// numbers from asm_label(); jumps to a label are rel32 fixups resolved by
// asm_finish().
//
// Registers are their x86 numbers (RAX = 0 .. R15 = 15), masked exactly as
// src/x86.rs masks them. A displacement or 32-bit immediate is a value in
// 0..2^32 holding the i32 in two's complement (tl0 values are u64 and its
// subtraction traps below zero): -200 is asm_neg32(200).
//
// Where src/x86.rs panics (a label bound twice, an rsp/r12 base, an unbound
// label at finish, a patch past the end), this file exits with a code
// 10..19 instead; both refuse the same inputs.

const RAX = 0;
const RCX = 1;
const RDX = 2;
const RSP = 4;
const RBP = 5;
const RSI = 6;
const RDI = 7;
const R8 = 8;
const R9 = 9;
const R10 = 10;
const R11 = 11;

// Condition codes for jcc.
const CC_B = 2;
const CC_AE = 3;
const CC_E = 4;
const CC_NE = 5;

// ALU opcodes, r/m64 <- r/m64 op r64.
const ALU_ADD = 0x01;
const ALU_ADC = 0x11;
const ALU_SUB = 0x29;
const ALU_SBB = 0x19;
const ALU_XOR = 0x31;
const ALU_OR = 0x09;
const ALU_MOV = 0x89;

const ASM_CAP = 16777216;
const ASM_MAX_LABELS = 1048576;
const ASM_MAX_FIXUPS = 4194304;
const ASM_M32 = 4294967295;
const ASM_2_32 = 4294967296;

var asm_code: [u8; ASM_CAP];
// ASM_CAP3: guard bounds as named consts (check0 reads a const, not an expression, in a condition).
const ASM_CAP3 = ASM_CAP - 3;

@capacity(ASM_CAP, fatal) var asm_len: u64;
// A label's bound position plus one; 0 while unbound.
var asm_label_pos: [u64; ASM_MAX_LABELS];
@capacity(ASM_MAX_LABELS, fatal) var asm_n_labels: u64;
// The code length + 1 where a label was bound last (0 before any).
var asm_bound_at: u64;
var asm_fix_at: [u64; ASM_MAX_FIXUPS];
var asm_fix_label: [u64; ASM_MAX_FIXUPS];
@capacity(ASM_MAX_FIXUPS, fatal) var asm_n_fixups: u64;

@total fn asm_reset() -> u64 {
    asm_len = 0;
    asm_n_labels = 0;
    asm_n_fixups = 0;
    return 0;
}

// -m as an i32 in two's complement, for 0 <= m <= 2^31.
@total fn asm_neg32(m: u64) -> u64 {
    return (ASM_2_32 - (m & ASM_M32)) & ASM_M32;
}

// A program past the assembler's tables is a compile error that names
// them (exit 1), not a bare exit status.
var asm_full_msg: [u8; 128] = "error: generated code past ASM_CAP bytes\n\0error: more labels than ASM_MAX_LABELS\n\0error: more jumps than ASM_MAX_FIXUPS\n\0";

@total fn asm_full(k: u64) -> u64 {
    let i = 0;
    let n = 0;
    while n < k && i < 128 fuel 128 {
        if asm_full_msg[i] == 0 {
            n = n + 1;
        }
        i = i + 1;
    }
    let e = i;
    while e < 128 && asm_full_msg[e] != 0 fuel 128 {
        e = e + 1;
    }
    if e < i {
        rt_fatal(1);
    }
    write(2, asm_full_msg, i, e - i);
    return 0;
}

@total fn asm_byte(b: u64) -> u64 {
    if b > 255 {
        rt_fatal(1);
    }
    if asm_len >= ASM_CAP {
        asm_full(0);
        rt_fatal(1);
    }
    asm_code[asm_len] = b;
    asm_len = asm_len + 1;
    return 0;
}

// The low 32 bits of v at pos, little-endian.
@total fn asm_set32(pos: u64, v: u64) -> u64 {
    if pos >= ASM_CAP3 {
        rt_fatal(1);
    }
    asm_code[pos] = v & 255;
    asm_code[pos + 1] = (v >> 8) & 255;
    asm_code[pos + 2] = (v >> 16) & 255;
    asm_code[pos + 3] = (v >> 24) & 255;
    return 0;
}

@total fn asm_u32(v: u64) -> u64 {
    asm_byte(v & 255);
    asm_byte((v >> 8) & 255);
    asm_byte((v >> 16) & 255);
    asm_byte((v >> 24) & 255);
    return 0;
}

@total fn asm_u64(v: u64) -> u64 {
    asm_u32(v & ASM_M32);
    asm_u32(v >> 32);
    return 0;
}

@total fn asm_label() -> u64 {
    if asm_n_labels == ASM_MAX_LABELS {
        asm_full(1);
        rt_fatal(1);
    }
    asm_label_pos[asm_n_labels] = 0;
    asm_n_labels = asm_n_labels + 1;
    return asm_n_labels - 1;
}

@total fn asm_bind(l: u64) -> u64 {
    if l >= asm_n_labels {
        rt_fatal(19);
    }
    if asm_label_pos[l] != 0 {
        rt_fatal(10);
    }
    asm_label_pos[l] = asm_len + 1;
    asm_bound_at = asm_len + 1;
    return 0;
}

// REX prefix, omitted when it would be a bare 0x40.
@total fn asm_rex(w: u64, reg: u64, base: u64) -> u64 {
    let v = 0x40 | (w << 3) | (((reg >> 3) & 1) << 2) | ((base >> 3) & 1);
    if v != 0x40 {
        asm_byte(v);
    }
    return 0;
}

// ModRM for [base + disp], without SIB (base is never rsp or r12).
@total fn asm_mem(reg: u64, base: u64, disp: u64) -> u64 {
    if (base & 7) == RSP {
        rt_fatal(11);
    }
    if disp > ASM_M32 {
        rt_fatal(17);
    }
    let r = (reg & 7) << 3;
    let b = base & 7;
    if disp == 0 && b != RBP {
        asm_byte(r | b);
    } else if disp <= 127 || disp >= 0xffffff80 {
        asm_byte(0x40 | r | b);
        asm_byte(disp & 255);
    } else {
        asm_byte(0x80 | r | b);
        asm_u32(disp);
    }
    return 0;
}

// mov dst, [base + disp]
@total fn asm_load(dst: u64, base: u64, disp: u64) -> u64 {
    asm_rex(1, dst, base);
    asm_byte(0x8b);
    asm_mem(dst, base, disp);
    return 0;
}

// mov [base + disp], src
@total fn asm_store(base: u64, disp: u64, src_reg: u64) -> u64 {
    asm_rex(1, src_reg, base);
    asm_byte(0x89);
    asm_mem(src_reg, base, disp);
    return 0;
}

// op dst, src (64-bit register to register).
@total fn asm_alu(opcode: u64, dst: u64, src_reg: u64) -> u64 {
    asm_rex(1, src_reg, dst);
    asm_byte(opcode);
    asm_byte(0xc0 | ((src_reg & 7) << 3) | (dst & 7));
    return 0;
}

// mov dst, imm: mov r32, imm32 (zero-extends) when it fits, else movabs.
@total fn asm_mov_imm(dst: u64, v: u64) -> u64 {
    if v <= ASM_M32 {
        asm_rex(0, 0, dst);
        asm_byte(0xb8 + (dst & 7));
        asm_u32(v);
    } else {
        asm_rex(1, 0, dst);
        asm_byte(0xb8 + (dst & 7));
        asm_u64(v);
    }
    return 0;
}

@total fn asm_rel32(l: u64) -> u64 {
    if l >= asm_n_labels {
        rt_fatal(19);
    }
    if asm_n_fixups == ASM_MAX_FIXUPS {
        asm_full(2);
        rt_fatal(1);
    }
    asm_fix_at[asm_n_fixups] = asm_len;
    asm_fix_label[asm_n_fixups] = l;
    asm_n_fixups = asm_n_fixups + 1;
    asm_u32(0);
    return 0;
}

@total fn asm_jcc(cc: u64, l: u64) -> u64 {
    asm_byte(0x0f);
    asm_byte(0x80 | cc);
    asm_rel32(l);
    return 0;
}

@total fn asm_jmp(l: u64) -> u64 {
    asm_byte(0xe9);
    asm_rel32(l);
    return 0;
}

@total fn asm_push_rbp() -> u64 {
    asm_byte(0x55);
    return 0;
}

@total fn asm_mov_rbp_rsp() -> u64 {
    asm_byte(0x48);
    asm_byte(0x89);
    asm_byte(0xe5);
    return 0;
}

// sub rsp, imm32; returns the immediate's position for asm_patch_i32.
@total fn asm_sub_rsp() -> u64 {
    asm_byte(0x48);
    asm_byte(0x81);
    asm_byte(0xec);
    let pos = asm_len;
    asm_u32(0);
    return pos;
}

@total fn asm_patch_i32(pos: u64, v: u64) -> u64 {
    if pos > asm_len || asm_len - pos < 4 {
        rt_fatal(18);
    }
    asm_set32(pos, v);
    return 0;
}

@total fn asm_xor_eax_eax() -> u64 {
    asm_byte(0x31);
    asm_byte(0xc0);
    return 0;
}

@total fn asm_leave_ret() -> u64 {
    asm_byte(0xc9);
    asm_byte(0xc3);
    return 0;
}

@total fn asm_ud2() -> u64 {
    asm_byte(0x0f);
    asm_byte(0x0b);
    return 0;
}

// Pad with int3 to a multiple of n (n >= 1).
@total fn asm_align(n: u64) -> u64 {
    if n == 0 || n > ASM_CAP {
        rt_fatal(1);
    }
    let k = 0;
    while k < n && asm_len % n != 0 fuel ASM_CAP {
        asm_byte(0xcc);
        k = k + 1;
    }
    return 0;
}

// Resolve every jump: rel32 = target - (fixup + 4), within 2 GiB.
@total fn asm_finish() -> u64 {
    let i = 0;
    while i < asm_n_fixups fuel ASM_MAX_FIXUPS {
        let pos = asm_fix_at[i];
        let t = asm_label_pos[asm_fix_label[i]];
        if t == 0 {
            rt_fatal(12);
        }
        t = t - 1;
        let next = pos + 4;
        let rel = 0;
        if t >= next {
            rel = t - next;
            if rel > 2147483647 {
                rt_fatal(15);
            }
        } else {
            if next - t > 2147483648 {
                rt_fatal(15);
            }
            rel = asm_neg32(next - t);
        }
        asm_set32(pos, rel);
        i = i + 1;
    }
    return 0;
}

// ---- Stage0 forms ----
// The instruction patterns src/tl0/mod.rs (stage0, Gen) emits, one asm_*
// function per distinct byte pattern, then the composite sequences Gen
// emits for a construct (prologue, depth guard, epilogue, syscalls, checked
// arithmetic, indexing). Each emits exactly Gen's bytes; Gen's jumps and
// calls are rel32 fixups resolved like asm_finish (target - (fixup + 4)).
// tests/selfhost_x86_stage0.rs checks them against a mirror of Gen and
// against executables tlc build0 emits.

// Gen's condition codes beyond CC_B..CC_NE (jcc and setcc).
const ASM_CC_BE = 6;
const ASM_CC_A = 7;
// Gen's DEPTH_ADDR (DATA_BASE); the depth limit is rt.tl's ASM_MAX_DEPTH.
const ASM_DEPTH_ADDR = 0x10000000;
const ASM_SYS_READ = 0;
const ASM_SYS_WRITE = 1;
const ASM_SYS_EXIT = 60;

@total fn asm_b2(a: u64, b: u64) -> u64 {
    asm_byte(a);
    asm_byte(b);
    return 0;
}

@total fn asm_b3(a: u64, b: u64, c: u64) -> u64 {
    asm_byte(a);
    asm_byte(b);
    asm_byte(c);
    return 0;
}

// call rel32 (Gen: e8 + rel).
@total fn asm_call(l: u64) -> u64 {
    asm_byte(0xe8);
    asm_rel32(l);
    return 0;
}

// movabs rax, imm64 (Gen::mov_rax, always 10 bytes).
@total fn asm_movabs_rax(v: u64) -> u64 {
    asm_b2(0x48, 0xb8);
    asm_u64(v);
    return 0;
}

// movabs rcx, imm64 (Gen::mov_rcx).
@total fn asm_movabs_rcx(v: u64) -> u64 {
    asm_b2(0x48, 0xb9);
    asm_u64(v);
    return 0;
}

// mov rax, [rbp + disp32] (Gen::frame_load, always disp32).
@total fn asm_frame_load(d: u64) -> u64 {
    asm_b3(0x48, 0x8b, 0x85);
    asm_u32(d);
    return 0;
}

// mov [rbp + disp32], rax (Gen::frame_store).
@total fn asm_frame_store(d: u64) -> u64 {
    asm_b3(0x48, 0x89, 0x85);
    asm_u32(d);
    return 0;
}

@total fn asm_syscall() -> u64 {
    asm_b2(0x0f, 0x05);
    return 0;
}

@total fn asm_push_rax() -> u64 {
    asm_byte(0x50);
    return 0;
}

@total fn asm_pop_rax() -> u64 {
    asm_byte(0x58);
    return 0;
}

@total fn asm_pop_rcx() -> u64 {
    asm_byte(0x59);
    return 0;
}

@total fn asm_pop_rdx() -> u64 {
    asm_byte(0x5a);
    return 0;
}

@total fn asm_pop_rsi() -> u64 {
    asm_byte(0x5e);
    return 0;
}

@total fn asm_pop_rdi() -> u64 {
    asm_byte(0x5f);
    return 0;
}

@total fn asm_pop_rbp() -> u64 {
    asm_byte(0x5d);
    return 0;
}

@total fn asm_ret() -> u64 {
    asm_byte(0xc3);
    return 0;
}

@total fn asm_mov_rdi_rax() -> u64 {
    asm_b3(0x48, 0x89, 0xc7);
    return 0;
}

@total fn asm_mov_rcx_rax() -> u64 {
    asm_b3(0x48, 0x89, 0xc1);
    return 0;
}

@total fn asm_mov_rax_rsi() -> u64 {
    asm_b3(0x48, 0x89, 0xf0);
    return 0;
}

@total fn asm_mov_rax_rdx() -> u64 {
    asm_b3(0x48, 0x89, 0xd0);
    return 0;
}

@total fn asm_mov_rsp_rbp() -> u64 {
    asm_b3(0x48, 0x89, 0xec);
    return 0;
}

@total fn asm_test_rax() -> u64 {
    asm_b3(0x48, 0x85, 0xc0);
    return 0;
}

@total fn asm_test_rcx() -> u64 {
    asm_b3(0x48, 0x85, 0xc9);
    return 0;
}

@total fn asm_cmp_rax_rcx() -> u64 {
    asm_b3(0x48, 0x39, 0xc8);
    return 0;
}

@total fn asm_cmp_rdx_rax() -> u64 {
    asm_b3(0x48, 0x39, 0xc2);
    return 0;
}

// cmp rax, 255 (imm32 form, as Gen writes it).
@total fn asm_cmp_rax_255() -> u64 {
    asm_b2(0x48, 0x3d);
    asm_u32(255);
    return 0;
}

// cmp rcx, 63 (imm8 form).
@total fn asm_cmp_rcx_63() -> u64 {
    asm_b2(0x48, 0x83);
    asm_b2(0xf9, 0x3f);
    return 0;
}

@total fn asm_add_rax_rcx() -> u64 {
    asm_b3(0x48, 0x01, 0xc8);
    return 0;
}

@total fn asm_sub_rax_rcx() -> u64 {
    asm_b3(0x48, 0x29, 0xc8);
    return 0;
}

@total fn asm_and_rax_rcx() -> u64 {
    asm_b3(0x48, 0x21, 0xc8);
    return 0;
}

@total fn asm_or_rax_rcx() -> u64 {
    asm_b3(0x48, 0x09, 0xc8);
    return 0;
}

@total fn asm_xor_rax_rcx() -> u64 {
    asm_b3(0x48, 0x31, 0xc8);
    return 0;
}

@total fn asm_add_rax_rdx() -> u64 {
    asm_b3(0x48, 0x01, 0xd0);
    return 0;
}

@total fn asm_add_rsi_rax() -> u64 {
    asm_b3(0x48, 0x01, 0xc6);
    return 0;
}

// sub rax, 1 (imm8 form).
@total fn asm_sub_rax_1() -> u64 {
    asm_b2(0x48, 0x83);
    asm_b2(0xe8, 0x01);
    return 0;
}

// mul rcx: rdx:rax = rax * rcx, CF on a high half.
@total fn asm_mul_rcx() -> u64 {
    asm_b3(0x48, 0xf7, 0xe1);
    return 0;
}

// div rcx: rax = rdx:rax / rcx, rdx = the remainder.
@total fn asm_div_rcx() -> u64 {
    asm_b3(0x48, 0xf7, 0xf1);
    return 0;
}

@total fn asm_xor_edx_edx() -> u64 {
    asm_b2(0x31, 0xd2);
    return 0;
}

@total fn asm_shl_rax_cl() -> u64 {
    asm_b3(0x48, 0xd3, 0xe0);
    return 0;
}

@total fn asm_shr_rax_cl() -> u64 {
    asm_b3(0x48, 0xd3, 0xe8);
    return 0;
}

// imul rax, rax, imm32.
@total fn asm_imul_rax_imm32(v: u64) -> u64 {
    asm_b3(0x48, 0x69, 0xc0);
    asm_u32(v);
    return 0;
}

// mov rax, [rax]
@total fn asm_load_rax_mrax() -> u64 {
    asm_b3(0x48, 0x8b, 0x00);
    return 0;
}

// movzx eax, byte [rax]
@total fn asm_movzx_eax_mrax() -> u64 {
    asm_b3(0x0f, 0xb6, 0x00);
    return 0;
}

// mov [rcx], rax
@total fn asm_store_mrcx_rax() -> u64 {
    asm_b3(0x48, 0x89, 0x01);
    return 0;
}

// mov [rcx], al
@total fn asm_store_mrcx_al() -> u64 {
    asm_b2(0x88, 0x01);
    return 0;
}

// setcc al, cc a condition code as for jcc (Gen writes 0x90 | cc).
@total fn asm_setcc(cc: u64) -> u64 {
    asm_b3(0x0f, 0x90 | (cc & 15), 0xc0);
    return 0;
}

// movzx eax, al
@total fn asm_movzx_eax_al() -> u64 {
    asm_b3(0x0f, 0xb6, 0xc0);
    return 0;
}

// add rsp, imm32
@total fn asm_add_rsp_imm32(v: u64) -> u64 {
    asm_b3(0x48, 0x81, 0xc4);
    asm_u32(v);
    return 0;
}

// The depth counter's increment: rcx = DEPTH_ADDR; rdx = [rcx] + 1; [rcx] = rdx.
@total fn asm_depth_inc() -> u64 {
    asm_movabs_rcx(ASM_DEPTH_ADDR);
    asm_b3(0x48, 0x8b, 0x11);
    asm_b2(0x48, 0x83);
    asm_b2(0xc2, 0x01);
    asm_b3(0x48, 0x89, 0x11);
    return 0;
}

// The depth counter's decrement: rcx = DEPTH_ADDR; rdx = [rcx] - 1; [rcx] = rdx.
@total fn asm_depth_dec() -> u64 {
    asm_movabs_rcx(ASM_DEPTH_ADDR);
    asm_b3(0x48, 0x8b, 0x11);
    asm_b2(0x48, 0x83);
    asm_b2(0xea, 0x01);
    asm_b3(0x48, 0x89, 0x11);
    return 0;
}

// Gen::func's prologue: push rbp; mov rbp, rsp; sub rsp, imm32. Returns the
// frame size's position, patched by asm_patch_i32(pos, asm_frame_size(n)).
@total fn asm_prologue() -> u64 {
    asm_push_rbp();
    asm_mov_rbp_rsp();
    return asm_sub_rsp();
}

// The frame for n 8-byte slots, rounded up to 16 as Gen rounds it.
@total fn asm_frame_size(n: u64) -> u64 {
    if n > ASM_CAP {
        rt_fatal(1);
    }
    return (8 * n + 15) / 16 * 16;
}

// Gen::func's depth guard: ++depth > MAX_DEPTH jumps to trap.
@total fn asm_depth_guard(trap: u64) -> u64 {
    asm_depth_inc();
    asm_movabs_rax(ASM_MAX_DEPTH);
    asm_cmp_rdx_rax();
    asm_jcc(ASM_CC_A, trap);
    return 0;
}

// Gen::func's epilogue at the ret label: --depth; mov rsp, rbp; pop rbp; ret.
@total fn asm_epilogue() -> u64 {
    asm_depth_dec();
    asm_mov_rsp_rbp();
    asm_pop_rbp();
    asm_ret();
    return 0;
}

// exit(rax): mov rdi, rax; movabs rax, 60; syscall (_start and exit()).
@total fn asm_sys_exit() -> u64 {
    asm_mov_rdi_rax();
    asm_movabs_rax(ASM_SYS_EXIT);
    asm_syscall();
    return 0;
}

// _start: call main, then exit with its result; trap: ud2.
@total fn asm_start(main_label: u64, trap: u64) -> u64 {
    asm_call(main_label);
    asm_sys_exit();
    asm_bind(trap);
    asm_ud2();
    return 0;
}

// read/write after fd, off and len were pushed: pop rdx; pop rsi; pop rdi;
// off + len must not carry nor pass n (the buffer's length); rsi += addr;
// syscall nr.
@total fn asm_sys_rw(nr: u64, n: u64, addr: u64, trap: u64) -> u64 {
    asm_pop_rdx();
    asm_pop_rsi();
    asm_pop_rdi();
    asm_mov_rax_rsi();
    asm_add_rax_rdx();
    asm_jcc(CC_B, trap);
    asm_movabs_rcx(n);
    asm_cmp_rax_rcx();
    asm_jcc(ASM_CC_A, trap);
    asm_movabs_rax(addr);
    asm_add_rsi_rax();
    asm_movabs_rax(nr);
    asm_syscall();
    return 0;
}

// A call after its np arguments were pushed: call; add rsp, 8 * np.
@total fn asm_call_args(l: u64, np: u64) -> u64 {
    asm_call(l);
    if np > ASM_CAP {
        rt_fatal(1);
    }
    if np > 0 {
        asm_add_rsp_imm32((8 * np) & ASM_M32);
    }
    return 0;
}

// rax = (rax == 0): test; sete; movzx.
@total fn asm_not() -> u64 {
    asm_test_rax();
    asm_setcc(CC_E);
    asm_movzx_eax_al();
    return 0;
}

// rax = (rax != 0): test; setne; movzx.
@total fn asm_truthy() -> u64 {
    asm_test_rax();
    asm_setcc(CC_NE);
    asm_movzx_eax_al();
    return 0;
}

// The right operand into rcx, the left back into rax: mov rcx, rax; pop rax.
@total fn asm_bin_operands() -> u64 {
    asm_mov_rcx_rax();
    asm_pop_rax();
    return 0;
}

// rax = (rax cc rcx): cmp; setcc; movzx.
@total fn asm_cmp_set(cc: u64) -> u64 {
    asm_cmp_rax_rcx();
    asm_setcc(cc);
    asm_movzx_eax_al();
    return 0;
}

@total fn asm_add_checked(trap: u64) -> u64 {
    asm_add_rax_rcx();
    asm_jcc(CC_B, trap);
    return 0;
}

@total fn asm_sub_checked(trap: u64) -> u64 {
    asm_sub_rax_rcx();
    asm_jcc(CC_B, trap);
    return 0;
}

@total fn asm_mul_checked(trap: u64) -> u64 {
    asm_mul_rcx();
    asm_jcc(CC_B, trap);
    return 0;
}

// rax = rax / rcx, or rax % rcx when is_mod; rcx == 0 traps.
@total fn asm_divmod(is_mod: u64, trap: u64) -> u64 {
    asm_test_rcx();
    asm_jcc(CC_E, trap);
    asm_xor_edx_edx();
    asm_div_rcx();
    if is_mod != 0 {
        asm_mov_rax_rdx();
    }
    return 0;
}

// rax <<= rcx, or >>= when is_left is 0; rcx > 63 traps.
@total fn asm_shift(is_left: u64, trap: u64) -> u64 {
    asm_cmp_rcx_63();
    asm_jcc(ASM_CC_A, trap);
    if is_left != 0 {
        asm_shl_rax_cl();
    } else {
        asm_shr_rax_cl();
    }
    return 0;
}

// An element's address after the base address was pushed and the index is
// in rax: index >= n traps; rax = base + index * sz.
@total fn asm_index(n: u64, sz: u64, trap: u64) -> u64 {
    asm_movabs_rcx(n);
    asm_cmp_rax_rcx();
    asm_jcc(CC_AE, trap);
    asm_imul_rax_imm32(sz & ASM_M32);
    asm_pop_rcx();
    asm_add_rax_rcx();
    return 0;
}

// A field's address: rax += off.
@total fn asm_field(off: u64) -> u64 {
    asm_movabs_rcx(off);
    asm_add_rax_rcx();
    return 0;
}

// A byte store to [rcx]: rax > 255 traps.
@total fn asm_store_u8(trap: u64) -> u64 {
    asm_cmp_rax_255();
    asm_jcc(ASM_CC_A, trap);
    asm_store_mrcx_al();
    return 0;
}

// A while loop's fuel step: the counter at fd hitting 0 traps, else it drops by 1.
@total fn asm_fuel_step(fd: u64, trap: u64) -> u64 {
    asm_frame_load(fd);
    asm_test_rax();
    asm_jcc(CC_E, trap);
    asm_sub_rax_1();
    asm_frame_store(fd);
    return 0;
}
@halts("the compiler: a bad program or a full table stops it with its error code");
