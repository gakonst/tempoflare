// tl0c's machine description: the bench box CPU class, AMD EPYC 9254
// (Zen 4, "Genoa": 24 cores in 4 CCDs of 6, 2.9 GHz base, 4.15 GHz boost,
// 128 MiB L3). Data only: tl0c/cost.tl reads it for @insns budgets' cycle
// estimates (docs/ARCHITECTURE.md, "Static instruction budgets"), and a
// backend choice that depends on the machine reads its number from here
// instead of a hand-tuned constant (gen.tl t0_div_by_mul). Change a value
// only with its source.
//
// Sources (public):
//   [AMD]   AMD, "Software Optimization Guide for the AMD Zen4
//           Microarchitecture", publication 57647, rev. 1.00 (2023):
//           2.1 (6 macro-ops dispatched a cycle, 8 retired), 2.9 (32-byte
//           fetch, 32 KiB L1I) and 2.9.1 (6.75K-op op cache), 2.9-2.11
//           (4 integer ALUs, 3 AGUs: 3 loads or 2 stores a cycle; 2
//           branches a cycle), 2.12 (cache sizes and latencies), 2.20
//           (AVX-512 executed on 256-bit data paths).
//   [UOPS]  uops.info instruction tables, ZEN4 column (latency /
//           reciprocal throughput per form: IMUL r64,r64 3/1, MUL r64 3/1,
//           MULX r64 4/2, DIV r64 10-18 / 7-12, SHL r64,imm 1/0.5,
//           LEA 3-operand 2/0.5).
//   [AGNER] Agner Fog, "Instruction tables" (2024), AMD Zen 4 section, and
//           "The microarchitecture of Intel, AMD and VIA CPUs", chapter 22
//           (Zen 4: 320-entry reorder buffer).
//   [C&C]   Chips and Cheese, "AMD's Zen 4 Part 1" and "Part 2" (2022):
//           L3 ~50 cycles inside the CCD, DRAM ~90-100 ns past it.
//   [EPYC]  AMD EPYC 9254 product page: 24 cores, 2.9/4.15 GHz, 128 MiB
//           L3, AVX-512 (F, VL, BW, DQ, CD, IFMA, VBMI, VBMI2, VNNI,
//           BITALG, VPOPCNTDQ, BF16).

// ---- the core ----
const TZ_MHZ_BASE = 2900;          // [EPYC]
const TZ_MHZ_BOOST = 4150;         // [EPYC]
const TZ_DISPATCH = 6;             // macro-ops dispatched a cycle [AMD 2.1]
const TZ_RETIRE = 8;               // [AMD 2.1]
const TZ_ALUS = 4;                 // integer ALU pipes [AMD 2.10]
const TZ_LOADS = 3;                // loads a cycle (2 at 256 bits and up) [AMD 2.11]
const TZ_STORES = 2;               // stores a cycle [AMD 2.11]
const TZ_BRANCHES = 2;             // branches a cycle [AMD 2.9]
const TZ_ROB = 320;                // reorder buffer entries [AGNER 22]
const TZ_AVX512 = 1;               // AVX-512 F/VL/BW/DQ/IFMA/VBMI2 [EPYC]
const TZ_VEC_BITS = 256;           // datapath width: a zmm op runs as two halves [AMD 2.20]

// ---- caches and memory ----
const TZ_LINE = 64;                // cache line bytes
const TZ_L1D = 32768;              // L1D bytes a core, 8-way [AMD 2.12]
const TZ_L1D_LAT = 4;              // cycles, integer load (5 for FP and complex addressing) [AMD 2.12]
const TZ_L2 = 1048576;             // L2 bytes a core, 8-way [AMD 2.12]
const TZ_L2_LAT = 14;              // [AMD 2.12]
const TZ_L3 = 33554432;            // L3 bytes a CCD (128 MiB in 4 CCDs) [EPYC]
const TZ_L3_LAT = 50;              // cycles inside the CCD [C&C]
const TZ_DRAM_NS = 100;            // ns past L3 [C&C]
const TZ_DRAM_LAT = 290;           // cycles at the base clock (100 ns x 2.9 GHz)
const TZ_L1I = 32768;              // L1I bytes a core, 8-way [AMD 2.9]
const TZ_OPCACHE = 6912;           // op cache: 6.75K ops, 64 sets x 8 ways [AMD 2.9.1]
const TZ_FETCH = 32;               // instruction bytes fetched a cycle [AMD 2.9]

// ---- instruction classes: the TZ_K_* consts are in x86dec.tl, the
// decoder that puts every instruction in one ----
// Two more are cost classes only: xd_dec counts the serializing forms and
// pause in the classes it decodes them to (the fences and pause TZ_K_NOP,
// rdtsc and cpuid TZ_K_ALU, xgetbv and movnti TZ_K_VEC), which its
// count-only users (crypto/jit_bound.tl) keep; tz_kform moves them here for
// pricing, and movnti (0f c3, a non-temporal store) to TZ_K_STORE.
const TZ_K_SER = 20;     // mfence, lfence, sfence, rdtsc, cpuid, xgetbv: each priced by its form (TZ_F_MFENCE ..)
const TZ_K_PAUSE = 21;   // pause (f3 90)
const TZ_NK = 22;

// Issue cost per class in hundredths of a cycle: the reciprocal throughput
// on the class's pipes (25 = four a cycle) [AMD 2.9-2.11, UOPS ZEN4].
const TZ_C_ALU = 25;     // 4 ALUs
const TZ_C_LEA = 25;     // 2-operand on any ALU (3-operand 1/2)
const TZ_C_SHIFT = 50;   // 2 of the 4 ALUs shift
const TZ_C_LOAD = 33;    // 3 AGUs
const TZ_C_STORE = 50;   // 2 stores a cycle
const TZ_C_LDOP = 58;    // a load (33) and an ALU op (25)
const TZ_C_JCC = 50;     // 2 branches a cycle
const TZ_C_JMP = 50;
const TZ_C_CALL = 50;
const TZ_C_RET = 50;
const TZ_C_MUL = 100;    // one 64-bit multiplier
const TZ_C_DIV = 700;    // DIV r64: 7-12 cycles a divide, not pipelined
const TZ_C_VEC = 50;
const TZ_C_SYS = 7000;   // the user-side cost of the transition, ~70 cycles
const TZ_C_PUSH = 50;    // a store
const TZ_C_POP = 33;     // a load
const TZ_C_ICALL = 50;
const TZ_C_NOP = 17;     // dispatch slot only (6 a cycle)
const TZ_C_STR = 100;    // one step (rcx is not known statically)
const TZ_C_UNK = 100;
const TZ_C_SER = 3500;   // rdtsc's [UOPS ZEN4]; each form has its own (TZ_FC_MFENCE ..)
const TZ_C_PAUSE = 6500; // PAUSE: 65 cycles measured [UOPS ZEN4]

// Latency per class in cycles on the critical path [AMD 2.12, UOPS ZEN4].
const TZ_L_ALU = 1;
const TZ_L_LEA = 1;      // 2 with three operands
const TZ_L_SHIFT = 1;
const TZ_L_LOAD = 4;     // TZ_L1D_LAT
const TZ_L_STORE = 1;    // store-to-load forwarding 5 [AGNER 22]
const TZ_L_LDOP = 5;
const TZ_L_BRANCH = 1;
const TZ_L_CALL = 2;
const TZ_L_MUL = 3;      // IMUL r64,r64; MULX 4
const TZ_L_MULHI = 3;    // MUL r64 (rdx:rax)
const TZ_L_DIV = 18;     // DIV r64: 10-18
const TZ_L_VEC = 3;
const TZ_L_SYS = 70;
const TZ_L_NOP = 0;      // no result
const TZ_L_STR = 1;      // one step, as TZ_C_STR prices it
const TZ_L_UNK = 1;
const TZ_L_SER = 35;     // rdtsc; each form has its own (TZ_FL_MFENCE ..)
const TZ_L_PAUSE = 65;   // not published: its issue cost (nothing waits on a result)

// A callee priced by @cost(N, "reason") has no code to decode: its N
// instructions cost TZ_CPI_CC hundredths of a cycle each (an integer stream
// at about 2 instructions a cycle).
const TZ_CPI_CC = 50;

// ---- wide compares and moves ----
// A word-wise compare or move steps TZ_WORD_BYTES (a GPR); a vector one
// TZ_WIDE_BYTES, the datapath width: a 512-bit (zmm) op runs as two
// 256-bit halves (TZ_ZMM_SPLIT), so it halves the instruction count but
// not the cycles, and 256-bit loads issue two a cycle, not three [AMD 2.11,
// 2.20].
const TZ_WORD_BYTES = 8;
const TZ_WIDE_BYTES = TZ_VEC_BITS / 8;          // 32: ymm
// vzeroupper after each ymm wide form: 0 on Zen 4 (a dirty upper half costs
// nothing there), 1 for Intel cores before Sapphire Rapids (Ice Lake and
// Skylake pay a transition or a false dependency in later SSE code)
const TZ_VZEROUPPER = 0;
const TZ_ZMM_SPLIT = 1;                         // TZ_VEC_BITS < 512
const TZ_WIDE_LOADS = 2;                        // 256-bit loads a cycle [AMD 2.11]

// The forms a wide compare, move or zero test emits, each priced on its
// own (uops.info ZEN4, measured: reciprocal throughput in hundredths of a
// cycle, latency in cycles, "<=" bounds taken as the value). A 64-byte
// operation is two ymm forms; a 16-byte one the xmm forms (TZ_F_X*); a
// tail under 16 bytes is 8-byte GPR mov, xor, or and test (TZ_K_LOAD,
// TZ_K_STORE, TZ_K_ALU).
const TZ_F_VLOAD = 0;      // vmovdqu ymm, m256: 1 uop
const TZ_F_VSTORE = 1;     // vmovdqu m256, ymm: 1 uop (FP45)
const TZ_F_VPTEST = 2;     // vptest ymm, ymm (to flags): 2 uops (FP12 + FP45)
const TZ_F_VPXOR = 3;      // vpxor ymm, ymm, ymm: FP0123 (zeroing idiom: no uop)
const TZ_F_VPOR = 4;       // vpor ymm, ymm, ymm: FP0123
const TZ_F_VPCMPEQB = 5;   // vpcmpeqb ymm, ymm, ymm: FP0123
const TZ_F_VPMOVMSKB = 6;  // vpmovmskb r32, ymm: FP45
const TZ_F_XLOAD = 7;      // vmovdqu xmm, m128: 1 uop
const TZ_F_XSTORE = 8;     // vmovdqu m128, xmm: 1 uop (FP45)
const TZ_F_XPTEST = 9;     // vptest xmm, xmm (to flags): 2 uops (FP12 + FP45)
const TZ_F_XPXOR = 10;     // vpxor xmm, xmm, xmm: FP0123 (zeroing idiom: no uop)
const TZ_F_XPOR = 11;      // vpor xmm, xmm, xmm: FP0123
const TZ_F_XPCMPEQB = 12;  // vpcmpeqb xmm, xmm, xmm: FP0123
const TZ_F_XPMOVMSKB = 13; // vpmovmskb r32, xmm: FP45
// The serializing and ordering forms (class TZ_K_SER), each priced on its
// own: uops.info ZEN4 measured reciprocal throughput (unrolled) in
// hundredths of a cycle. Their latency is not published except xgetbv's
// (50); for the others it is taken as the throughput, rounded up, a proxy
// (a serializing form holds what comes after it about that long).
const TZ_F_MFENCE = 14;    // mfence (0f ae f0): 6 uops, ucode
const TZ_F_LFENCE = 15;    // lfence (0f ae e8): 1 uop
const TZ_F_SFENCE = 16;    // sfence (0f ae f8): 1 uop, not serializing on Zen 4
const TZ_F_RDTSC = 17;     // rdtsc (0f 31): 46 uops, ucode
const TZ_F_CPUID = 18;     // cpuid (0f a2): 88 uops, ucode (leaf 0 measured)
const TZ_F_XGETBV = 19;    // xgetbv (0f 01 d0): 56 uops, ucode
const TZ_NF = 20;
const TZ_FC_VLOAD = 50;    // two 256-bit loads a cycle
const TZ_FC_VSTORE = 100;  // one 256-bit store a cycle
const TZ_FC_VPTEST = 100;
const TZ_FC_VPXOR = 25;
const TZ_FC_VPOR = 25;
const TZ_FC_VPCMPEQB = 25;
const TZ_FC_VPMOVMSKB = 100;
const TZ_FC_XLOAD = 50;
const TZ_FC_XSTORE = 100;
const TZ_FC_XPTEST = 100;
const TZ_FC_XPXOR = 25;
const TZ_FC_XPOR = 25;
const TZ_FC_XPCMPEQB = 25;
const TZ_FC_XPMOVMSKB = 100;
const TZ_FL_VLOAD = 8;     // address to register
const TZ_FL_VSTORE = 9;    // data to memory
const TZ_FL_VPTEST = 9;    // to flags
const TZ_FL_VPXOR = 1;
const TZ_FL_VPOR = 1;
const TZ_FL_VPCMPEQB = 1;
const TZ_FL_VPMOVMSKB = 7; // vector to GPR
const TZ_FL_XLOAD = 8;
const TZ_FL_XSTORE = 8;
const TZ_FL_XPTEST = 7;
const TZ_FL_XPXOR = 1;
const TZ_FL_XPOR = 1;
const TZ_FL_XPCMPEQB = 1;
const TZ_FL_XPMOVMSKB = 5;
const TZ_FC_MFENCE = 5870;
const TZ_FC_LFENCE = 1000;
const TZ_FC_SFENCE = 100;
const TZ_FC_RDTSC = 3500;
const TZ_FC_CPUID = 14558;
const TZ_FC_XGETBV = 4800;
const TZ_FL_MFENCE = 59;
const TZ_FL_LFENCE = 10;
const TZ_FL_SFENCE = 1;
const TZ_FL_RDTSC = 35;
const TZ_FL_CPUID = 146;
const TZ_FL_XGETBV = 50;   // [UOPS ZEN4] measured, to edx:eax

// The issue cost (hundredths of a cycle) of one wide form f (TZ_F_*).
@total fn tz_f_cost(f: u64) -> u64 {
    if f == TZ_F_VLOAD { return TZ_FC_VLOAD; }
    if f == TZ_F_VSTORE { return TZ_FC_VSTORE; }
    if f == TZ_F_VPTEST { return TZ_FC_VPTEST; }
    if f == TZ_F_VPXOR { return TZ_FC_VPXOR; }
    if f == TZ_F_VPOR { return TZ_FC_VPOR; }
    if f == TZ_F_VPCMPEQB { return TZ_FC_VPCMPEQB; }
    if f == TZ_F_VPMOVMSKB { return TZ_FC_VPMOVMSKB; }
    if f == TZ_F_XLOAD { return TZ_FC_XLOAD; }
    if f == TZ_F_XSTORE { return TZ_FC_XSTORE; }
    if f == TZ_F_XPTEST { return TZ_FC_XPTEST; }
    if f == TZ_F_XPXOR { return TZ_FC_XPXOR; }
    if f == TZ_F_XPOR { return TZ_FC_XPOR; }
    if f == TZ_F_XPCMPEQB { return TZ_FC_XPCMPEQB; }
    if f == TZ_F_MFENCE { return TZ_FC_MFENCE; }
    if f == TZ_F_LFENCE { return TZ_FC_LFENCE; }
    if f == TZ_F_SFENCE { return TZ_FC_SFENCE; }
    if f == TZ_F_RDTSC { return TZ_FC_RDTSC; }
    if f == TZ_F_CPUID { return TZ_FC_CPUID; }
    if f == TZ_F_XGETBV { return TZ_FC_XGETBV; }
    return TZ_FC_XPMOVMSKB;
}

// The latency (cycles) of one wide form f (TZ_F_*).
@total fn tz_f_lat(f: u64) -> u64 {
    if f == TZ_F_VLOAD { return TZ_FL_VLOAD; }
    if f == TZ_F_VSTORE { return TZ_FL_VSTORE; }
    if f == TZ_F_VPTEST { return TZ_FL_VPTEST; }
    if f == TZ_F_VPXOR { return TZ_FL_VPXOR; }
    if f == TZ_F_VPOR { return TZ_FL_VPOR; }
    if f == TZ_F_VPCMPEQB { return TZ_FL_VPCMPEQB; }
    if f == TZ_F_VPMOVMSKB { return TZ_FL_VPMOVMSKB; }
    if f == TZ_F_XLOAD { return TZ_FL_XLOAD; }
    if f == TZ_F_XSTORE { return TZ_FL_XSTORE; }
    if f == TZ_F_XPTEST { return TZ_FL_XPTEST; }
    if f == TZ_F_XPXOR { return TZ_FL_XPXOR; }
    if f == TZ_F_XPOR { return TZ_FL_XPOR; }
    if f == TZ_F_XPCMPEQB { return TZ_FL_XPCMPEQB; }
    if f == TZ_F_MFENCE { return TZ_FL_MFENCE; }
    if f == TZ_F_LFENCE { return TZ_FL_LFENCE; }
    if f == TZ_F_SFENCE { return TZ_FL_SFENCE; }
    if f == TZ_F_RDTSC { return TZ_FL_RDTSC; }
    if f == TZ_F_CPUID { return TZ_FL_CPUID; }
    if f == TZ_F_XGETBV { return TZ_FL_XGETBV; }
    return TZ_FL_XPMOVMSKB;
}

// The serializing form (TZ_F_MFENCE .. TZ_F_XGETBV) of the instruction in
// the decoder's block s, which xd_dec put in class k, or TZ_NF: the fences
// (0f ae, register form, reg 5 lfence, 6 mfence, 7 sfence), rdtsc (0f 31),
// cpuid (0f a2) and xgetbv (0f 01 d0).
@total @span(s, XD_SZ) fn tz_sform(s: u64, k: u64) -> u64 {
    if xd_get(s, XD_W_VEX) != 0 || xd_get(s, XD_W_MAP) != 1 {
        return TZ_NF;
    }
    let op = xd_get(s, XD_W_OP);
    let mem = xd_get(s, XD_W_MEM);
    let r = xd_get(s, XD_W_REG);
    if k == TZ_K_NOP && op == 0xae && mem == 0 {
        if r == 5 { return TZ_F_LFENCE; }
        if r == 6 { return TZ_F_MFENCE; }
        if r == 7 { return TZ_F_SFENCE; }
        return TZ_NF;
    }
    if k == TZ_K_ALU && op == 0x31 { return TZ_F_RDTSC; }
    if k == TZ_K_ALU && op == 0xa2 { return TZ_F_CPUID; }
    if k == TZ_K_VEC && op == 0x01 && mem == 0 && r == 2 && (xd_get(s, XD_W_RM3) & 7) == 0 {
        return TZ_F_XGETBV;
    }
    return TZ_NF;
}

// The cost class of the instruction in the decoder's block s, which xd_dec
// put in class k: TZ_K_SER for a serializing form (tz_sform), TZ_K_PAUSE
// for pause (f3 90), TZ_K_STORE for movnti (0f c3 to memory), else k.
@total @span(s, XD_SZ) fn tz_kform(s: u64, k: u64) -> u64 {
    if tz_sform(s, k) < TZ_NF {
        return TZ_K_SER;
    }
    if k == TZ_K_NOP && xd_get(s, XD_W_MAP) == 0 && xd_get(s, XD_W_OP) == 0x90 && xd_get(s, XD_W_REP) != 0 {
        return TZ_K_PAUSE;
    }
    if k == TZ_K_VEC && xd_get(s, XD_W_VEX) == 0 && xd_get(s, XD_W_MAP) == 1 && xd_get(s, XD_W_OP) == 0xc3 && xd_get(s, XD_W_MEM) != 0 {
        return TZ_K_STORE;
    }
    return k;
}

// The issue cost (hundredths of a cycle) of the instruction in the
// decoder's block s, of decoded class k: a serializing form's own
// (tz_f_cost), else its cost class's (tz_kform, tz_cost).
@total @span(s, XD_SZ) fn tz_kcost(s: u64, k: u64) -> u64 {
    let f = tz_sform(s, k);
    if f < TZ_NF {
        return tz_f_cost(f);
    }
    return tz_cost(tz_kform(s, k));
}

// ---- registers (x86-64) ----
// gen.tl keeps a function's hottest locals in registers for its whole body
// (rc_assign). Of the 16 GPRs [AMD 2.10], 8 are not available: rsp and rbp
// (the frame), rax, rcx and rdx (expression scratch and the register
// arguments), rsi and rdi (string ops and syscall arguments; a leaf keeps
// two locals there besides), r10 (the call depth). The rest are rbx,
// r12-r15, r8, r9 and r11.
const TZ_GPRS = 16;
const TZ_GPR_RESERVED = 8;
const TZ_RC_NREG = TZ_GPRS - TZ_GPR_RESERVED;   // 8
// A local is kept in a register only when its weighted uses exceed this.
// Derived: caching one costs a save and a restore (TZ_C_STORE + TZ_C_LOAD,
// 83) and saves about a load a use (TZ_C_LOAD, 33): break-even above
// TZ_RC_MIN_DERIVED = 2 uses. Hand-tuned 3; derived 2 trips @insns budgets (bench box, Nov 29): kept 3.
const TZ_RC_MIN_DERIVED = (TZ_C_STORE + TZ_C_LOAD) / TZ_C_LOAD;
const TZ_RC_MIN = 3;

// ---- backend heuristics ----
// Not CPU numbers but assumptions about the code the CPU runs; they live
// here so the backend's tuning has one source.
//
// rc_use weighs a use by 1 << (TZ_LOOP_W_LOG2 x enclosing loops): the
// expected trip count of a loop whose bound is not used. Hand-tuned 1 (2x a
// loop); the common static estimate is 32 trips (LLVM's
// BranchProbabilityInfo loop back-edge weights 124:4), log2 5; k=2/3: replay -1.05%/-1.59% (Nov 29), kept 1.
// TZ_LOOP_W_CAP caps the shift so the weighted counts stay far below 2^63.
const TZ_LOOP_W_LOG2 = 1;
const TZ_LOOP_W_DERIVED = 5;
const TZ_LOOP_W_CAP = 30;
//
// Inlining limits, in body tokens (gen.tl il_scan, il_ok, il_kok). tl0c
// emits about 1.09 instructions and 5.7 bytes a source token (tlc's own
// ELF: 299,070 instructions, 1,570,760 bytes, 274,778 tokens). A call costs
// about 13 instructions (push rbp, mov, sub, the depth cmp and jae, the
// argument's store, mov rsp, pop, ret; call and the depth update), more
// with saved registers. TZ_IL_SMALL (inlined anywhere): hand-tuned 128;
// the body that costs no more than its call is TZ_IL_SMALL_DERIVED = 12
// tokens (12 and 64 trip @insns budgets; 192: replay noise, xe_kern +5%, i-cache +1% (Nov 29); kept 128; inlining also folds constants and keeps locals in
// the caller's registers, which this does not price). TZ_IL_MAX (inlined
// inside a loop): hand-tuned 256 (about 280 instructions, 1.5 KiB); the
// machine gives only a ceiling, a loop with its inlined bodies inside the
// op cache: TZ_OPCACHE / 1.09, about 6,300 tokens. 512: ft_budget +2.1%, no saving measured (Nov 29); kept 256.
const TZ_IL_SMALL = 128;
const TZ_IL_SMALL_DERIVED = 12;
const TZ_IL_MAX = 256;
const TZ_IL_MAX_CEIL = TZ_OPCACHE * 100 / 109;

// ---- prefetch ----
// The prefetch() intrinsic's hint: prefetcht0 (ModRM reg 1), into every
// level, since the hinted line is used within the reorder window (TZ_ROB)
// and is small against L1D [AMD 2.12].
const TZ_PREFETCH_HINT = 1;

// ---- code layout ----
// Function entries (TZ_ALIGN_FN) and loop heads, the target of a while
// loop's back edge (TZ_ALIGN_LOOP), padded to a multiple of that many
// bytes in the code's address (gen.tl t0_align), 0 for none. The candidates
// are TZ_FETCH (32, a fetch block) and TZ_LINE (64, a cache line) [AMD 2.9,
// 2.9.1]; both stay 0 until scripts/bench-box/layout-ab.sh measures a gain
// on the bench box. tlc build0 takes TL_ALIGN_FN, TL_ALIGN_LOOP (0 or a
// power of two up to 4096) and TL_TEXT_PAD (bytes before the first
// instruction, up to 65536) from its environment instead (tlc.tl
// tlc_env_layout): a layout control for A/B runs.
const TZ_ALIGN_FN_DEFAULT = 0;
const TZ_ALIGN_LOOP_DEFAULT = 0;
// The padding is multi-byte NOPs, longest first (0f 1f /0 with a ModRM,
// SIB and displacement, then 66 prefixes: 3 to 11 bytes; 90 and 66 90 for
// 1 and 2), so a fall-through into an aligned head runs as few as it can.
// tl0c/cost.tl counts them as nothing (ic_padnop): @insns bounds and their
// cycle estimates are the same under every layout.
const TZ_NOP_MAX = 11;

// The issue cost (hundredths of a cycle) of one instruction of class k.
@total fn tz_cost(k: u64) -> u64 {
    if k == TZ_K_ALU { return TZ_C_ALU; }
    if k == TZ_K_LEA { return TZ_C_LEA; }
    if k == TZ_K_SHIFT { return TZ_C_SHIFT; }
    if k == TZ_K_LOAD { return TZ_C_LOAD; }
    if k == TZ_K_STORE { return TZ_C_STORE; }
    if k == TZ_K_LDOP { return TZ_C_LDOP; }
    if k == TZ_K_JCC { return TZ_C_JCC; }
    if k == TZ_K_JMP { return TZ_C_JMP; }
    if k == TZ_K_CALL { return TZ_C_CALL; }
    if k == TZ_K_RET { return TZ_C_RET; }
    if k == TZ_K_MUL { return TZ_C_MUL; }
    if k == TZ_K_DIV { return TZ_C_DIV; }
    if k == TZ_K_VEC { return TZ_C_VEC; }
    if k == TZ_K_SYS { return TZ_C_SYS; }
    if k == TZ_K_PUSH { return TZ_C_PUSH; }
    if k == TZ_K_POP { return TZ_C_POP; }
    if k == TZ_K_ICALL { return TZ_C_ICALL; }
    if k == TZ_K_NOP { return TZ_C_NOP; }
    if k == TZ_K_STR { return TZ_C_STR; }
    if k == TZ_K_SER { return TZ_C_SER; }
    if k == TZ_K_PAUSE { return TZ_C_PAUSE; }
    return TZ_C_UNK;
}

// The latency (cycles on the critical path) of one instruction of class k.
@total fn tz_lat(k: u64) -> u64 {
    if k == TZ_K_ALU { return TZ_L_ALU; }
    if k == TZ_K_LEA { return TZ_L_LEA; }
    if k == TZ_K_SHIFT { return TZ_L_SHIFT; }
    if k == TZ_K_LOAD { return TZ_L_LOAD; }
    if k == TZ_K_STORE { return TZ_L_STORE; }
    if k == TZ_K_LDOP { return TZ_L_LDOP; }
    if k == TZ_K_JCC { return TZ_L_BRANCH; }
    if k == TZ_K_JMP { return TZ_L_BRANCH; }
    if k == TZ_K_CALL { return TZ_L_CALL; }
    if k == TZ_K_RET { return TZ_L_CALL; }
    if k == TZ_K_MUL { return TZ_L_MUL; }
    if k == TZ_K_DIV { return TZ_L_DIV; }
    if k == TZ_K_VEC { return TZ_L_VEC; }
    if k == TZ_K_SYS { return TZ_L_SYS; }
    if k == TZ_K_PUSH { return TZ_L_STORE; }
    if k == TZ_K_POP { return TZ_L_LOAD; }
    if k == TZ_K_ICALL { return TZ_L_CALL; }
    if k == TZ_K_NOP { return TZ_L_NOP; }
    if k == TZ_K_STR { return TZ_L_STR; }
    if k == TZ_K_SER { return TZ_L_SER; }
    if k == TZ_K_PAUSE { return TZ_L_PAUSE; }
    return TZ_L_UNK;
}

// Constant division (gen.tl t0_div_by_mul): a divide by a constant d runs
// as a multiply by its reciprocal (t0_magic_divmod: mul, then up to a
// sub, shr, add and shr, and for a remainder an imul and a sub) when that
// sequence's latency is below DIV's. Its worst case on this machine:
// MUL 3 + 4 ALU/shift steps + IMUL 3 + SUB 1 = 11 cycles against DIV's 18.
@total fn tz_div_by_mul() -> u64 {
    let seq = TZ_L_MULHI + 4 * TZ_L_SHIFT + TZ_L_MUL + TZ_L_ALU;
    return seq < TZ_L_DIV;
}
