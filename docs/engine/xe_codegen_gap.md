# xe hot loops: tl0c's code next to gcc's

The xe engine's compute-bound loops run about 3x slower in tl0 than in C on the bench box. The extra instructions per operation (4.0x to 4.6x as many) explain the gap, and almost none of them pay for safety the checker hasn't already proven. They come from tl0c's stage0-style code generator: one accumulator (rax), locals in the frame, addresses formed by hand, operand temporaries pushed and popped, and calls that aren't inlined. This report puts the instructions next to each other, counts them by class, and ranks the changes to tl0c that would recover them. It is analysis only: nothing in src-tl/tl0c or seed/ changes.

Measured at main a2235b6 with seed/tlc, against gcc 13.3 -O2 -march=native, on a hosted Hand (EPYC 9554 VM, Zen 4 like the box's 9254). User-mode instruction counts come from perf_event_open and are deterministic for a given binary and input, so the Hand and the box give the same counts. The ns figures are the bench box's X-M0 results (EPYC 9254, N=3). To reproduce everything below, run `sh scripts/engine/xe_cg.sh`.

| loop | tl0 instructions/op | C instructions/op | ratio | box ns/op, tl / C |
|---|---|---|---|---|
| bal: u128 balance RMW, w=16, hot=20000, pf8 (xb_brun128 vs brun128_m) | 318.0 | 68 (69 in the per-mode build) | 4.6x | 14.3 / 4.4 |
| probe: account index, cell=32, 1M accounts, pf16 (xb_prun + xb_find32 vs prun_m + find32) | 184.7 (164 for a one-cell lookup) | 46.1 (39) | 4.0x | 19.3 / 11.1 |
| xe_tx: the kernel, one transaction (xe_kern.sh's program, 20,000 accounts, pf8) | 1,519 entry to entry (xe_tx 960, xe_seen_find 182, xe_batch 167, xe_seen_del 119, xe_seen_put 92); 1,008 parts=7 less parts=0 | no C twin | | 103 ns/tx |

The tl0 code is limited by instruction throughput, not memory. On the box at 4.06 GHz, bal's 318 instructions take 58 cycles (about 5.5 per cycle) while C's 68 take 18. So time follows the instruction count, and removing instructions buys nearly proportional time until a loop reaches C's latency floor.

## Method

- **Counts per operation.** xe_sys.sh's programs run all four modes in one process, so xe_cg.sh builds copies of the drivers (sed on the call site only) in which only one mode runs, plus a copy that runs none (mode 99). The count for one mode less the count with none is the loop alone. The loop functions are unchanged: the disassembly of xb_brun128 and xb_prun is identical to xe_sys.sh's build, and the four per-mode tl counts plus the setup add up to the original binary's count within 40 instructions. For xe_tx, parts=7 less parts=0 gives 1,008, which matches EXEC_ENGINE.md's 1,009.
- **Listings and classes.** scripts/engine/xe_cg/steptrace.c single-steps the program with ptrace from a breakpoint (the loop function's entry, or xe_tx's entry for one transaction to the next) and prints every rip. classify.py cuts the trace into iterations, disassembles each executed instruction from the raw tl0 ELF (vaddr 0x400000 is file offset 0; symbols from `tlc build0 syms`) and tags it with one class from the table below. The tags are pattern rules, checked by hand against the listings that follow. Whatever matches no rule counts as work, so work is an upper bound on what tl0 needs.
- **Proofs.** `tlc check0` over the same inputs gives 0 unproven trap sites in every function here: xb_brun128 44 traps, xb_prun 30, xb_find32 12 and xb_r64 3; xe_tx 189, xe_seen_find 16, xe_seen_del 14, xe_seen_put 16 and xe_batch 21. Both programs report recursive 0.

## Where the instructions go (per operation)

| class | what it is | bal | probe | xe_tx |
|---|---|---|---|---|
| span | an inlined xb_r64/xb_w64 guard: `if i > n \|\| n - i < 8 { halt }` (6-7 instructions per access) | 99.0 | 54.1 | 0 |
| fuel | a loop's fuel counter (`sub [rbp-x],1; jb trap`) and the source's duplicate bound (`i < XB_MAXQ`, `it < XB_MAXC`) | 4.0 | 11.5 | 14.3 |
| depth | the r10 call-depth counter (inc/cmp/ja/dec) | 0 | 0 | 12.0 |
| call | call/ret, push rbp, frame setup, callee-saved saves and restores, stack arguments, argument shuffles | 0 | 0 | 115.0 |
| spill + reload | locals and parameters kept in the frame, stored and read again | 23.0 | 13.5 | 220.4 |
| move | `mov reg, rax` after every expression, and similar | 30.0 | 11.5 | 133.5 |
| addr | an address formed in rax (`mov rax,base; add rax,off; mov rax,[rax]`), or an offset + k materialized for an inlined accessor, instead of `[base + index*scale + disp]` | 50.0 | 30.0 | 156.8 |
| pushpop | a binary operator's right operand through the stack (`push rax; ...; mov rcx,rax; pop rax`) | 18.0 | 3.0 | 162.9 |
| bool | a comparison made 0/1 and then tested (`setcc; movzx; jmp; test; je`) | 9.0 | 0 | 9.0 |
| dead | values nobody reads: xb_w64's `return 0` (`mov eax,0` after each store), `xor eax,eax` after prefetch | 9.0 | 1.0 | 15.9 |
| const | arithmetic on constants at run time (`XE_SCALE - 1`, `XF_SLOW \| XF_WIDE`) | 0 | 0 | 11.0 |
| work | everything else: the operation itself, plus mode tests C specializes away | 76.0 | 60.1 | 668.6 |
| **total** | | **318.0** | **184.7** | **1,519.3** |

What this shows:

1. **Safety traps cost little where the checker has already proven them.** In all three loops, the only trap branches that run are fuel counters and the call-depth counter: 4 instructions per transfer in bal, 11.5 per lookup in probe and 26 per transaction in xe_tx (1% to 6%). No overflow trap (`add; jb`) and no index trap runs. gen's own interval facts (t0_ub, from the `@pre` bounds) already drop them. So exec_iface.md's request 2 (hand gen the checker's per-site proofs) is worth at most these fuel and depth instructions here.
2. **The span class is source-level, not a compiler trap.** xb_r64 and xb_w64 (src-tl/xe/drivers/xe_sysbench.tl:103-116) are `@total` accessors that guard their own offsets with a halting `if`. tl0c inlines them and keeps the guard at each of bal's 16 accesses and probe's 9. xe_kern.tl doesn't pay for this: it checks each index once (s, t < XE_MAXA, tok < XE_NTOK; xe_kern.tl:330) and then uses raw `load64` at offsets the checker proves inside `@span(m, XE_BYTES)`. So xe_tx has 0 span instructions.
3. **Everything else is code quality.** Spills, moves, hand-formed addresses, push/pop temporaries, dead values and booleans account for 139 of bal's 318 instructions, 59 of probe's 185 and 699 of xe_tx's 1,519. xe_tx adds 127 for its 4 real calls (`xe_seen_find` twice, then `xe_seen_del` and `xe_seen_put`), each with a full prologue that saves 6 to 8 callee-saved registers.

## Side by side

### bal: one transfer (pf8)

C, gcc -O2 (xe_sys.sh's build, brun128w's pf8 copy, in execution order; 68 instructions on the path where the debit succeeds):

```
3bf7  mov    rbx,QWORD PTR [rsp-0x40]      ; i < nt
3bfc  cmp    rbp,rbx
3bff  jae    3c25
3c01  mov    rdx,QWORD PTR [rax+0x80]      ; y = x[(i+8)*2]
3c08  mov    ecx,edx
3c0a  shr    rdx,0x20
3c0e  imul   rcx,r11
3c12  imul   rdx,r11
3c16  prefetcht0 BYTE PTR [r15+rcx*1]
3c1b  prefetcht0 BYTE PTR [r14+rcx*1]
3c20  prefetcht0 BYTE PTR [r14+rdx*1]
3c25  mov    r12,QWORD PTR [rax]           ; y, amt
3c28  mov    r13,QWORD PTR [rax+0x8]
3c2c  xor    r9d,r9d
3c2f  mov    QWORD PTR [rsp-0x30],r9
3c34  mov    esi,r12d
3c37  mov    rdx,r13
3c3a  imul   rsi,r11
3c3e  and    edx,0x7                       ; fee = 3 + (amt & 7)
3c41  add    rdx,0x3
3c45  mov    QWORD PTR [rsp-0x38],rdx
3c4a  lea    r10,[r15+rsi*1]               ; f = fe + s*ww
3c4e  mov    rbx,QWORD PTR [r15+rsi*1+0x8] ; f[1]
3c53  mov    rcx,QWORD PTR [r10]           ; f[0]
3c56  mov    rdi,rbx
3c59  cmp    rcx,rdx                       ; u128 f >= fee
3c5c  sbb    rdi,QWORD PTR [rsp-0x30]
3c61  jae    3b40
3b40  lea    rdi,[r14+rsi*1]               ; s = tk + s*ww
3b44  mov    r9,QWORD PTR [r14+rsi*1+0x8]
3b49  mov    QWORD PTR [rsp-0x20],0x0
3b52  mov    QWORD PTR [rsp-0x28],r13
3b57  mov    r8,QWORD PTR [rdi]
3b5a  vmovq  xmm0,rdi
3b5f  mov    rdi,r9
3b62  cmp    r8,r13                        ; u128 s >= amt
3b65  mov    rsi,r8
3b68  mov    r8,r9
3b6b  sbb    r8,QWORD PTR [rsp-0x20]
3b70  jb     3c67
3b76  shr    r12,0x20                      ; r
3b7a  imul   r12,r11
3b7e  sub    rcx,QWORD PTR [rsp-0x38]      ; f -= fee (sub/sbb)
3b83  mov    r9,QWORD PTR [rsp-0x28]
3b88  sbb    rbx,QWORD PTR [rsp-0x30]
3b8d  lea    r13,[r14+r12*1]
3b91  vmovq  xmm4,rcx
3b96  sub    rsi,r9                        ; s -= amt
3b99  vpinsrq xmm3,xmm4,rbx,0x1
3b9f  vmovq  xmm2,rsi
3ba4  vmovq  rbx,xmm0
3ba9  vmovdqu XMMWORD PTR [r10],xmm3       ; store f (16 bytes)
3bae  mov    r10,QWORD PTR [rsp-0x20]
3bb3  sbb    rdi,r10
3bb6  vpinsrq xmm1,xmm2,rdi,0x1
3bbc  vmovdqu XMMWORD PTR [rbx],xmm1       ; store s
3bc0  mov    rcx,QWORD PTR [r13+0x0]       ; r += amt (add/adc)
3bc4  mov    rbx,QWORD PTR [r14+r12*1+0x8]
3bc9  add    rcx,r9
3bcc  adc    rbx,r10
3bcf  vmovq  xmm5,rcx
3bd4  add    QWORD PTR [rsp-0x18],rdx      ; coll += fee
3bd9  vpinsrq xmm1,xmm5,rbx,0x1
3bdf  vmovdqu XMMWORD PTR [r13+0x0],xmm1   ; store r
3be5  inc    rbp
3be8  add    rax,0x10
3bec  cmp    QWORD PTR [rsp-0x10],rbp
3bf1  je     3ad8
```

tl0, tl0c (xb_brun128, 318 instructions on the same path; excerpts with their class). The loop head, the prefetch test and the first record read, xb_sysbench.tl:611-613:

```
fuel     sub QWORD PTR [rbp-0x28],0x1          ; fuel XB_MAXQ
fuel     jb 0x4000ea
work     cmp QWORD PTR [rbp+0x10],0x8          ; mode >= 8 (mode in the frame)
work     jb 0x4074fa
move     mov rax,r11
work     add rax,QWORD PTR [rbp+0x10]          ; i + mode
work     cmp rax,QWORD PTR [rbp+0x18]          ; < nt (nt in the frame)
work     jae 0x4074fa
move     mov rax,r11
work     add rax,QWORD PTR [rbp+0x10]          ; i + mode again (no CSE)
work     shl rax,0x4
move     mov r13,rax
span     mov rcx,QWORD PTR [rbp+0x20]          ; xb_r64's guard: o > n
span     cmp r13,rcx
span     ja 0x407482
span     mov rax,QWORD PTR [rbp+0x20]          ;   || n - o < 8
span     sub rax,r13
span     cmp rax,0x8
span     jae 0x407494
addr     mov rax,QWORD PTR [rbp+0x28]          ; x + o in rax
addr     add rax,r13
work     mov rax,QWORD PTR [rax]               ; the load C does in 1
```

The read `let fhi = xb_r64(fe, cb, so + 8)` (xe_sysbench.tl:625) takes 13 instructions. C does it in 1 (`mov rbx,[r15+rsi+0x8]`):

```
addr     mov rax,r12                           ; so + 8 into a fresh frame slot
addr     add rax,0x8                           ;   (the inlined parameter i)
addr     mov QWORD PTR [rbp-0x60],rax
span     cmp QWORD PTR [rbp-0x60],rbx
span     ja 0x40765d
span     mov rax,rbx
span     sub rax,QWORD PTR [rbp-0x60]
span     cmp rax,0x8
span     jae 0x40766f
addr     mov rax,QWORD PTR [rbp+0x40]          ; fe (a parameter in the frame)
addr     add rax,QWORD PTR [rbp-0x60]
work     mov rax,QWORD PTR [rax]
spill    mov QWORD PTR [rbp-0x60],rax          ; fhi lives in the frame
```

The store `xb_w64(fe, cb, so + 8, wsub(fhi, flo < fee))` (xe_sysbench.tl:631) takes 23 instructions. C does it with one `sbb` and half of one 16-byte store:

```
move     mov rax,r12
work     add rax,0x8
move     mov r14,rax
reload   mov rax,QWORD PTR [rbp-0x60]          ; fhi
pushpop  push rax
reload   mov rcx,QWORD PTR [rbp-0x50]          ; fee
work     cmp QWORD PTR [rbp-0x58],rcx          ; flo < fee
work     setb al
bool     movzx eax,al
pushpop  mov rcx,rax
pushpop  pop rax
work     sub rax,rcx                           ; wsub(fhi, borrow): C's sbb
spill    mov QWORD PTR [rbp-0x88],rax
span     cmp r14,rbx
span     ja 0x407886
span     mov rax,rbx
span     sub rax,r14
span     cmp rax,0x8
span     jae 0x407898
addr     mov rax,QWORD PTR [rbp+0x40]
addr     add rax,r14
addr     mov rcx,QWORD PTR [rbp-0x88]
work     mov QWORD PTR [rax],rcx
dead     mov eax,0x0                           ; xb_w64's return 0, discarded
```

The loop tail. C's tail is 4 instructions (`inc; add; cmp; je`):

```
work     add r11,0x1
work     cmp QWORD PTR [rbp+0x10],0x0          ; mode == 0 (C: specialized away)
work     jne 0x407b35
reload   mov rcx,QWORD PTR [rbp+0x18]
work     cmp r11,rcx                           ; i < nt
work     jae 0x407b52
fuel     cmp r11,0x10000000                    ; && i < XB_MAXQ (implied by @pre(nt <= XB_MAXQ))
fuel     jb 0x407415
```

### probe: one lookup (cell=32, pf16)

C (prun_m inlined in main, 39 instructions for a lookup that hits its home cell; each further cell costs about 14):

```
29cd  cmp    r11,r12                       ; i < nq
29d0  je     2a92
29d6  lea    rax,[r11+0x10]
29da  cmp    rax,r12
29dd  jae    29f2
29df  mov    rax,QWORD PTR [r9+0x208]      ; q[(i+16)*4+1] & mask
29e6  and    rax,rbx
29e9  shl    rax,0x5
29ed  prefetcht0 BYTE PTR [rbp+rax*1+0x0]
29f2  mov    r8,QWORD PTR [r9+0x10]        ; k[2], k[1], k[0]
29f6  mov    rdi,QWORD PTR [r9+0x8]
29fa  mov    rsi,QWORD PTR [r9]
29fd  mov    rdx,rbx
2a00  xor    ecx,ecx
2a02  mov    QWORD PTR [rsp+0x30],r8
2a07  and    rdx,rdi                       ; c = w1 & mask
2a0a  mov    r8,rsi
2a0d  jmp    2a1e
2a1e  mov    rax,rdx                       ; e = t + c*32
2a21  shl    rax,0x5
2a25  add    rax,rbp
2a28  mov    rsi,QWORD PTR [rax+0x10]      ; hi
2a2c  mov    r10,rsi
2a2f  shr    r10,0x20
2a33  je     2a49
2a35  cmp    r8,QWORD PTR [rax]            ; e[0] == w0
2a38  jne    2a10
2a3a  cmp    rdi,QWORD PTR [rax+0x8]       ; e[1] == w1
2a3e  jne    2a10
2a40  mov    esi,esi
2a42  cmp    QWORD PTR [rsp+0x30],rsi      ; (hi & 0xFFFFFFFF) == w2
2a47  jne    2a10
2a49  mov    rax,QWORD PTR [r9+0x18]       ; r != k[3] + 1
2a4d  inc    rax
2a50  cmp    rax,r10
2a53  je     2a58
2a58  inc    r11
2a5b  add    r9,0x20
2a5f  jmp    29cd
```

tl0 (xb_prun with xb_find32 inlined, 164 instructions for the same one-cell lookup). The excerpt is the query's first word, then the inlined find loop's entry and its first cell read (xe_sysbench.tl:447-451, 383-385):

```
reload   mov rax,QWORD PTR [rbp-0x8]           ; i (in the frame)
work     shl rax,0x5
work     add rax,QWORD PTR [rbp-0x18]          ; + dep
move     mov r8,rax
spill    mov QWORD PTR [rbp-0x30],0x0          ; r = 0
work     cmp QWORD PTR [rbp+0x30],0x20         ; cell == 32 (C: specialized away)
work     jne 0x404f86
span     cmp r8,r13                            ; xb_r64(q, qb, o)
span     ja 0x404cf2
span     mov rax,r13
span     sub rax,r8
span     cmp rax,0x8
span     jae 0x404d04
addr     mov rax,QWORD PTR [rbp+0x28]
addr     add rax,r8
work     mov rax,QWORD PTR [rax]
...
work     mov r15d,0x0                          ; it = 0
work     movabs rax,0x100000000                ; xb_find32's fuel XB_MAXC, per lookup
spill    mov QWORD PTR [rbp-0x60],rax
work     cmp r15,r14                           ; it <= mask
work     ja 0x404f75
fuel     movabs rcx,0x100000000                ; && it < XB_MAXC
fuel     cmp r15,rcx
fuel     jae 0x404f75
fuel     sub QWORD PTR [rbp-0x60],0x1
fuel     jb 0x4000ea
reload   mov rax,QWORD PTR [rbp-0x50]          ; c
work     shl rax,0x5
move     mov r9,rax
work     add rax,0x10
move     mov rbx,rax
span     cmp rbx,r12                           ; xb_r64(t, tb, o + 16)
span     ja 0x404e3e
span     mov rax,r12
span     sub rax,rbx
span     cmp rax,0x8
span     jae 0x404e50
addr     mov rax,QWORD PTR [rbp+0x58]
addr     add rax,rbx
work     mov rax,QWORD PTR [rax]               ; hi: C's mov rsi,[rax+0x10]
move     mov rbx,rax
work     shr rax,0x20
work     cmp rax,0x0
work     jne 0x404e7a
```

### xe_tx: no span guards, but no registers either

xe_spend inlined (xe_kern.tl:136-145): `mulhi(g, p)` and `wmul(g, p)` are two multiplies where one `mul` gives both halves, and `XE_U64 - (XE_SCALE - 1)` is computed at run time:

```
reload   mov rax,QWORD PTR [rbp-0x58]          ; g
reload   mov rcx,QWORD PTR [rbp-0x60]          ; p
work     mul rcx                               ; mulhi
move     mov rax,rdx
work     cmp rax,0x0
work     je 0x41a3c9
reload   mov rax,QWORD PTR [rbp-0x58]
reload   mov rcx,QWORD PTR [rbp-0x60]
work     imul rax,rcx                          ; wmul: the same product again
move     mov r15,rax
work     movabs rax,0xffffffffffffffff
work     movabs rcx,0xe8d4a51000
const    sub rcx,0x1                           ; XE_SCALE - 1
const    sub rax,rcx                           ; XE_U64 - (XE_SCALE - 1)
work     cmp rax,r15
work     jae 0x41a414
work     movabs rax,0xe8d4a51000
const    sub rax,0x1                           ; XE_SCALE - 1 again
work     add rax,r15
move     mov rcx,rax
work     movabs rax,0x8cbccc096f5088cc         ; / XE_SCALE by multiply (already good)
work     mul rcx
move     mov rax,rdx
work     shr rax,0x27
spill    mov QWORD PTR [rbp-0xd8],rax          ; maxw lives in the frame
```

The call `let hc = xe_seen_find(m, h)` (xe_kern.tl:404) and the first cell address `m + XE_SEEN + 16 * i` (xe_kern.tl:170). It takes 24 instructions before the first useful load, and the return takes 9 more:

```
move     mov rcx,r12
move     mov rax,r9
call     call 0x419318
call     push rbp
call     mov rbp,rsp
call     sub rsp,0x90
depth    cmp r10,0x2710
depth    jae 0x4000ed
call     mov QWORD PTR [rbp-0x50],rbx          ; 6 callee-saved registers saved
call     mov QWORD PTR [rbp-0x58],r12
call     mov QWORD PTR [rbp-0x60],r13
call     mov QWORD PTR [rbp-0x68],r14
call     mov QWORD PTR [rbp-0x70],r15
call     mov QWORD PTR [rbp-0x78],r8
call     mov rdi,rax
call     mov r14,rcx
call     mov rax,rdi
work     mov rax,QWORD PTR [rax]               ; h0 = load64(h)
...
fuel     sub QWORD PTR [rbp-0x28],0x1          ; fuel XE_SCAP
fuel     jb 0x4000ed
move     mov rax,r14
work     add rax,0xde00000                     ; m + XE_SEEN
pushpop  push rax
move     mov rax,rbx
work     shl rax,0x4                           ; 16 * i
pushpop  mov rcx,rax
pushpop  pop rax
work     add rax,rcx
move     mov r15,rax
addr     add rax,0x8
work     mov rax,QWORD PTR [rax]               ; load64(c + 8): gcc would use shl, then mov rax,[r14+rax+0xde00008]
```

## Ranked requests to tl0c

The savings are per operation and come from the class counts above. The classes don't overlap, so each request's saving is separate from the others'. Where a request removes only part of a class, the range says how much. Once everything lands, what's left is about the work class: bal ~76 (C 68), probe ~60 (C 46) and xe_tx ~670 (est.; no C twin).

| # | change | bal | probe | xe_tx | needs a checker proof? |
|---|---|---|---|---|---|
| 1 | registers by live range | -53 | -25 | -354 | no |
| 2 | [base + index*scale + disp] for loads and stores | -50 | -30 | -157 | no |
| 3 | right operands in a second register, not through the stack | -18 | -3 | -163 | no |
| 4 | fold and merge inlined accessor guards | -80 to -99 | -40 to -54 | 0 | yes: guard facts at the call site |
| 5 | inline loop-bearing @total callees; a static call depth instead of r10 | 0 | 0 | -127 | the depth: an acyclic call graph (check0: recursive 0) |
| 6 | drop proven fuel counters and implied loop bounds | -4 | -11.5 | -14 | yes: the fuel sites (unproven 0) |
| 7 | don't materialize discarded values | -9 | -1 | -16 | no |
| 8 | branch on flags; sbb/adc for borrow chains | -9 to -15 | 0 | -9 | no |
| 9 | fold constant expressions; one mul for mulhi + wmul | 0 | 0 | -11 to -15 | no |

1. **Allocate registers by live range.** Today the RC_NREG = 8 hottest frame slots get rbx, r12-r15, r8, r9 and r11 for a whole function (src-tl/tl0c/gen.tl:129-150, 143). Everything else lives at [rbp±x], and an inlined call binds each parameter to a fresh frame slot (gen.tl:3143-3158). In xb_brun128 (8 parameters, 17 locals, plus the inlined accessors' slots), w, x, xb, fe, mode, nt, fee, flo, fhi, slo, shi and rhi all live in the frame. In xe_tx (a 528-byte frame, about 60 slots) nearly everything does. The request:
   - Allocate per live range: pass 1 already weights uses by loop depth, so add a liveness pass and linear-scan allocation.
   - Bind an inlined parameter to the argument's register when the argument is a pure expression and the body never assigns it. The inliner already does this for a lone local.
   - Compile `let x = e` and assignments into x's register, not into rax followed by `mov x, rax`.

   Source constructs: every local in xe_sysbench.tl:606-650, 438-464 and xe_kern.tl:321-610.
2. **Use [base + index*scale + disp] for loads and stores.** gen.tl has t0_ea_emit (gen.tl:1036) for array indexing. `load64(p + k)`, `store64`, `load8` and the bodies of inlined accessors still form the address in rax. Fold `base + i*{1,2,4,8} + const` into the operand, and fold a constant offset (`so + 8`, `c + 8`, `r + 16`) into the displacement instead of computing it into a frame slot. Source: xe_sysbench.tl:619-637, 384-391; xe_kern.tl:322-341 (the record's `load64(r + k)`), 171-174, 233-243 and 427-470.
3. **Evaluate right operands into a second register.** For `a op b` where b needs code, gen evaluates a, pushes it, evaluates b, then moves and pops (gen_expr, gen.tl:2598). Evaluate b into rcx (or a free register) when b makes no call, or evaluate the heavier side first. Source: `wadd(fe, (y & 0xFFFFFFFF) * w)` (xe_sysbench.tl:614-616), `wsub(fhi, flo < fee)` and its siblings (631-637), `m + XE_SEEN + 16 * i` (xe_kern.tl:170, 192, 232), `m + XE_COLB * tok + 16 * s` (375, 426), `load64(a) | load64(a + 8) | ...` in xe_zero32 (156) and the compares in xe_eq32 (149).
4. **Fold and merge inlined accessor guards.** When tl0c inlines a `@total` accessor, its halting guard `if i > n || n - i < 8` (xe_sysbench.tl:104, 111) behaves like a trap site, and codegen could treat it that way:
   - **Fold** a guard the checker proves false at the call site. This needs relational facts. For example, `i < nt` together with a span written `@span(x, nt * 16)` (word spans already check) proves `i * 16 + 8 <= xb`. Likewise `dep = r >> 40` is 0, because r < 2^32.
   - **Merge** guards on the same base and length: the guard for so + 8 covers so on both fe and tk, since they share cb. A transfer then needs one guard per index (s, r) and per record, not 16. The data-dependent indices still need a guard; C has none because C is unchecked.

   xe_kern.tl's style (check the index once, then raw `load64` under `@span`) already gets 0. This request makes the accessor style that span.tl and the node code use cost the same.
5. **Inline loop-bearing @total callees, and compute the call depth statically.** il_can (gen.tl:3390) inlines a body over IL_SMALL = 128 tokens only into a loop, so xe_tx's straight-line calls to xe_seen_find (xe_kern.tl:404, 412), xe_seen_del (550) and xe_seen_put (557) stay real calls. Each saves and restores 6 to 8 registers. The request:
   - Inline a `@total` callee called once or twice from a hot function, up to IL_MAX.
   - When check0 finds no recursion (true for both programs) and the longest call chain is under the limit, drop r10's inc/cmp/ja/dec (t0_depth_guard, gen.tl:5341). The trap could never fire.
6. **Drop proven fuel counters and implied loop bounds.** This is the existing request in exec_iface.md section 2, run on these loops. The fuel decrements (`sub [rbp-x],1; jb`) at xe_sysbench.tl:611, 442, 383 and xe_kern.tl:169, 204, 231 are proven sites (unproven 0). The second loop compare (`&& i < XB_MAXQ`, `&& it < XB_MAXC`) follows from `@pre(nt <= XB_MAXQ)` and `@pre(mask < XB_MAXC)` and can be folded. This request is worth 1% to 6% here: it is not where the 3x is.
7. **Don't materialize discarded values.** `xb_w64`'s `return 0` emits `mov eax,0` after every inlined store, `prefetch` emits `xor eax,eax`, and the same happens after the store helpers xe_kern.tl calls as statements. Drop the result of an inlined call or intrinsic used as a statement.
8. **Branch on flags, and use sbb/adc for borrow chains.** `if (fhi != 0 || flo >= fee) && (...)` (xe_sysbench.tl:629) builds 0/1 with `setcc; movzx; jmp; test` and then branches. Branch directly on the compare. `wsub(fhi, flo < fee)` (631, 633, 637) is `cmp; sbb` in C; tl0 has `sbb`/`carry()` intrinsics (xe_kern.tl:452 uses them), and gen could pattern-match `a - (b < c)`.
9. **Fold constant expressions, and use one mul for mulhi + wmul.** `XE_U64 - (XE_SCALE - 1)` and `x + (XE_SCALE - 1)` (xe_kern.tl:141, 144), `XF_SLOW | XF_WIDE` (381, 442) and the inlined `xe_cfg_gas(same)` (451) all run at run time. `mulhi(g, p)` followed by `wmul(g, p)` on the same operands can share one `mul`, since rdx:rax already holds both halves.

The benchmark is also asymmetric. C compiles each mode, and each cell size, as a separate constant copy (always_inline and switch, xe_sys.c:166-187 and 240-311). tl0 tests `mode >= 8`, `mode == 0` and `cell == 32` on every iteration, and computes `i + mode` twice: about 6 to 8 instructions per operation of the work class. That is loop unswitching and CSE. It is worth less than any request above, and the real kernel has no such parameter.

## Expected time and how to measure

Because the tl0 loops are throughput-bound, time should follow instructions down to C's floor. These are estimates:

- **bal, pf8, hot:** 14.3 ns now. Requests 1-4 and 6-8 bring it to ~80-95 instructions, ~4.5-5 ns, where C's 4.4 ns floor is latency.
- **probe, pf16:** 19.3 ns now. Requests 1-4, 6 and 7 bring it to ~60-75 instructions, ~11-13 ns, against C's 11.1 ns, where the 64 MiB table's misses take over.
- **xe_tx:** 103 ns/tx now (1,519 instructions, about 15 per ns). Requests 1-3, 5 and 6 bring it to ~700 instructions, ~55-70 ns/tx. The kernel's 1.45 state lines/tx are prefetched, so the remaining time is mostly instructions.

To measure:

- **Instructions** (any Hand, deterministic): `TL0C=<candidate stage1> sh scripts/engine/xe_cg.sh`. It prints ins_op for bal and probe (tl and C) and ins_tx for the kernel (parts=7 less parts=0), then the class tables, and `SHOW=1` adds an annotated iteration of each. A change should move its class and no other.
- **Time** (bench box, N=3, A/B in one session):
  - bal and probe: `TL0C=<candidate> BENCHES="bal probe" SIZES=1048576 PAGES=2 WS=16 HOTS=20000 CELLS=32 N=3 sh scripts/engine/xe_sys.sh`, then read the summary lines bench=bal w=16 hot=20000 mode=pf8 and bench=probe cell=32 mode=pf16, lang=tl ns_med against lang=c. build0.sh passes TL0C on to the build.
  - The kernel: `TL0C=<candidate> N=3 ACCTS=20000 PFS=8 KECCAK=0 sh scripts/engine/xe_kern.sh`, then read the parts=7 ns_tx_med and the parts line.
- **Correctness:** xe_kern.sh runs `xkb 1` (the kernel's check) first, and xe_sys.sh's err= must stay 0.

## Files

- scripts/engine/xe_cg.sh: builds the per-mode copies and the kernel bench, then counts and classifies.
- scripts/engine/xe_cg/icount.c: instructions:u and cycles:u of a command, through perf_event_open.
- scripts/engine/xe_cg/steptrace.c: a ptrace single-stepper that prints each rip from a breakpoint.
- scripts/engine/xe_cg/classify.py: cuts a trace into iterations and tags each instruction with its class.
