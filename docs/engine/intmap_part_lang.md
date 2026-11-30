# Integration map, language part (tl0 concurrency, comptime/codegen, units/sealed/session)

Repo tempoxyz/tempolang, worktree ~/wt/lang6 at origin/main = 4f98d3668e0d2b744e0738eec17cfe913216e2e2.
Refs are repo-relative path:line at that commit. Guesses are marked (est.). Read-only: nothing built or pushed.

---

## (A) Concurrency primitives tl0 offers today

### A0. Headline facts

* **No threads.** docs/DISK_NODE.md:439: "tl0 has no threads, so every stage off the validator thread is a forked process that talks over MAP_SHARED SPSC rings with futex wake (the rfr_* and spv_* pattern)". Also docs/STORAGE.md:211.
* **No CLONE_VM anywhere.** The only clone calls: syscall6(56, 32785, ...) = CLONE_PARENT|SIGCHLD (src-tl/node/import.tl:4377; src-tl/exec/par_ahead.tl:2859-2860 pax_clonep), and syscall6(56, 1024|17, ...) = CLONE_FILES|SIGCHLD, shared fd table but copied memory (src-tl/node/rpc_workers.tl:543). Everything else is plain fork (57) via nd_fork (src-tl/node/hex.tl:123) or raw syscall6(57,...). clone3 (435) appears only in the compiler's fork detector (src-tl/tl0c/units.tl:63).
* **No atomic instructions, no fences.** The full intrinsic list is: exit read write wadd wsub wmul sar slt neg arena_alloc mmap load64 load8 store64 store8 argc argv mprotect call2 syscall6 bufaddr arena_reserve mulhi adc sbb carry rotl rotr not bswap prefetch (src-tl/tl0c/lex.tl:131; codegen kinds src-tl/tl0c/gen.tl:3152-3175). load64/store64 are plain mov. grep for lock/xadd/cmpxchg/mfence/sfence/lfence in src-tl encoders (x86.tl, crypto/x86_jit.tl, ctx86.tl, gen.tl) finds nothing; the only "xadd" is the function name eng_xadd (src-tl/store/eng.tl:2486). Stated in docs and code:
  * docs/DISK_NODE.md:550-558: "tl0 has no fence, and x86 TSO lets a reader's page load pass its own pin store, so pins make reuse under a reader rare but cannot exclude it. Correctness comes from detection (page checksum/gen) ... Stores stay in order and loads stay in order under TSO, so neither needs a fence."
  * src-tl/store/v2_root.tl:27: "tl0 has no compare-and-swap for work stealing" (hence static partition).
  * src-tl/store/uring.tl:18-19, src-tl/store/v2_merge.tl:225-226: "plain stores ... no atomics are needed"; "Each slot word has one writer at a time ... x86 TSO".
  * Consequence: every cross-process protocol is single-writer-per-word (SPSC rings, per-worker cache-line words, generation/seqlock words, done words). x86-only. The one TSO hazard (store then load of a different address) is handled by detection and retry, not fences. There is no fetch-add, CAS, MPMC queue or StoreLoad ordering today.
* **Escape hatch for a real atomic (est., not in tree):** the JIT pattern (mmap page, emit bytes with store8, mprotect RX, call2(f, a, b)) could emit a lock xadd / lock cmpxchg stub. Nothing in the tree does; it would be an out-of-line call (tl0c has no inline asm) and counts as a raw call2 site for the checker (src-tl/tl0c/safety.tl:86-90).

### A1. Memory model and allocation

* **Arena:** arena_alloc(n) returns zeroed 8-aligned memory from one bump arena mmap'd lazily on first use. T0_ARENA_SIZE = 17179869184 (16 GiB), src-tl/tl0c/gen.tl:29. Runtime stubs in gen_runtime, gen.tl:4262-4340: l_mmap (4265) = mmap(NULL,len,PROT_RW,MAP_PRIVATE|MAP_ANONYMOUS 0x22) + madvise(MADV_HUGEPAGE); l_arena (4295) takes the size from [rt_vars+24] (set once by arena_reserve before the first alloc, gen.tl:3320-3334) else 16 GiB. Never freed; halts (ud2) when full. Wrappers: rt_alloc/rt_mmap src-tl/rt.tl:181-192; nd_alloc/nd_mmap (@trusted, @span(return,n)) src-tl/node/hex.tl:94-102; mpt_block(n, m) (arena if m==0 else mmap) src-tl/store/mpt.tl:156. The checker knows an arena pointer is < 2^47 (safety.tl:37, :110).
* **Across fork:** the arena is MAP_PRIVATE, so a child gets a COW image and later heap writes are private. Anything shared must be mapped MAP_SHARED before the fork (src-tl/node/rpc_workers.tl:17-19; src-tl/store/v2_delta.tl:26-30). COW fork copies page tables, which is why workers are persistent and forked through a CLONE_PARENT tree (src-tl/node/fpx.tl:6-12; src-tl/exec/par_ahead.tl:1215-1226).
* **Shared memory creation:**
  1. mmap(NULL,n,RW,MAP_SHARED|MAP_ANONYMOUS|MAP_NORESERVE = 16417,-1,0): nd_shm (src-tl/node/hex.tl:116, returns 0 on failure), nd_mmap_shared (hex.tl:104, halts), v2l_shm (src-tl/store/v2_delta.tl:122), v2wd_shm (src-tl/store/v2_wal_file.tl:367, halts 78).
  2. memfd: syscall6(319) + ftruncate(77) + mmap(MAP_SHARED|MAP_FIXED = 0x11) laid over the middle of the arena (node pool sharing: src-tl/store/state.tl:1890-1940, 2262-2290); follower Y-worker ring src-tl/drivers/node_follow.tl:1686-1700 (memfd so re-exec'd workers can map it).
  3. io_uring rings: mmap(MAP_SHARED, ring_fd) (src-tl/store/uring.tl:130-146).
  4. No shm_open / SysV shm. Shared mappings are never unmapped.

### A2. Raw syscalls (the only OS interface is syscall6(nr, a1..a6))

Wrappers with numbers: src-tl/sys.tl:7-17 (READ 0, WRITE 1, OPEN 2, CLOSE 3, DUP2 33, FORK 57, EXECVE 59, EXIT 60, WAIT4 61, PIPE2 293); store/filedisk.tl:30-36 (PREAD 17, PWRITE 18, FSYNC 74, FDATASYNC 75, FTRUNCATE 77); uring.tl:45-46 (425 setup, 426 enter). Numbers actually used tree-wide (grep syscall6(N; x86-64 names): 0 read, 1 write, 2 open, 3 close, 4/5 stat/fstat, 7 poll, 8 lseek, 9 mmap, 11 munmap, 12 brk, 13/14 sigaction/procmask, 16 ioctl, 17 pread64, 18 pwrite64, 20-22 writev/access/pipe, 24 sched_yield, 25 mremap, 28 madvise (HUGEPAGE, REMOVE), 33 dup2, 35 nanosleep, 37 alarm, 39 getpid, 41-55 socket family (53 socketpair, 54 setsockopt), 56 clone, 57 fork, 59 execve, 60 exit, 61 wait4, 62 kill, 72 fcntl, 73 flock, 74 fsync, 75 fdatasync, 77 ftruncate, 80-84 chdir/rename/mkdir/rmdir, 87 unlink, 91 fchmod, 95 umask, 98 getrusage, 109 setpgid, 110 getppid, 112 setsid, 121 getpgid, 157 prctl, 160 setrlimit, 202 futex, 203/204 sched_set/getaffinity, 217 getdents64, 221 fadvise64, 228 clock_gettime, 231 exit_group, 232 epoll_wait, 233 epoll_ctl, 247 waitid, 285 fallocate, 288 accept4, 289 signalfd4(?), 291 epoll_create1, 293 pipe2, 318 getrandom, 319 memfd_create, 425 io_uring_setup, 426 io_uring_enter. (A few names beyond the ones I read at the call site are inferred from the number: est.) Not used: eventfd (284/290), io_uring_register (427), futex_waitv, clone3, mlock, membarrier, rseq. Compiler rules: syscall6 with a non-literal number is an unproven site (safety.tl:9-12); memory-unmapping syscalls are tracked (src-tl/tl0c/region.tl:1707). Each wrapper is an @trusted("...") leaf needing a row in the trusted table (see C5).

### A3. How today's forked workers communicate

* **futex idiom** (syscall6(202, addr, op, val, timespec,...), shared (non-PRIVATE) variant): worker stores a word with plain store64 and FUTEX_WAKEs only if the sleeper announced itself; sleeper does a few sched_yield looks (PX_BAR_SPIN / PX_NAP_SPIN = 8, import.tl:1727-1731) then FUTEX_WAIT on the word with the expected value (kernel re-checks under its lock: store-before-wait returns EAGAIN, no lost wake; a missed wake costs one timeout). Instances: imp_px_pub (src-tl/node/import.tl:4046), imp_px_nap (4058; wake word at imp_px_slots()+16*PX_MAXW; 500 us timeout), imp_px_bar barrier (4077), fpx_wake/fpx_worker (src-tl/node/fpx.tl:111-114, 433, 452), rfr_nap/rfr_wake (src-tl/node/rpc_workers.tl:618, 630; 5 ms timeout).
* **imp_px_* (TL_PAR per-block workers)** (import.tl:1700-1790): one MAP_SHARED mapping imp_px_mem = PX_HDR(72) * IMP_MAX_TX tx headers, then PX_WREG (256 MiB) * workers record regions, then a control area imp_px_slots() (4312: pids at 8w, done words at +PX_DONE_OFF(512)+8w, nap word at 16*PX_MAXW). Worker w takes txs w, w+n, ...; writes its record in its region; publishes header state (0 pending, 1 record, 2 run-here, 3 sender failed) with imp_px_pub. Committer consumes headers in order (spin/yield, futex nap), replays or re-executes. Fork tree: worker 0 forks the rest with CLONE_PARENT (imp_px_spawn 4368). Pids parked in imp_px_pid[PX_MAXK=64] under session PxWorker (1747). Death: prctl(PR_SET_PDEATHSIG,SIGKILL) + getppid check (imp_pdeath 4356).
* **vpx/fpx persistent workers** (src-tl/node/vpx.tl:1-60; src-tl/node/fpx.tl:1-60): write-set ring in nd_shm(536870912) + 4 KiB control page (offset 0 = logged length written by the committer; 64+8w = worker w's replayed length); workers mirror committed state; blocks handed as ring entry type 4 (generation, raw length, hints, raw block, hints 21 B/tx); done words in import.tl's mapping. Idle workers FUTEX_WAIT on the ring length; re-fork when the mirror missed an op, ring full, worker dead, or *_WAIT_MS = 400 exceeded.
* **par_ahead / TL_PARX** (src-tl/exec/par_ahead.tl:1-125): shared pax_tab: control page (phase-1 word per worker @0, ack @512 PAX_ACK, window gen @1024 PAX_GEN, counts @1032...), PX_HDR tx headers, per-worker record regions; staging buffers and logs double-buffered by window parity; barrier pax_bar (:2272); workers pinned by sched_setaffinity (pax_place :411); idle workers yield then nanosleep(50 us), the committer spins.
* **v2 merger** (src-tl/store/v2_merge.tl:1-60, 195-260): fork() of a COW child that merges every layer it holds at fork time into pages, fsyncs, flips the superblock, exits; parent adopts when wait4 returns status 0 (v2m_adopt). Pid parked in v2m_job (session V2MJob :228).
* **forked readers / reader pins** (v2_merge.tl:262-420): shared epoch table v2e_tab = v2wd_shm(4096) (V2E_SLOTS=64, slot i at 64+16i: epoch(gen+1) | state). Handshake: node v2e_reserve() (:308) before fork; child v2e_take(slot)/v2e_hold (:326/:342) writes its pid, v2e_advance (:383) moves its view under the delta seqlock; v2e_unpin (:355) on done; node v2e_release (:364) after reaping. Pages freed by superblock g are reused only when every slot is 0 or newer; a stale read is caught by page checksum and retried (DISK_NODE.md:550). Reader: src-tl/node/state_disk2_rd.tl:1-60 (sd2r_start :40, exit 98 on no slot or SD2R_TRIES=8 stale reads).
* **shared delta layers** (src-tl/store/v2_delta.tl:1-50): arena (V2L_ARB = 16 GiB NORESERVE), table and control page are MAP_SHARED, mapped before any fork and written only by the mapping process (v2l_pid). Layer ids never reused; control page seqlock: 0 seq (odd = changing) | 8 gen | 16 n | 24 fin | 32 pending id+1 | 48 oldest live id | 1024+16i reader pins | 8192+8l layer ids. Ring bytes reclaimed with madvise(MADV_REMOVE) only below the oldest pinned id, one reclaim late because "a reader's pin may still sit in its store buffer" (docs/DISK_NODE.md:975; v2l_publish :256, v2l_reclaim :293, v2l_view_seq :395, v2l_pin_set :215).
* **root workers** (src-tl/store/v2_root.tl:1-60): R processes forked once; static partition by first key byte ((b*R)>>8); jobs/leaves/results in MAP_SHARED regions mapped before the fork (V2R_JB 570 MB, V2R_LB 855 MB, V2R_OB 1.4 GB); per-worker SOCK_SEQPACKET socketpair carries a 32-byte message (v2r_pair :223, v2r_wmsg :240, MSG_NOSIGNAL); parent blocks on replies; a dead worker = EPIPE/EOF and the parent does its share. Round typed by session V2rRound (:1665).
* **WAL syncer** (src-tl/store/v2_wal_file.tl:137-260): forked at first send; two pipe2 pipes: 8-byte request word (0 = exit) -> fdatasync -> 1 status byte back (v2wd_sync_send :244, v2wd_sync_wait :259, PDEATHSIG :354). Blk session has Logged -> WalSync -> WalApplied -> Applied (v2_wal.tl:52-66).
* **rpc workers** (src-tl/node/rpc_workers.tl:1-50, 540-560): clone(CLONE_FILES|SIGCHLD); shared epoll (EPOLLONESHOT); SCM_RIGHTS hand-off over socketpairs; front-worker rings MAP_SHARED (2 cache lines posted/done per worker, RFR_N=1024 entries of RFR_ES=12288 B, rfr_ent :599).
* **io_uring** (src-tl/store/uring.tl): io_uring_setup -> fd; one mmap for SQ+CQ (FEAT_SINGLE_MMAP) and one for SQEs at IORING_OFF_SQES=0x10000000; flags SINGLE_ISSUER|DEFER_TASKRUN|SUBMIT_ALL|NO_SQARRAY; only IORING_OP_READ (22), 4 KiB pages, QD 64, 256 SQ / 512 CQ; one ring per process, re-created after fork (SINGLE_ISSUER); pread fallback. API ur_get_batch(fd, offs, bufs, n) (:728) is submit-and-wait. No registered buffers/files, no write/fsync ops, no SQPOLL.

### A4. Table: primitive | where | used by | limitations

| primitive | where | used by | limitations |
|---|---|---|---|
| fork (57), nd_fork | hex.tl:123, sys.tl:13 | vpx, fpx, root workers, merger, readers, syncer, spv | COW page-table copy; heap diverges; no shared pointers |
| clone(CLONE_PARENT|SIGCHLD) | import.tl:4377, par_ahead.tl:2859 | TL_PAR / TL_PARX fork trees | still a process |
| clone(CLONE_FILES|SIGCHLD) | rpc_workers.tl:543 | rpc read workers | memory copied; no CLONE_VM / threads |
| MAP_SHARED|ANON|NORESERVE (nd_shm) | hex.tl:104-122 | all rings and tables | map before fork; never freed |
| memfd + MAP_FIXED over arena | state.tl:2262-2290, node_follow.tl:1686 | node pool sharing, Y workers | fixed-address overlay; pool must fit |
| plain load64/store64 + x86 TSO | everywhere | seqlock, done words, SPSC rings | single writer per word; no RMW; no StoreLoad ordering; x86 only |
| seqlock (odd/even gen) | v2_delta.tl control page, v2_merge.tl:383 | reader view of layers | one writer process; readers retry (V2E_TRIES=256) |
| epoch pin table | v2_merge.tl:262-420 | page-reuse safety | not exclusion: checksum detection + retry |
| futex WAIT/WAKE (202, shared) | import.tl:4046-4077, fpx.tl:111, rpc_workers.tl:618 | sleeping committer and workers | 32-bit compare; missed wake = timeout (500 us / 5 ms) |
| sched_yield / nanosleep | hex.tl:124, fpx.tl:82 | spin back-off | burns a core / us-scale latency |
| socketpair SEQPACKET | v2_root.tl:223-240 | root round dispatch | a syscall per message |
| pipe2 req/answer | v2_wal_file.tl:200-260 | WAL syncer | blocking 8-byte word |
| epoll + SCM_RIGHTS | rpc_workers.tl | rpc | n/a |
| io_uring read batch | uring.tl | page prefetch | reads only; per-process ring; sync batch API |
| prctl PDEATHSIG + getppid | import.tl:4356, v2_wal_file.tl:354 | worker lifetime | re-arm in every child (unit PdArmed until fork, import.tl:4354) |
| sched_setaffinity | par_ahead.tl:2804, import.tl:6444 | worker pinning | |
| JIT page (mmap, RX, call2) | crypto/x86_jit.tl, exec/pc_jit.tl | crypto kernels | only route to lock ops (est.); out-of-line, 2 args |
| prefetch(a) intrinsic | gen.tl:3312-3318 | tries/pages | hint only |

---

## (B) Comptime / specialization / code generation

* **src-tl/gen0.tl (7,569 lines) is not a general comptime facility.** It is the tl-ledger -> tl0 source emitter ("the tl-ledger tl0 backend", gen0.tl:1-50). drivers/gen0.tl parses and checks a tl-ledger program (examples/precompiles/*.tl, e.g. TIP-20, nonce, fee manager; same parse.tl/check.tl/flow.tl as tlc check) and, only if every proof obligation holds, prints a tl0 module with prefix P_ (const P_E_<error>, P_S_<state>, P_O_<op>; fn P_<op>(a) over 32-byte words; P_call(op,a); the embedder supplies P_get/P_put). Invoked as gen0 FILE PREFIX (docs/ARCHITECTURE.md:392-396), built from rt sys u256 num lex parse prover check flow x86 gen gen0 drivers/gen0 (scripts/meter.sh:41-44). Output is committed, e.g. src-tl/node/pc_lg_nonce.tl line 1 "Generated by gen0 from examples/precompiles/nonce.tl: do not edit". meter.sh and scorecard.sh regenerate each module and count it as proven only if byte-identical. Tests: tests/gen0/*.tl + tests/gen0/run.sh (scripts/test.sh:557-561), tests/oracle/run.sh. It does not help specialise storage code unless the logic is a tl-ledger program (word/u256 cells, require/assign, no loops over memory): a poor fit for a page/record engine.
* **tl0 has no generics, macros, templates or comptime** (src-tl/lib/cap.tl:1-12: "tl0 has u8/u64 scalars, fixed-size global arrays and structs, and no generics"). Specialisation is done by: (1) constants; (2) per-build file choice, since a program is a concatenation of files with no imports and priv for file-private names (docs/ARCHITECTURE.md:968-973), with stub files swapped in (snap_stub.tl, rpc_sink_none.tl, trie_async_stub.tl); (3) env-var runtime switches (TL_PAR, TL_VPX, ...); (4) runtime machine-code generation.
* **Build-time constants:** const NAME = <cexpr>; with + - * / % << >> & | ^ and parentheses over numbers and earlier consts, folded at parse time; overflow, divide by zero, shift > 63 are error 47, non-constant forms 46 (src-tl/tl0c/parse.tl:236-297; use e.g. src-tl/check.tl:50, crypto/bls12381_fp.tl:22). Many files still write folded literals with the product in a comment (v2_root.tl:60-75).
* **Inlining rule** (src-tl/tl0c/gen.tl:2754-2775 header, il_can 2924-2934; docs/ARCHITECTURE.md:984-995): a function is inlinable when its expanded body (calls it inlined included) is at most IL_MAX = 256 tokens and has no typed let (let c: u64 = ...). At a call site it is inlined only if (a) its expanded cost <= IL_SMALL = 128, or the caller has a loop (n_loops != 0; ARCHITECTURE: "256 at a call inside a loop"), and (b) it is defined earlier in source order than the caller (il_fi[n] <= il_cur), so "already compiled on its own" and no recursion, and (c) argument slots fit IL_STK = 4096. Args evaluated once in order into fresh slots (a lone unassigned local param is aliased); the depth guard stays. Tests: tests/tl0/inline*.tl. lib/mem.tl:16-22 keeps mem_bad out of line with a typed let to save inline budget. Implication: define tiny accessors before their callers (file order matters) and keep them under 128 tokens; a typed let silently blocks inlining.
* **Register allocation:** nine hottest locals per function in rbx r12-r15 r8-r11, weighted by loop depth (ARCHITECTURE.md:980-983).
* **JIT / runtime code generation:** pattern = mmap page, append bytes with store8 via xj_asm_* encoder forms, mprotect to read+exec, call with call2(f, a, b) (two args only, src-tl/rt.tl:190). Facilities: src-tl/crypto/x86_jit.tl (1,832 lines; shared encoder plus xj_blake2b_build, xj_sha256_build / SHA-NI, xj_keccak_build, AVX-512 xjk_build / xjk8_build; header :1-50), crypto/keccak_jit.tl (keccak_use_jit()), exec/pc_jit.tl (pc_jit_init), crypto/secp256k1_jit.tl, bn254_jit.tl, bls12381_jit.tl, chacha_jit.tl, hash_jit.tl, node/pc_p384_jit.tl (P-384 mul/add on BMI2/ADX, cpuid-gated, :1-30), store/mpt_mem.tl mm_pf (assembled prefetch stub, ARCHITECTURE.md:3016). src-tl/crypto/jit_map.tl is only a perf-map writer (/tmp/perf-<pid>.map, on with TL_PERFMAP=1, jit_map.tl:1-14). Encoders are checked byte-for-byte against GNU as (tests/crypto/x86/run.sh). JIT is the only way to emit CPU-feature code (AVX-512, SHA-NI, mulx) and, in principle, instructions tl0 lacks (est.: lock cmpxchg, pause, mfence, rdtsc).
* **Attributes** tl0c recognises (word list src-tl/tl0c/safety.tl:139: init run bound total must consensus rec range pre trusted legacy effect grant capacity roots report span once slots after; semantics safety.tl:1-65):

| attribute | meaning |
|---|---|
| @init / @run | init-phase entry (alloc allowed) / run-phase entry: nothing reachable may arena_alloc, arena_reserve, mmap or non-literal syscall (61) |
| @bound(N) | worst-case steps incl. callees <= N (62); not recursive (63) |
| @total | all trap sites proven unreachable (65); calls only @total/checked/@trusted (66); not recursive (67) |
| @consensus | @run + @total |
| @must | result must be handled (64) |
| @rec(N) | recursion bounded by first-param depth (68, 69) |
| @pre(p op t && ...) | precondition: assumed in body, proven at each call (72 in a @total caller) |
| @trusted("reason") | audited, sites counted not required; module-wide form @trusted("r"); (checked.tl:15); needs a trusted-table row |
| @legacy; | module marker: file unchecked, counted legacy (checked.tl:12); @legacy before an item is 60 |
| @span(p, n, return, k ...) | parameter p maps >= n bytes; @span(return, n): result maps n bytes (region.tl:443, 889) |
| @range(N) (before var) | elements <= N, every store proven (71); @range(140737488355328) holds an arena pointer |
| @capacity(N, full|fatal|drop|evict) (before counter var) | fill counter bound + overflow policy (73, 74, 76; capck.tl:1-30) |
| @once | first-use initialiser guarded on a global (73 if wrong shape; v2_merge.tl:277) |
| @effect(name) / @grant(name) | effect capability: callers carry @effect or @grant (90; effects.tl:1-30; e.g. wmbox, vpx.tl:104-110) |
| @after(A) | every call follows a call to A (132, 134; after.tl) |
| @roots / @roots(report) | dispatcher: every direct callee needs @bound (78) |
| @slots(A, N[, P]) / @slots(A, p, ...) | slot-region ownership in a shared array (96-100; own.tl:1-30) |
| (no @pure) | purity is inferred; dropped pure results are error 95 (pure.tl:1-30) |

Loop fuel: every while carries fuel N (trap on exhaustion); wadd/wsub/wmul/slt/sar are wrapping or signed; plain + - * trap on overflow. @trusted accessors (lib/mem.tl, mpt_sl) combine @span + @pre so @total callers must prove the index.

---

## (C) Units, sealed types, session types

### C1. Units and sealed types (src-tl/tl0c/units.tl, docs/ARCHITECTURE.md:1170-1270)

Declarations (top-level items):

    unit Gas;                    // quantity (src-tl/exec/abi.tl:58-68: Gas Nonce BlockNum Timestamp Millis AmountW PriceW Addr20)
    unit Wei = Gas * GasPrice;   // product unit
    unit AuthRole = f;           // value only f makes, never invalid (no 116)
    unit PdArmed = imp_pdeath until fork;   // src-tl/node/import.tl:4354: stale after a fork
    sealed TxValid = tx_run;     // src-tl/exec/tx.tl:476: only tx_run mints one
    sealed CertOk;               // src-tl/consensus/verify.tl:683: only its own file mints
    sealed Tip20Addr = np_is_tip20(a20);   // src-tl/node/pc.tl:161: predicate-sealed

A unit name is accepted as a type (p_ty maps it to u64): the ELF is byte-identical with units erased. Plain u64 mixes freely (gradual adoption).

Error codes (units.tl:1-80): 110 store unit B into A; 111 A+B, A-B or compare of different units; 112 argument unit mismatch; 113 return mismatch; 114 unit declared twice; 115 plain u64 turned into a sealed type outside its validator; 116 sealed value passed before checked (name X under "if X != 0 {", "if X == 1 {", "if X {", or after "if X == 0 { ...return; }"; a parameter of sealed type is checked on entry); 118 until-fork unit read after a fork (fork = syscall6 56/57/58/435 or a fn returning one: nd_fork, pax_clonep); 119 loop fuel below the declared @range/@capacity bound (runs in every program). Tests: tests/units/ok_*.tl, reject_*.tl + .out (e.g. reject_pd_fork, reject_body_unchecked, reject_fuel_nounit).

Applied today: exec/abi.tl:55-68 and exec/tx.tl:476-477, 688-695 (tz_apply(v: TxValid, chain: ChainOk, sender, nonce: Nonce, gl: Gas, ...)); AaChainOk, IntrOk (node/handler.tl:1990, 2075); BodyOk, SyFin (net/resolver.tl:744, 2997); CertOk; Slot, Packed (node/pc.tl:503-504); LnLive (propose.tl:1036). Struct fields are not tracked.

For storage: unit PageId / Gen / Epoch / ByteOff / LayerId stop a page id being passed where a byte offset goes, or an epoch compared with a layer id (111/112); sealed PageOk = pg_checksum_ok(p) makes a page pointer usable only after checksum verification (predicate-sealed, 116).

### C2. Session types (src-tl/tl0c/session.tl, 2,035 lines; docs/TYPESTATE.md)

Syntax (TYPESTATE.md:14-40; runnable example tests/session/ok_tx.tl):

    session Tx {
        -> Pending by tx_open;               // start: tx_open makes a Pending
        Pending -> Validated by tx_validate; // transition: consumes Pending
        Validated -> Executed by tx_exec;
        Executed -> Committed by tx_commit;  // final state: plain copyable value
        Pending -> by tx_drop;               // end
        Validated: tx_gas;                   // use: borrows, must not consume (126)
    }
    fn tx_open(v: u64) -> Pending { ... return slot_n; }   // 0 means the step failed

States are u64 handles (0 = failed). Errors: 120 malformed or unknown function; 121 token minted outside its transition (literal 0 is any state); 122 undeclared op, signature mismatch, global or array of a state type, token passed as plain u64; 123 use after consume; 124 token dropped (live at return/break/continue/block end, unbound result, overwritten, or live across a never-returning call in an outlives; session); 125 consumed on some paths only; 126 a use consumed its argument; 127 token passed before checked non-zero. Messages look like "tl0c: error 123 line 54" (tests/session/reject_double_exec.out, reject_dropped.out = 124, reject_unchecked.out = 127). Extras: parks T; + drain D; + callers; / callees; + outlives; for tokens waiting in a global u64 table (child pids). A session may be declared in pieces (Blk at store/v2_wal.tl:52 and :1117).

Existing sessions near storage and the pipeline: Blk (store/v2_wal.tl:52-66: -> Built by v2b_built; Built -> Rooted by v2b_root; Rooted -> Logged by v2b_log; Rooted -> Durable by v2b_replayed; Rooted -> by v2b_drop; Logged -> Durable by v2b_sync; Durable -> Applied by v2b_apply; Logged -> WalSync by v2b_send; WalSync -> WalApplied by v2b_apply_fly; WalApplied -> Applied by v2b_land; kept-layer variants :1117-1121; driven by v2_finalize :468-500, which is already "root before log before apply, exactly once"), Merge (v2_merge.tl:15-22: Planned -> Written -> Synced -> Flipped -> done, cancel from Planned), V2MJob (:228, merger pid parked in v2m_job, drain v2m_abort, outlives), V2Pin (:240: -> Pinned by v2e_take; Pinned -> by v2e_unpin), V2rRound (v2_root.tl:1665), Build (node/propose.tl:2726: -> Selected by pr_begin; Selected -> by pr_end), PxWorker (import.tl:1747), FxChild, RcWorker, KvCkpt/KvLog (store/kv.tl:1786, 1904), TxJournal, VtSlot, SvNotar/SvNull/SvFin, RvWant. Table of applied sessions: TYPESTATE.md:205-232.

### C3. How one would use them

(i) Block pipeline Intake -> Selected -> Executed -> Rooted -> Sealed -> Committed:

    session BlockPipe {
        -> Intake    by bp_intake;
        Intake   -> Selected  by bp_select;
        Selected -> Executed  by bp_exec;
        Executed -> Rooted    by bp_root;
        Rooted   -> Sealed    by bp_seal;
        Sealed   -> Committed by bp_commit;     // Committed final: copyable
        Intake -> by bp_drop_i;  Selected -> by bp_drop_s;
        Executed -> by bp_abort_x;  Rooted -> by bp_abort_r;   // every non-final state needs an end path (124)
        Rooted: bp_root_hash;                   // use: read root without consuming
    }

bp_seal takes a Rooted only, so sealing an Executed block is 112/122; a second bp_commit(sealed) is 123; an error return that leaves a Rooted live is 124; skipping the "if r == 0" check after a failed bp_root is 127. The storage half already exists as Blk; BlockPipe can wrap it (bp_root calls v2b_root, bp_commit calls v2b_land). When stages are different processes, tokens cannot travel (see C4): type each process's local lifecycle and hand over by writing the block id into a shared ring.

(ii) Storage handles. Reader slot: today V2Pin only models take -> unpin (v2_merge.tl:240); v2e_reserve returns a plain u64 and v2e_hold is untyped (a reader that holds forever). Fuller model: session RdSlot { -> Reserved by v2e_reserve; Reserved -> Pinned by v2e_take; Pinned -> Joined by rd_join; Joined -> by v2e_release; Reserved -> by v2e_release_unused; parks rd_pid; drain rd_exit; callers; outlives; } (copy PxWorker, import.tl:1747), so an exit that forgets to kill and reap a reader is 124, and give bp_root a Joined parameter (fn bp_root(b: Executed, j: Joined) -> Rooted) so root before join is 112/122. Write batch: session Batch { -> Open by wb_open; Open -> Staged by wb_stage; Staged -> by wb_commit; Staged -> by wb_abort; Open -> by wb_abort0; } (compare TxJournal, V2rRound): double commit 123, leak on early return 124, commit after unchecked failed stage 127.

### C4. Limitations

* Per-function (intraprocedural): tokens are followed through a function's paths; across calls only through declared transitions/uses (a callee taking a state that is neither is 122).
* Tokens cannot be globals or array elements as states (122; TYPESTATE.md:82). A table of tokens needs parks T; (T a global [u64; N]) with park/unpark transitions, and only the session's transitions may store into T. Struct fields are not tracked.
* Fork / process boundary: tokens are u64, but tl0c treats a fork's child branch as holding nothing (the start "-> Live by fork_fn" returns 0 in the child: TYPESTATE.md:140-145; session.tl:1106). A token cannot be passed to another process: a reader child mints its own from a plain slot id in shared memory (v2e_take(slot) is a start taking a plain u64, v2_merge.tl:326). unit ... until fork (118) is the only fork-aware rule and is for units. Inter-process protocols (ring handshakes, barriers, liveness) are not expressible: TYPESTATE.md:242 ("A session can say how a wait ends ... never that it ends"; shared-memory words are not a global array parks can name). Orderings can partly be encoded with @effect/@after (#629 vpx_bseen_629).
* No match on states; failure = token 0, check before advancing; no generics over sessions; outlives; needs a drain that never returns.
* Zero-cost: ELF byte-identical with states written as u64 (TYPESTATE.md:8-11).

### C5. Gates a new storage engine must pass

* **Checks on by default** (docs/ARCHITECTURE.md:1291-1330; src-tl/tl0c/checked.tl:1-30): every function is checked unless @trusted("reason") or its file ends with @legacy;. A checked function gets the @total rules (65 trap sites incl. raw load64/store64/syscall6, 66 calls only checked or @trusted, 67 no unproven recursion). New files must be written checked (no @legacy;): raw memory through @span/@pre accessors (src-tl/lib/mem.tl, mpt_sl/mpt_slw store/mpt.tl:165+, pf_r64/pf_w64), loops with provable fuel, counters with @capacity. Status today: store/v2*.tl, uring.tl, vpx.tl, par_ahead.tl, state_disk2_{ev,kept,rd}.tl are checked; import.tl, state_disk2.tl, fpx.tl, rpc_workers.tl, store/state.tl, kv.tl, filedisk.tl and others are still @legacy;.
* **scripts/meter.sh --check** (scripts/meter.sh:1-108): lexes every src-tl/**/*.tl except src-tl/tests and src-tl/bench*, counts function lines as checked / trusted / legacy and fails if (a) the checked share is below "Ratchet: checked >= X.Y%" at docs/ARCHITECTURE.md:1648 (currently 47.0%; a new @legacy; file lowers the share), or (b) the @trusted functions differ from the table between <!-- trusted:begin --> and <!-- trusted:end --> (ARCHITECTURE.md:1824-3139). Every new @trusted function needs a row  | path | fn | reason |  in that table, in C-locale file order, reason text identical. A gen0 module counts as proven only if regenerated byte-identically.
* **scripts/scorecard.sh --check** vs docs/scorecard.txt (scorecard.sh:1-35; scorecard.txt:1-25): absolute counts only: max hand_written_lines 45634, trusted_lines 7848, trusted_fns 950, forwarders 90, legacy_files 40, duplicates 12, dup_names 0, dup_renames 0, dup_bodies 12, spec_only 8, spec_only_twins 6; min proven_lines 21042. Only files in the validator build (scripts/node-devnet/build-validator.sh) or the follower build (scripts/node-follow/build.sh) are scored. For a new engine: no @legacy; file, few @trusted lines (raw syscall leaves are the cost), unique function names across a build (dup_names 0: use a file prefix), no copy-pasted bodies (dup_bodies, normalised), no @trusted forwarder wrappers (forwarders max 90). Storage-axis rows ("storage <axis.metric> <impl> <dataset> <value> <unit> <group> <cold> <mem_cap>", 9 fields, scorecard.sh:38-50) are format-checked only, not ratcheted.
* Convention for typed protocols: tests/session and tests/units ok_/reject_ pairs, tests/bugrev for a reintroduced bug that must fail with an error number on a given line (docs/BUGS.md:1-10), a row in TYPESTATE.md's applied table.
