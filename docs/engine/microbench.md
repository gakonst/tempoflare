# Engine cost model: hardware microbenchmarks on the bench box

Agent 4 (engine swarm), 2026-11-26.
**Every number below was measured by me on one bench box**, a bench box
(boxctl m4-metal-large, FRA2, created 08:31Z, destroyed 09:27Z), unless marked *cited* or *estimate*.
tempolang code: `tempoxyz/tempolang` main **4f98d3668e0d** (worktree `~/wt/microbench`), binaries built on the
hosted Hand with the committed seed (`seed/tlc`, static ELFs) and copied to the box.
Raw outputs: `~/engine/microbench/` (one file or directory per step, listed at the end). Scripts (not pushed):
`~/wt/microbench/scripts/engine/`. N=3 rounds everywhere; "x [a-b]" means median [min-max] over the rounds.

## The budgets in one table

At 100k tx/s, 8 node cores give **80 core-µs per transaction** in total, and one serial thread gives **10 µs**.

| Item (one 4.1 GHz Zen 4 core unless noted) | Measured | Per-tx cost at 100k TPS (estimate) |
|---|---|---|
| Cold 4 KiB read, O_DIRECT io_uring, ext4 file on md RAID0 (the scoreboard's /data) | **5.0 µs CPU per read**; ~200k reads/s per core; 60 µs QD1 latency | 1 read/tx = 0.5 core; 3 reads/tx = 1.5 cores |
| Same, raw NVMe + registered buffers + NVMe passthrough (no fs, no md, no block layer) | **2.9 µs CPU per read**; 341k reads/s per core | 3 reads/tx = 0.9 core |
| Device ceiling (2× PM9A3 RAID0) | **2.20M 4 KiB reads/s** (needs ≥16 cores at 5 µs CPU each); 1.13M per drive | ≤22 cold reads/tx at 100k TPS |
| Buffered read that hits the page cache (pread) | **0.98 µs**, 1.02M/s per core | |
| DRAM random dependent load (4 GiB, THP) | **113-116 ns**; 16 in flight per core gives 128M loads/s (7.8 ns each) | 10 serial misses = 1.15 µs/tx; batched: ~0.1 µs |
| keccak-256, tempolang JIT, one hash | 32 B **204 ns**, 136 B 383 ns, 532 B **752 ns** (≈190 ns per permutation) | |
| keccak-256, tempolang 8-way AVX-512 `keccak256_many` | 32 B **68 ns**, 136 B 118 ns, 532 B **216 ns** per hash; scales linearly to 8 cores | |
| MPT update per dirty leaf, full hexary trie of ~170M leaves | *estimate*: **~2.5 µs single-lane / ~0.75 µs 8-way** at block-level sharing (≈1 leaf + 3-4 branch hashes) | ~4 leaves/tx → **~1 core single-lane, ~0.3 core 8-way** |
| secp256k1 ecrecover, one at a time (JIT) | **28.3 µs** (29.6 µs with the keccak address) | 2.8 cores |
| ecrecover, batched 8-lane AVX-512 IFMA (`ec_recover_batch`, batch 256) | **7.13-7.17 µs**; 8 cores in parallel 7.2-7.5 µs each = **~1.09M/s** | **0.72 core** |
| tip20 transfer **execution in memory** (`scripts/node-build/bench.sh`, 20k accounts, cache-resident state) | **18.2-18.3 µs** (0x76 expiring nonce, txgen's tip20 preset); 13.6 µs (EIP-1559) | **1.8 cores serial: over the 10 µs serial budget before any storage** |
| The ledger op alone (opbench, gen.tl code) | 3.1-4.9 **ns** | — |

**Decision-relevant conclusions**

1. **Execution has to go parallel or get ~2x cheaper regardless of storage.** With all state in L2/L3 and no disk,
   one tip20 transfer executes in 18.3 µs (expiring nonces) or 13.6 µs (EIP-1559) on this box's core, against a
   10 µs serial budget. The token logic is 3-5 ns of that, so >99.9% is the transaction envelope (decode, nonce,
   fee, gas, receipts and logs, the state overlay). Disk2's 76-109 µs under load (*cited*, docs/REAL_STATE.md) is
   therefore ~60-90 µs of storage/lookup overhead on top of a ~14-18 µs in-memory floor.
2. **The kernel I/O path costs CPU, not device time.** One fio job is CPU-bound at 5.0 µs of CPU per 4 KiB
   O_DIRECT read (92% sys) and stops at ~200k IOPS from QD32 up, while latency grows linearly with QD. 8 jobs on
   the node's 8 cores reach only 1.50M IOPS, **using all 8 cores**; the devices give 2.20M with 16 cores. The
   decomposition (QD64, 1 job, CPU µs per read): ext4 file **4.99** → md RAID0 block device 4.47 → one raw NVMe
   3.74 → + registered files/buffers 3.30 → NVMe passthrough (`io_uring_cmd`, /dev/ng1n1) 3.30 → passthrough +
   registered buffers **2.93**. So a storage engine that reads cold pages should own its block device
   (passthrough or at least raw + fixed buffers), batch submissions, and keep reads per tx low: every cold read
   costs 3-5 µs of some core.
3. **Cold reads per tx budget:** at 100k TPS with 3 cold reads per tx, 300k IOPS is 1.5 cores of kernel CPU on
   /data (0.9 core with passthrough), well inside the device's 2.2M. Little's law: 300k/s × ~150-300 µs
   (latency at QD32-64) = **45-90 reads in flight**, so reads must be prefetched in batches per block, never
   issued serially from the execution thread (60 µs each at QD1).
4. **Bigger pages are nearly free.** 16 KiB reads on one core: 172k IOPS (2.8 GB/s), 86% of the 4 KiB IOPS,
   because per-IO CPU dominates. 8 jobs then hit bandwidth (7.9 GB/s, p99 2.4 ms).
5. **WAL fsync is cheap on these PLP drives if the file is preallocated.** 4 KiB write + fdatasync: **75 µs p50**
   appending (extending: an ext4 journal commit) but **17 µs p50** overwriting a pre-written file; O_DIRECT +
   O_DSYNC 4 KiB 14.5 µs p50 (64 µs p99). One commit per block (2-3 blocks/s) is noise; even per-batch group commit is fine.
6. **Hashing is not the binding constraint, if the trie does few hashes per leaf.** 8 cores of 8-way keccak give
   ~115M 32-byte or ~36M 532-byte hashes/s. A plain MPT needs ~3-5 hashes per dirty leaf at block-level sharing
   (*estimate*); disk2's bucket rebuild was measured at **~59 hashes per dirty slot** (*cited*, REAL_STATE.md
   "M3 roots"), which is 12-20x more keccak than needed.
7. **Sender recovery fits in <1 core with batching:** 7.15 µs per signature on the IFMA path vs 28.3 µs one at a
   time. **The EPYC 9254 has AVX-512 IFMA** (`avx512ifma` in /proc/cpuinfo; `ecrecover_batch_bench cmp` ran
   100/100 lanes on the vector engine, 0 mismatches).
8. **DRAM is fine with MLP and bad without it.** 113-116 ns per dependent miss (139-141 ns without huge pages:
   use THP/hugepages for big in-memory tables). One core with 16 independent chains: 128M loads/s; 8 cores: ~0.9B/s.
   An in-memory index probed one key at a time costs ~0.12 µs per probe; probes in batches of 16 cost ~8 ns.

## The machine

From `hwinfo.txt` (lscpu, dmidecode, nvme list):

- **CPU:** AMD EPYC 9254 (Zen 4, family 25 model 17), 24 cores / 48 threads, 1 socket, 1 NUMA node.
  CPUs 0-23 are distinct physical cores; 24-47 are their SMT siblings (`lscpu -e`), so the scoreboard's
  `CPUS=0-7` is 8 physical cores. L1d 32 KiB, L2 1 MiB per core; **L3 128 MiB = 4 × 32 MiB** (4 CCDs of 6 cores:
  CPUs 0-7 span two CCDs). acpi-cpufreq, schedutil governor, boost on, max 4.153 GHz.
- **Measured clock** (`memlat freq`, a dependent add chain): 1 busy core **4.133-4.135 GHz**; 8 busy cores
  4.009-4.039 GHz mean; 48 busy threads 3.954-3.955 GHz.
- **AVX-512:** F, DQ, BW, VL, CD, **IFMA**, VBMI, VBMI2, VNNI, BF16, BITALG, VPOPCNTDQ, plus SHA-NI, VAES, VPCLMULQDQ, GFNI.
- **Memory:** 377 GiB, **6 × 64 GB DDR5-4800 RDIMM (M321R8GA0BB0-CQKZJ); 6 of 12 slots empty**, so 6 channels
  (theoretical 230 GB/s). THP `madvise`.
- **Disks:** boot/root on md0 = RAID1 of 2× Micron 7450 480 GB (it was resyncing during the run: an unrelated
  pair of disks). **Data: 2× Samsung PM9A3 3.84 TB (MZQL23T8HCLS-00A07, FW GDC5A02Q), nvme1n1 and nvme3n1**, empty at
  boot. I set them up as the scoreboard does (`scripts/storage/stage100.sh` prep_disk): md RAID0 (`md127`, 512 KiB
  chunks, data offset 129 MiB), ext4 `-E lazy_itable_init=1,lazy_journal_init=1`, mounted `noatime` at /data.
  NVMe scheduler `none`. Kernel **7.0.0-43-generic** (Ubuntu 24.04). Mitigations: SRSO "Safe RET", IBRS
  (enhanced/automatic), which tax syscall-heavy paths (not measured separately).

## 1. NVMe (fio 3.36)

`scripts/engine/fio_suite.sh /data OUT` (64 GiB file `/data/fio.dat`, 45 extents, written with 1 MiB O_DIRECT
writes at **7.87 GB/s**), ioengine io_uring, direct=1, randrepeat=0, norandommap, 10 s + 2 s ramp per job, all
jobs `--cpus_allowed=0-7 --cpus_allowed_policy=split` (one job per node CPU), group_reporting, page cache dropped
before each round. **QD is per job**: in flight = QD × jobs. "CPU µs/IO" = (usr+sys)% × jobs / IOPS.
Summaries: `fio_summary.md`, `raw2_summary.md`, `wide_summary.md`, `ng_summary.md`, `cache_summary.md`
(`scripts/engine/fio_summary.py DIR`).

**Round 1 ran ~25% slower than rounds 2 and 3** for single-job random reads (152k vs 200k IOPS at QD≥32), at a
higher CPU per IO (6.6 vs 5.0 µs). It ran right after mkfs, while ext4's lazy inode-table init and the root RAID1
resync were running. The medians below are rounds 2-3's level; the min shows round 1.

### 4 KiB random read, /data file (ext4 on md RAID0), O_DIRECT io_uring

| jobs | QD/job | IOPS | p50 µs | p99 µs | CPU µs/IO |
|---|---|---|---|---|---|
| 1 | 1 | 14,975 [14,565-14,976] | 60.2 | 71.2 | 6.43 |
| 1 | 8 | 113,284 [108,217-113,367] | 64.8 | 92.7 | 5.43 |
| 1 | 32 | 199,346 [151,745-200,389] | 154.6 | 189.4 | 5.01 |
| 1 | 64 | **200,506** [151,939-201,542] | 313.3 | 350.2 | **4.99** |
| 1 | 128 | 200,836 [152,982-201,098] | 626.7 | 667.6 | 4.98 |
| 1 | 256 | 200,301 [153,005-200,832] | 1,269.8 | 1,318.9 | 4.99 |
| 4 | 1 | 59,642 [57,823-59,668] | 60.2 | 74.2 | 6.39 |
| 4 | 8 | 434,339 [413,685-434,441] | 67.1 | 114.2 | 5.46 |
| 4 | 32 | 803,444 [605,793-803,713] | 150.5 | 214.0 | 4.98 |
| 4 | 64 | 802,381 [641,950-805,958] | 309.2 | 374.8 | 4.98 |
| 4 | 128 | 802,332 [664,446-803,173] | 626.7 | 692.2 | 4.98 |
| 4 | 256 | 802,582 [688,129-803,645] | 1,269.8 | 1,335.3 | 4.98 |
| 8 | 1 | 118,017 [115,534-118,050] | 60.2 | 88.6 | 6.53 |
| 8 | 8 | 805,259 [782,781-805,430] | 71.2 | 134.1 | 5.76 |
| 8 | 32 | **1,503,873** [1,340,940-1,506,390] | 156.7 | 276.5 | 5.32 |
| 8 | 64 | 1,501,227 [1,392,557-1,508,206] | 329.7 | 448.5 | 5.33 |
| 8 | 128 | 1,502,673 [1,421,649-1,504,532] | 667.6 | 790.5 | 5.32 |
| 8 | 256 | 1,496,299 [1,443,384-1,504,502] | 1,351.7 | 1,499.1 | 5.35 |
| 16 (CPUs 0-15) | 64 | **2,198,814** [2,197,714-2,199,258] | 436.2 | 1,220.6 | 6.25 |
| 24 (CPUs 0-23) | 64 | 2,200,948 [2,200,883-2,201,265] | 684.0 | 1,581.1 | 6.82 |

Reading it: per job the ceiling is CPU (100% of a core at ~200k IOPS), so IOPS scale with jobs (×4.0 at 4 jobs,
×7.5 at 8) until the devices cap at **2.20M IOPS (≈1.1M per PM9A3)** with 16+ jobs. On the node's 8 cores the cap
is 1.5M and costs all 8 cores. QD1 device latency is 60 µs p50 / 71 µs p99.

### Where the CPU per read goes (`scripts/engine/raw_suite.sh`, read-only, restricted to the LBAs the fio file occupies)

| path | QD1 IOPS (p50) | QD64 1 job IOPS (p50 / p99) | CPU µs/IO at QD64 |
|---|---|---|---|
| ext4 file on md RAID0 (above) | 14,975 (60.2 µs) | 200,506 (313 / 350 µs) | 4.99 |
| ext4 file + `--fixedbufs --registerfiles` | | 221,229 (285 / 322) | 4.52 |
| /dev/md127 (no ext4) | 15,861 (60.2) | 223,588 (281 / 322) | 4.47 |
| /dev/nvme1n1 (no md) | 16,047 (59.6) | 267,368 (237 / 285) | 3.74 |
| /dev/nvme1n1 + fixedbufs/registerfiles | | 303,177 (208 / 261) | 3.30 |
| /dev/ng1n1 NVMe passthrough (`io_uring_cmd`) | 16,175 (59.6) | 303,377 (208 / 261) | 3.30 |
| passthrough + fixedbufs/registerfiles | 16,274 (59.6) | **341,121** (185 / 241) | **2.93** |
| one PM9A3, 8 jobs QD64 (block / passthrough / passthrough+fixed) | | 1,134,742 / 1,134,740 / 1,134,682 (395 / 1,172) | 4.34 / 3.96 / 3.64 |

One PM9A3 saturates at **1.13M IOPS** (8 jobs, every path the same: the device limit). A first raw run
(`raw/`, `raw_summary.md`) read random LBAs across the whole 3.8 TB devices; most were never written, so they
returned in ~12 µs without NAND access. **Its latencies and IOPS are invalid**; only its CPU-per-IO column
matches the corrected run. No interrupt-polling (`hipri`, NVMe poll queues) or SQPOLL arm was measured.

### Other shapes (/data file)

| test | result |
|---|---|
| 16 KiB random read, QD64, 1 job | 171,885 IOPS [166,388-172,016] = **2.82 GB/s**, p50 358 µs, p99 449 µs, 5.8 µs CPU/IO |
| 16 KiB random read, QD64, 8 jobs | 483,354 IOPS [480,949-609,461] = 7.9 GB/s (bandwidth-bound), p50 1.14 ms, p99 2.44 ms |
| Sequential write 1 MiB, QD1, 1 job | **5.51 GB/s** [5.37-5.52], p50 127 µs |
| Sequential write 1 MiB, QD32, 1 job | **8.21 GB/s** [7.85-8.22] (≈ 2 × the PM9A3's rated ~4.1 GB/s: device-bound), p50 3.98 ms |
| Sequential write 1 MiB, QD32, 4 jobs | 8.22 GB/s (same ceiling) |
| Mixed 70/30 4 KiB, QD64, 1 job | 136,247 r + 58,504 w = **195k IOPS**; read p50 338 / p99 391 µs; write p50 285 / p99 317 µs |
| Mixed 70/30 4 KiB, QD64, 8 jobs | 1,000,528 r + 429,204 w = **1.43M IOPS**; read p99 1.38 ms; write p99 249 µs |

### WAL shape: sequential write + fdatasync after each write (psync, buffered, 1 job)

| test | writes/s | write p50 / p99 µs | fdatasync p50 / p99 µs |
|---|---|---|---|
| 4 KiB, appending to a fresh file (extends size) | 12,859 [11,495-13,922] | 2.4 / 6.8 | **75.3 / 90.6** |
| 64 KiB, appending | 13,166 (863 MB/s) | 8.9 / 16.3 | 40.7 / 99.8 |
| 4 KiB, overwriting a pre-written 1 GiB file | 22,336 | 2.4 / 6.5 | **17.0 / 82.4** |
| 64 KiB, overwriting | 21,607 (1.42 GB/s) | 8.6 / 16.8 | 32.6 / 36.1 |
| 4 KiB O_DIRECT + O_DSYNC (no page cache) | 53,611 | **14.5 / 63.7** (write incl. sync) | — |
| 64 KiB O_DIRECT + O_DSYNC | 30,546 (2.0 GB/s) | 32.1 / 35.1 | — |

The PM9A3 has power-loss protection, so a flush is cheap. What costs is ext4's journal commit when an append changes
the file size: preallocate *and pre-write* the WAL (fallocate alone leaves unwritten extents whose conversion also
journals; not measured separately).

### Page cache (`scripts/engine/cache_suite.sh`; 8 GiB file held in cache, fio `--invalidate=0`)

| test | IOPS | p50 / p99 µs | CPU µs/IO |
|---|---|---|---|
| pread 4 KiB, 1 job | **1,018,821** [1,017,985-1,018,904] | 0.8 / 1.0 | 0.98 |
| pread 4 KiB, 8 jobs | 7,563,433 (31 GB/s) | 0.9 / 1.1 | 1.06 |
| io_uring QD32 buffered, 1 job | 659,462 | 46.8 / 52.5 | 1.52 |
| io_uring QD32 buffered, 8 jobs | 5,028,401 | 49.4 / 54.0 | 1.59 |

A cached 4 KiB read through a syscall costs ~1 µs; io_uring is slower than plain pread for cache hits. (The
main suite's `cache4k_*` rows in `fio_summary.md` are **invalid**: fio's default `invalidate=1` dropped the
file's cache, so they measured device reads. `fio_suite.sh` now passes `--invalidate=0`.)

### tempolang's own ring (store/uring.tl), buffered cold reads

`scripts/engine/tl_uring.sh /data/fio.dat uring_test 0` (`uring_test 4`, POSIX_FADV_RANDOM, page cache dropped
before each arm, one core, CPU 0; built from `src-tl/store/uring.tl` + `src-tl/store/drivers/uring_test.tl`):

| arm | reads/s (rounds 1/2/3) |
|---|---|
| pread one at a time | 14,813 / 14,799 / 14,793 (67.5 µs each) |
| ring QD1 | 14,646 / 14,630 / 14,626 |
| ring QD16 | 116,069 / 115,938 / 116,110 |
| ring QD64 | **176,040 / 176,295 / 176,175** |
| ring QD256 | 188,656 / 188,256 / 188,509 |

This is 88% of fio's O_DIRECT single-job rate (200k), through the page cache. *Cited for comparison*:
docs/REAL_STATE.md "io_uring batched page reads" has 303k/s at QD64 on dev-georgios (Zen 5, other disks), which
does not count as a bench-box result.

## 2. CPU and DRAM (`scripts/engine/memlat.c`, `cc -O2 -march=native`)

Pointer chase: 64-byte nodes in one random Sattolo cycle; "chains" are independent cursors walked interleaved in
one thread (memory-level parallelism). `mem.txt`.

| test | ns per dependent load (r1/r2/r3) | loads/s total |
|---|---|---|
| 4 GiB, 1 thread, 1 chain, **4 KiB pages** | 138.9 / 140.2 / 140.6 | 7.1M |
| 4 GiB, 1 thread, 1 chain, **THP** | **115.8 / 113.0 / 112.7** | 8.6-8.9M |
| 256 MiB (beyond L3), 1 chain | 105.3 / 106.2 / 107.2 | 9.4M |
| 16 MiB (inside a 32 MiB CCD L3), 1 chain | 14.8 / 14.8 / 14.8 | 67.4M |
| 4 GiB, 1 thread, 2 / 4 / 8 / 16 / 32 chains | 113.6 / 118.7 / 120.0 / 125.2 / 193.3 | 17.6M / 33.7M / 66.7M / **128M** / 165.5M |
| 4 GiB, 8 threads (CPUs 0-7), 1 chain each | 118.6 / 117.9 / 119.1 | 66.4M |
| 4 GiB, 8 threads, 16 chains each | 133.5 / 135.7 / 133.6 | **903M-948M** |

One core sustains ~16 misses in flight at no latency cost; past that latency rises (32 chains: 193 ns).

memcpy of 1 GiB per thread (bytes copied; each is read and written): 1 thread **20.8-20.9 GB/s**; 8 threads
46.9-47.6 GB/s; 48 threads **84.1-84.3 GB/s** (only 6 memory channels populated).

## 3. keccak-256 (`keccak.txt`)

Drivers already in the repo: `src-tl/crypto/drivers/keccak_many.tl` (`keccak_many b 500`: keccak256 one at a time
on the JIT permutation and `keccak256_many` on the 8-way AVX-512 code) and `src-tl/crypto/drivers/hash_bench.tl`
(`keccak256jit` and `keccak256` = the tl0 `ct_keccak_f`). Built with `tests/crypto/tlc.sh build0 rt.tl
crypto/keccak.tl crypto/keccak_f.tl crypto/jit_map.tl crypto/x86_jit.tl crypto/keccak_jit.tl crypto/drivers/…`.
Process CPU time, 500 ms per rate, taskset CPU 0. References: `scripts/engine/keccak_ref.c` (the tiny_sha3 loop,
`-O3 -march=native`, self-tested on keccak256("")) and `openssl speed -evp sha3-256` (OpenSSL 3.0.13; SHA3-256
is the same permutation with a different pad).

Hashes per second, one core (r1 / r2 / r3):

| input | tl JIT, one at a time | tl 8-way `keccak256_many` | tl0 `ct_keccak_f` | C ref | OpenSSL sha3-256 |
|---|---|---|---|---|---|
| 32 B | 4.89M / 4.92M / 4.92M (**204 ns**) | 14.65M / 14.74M / 14.79M (**68 ns**) | 2.02M | 1.55M | 2.85M |
| 64 B | 4.96M / 4.95M / 4.98M (hash_bench) | — | 2.00M | 1.54M | 2.85M |
| 136 B (2 permutations) | 2.61M / 2.61M / 2.61M (**383 ns**) | 8.47M / 8.48M / 8.49M (**118 ns**) | — | 0.76M | 1.71M |
| 532 B (4 permutations; a full branch node) | 1.33M / 1.33M / 1.32M (**752 ns**) | 4.63M / 4.63M / 4.64M (**216 ns**) | — | 0.38M | 0.95M |
| mixed 70-600 B (printed as "0 B") | 1.75M | 5.77M-5.81M | — | — | — |

**8 cores in parallel** (one process per CPU 0-7, 3 rounds = 24 samples): per core one-at-a-time 32 B 3.91M-4.92M
(median ~4.83M), 8-way 32 B 13.65M-14.48M (~14.43M), 136 B 8.13M-8.33M, 532 B 4.48M-4.54M: **linear scaling**
(≈0.98x per core), i.e. ~115M 32-byte, ~66M 136-byte, ~36M 532-byte hashes/s on 8 cores.
tempolang's JIT keccak is 3.2x the plain C loop and 1.7x OpenSSL's; its 8-way path is another 3.0-3.5x.

## 4. Per-transaction execution in memory (`exec.txt`)

**opbench** (`scripts/opbench.sh 200000 41`, CPU 0: gen.tl's code for the transfer op, net of an empty stub):
tip20.tl **4.40 / 4.39 / 4.91 ns**, tip20_core.tl 3.31 / 3.13 / 3.24 ns. (tlbench, the old
interpreter-vs-native bench, stopped compiling on main with tl0c error 30 and was deleted with `scripts/bench.sh`.
opbench timed gen.tl's code, which no product runs, and was deleted with gen.tl's retirement; the node's
precompile code is gen0's module, measured by the node-build bench below.)

**Offline block builder** `scripts/node-build/bench.sh` (`src-tl/drivers/node_build.tl`: the full-state tl
validator's mempool, selection, execution, roots and seal over pre-signed TIP-20 transfers, no network, state in
memory), `ACCOUNTS=20000 PER=4 FEED=20000 VALID=25` (80,000 transfers in 3-4 blocks), binary built at 4f98d36:

| MIX, CPUs | tx/s whole pipeline | exec µs/tx | selection µs/tx | root µs/tx | seal + finalize µs/tx |
|---|---|---|---|---|---|
| `0 0 0 0 1` (0x76 expiring nonces = txgen's tip20 preset), TASKSET=0, RCW=0 | 16,502 / 16,500 / 16,497 | **18.32 / 18.23 / 18.24** | 36.1-36.2 (includes sender recovery) | 2.70 | 0.99 + 1.18 |
| same, TASKSET=0-7, RCW=2 | 30,681 / 30,486 / 30,660 | 20.38 / 20.34 / 20.38 | 5.2 | 2.93 | 1.1 + 1.2 |
| `1` (EIP-1559 transfers), TASKSET=0, RCW=0 | 34,429 / 34,415 / 34,423 | **13.64 / 13.62 / 13.64** | 11.2 | 1.67 | 0.64 + 0.75 |
| same, TASKSET=0-7, RCW=2 | 45,645 / 45,607 / 45,661 | 14.22 / 14.21 / 14.21 | 2.4 | 2.13 | 0.7 + 0.8 |

exec = `exec_tx_s` inverted (the execution stage alone). The state is tiny and cache-resident, so these are floors:
bloated state adds lookups (≈115 ns per serial DRAM miss, 3-5 µs CPU per cold read). The expiring-nonce path
costs ~4.6 µs/tx more than EIP-1559 in memory. *Cited*: the disk2 handoff (`~/engine/handoff_disk2.md`) puts the
build bench at 11.4 µs/tx with protocol nonces and Rust's serial chain at ~10 µs/tx.

## 5. Sender recovery (`ecrec.txt`)

`src-tl/crypto/drivers/ecrecover_bench.tl` (ecrecover_address: recovery plus the keccak address, 100 libsecp256k1
signatures in `tests/crypto/secp256k1/frozen/bench.txt`, best of 7 runs of 4,000 calls) and
`src-tl/crypto/drivers/ecrecover_batch_bench.tl` (`ec_recover_batch`, the 8-lane AVX-512 IFMA engine; best/median
of 7 runs of 4,096 recoveries; public-key recovery without the address keccak, which adds ~0.2 µs). Process CPU time.

| path, CPU 0 | r1 / r2 / r3 (best) |
|---|---|
| ecrecover_address, tl0 code | 6,979 / 6,859 / 6,981 per s (143-146 µs) |
| ecrecover_address, JIT code | 34,110 / 33,912 / 33,676 per s (**29.3-29.7 µs**) |
| ec_recover one at a time, JIT (batch 0) | 28.26 / 28.37 / 27.99 µs |
| ec_recover_batch, JIT, batch 8 | 7.61 / 7.67 / 7.60 µs |
| batch 16 / 64 | 7.37-7.42 / 7.17-7.23 µs |
| batch 256 | **7.13 / 7.17 / 7.12 µs** |
| ec_recover_batch, tl0 code (no JIT), batch 256 | 109.0-109.9 µs |

8 cores at once (one process per CPU 0-7, 3 rounds): batch 256 per core **7.21-7.46 µs** → **~1.09M recoveries/s**;
one at a time (ecrecover_address JIT) 32.7k-33.6k per core → ~265k/s. `ecrecover_batch_bench 1 cmp`: 100 lines,
0 mismatches, 100 lanes on the vector engine.

**RPC decode (eth_sendRawTransaction JSON + RLP):** there is no isolated benchmark in the repo
(`scripts/node-rpc/bench.sh` needs a running node), so I did not measure it. *Cited*: docs/REAL_STATE.md
("RPC intake adds ~3 us of execution a transaction and ~60 us of the node's CPU (the front's RPC and admission)")
and docs/ARCHITECTURE.md (43.9k admitted per mempool-process CPU-second on a Hand, ≈23 µs/tx). At 100k TPS, 60 µs
of front CPU per tx would be 6 cores, so the intake path needs its own budget.

## 6. RPC intake decode

### Bench box (m4-metal-large a bench box, EPYC 9254, CPU 4, idle box, N=3 invocations)

**This box ran at 2.5 GHz** (cpufreq showed 2,500 MHz under load with schedutil and performance alike): the same
`ecrecover_batch_bench jit` gave 47.2 µs one at a time and 11.9-12.8 µs batched here against 28.3 and 7.1-7.2 on the M0 box,
so every number below is ~1.7x the M0 box's. Best ns per tx of RUNS=7 passes, N=20000, the three invocations' range
(tempolang 85448114):

| stage | best ns per tx (3 runs) | x0.6 (M0-box clock, est.) |
|---|---|---|
| 1 HTTP head | 1,418-1,421 | ~850 |
| 2 JSON-RPC parse | 1,647-1,660 | ~990 |
| 3 hex decode | 2,318-2,326 | ~1,390 |
| 4 tx hash | 637-638 | ~380 |
| 5 decode | 728-735 | ~440 |
| 6 signing hash; sig_parse | 1,682-1,704; 29 | ~1,010 |
| 7 recovery: scalar; batched 8 / 64 / 256 | 49,320-49,456; 13,227-13,311 / 12,400-12,480 / 12,307-12,389 | ~29,600; ~7,400 |
| 8 replay hash; with hd_aa's second sighash | 808-812; 2,607 | ~490 |
| 9 answer | 776 | ~470 |
| total 1-9, b256 | 22,372-22,460 | ~13,400 |
| front worker phases 1+2 (rfr_stage + answer) | 9,095-9,141 | ~5,500 |
| syscalls per request over TCP loopback (est.) | 18,170-18,543 | |

Syscalls on this box are dear: 2 setsockopt 1.9 µs, epoll_wait 0.95, epoll_ctl 0.87, futex wake 0.97 (kernel
6.8.0-151). Under txgen load (bloat10gf, ~5.3k tx/s included, validator-bound), the 32 front workers spent 74-77 µs
CPU per included tx with 62% in the kernel, and the mempool process 136-141 µs per tx (38% JIT: scalar 0x76
recovery and keccak; ~15% store reads through the disk2 reader), by /proc CPU per process and perf without -g.

### Hosted Hand (indicative only)

`scripts/engine/decode_bench.sh` (env N=20000, RUNS=7, CPU, SYS=1, TXGEN=<ndjson>; `run_box.sh` step `decode`)
times each stage of an `eth_sendRawTransaction` on in-memory requests, per transaction, in process CPU time
(best and median of RUNS passes over N txs, after a warm-up pass). Inputs: txgen's tip20 shape, signed in-tree by
`drivers/node_load.tl` kind 8 (new: a 0x76 tx with one TIP-20 transfer, nonce key 2^256-1 with a drawn 64-bit
nonce, 100 gwei fees, pathUSD fee token, 255-257 B), or txgen's own bytes with TXGEN. Requests are built as
txgen's `bench send` sends them (captured: one call per POST, keep-alive, alloy's field order, ~700 B). The
driver (`src-tl/drivers/engine_decode.tl`, built with the follower's sources) calls the node's own functions
for every stage except the HTTP head, which is rh_serve's in-memory code copied line for line (rh_serve reads its
socket, and its helpers read `rh_buf`, a span global the driver may not repoint). The driver is checked tl0:
legacy node code (rpc_handle, rfr_stage, pl_init, pl_decode), argv and five untyped syscalls are reached through
11 one-line `@trusted` forwarders, each a row of ARCHITECTURE.md's trusted table. It checks tx 0's decoded
fields and sender, that the batched senders equal the scalar ones and that the staged hash is the tx hash.

Hosted Hand (EPYC 9554 VM, 5 vCPUs shared with other jobs, CPU 3; *indicative only*), tempolang d8c5bf01 + this
change, N=20000, node_load inputs (txgen's own bytes give the same within this Hand's run-to-run noise):

| stage | node code | best / median ns per tx |
|---|---|---|
| 1 HTTP head + Content-Length + body | rh_serve's scan, rwp_upgrade, rws_try_upgrade, rwp_keep | 1,038 / 1,171 |
| 2 JSON-RPC parse | rq_ws, rq_get ×3, rpc_params, rq_eq | 1,288 / 1,606 |
| 3 hex decode (514 digits) | rq_hex | 1,613 / 1,640 |
| 4 tx hash | keccak256 (JIT) | 428 / 469 |
| 5 decode | pl_decode (+ 35-180 ns copy into pl_buf) | 608 / 663 |
| 6 signing hash, signature | tx_sighash; sig_parse | 1,258 / 1,304; 21 / 21 |
| 7 sender recovery | secp256k1_recover; queued + srq_flush at 8 / 64 / 256 | 36,334; 9,445 / 8,685 / 9,131 |
| 8 replay hash | keccak(payload ‖ sender); with hd_aa's second tx_sighash | 648; 1,898 |
| 9 answer | rj_* JSON + rh_crlf head | 588 / 841 |
| total 1-9, batched recovery (b256) | | 16,622 / 18,043 (7,490 without recovery) |
| pipeline 1-9 per request, hot buffers, b256 | | 18,740 / 19,251 |
| front worker phase 1 / phases 1+2 | rfr_stage; + rpc_handle answering | 5,012 / 6,477 |
| 100-call batches: head / phase 1 / 1+2 | | 9 / 5,576 / 8,378 |
| syscalls per request (TCP loopback, est.) | 2 setsockopt 239, epoll_wait 134, epoll_ctl 120, futex wake 109, 3/5 of send/read 1,940 | ~2,540 |

What it says: recovery dominates (36 µs scalar, as pl_admit runs it for every 0x76 tx today; ~9 µs batched here,
7.1 on the box), and everything else is **~7.5 µs of byte loops**, close to the whole 8 µs intake target of
ENGINE.md §4 before admission: hex 1.6, JSON 1.3, sighash 1.3 (re-encoding; done again in hd_aa's replay hash and
in pr_classify), HTTP head 1.0 (rh_ieq at every head byte, three scans). JSON batches do not help: the head is
per request (9 ns/tx), the rest is per call, and phase 2 re-parses the JSON. The front worker's real cost is
~6.5 µs/tx + ~2.5 µs of syscalls, which 32 workers spend in parallel, but admission then decodes and hashes again.

## 7. RPC admission (draft: hosted Hand numbers, bench box pending)

`scripts/engine/admit_bench.sh` (env N=40000, RUNS=7, K=1000 senders, CPU, COUNT; `run_box.sh` step `admit`) times
what the validator's mempool process (TL_SPLITVAL, spv_role 2) spends admitting one `eth_sendRawTransaction`:
`node/rpc_pool.tl` pl_admit over an in-memory state (STATE_FILES=full, so no disk2 reader misses and no
`st_back(ST_BK_WARM)` export in spv_sink), K accounts funded as genesis slots (pathUSD and AlphaUSD, as
`node-build/bench.sh`'s F lines), N txgen-tip20-shaped txs (`drivers/node_load.tl` kind 8). The driver
(`src-tl/drivers/engine_admit.tl`, built with the validator's sources by `node-witness/build-valrpc.sh`) runs
the node's pl_admit, and pl_admit's steps called one by one (pl_validate's checks and pl_exec copied line for line
so their parts can be timed, one clock read per boundary, its 185-207 ns cost subtracted), with the sender
recovered or supplied (as a front worker's would be); the sink is the real spv_sink onto a ready ring. Every pass
admits every tx (result 0) and a duplicate is refused as "already known". A second build with
`drivers/engine_admit_state.tl` as the state front counts every state call.

Hosted Hand (EPYC 9554 VM, 5 vCPUs shared with other jobs, unpinned; *indicative only*), N=40000:

| stage | node code | best / median ns per tx |
|---|---|---|
| pl_admit, whole (scalar recovery inside) | pl_admit | 63,612 / 66,693 |
| the same steps from the driver, recovering / sender supplied | ea_seq | 62,864 / 64,095; **22,558 / 24,299** |
| sender recovery | recover_sender (tx_sighash, sig_parse, scalar secp256k1_recover) | 38,765 / 39,446 |
| copy, decode, tx hash | mem_copy into pl_buf; pl_decode; keccak256 | 162; 820; 615 |
| sender cache note, fields | pl_sc_note (sc_put); rpc_acct_known, pl_fields, pl_shed_new | 275; 169 |
| stateless checks | pl_validate before pl_exec (pl_fields, pl_aa_limits, valid_before/after, chain id) | 166 |
| **per-tx block open** | state_begin_block, exec_block_begin (sx_reset, EIP-2935 and system-contract hooks), gas_set_fork | **3,464** |
| **exec_tx, validation only** | hd_aa with hd_vonly | **16,008 / 17,482** |
| of which reloading the precompiles | tp_warm_precompiles inside a block (x_blk_warm_pc 5,161 - x_blk_abort 2,855) | ~2,300 |
| state_abort | | 96 |
| pool: find, room, put, place, fit | pl_find_hash + pl_find_slot; pl_admit_room; pl_free_slot + pl_put; pl_place; pl_fit | 210; ~0; 579; 26; ~0 |
| announce | pl_announce_new: spv_sink (385 alone), pla_* copy, rpc_pending_add | 460 |
| sum of the timed stages, sender supplied | | 23,129 / 24,977 |

Per block with 40,000 entries pooled (us per call; ns per tx at 40,000 tx/block): rpool_on_block's scan of PL_N
slots (expiring entries force it) 327 us (8 ns/tx); its included part for a block that took all 40,000
(pl_find_hash + pl_remove each, pl_sender_pass per tx) 4,201 / 5,623 us (140 ns/tx); a re-offer after the
builder lost one (pl_sink_lost: every pending entry through spv_sink again) 15.7-20.0 ms (500 ns/tx).

State calls per tx (all 40,000 alike): 34 account reads, 10 slot reads, 19 exists, 6 code, 3 account writes, one
begin and one abort, all inside pl_exec. exec_block_begin reads 8 system accounts and writes 3 (EIP-2935 and the
system contracts' block-begin hooks), per tx. hd_aa reloads the 19 precompiles (account + exists each:
0x01-0x11, 0x100), then the sender, the AlphaUSD and pathUSD accounts and code, 0xaaaaaaaa.., and 10 slots:
pathUSD slots 4, 7 and 12 (token config), balances[sender] and a second pathUSD balance (`hd_aa_collect`'s fee transfer),
the nonce precompile (0x4e4f4e4345) slot 3 (the ring pointer), seen[replay hash] (always a new key) and the ring
entry, the fee manager's (0xfeec) user-token slot and the TIP-403 registry's (0x403c) policy slot.

What it says: without recovery admission is ~23 us/tx, ~43k tx/s on one core, and **~19.5 us of it (84%) is
pl_exec**: a fresh block per tx (3.5 us) whose sx_reset throws away the execution cache, so hd_aa reloads ~70
state entries (19 precompiles alone ~2.3 us) to validate a transfer whose answer rests on its 10 slots. The rest
(decode, hash, pool, sink) is ~3.5 us. With pl_admit's scalar recovery on top (~39 us here), admission is
~64 us/tx, ~15k tx/s, before replay and per-block work.

**Fast path** (`src-tl/node/adm_fast.tl`, on by default, TL_ADM_FAST=0 off): pl_exec first asks af_admit, which
accepts txgen's tip20 shape when it verifies every condition hd_aa accepts it under (one call, value 0, plain
secp256k1 signature, pathUSD fee token, expiring nonce, fork T12-T15, from T14 a sender whose config
commitment is zero (its root key not retired); chain id, fees, gas limit and cap, intrinsic
gas, valid_before/after and the 300 s nonce window from the tx and the head env), with the per-head facts read once
per head key (pathUSD's currency, pause flag and ALLOW_ALL transfer policy, the beneficiary's validator token, the
nonce ring's slot), the sender's code and pathUSD balance once per head (a 16,384-entry cache), and per tx only
seen[replay hash] (the replay hash as hd_aa computes it: tx_sighash, keccak with the sender). Anything else falls
back to pl_exec unchanged, so rejections and their messages are pl_exec's; tests/node/adm_fast compares every
verdict, message and pooled entry with it on and off, and tests/node/adm_fast_diff af_admit with the full path
transaction by transaction under T11-T15, with generated adversarial transactions and canaries
(docs/engine/disk3_profile.md, "Admission's fast path at T14"). Same Hand, same input, N=40,000, RUNS=7, sender supplied
(seq_sup), loaded Hand (load 3-4):

| stage | fast path on (best / median ns) | off |
|---|---|---|
| seq_sup, whole | **5,589-5,818 / 6,016-6,071** | 19,784 / 22,120 |
| blk_begin + exec_tx + abort | 2,989-3,175 / 3,160-3,271 (af_admit) | 17,244 / 18,283 |
| pl_admit with scalar recovery | 45,192 / 45,734 | 60,728 / 63,260 |
| state calls per tx | 1 slot (seen); the sender's account and balance once per head | 34 account, 10 slot, 19 exists, 6 code, 3 writes |

Of af_admit's ~3 us, the replay hash is ~2 (tx_sighash's re-encoding ~1.45, the keccak ~0.5), the seen read with its
slot's keccak ~0.55 and the shape checks ~0.45 (profiled once with a clock per step).

**Front workers' share** (TL_ADM_PRE, on by default; `adm_fast.tl` af_wpre, af_wfin, af_take): what af_admit computes
without state is a function of the bytes and of the head's chain id, gas limit, timestamp and the fork's gas constants,
so each front worker computes it into the call's ring entry (`rpc_fw.tl` fw_sender, right after the sender's
recovery): af_shape, the head checks against the head the mempool process publishes (worker header slot 62), the
replay hash with the worker's sender (its signing payload is the one recover_sender just hashed, checked against that
signing hash) and its seen slot, stamped with the head values it used. The mempool process takes an entry only when
its stamp equals its own head's values at admission, else computes everything itself, so every verdict, message
and pooled entry is the same (tests/node/adm_fast: through the rings with the precompute used, unused, and against
stale heads, against the slow path). Everything else stays in pl_admit's order: decode, the worker's hash and sender,
the sender cache, pl_validate's checks, the per-head facts, the sender's balance, seen[replay hash], the pool. The ring
passes time the validator's serial part, `vr_fr_one` on entries staged untimed as a worker stages them (N=40,000,
RUNS=7, same Hand, unpinned, load 2-3):

| ring pass | precompute used (best / median ns) | unused (today's path) |
|---|---|---|
| ring_pre / ring_nopre: admitted into an empty pool | **2,374 / 2,581** | 4,688 / 4,861 |
| ring_full_pre / ring_full_nopre: refused "txpool is full" (pool at its pending cap) | **1,635 / 2,201** | 4,085 / 4,390 |

The workers pay ~1.6 us more per 0x76 tx (af_shape 0.45, the payload's check 0.4, the replay hash and its slot 0.7),
in parallel. What is left serially for an admitted tx: decode 0.6, copy 0.15, sender cache 0.15, fields and checks
0.25, the sender's balance and seen read ~0.4, pool 0.5, announce 0.3; vr_fr_drain reads the clock once per 16 calls.

## Implied budgets

- **Cold reads:** per core ~200k/s on ext4/md (5.0 µs CPU each), ~300k/s raw NVMe + fixed buffers, ~341k/s
  passthrough + fixed buffers (2.9 µs). Total: 1.5M/s on the 8 node cores (all of them), 2.2M/s device cap.
  QD1 latency 60 µs p50 / 71 µs p99, so a dependent chain of cold reads in execution costs 60 µs per hop.
- **Keccak:** 204 ns (≤136 B single block) to 752 ns (532 B) one at a time; 68-216 ns per hash in 8-way batches.
  ~190 ns per permutation per core one at a time, ~54 ns 8-way.
- **MPT update per touched leaf** (*estimate*, from the keccak numbers): a hexary trie of 170M leaves (the bloat10gf
  token trie, *cited* 173.8M leaves in five tries) is ~7 branch levels deep. An isolated update hashes 1 leaf
  (~1 permutation) + 6 full branches (532 B) + 1 partial branch (~350 B): **~5.3 µs single-lane, ~1.5 µs 8-way**.
  With block-level sharing (~160k-200k dirty leaves a block at 100k TPS × 0.4-0.5 s × ~4 dirty leaves/tx, itself an
  estimate: sender and recipient balance, fee payer balance, nonce/ring slot), the top ~4 levels are shared, leaving
  ~1 leaf + 3-4 branches per dirty leaf: **~2.5 µs single-lane / ~0.75 µs 8-way per leaf**, **~10 / ~3 µs per tx**,
  i.e. **~1 core / ~0.3 core at 100k TPS**, parallel across subtrees. Plus reading the path: levels 0-4 of such a
  trie (~70k nodes, ~37 MB) are trivially resident, level 5 (~1M nodes, ~0.56 GB) cheaply so; level 6 (~16.7M nodes,
  ~6 GB) decides whether a dirty leaf costs 0 or 1 cold read (5 µs CPU, 60 µs latency).
- **Sender recovery:** 7.15 µs batched → 0.72 core at 100k TPS (2.8 cores unbatched).
- **Execution:** 13.6-18.3 µs/tx in memory → 1.4-1.8 cores serial at 100k TPS, before any storage cost.

## Files

- `~/engine/microbench/hwinfo.txt`: lscpu, caches, NUMA, cpufreq, dmidecode memory, lsblk, nvme list, queue settings.
- `mem.txt`, `keccak.txt`, `exec.txt`, `ecrec.txt`, `tl_uring.txt`: raw outputs, 3 rounds each.
- `fio/` (main suite JSON, `fio_summary.md`), `raw2/` (layer decomposition, valid), `raw/` (first raw run: invalid
  latencies, unwritten LBAs), `wide/` (16 and 24 jobs), `ng/` (passthrough), `cache/` (page-cache rerun);
  each with `*_summary.md`. `filefrag.txt`: the fio file's extents (for the raw LBA range); `mdstat.txt`.
- Scripts in `~/wt/microbench/scripts/engine/`: `run_box.sh` (driver: hw mem keccak exec fio), `hwinfo.sh`,
  `memlat.c`, `keccak_ref.c`, `fio_suite.sh`, `fio_summary.py`, `raw_suite.sh` (the corrected, LBA-restricted
  version), `cache_suite.sh`, `tl_uring.sh`, `ecrec.sh`. The 16/24-job and passthrough reruns were inline loops
  (`fio --ioengine=io_uring_cmd --cmd_type=nvme [--fixedbufs --registerfiles] --filename=/dev/ng1n1 --offset=256M --size=34G`, no `--direct`).
