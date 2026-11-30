// xe_mem_seen.c: the expiring-nonce seen table's layout, in C (the floor),
// for the xe engine's allocation and layout (docs/EXEC_ENGINE.md, section
// "Allocation and layout"). scripts/engine/xe_mem.sh runs it.
//
//   xe_mem_seen CELL LOG2CAP THREADS PF PAGES OPS SEED CPU0 [CPU1 ...]
//
// The steady state: a ring of 3,000,000 replay hashes, full, every slot's
// hash live in the seen table. One operation is one transaction's nonce
// work: the evicted hash ring[ptr] is deleted from the table (found by its
// ring position), the new hash is looked up (absent) and inserted at ptr,
// the ring slot rewritten, ptr advanced. Open addressing with linear
// probing and backward-shift deletion, as src-tl/xe/xe_kern.tl.
//
//   CELL 16: (tag 42 | pos 22, expiry u64), the kernel's cell today.
//   CELL  8: tag 42 | pos+1 22, expiry moved to a ring-parallel column.
//   CELL  4: fp 10 | pos+1 22, expiry in the ring-parallel column; a
//            fingerprint match is verified against ring[pos] (1/1024).
// LOG2CAP: cells of the whole table (2^LOG2CAP). THREADS > 1 partitions
// the ring and the table by hash: thread k owns 1/THREADS of both (what a
// shard owning a hash partition on its own core does) and runs its own
// stream; partitions are allocated by the thread that uses them.
// PF: operations ahead whose two home lines (the new and the evicted
// hash's) are prefetched; 0: none. PAGES 0: 4 KiB (MADV_NOHUGEPAGE),
// 1: THP (MADV_HUGEPAGE), 2: MAP_HUGETLB 2 MiB (falls back to THP).
// Prints: xe_mem bench=seen cell= cap= threads= pf= pages= got= ns_op=
// (per thread, mean) mops= (aggregate) probes= (cells read per op).
// Build: cc -O2 -march=native -pthread xe_mem_seen.c -o xe_mem_seen
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

#define RN 3000000ull

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}
static inline uint64_t sm(uint64_t *s) {
    uint64_t z = (*s += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

static int cell, pf, pages, nthr;
static uint64_t cap_all, ops;
static int cpus[64];
static const char *gotname = "?";

static void *amap(size_t n) {
    void *p;
    if (pages == 2) {
        size_t r = (n + (2u << 20) - 1) & ~((size_t)(2u << 20) - 1);
        p = mmap(0, r, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB | MAP_POPULATE, -1, 0);
        if (p != MAP_FAILED) { gotname = "hugetlb"; return p; }
    }
    p = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); exit(1); }
    if (pages == 0) { madvise(p, n, MADV_NOHUGEPAGE); gotname = "4k"; }
    else { madvise(p, n, MADV_HUGEPAGE); gotname = "thp"; }
    madvise(p, n, 23 /* MADV_POPULATE_WRITE */);
    return p;
}

typedef struct {
    int id;
    uint64_t rn, cap, mask;
    uint8_t *tab;          // cap cells of cell bytes
    uint64_t *ring;        // rn x 32-byte hashes (4 words)
    uint64_t *exp;         // rn expiries (cells 8 and 4)
    uint64_t rng, probes, sink;
    double secs;
} part_t;

static inline uint64_t home(part_t *p, uint64_t h0) { return (h0 >> 22) & p->mask; }

static inline int c_empty(part_t *p, uint64_t i) {
    if (cell == 16) return ((uint64_t *)p->tab)[2 * i + 1] == 0;
    if (cell == 8) return ((uint64_t *)p->tab)[i] == 0;
    return ((uint32_t *)p->tab)[i] == 0;
}
static inline uint64_t c_pos(part_t *p, uint64_t i) {
    if (cell == 16) return ((uint64_t *)p->tab)[2 * i] & 4194303;
    if (cell == 8) return (((uint64_t *)p->tab)[i] & 4194303) - 1;
    return (((uint32_t *)p->tab)[i] & 4194303) - 1;
}
static inline uint64_t c_tagok(part_t *p, uint64_t i, uint64_t h0) {
    if (cell == 16) return (((uint64_t *)p->tab)[2 * i] >> 22) == (h0 >> 22);
    if (cell == 8) return (((uint64_t *)p->tab)[i] >> 22) == (h0 >> 22);
    return (((uint32_t *)p->tab)[i] >> 22) == (h0 >> 54);
}
static inline void c_set(part_t *p, uint64_t i, uint64_t h0, uint64_t pos, uint64_t ex) {
    if (cell == 16) { ((uint64_t *)p->tab)[2 * i] = (h0 >> 22 << 22) | pos; ((uint64_t *)p->tab)[2 * i + 1] = ex; }
    else if (cell == 8) ((uint64_t *)p->tab)[i] = (h0 >> 22 << 22) | (pos + 1);
    else ((uint32_t *)p->tab)[i] = (uint32_t)((h0 >> 54 << 22) | (pos + 1));
}
static inline void c_copy(part_t *p, uint64_t d, uint64_t s) { memcpy(p->tab + d * cell, p->tab + s * cell, cell); }
static inline void c_clear(part_t *p, uint64_t i) { memset(p->tab + i * cell, 0, cell); }
static inline uint64_t c_h0(part_t *p, uint64_t i) { return p->ring[4 * c_pos(p, i)]; }

static inline uint64_t find(part_t *p, uint64_t h0) {
    uint64_t i = home(p, h0);
    for (;;) {
        p->probes++;
        if (c_empty(p, i)) return 0;
        if (c_tagok(p, i, h0) && p->ring[4 * c_pos(p, i)] == h0) return i + 1;
        i = (i + 1) & p->mask;
    }
}
// Delete the cell holding ring position pos (hash h0). The backward shift
// needs each later cell's home: cells 16 and 8 carry the home bits in the
// tag; cell 4 reads it from ring[pos] (the moved cells only).
static inline uint64_t c_home(part_t *p, uint64_t j) {
    if (cell == 4) return home(p, c_h0(p, j));
    uint64_t w = ((uint64_t *)p->tab)[cell == 16 ? 2 * j : j];
    return (w >> 22) & p->mask;
}
static inline void del(part_t *p, uint64_t h0, uint64_t pos) {
    uint64_t i = home(p, h0);
    for (;;) {
        p->probes++;
        if (c_empty(p, i)) { fprintf(stderr, "missing\n"); exit(2); }
        if (c_pos(p, i) == pos) break;
        i = (i + 1) & p->mask;
    }
    uint64_t j = i;
    for (;;) {
        j = (j + 1) & p->mask;
        if (c_empty(p, j)) break;
        uint64_t k = c_home(p, j);
        if ((j > i && (k <= i || k > j)) || (j < i && (k <= i && k > j))) { c_copy(p, i, j); i = j; }
    }
    c_clear(p, i);
}
static inline void put(part_t *p, uint64_t h0, uint64_t pos, uint64_t ex) {
    uint64_t i = home(p, h0);
    while (!c_empty(p, i)) { p->probes++; i = (i + 1) & p->mask; }
    c_set(p, i, h0, pos, ex);
}
static inline void pfl(part_t *p, uint64_t h0) { __builtin_prefetch(p->tab + home(p, h0) * cell, 1, 3); }

static volatile int go, ready;
static void *run(void *a) {
    part_t *p = a;
    cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(cpus[p->id % 64], &cs);
    sched_setaffinity(0, sizeof cs, &cs);
    p->rn = RN / nthr;
    p->cap = cap_all / nthr;
    p->mask = p->cap - 1;
    p->tab = amap(p->cap * cell);
    p->ring = amap(p->rn * 32);
    p->exp = amap(p->rn * 8);
    for (uint64_t s = 0; s < p->rn; s++) {
        uint64_t h = sm(&p->rng) | 1;
        p->ring[4 * s] = h; p->ring[4 * s + 1] = sm(&p->rng);
        p->exp[s] = 1;
        put(p, h, s, 1);
    }
    uint64_t q[64];
    for (int k = 0; k < 64; k++) q[k] = sm(&p->rng) | 1;
    p->probes = 0;
    __sync_fetch_and_add(&ready, 1);
    while (!go) ;
    double t0 = now();
    uint64_t ptr = 0, qi = 0;
    for (uint64_t n = 0; n < ops; n++) {
        uint64_t h = q[qi & 63];
        q[qi & 63] = sm(&p->rng) | 1;
        if (pf) {
            uint64_t ah = q[(qi + pf) & 63];
            uint64_t ap = ptr + pf; if (ap >= p->rn) ap -= p->rn;
            pfl(p, ah);
            pfl(p, p->ring[4 * ap]);
        }
        qi++;
        uint64_t old = p->ring[4 * ptr];
        del(p, old, ptr);
        p->sink += find(p, h);
        put(p, h, ptr, n + 2);
        p->ring[4 * ptr] = h; p->ring[4 * ptr + 1] = n;
        if (cell != 16) p->exp[ptr] = n + 2;
        if (++ptr == p->rn) ptr = 0;
    }
    p->secs = now() - t0;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 9) { fprintf(stderr, "usage: xe_mem_seen CELL LOG2CAP THREADS PF PAGES OPS SEED CPU0 [CPU...]\n"); return 1; }
    cell = atoi(argv[1]);
    cap_all = 1ull << atoi(argv[2]);
    nthr = atoi(argv[3]); if (nthr < 1 || nthr > 64) return 1;
    pf = atoi(argv[4]); if (pf > 48) pf = 48;
    pages = atoi(argv[5]);
    ops = strtoull(argv[6], 0, 10);
    uint64_t seed = strtoull(argv[7], 0, 10);
    int nc = argc - 8;
    for (int i = 0; i < 64; i++) cpus[i] = atoi(argv[8 + i % nc]);
    if (cell != 16 && cell != 8 && cell != 4) return 1;
    pthread_t th[64]; part_t *ps = calloc(nthr, sizeof(part_t));
    for (int i = 0; i < nthr; i++) { ps[i].id = i; ps[i].rng = seed * 1000003 + i; pthread_create(&th[i], 0, run, &ps[i]); }
    while (ready < nthr) ;
    go = 1;
    double ns = 0, pr = 0, mx = 0;
    uint64_t sink = 0;
    for (int i = 0; i < nthr; i++) {
        pthread_join(th[i], 0);
        ns += ps[i].secs * 1e9 / ops; pr += (double)ps[i].probes / ops; sink += ps[i].sink;
        if (ps[i].secs > mx) mx = ps[i].secs;
    }
    printf("xe_mem bench=seen cell=%d cap=%llu threads=%d pf=%d pages=%d got=%s ns_op=%.1f mops=%.2f probes=%.2f table_mb=%.1f hits=%llu\n",
           cell, (unsigned long long)cap_all, nthr, pf, pages, gotname, ns / nthr, nthr * ops / mx / 1e6, pr / nthr,
           cap_all * cell / 1048576.0, (unsigned long long)sink);
    return 0;
}
